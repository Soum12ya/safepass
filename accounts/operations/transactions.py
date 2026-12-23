"""Transaction views: Driver/Helper & Contract Worker Cards, Aadhaar-first Pass Application, Renewals, Applications."""
import os
from datetime import date, timedelta
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import OuterRef, Q, Subquery
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from ..decorators import role_required
from ..forms import WorkerForm
from ..models import (
    BlacklistRecord,
    EmployeeProfile,
    EntityMaster,
    GatePass,
    GatePassApplication,
    GatePassReview,
    Party,
    SuspensionRecord,
    TTMaster,
    User,
    VendorProfile,
    Worker,
    WorkerAssignment,
    WorkerDocument,
    WorkerDrivingLicence,
    WorkerMedicalRecord,
    WorkerTraining,
    WorkerVerification,
)
from .dashboard import CONTRACT_WORKER_TYPES, DRIVER_HELPER_TYPES
from .services.aadhaar import lookup_digest, normalize_token
from .services.gate_pass import build_gate_pass_data
from .services.restrictions import subject_is_blocked


def _vendor(request):
    return get_object_or_404(
        VendorProfile, user=request.user, status=VendorProfile.Status.ACTIVE
    )


def _parse_optional_date(value):
    value = (value or "").strip()
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _restricted_worker_ids():
    """Return set of worker IDs currently under active blacklist or active suspension."""
    today = timezone.localdate()
    bl_ids = set(
        BlacklistRecord.objects.filter(is_active=True, worker__isnull=False).values_list(
            "worker_id", flat=True
        )
    )
    sp_ids = set(
        SuspensionRecord.objects.filter(
            is_active=True, worker__isnull=False, start_date__lte=today
        )
        .filter(Q(end_date__isnull=True) | Q(end_date__gte=today))
        .values_list("worker_id", flat=True)
    )
    return bl_ids | sp_ids


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def card_list(request, card_group):
    """Card register split into 'driver-helper' and 'contract-worker' (mirrors PHP SafePass)."""
    if card_group not in ("driver-helper", "contract-worker"):
        return redirect("admin_dashboard")

    if card_group == "driver-helper":
        types = DRIVER_HELPER_TYPES
        heading = "Driver / Helper Cards"
        eyebrow = "TRANSACTIONS / CARD / DRIVER & HELPER"
    else:
        types = CONTRACT_WORKER_TYPES
        heading = "Contract Worker / Guard Cards"
        eyebrow = "TRANSACTIONS / CARD / CONTRACT WORKER & GUARD"

    restricted_ids = _restricted_worker_ids()
    today = timezone.localdate()
    horizon = today + timedelta(days=7)
    latest_assignment = WorkerAssignment.objects.filter(
        worker=OuterRef("pk")
    ).order_by("-created_at", "-pk")
    qs = (
        Worker.objects.select_related("vendor", "vendor__user")
        .filter(worker_type__in=types)
        .exclude(pk__in=restricted_ids)
        .annotate(
            latest_valid_from=Subquery(latest_assignment.values("valid_from")[:1]),
            latest_valid_until=Subquery(latest_assignment.values("valid_until")[:1]),
            latest_card_type=Subquery(latest_assignment.values("card_type")[:1]),
            latest_assignment_status=Subquery(latest_assignment.values("status")[:1]),
        )
        .prefetch_related(
            "assignments__party",
            "assignments__truck",
            "pass_applications__issued_pass",
            "pass_applications__renewed_pass",
        )
        .order_by("-created_at")
    )

    if request.user.role == User.Roles.VENDOR:
        qs = qs.filter(vendor=_vendor(request))

    q = request.GET.get("q", "").strip()
    card_type = request.GET.get("card_type", "").strip()
    validity = request.GET.get("validity", "").strip()
    if validity not in ("expired", "expiring"):
        validity = ""
    renew_only = request.GET.get("renew", "").strip() == "1"

    if q:
        qs = qs.filter(
            Q(full_name__icontains=q)
            | Q(worker_code__icontains=q)
            | Q(mobile__icontains=q)
            | Q(aadhaar_last4__icontains=q)
            | Q(assignments__party__name__icontains=q)
        ).distinct()

    if card_type:
        qs = qs.filter(latest_card_type=card_type)

    if renew_only:
        qs = qs.filter(
            Q(
                latest_assignment_status=WorkerAssignment.Status.ACTIVE,
                latest_valid_until__isnull=False,
                latest_valid_until__lte=horizon,
            )
            | Q(
                pass_applications__issued_pass__is_active=True,
                pass_applications__issued_pass__valid_until__lte=horizon,
            )
            | Q(
                pass_applications__renewed_pass__is_active=True,
                pass_applications__renewed_pass__valid_until__lte=horizon,
            )
        ).distinct()

    if validity == "expired":
        qs = qs.filter(
            Q(
                latest_assignment_status=WorkerAssignment.Status.ACTIVE,
                latest_valid_until__isnull=False,
                latest_valid_until__lt=today,
            )
            | Q(
                pass_applications__issued_pass__is_active=True,
                pass_applications__issued_pass__valid_until__lt=today,
            )
            | Q(
                pass_applications__renewed_pass__is_active=True,
                pass_applications__renewed_pass__valid_until__lt=today,
            )
        ).distinct()
    elif validity == "expiring":
        qs = qs.filter(
            Q(
                latest_assignment_status=WorkerAssignment.Status.ACTIVE,
                latest_valid_until__gte=today,
                latest_valid_until__lte=horizon,
            )
            | Q(
                pass_applications__issued_pass__is_active=True,
                pass_applications__issued_pass__valid_until__gte=today,
                pass_applications__issued_pass__valid_until__lte=horizon,
            )
            | Q(
                pass_applications__renewed_pass__is_active=True,
                pass_applications__renewed_pass__valid_until__gte=today,
                pass_applications__renewed_pass__valid_until__lte=horizon,
            )
        ).distinct()

    return render(
        request,
        "accounts/transactions/card_list.html",
        {
            "workers": qs,
            "card_group": card_group,
            "heading": heading,
            "eyebrow": eyebrow,
            "q": q,
            "selected_card_type": card_type,
            "selected_validity": validity,
            "validity_choices": [
                ("expired", "Expired Cards"),
                ("expiring", "Expiring Soon (7 Days)"),
            ],
            "renew_only": renew_only,
            "card_types": WorkerAssignment.CardTypes.choices,
            "today": today,
            "expiring_horizon": horizon,
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def renew_card(request, assignment_id):
    """Extend Limited or Permanent card validity (by months)."""
    assignment = get_object_or_404(
        WorkerAssignment.objects.select_related("worker", "party"), pk=assignment_id
    )
    redirect_group = request.POST.get("card_group") or (
        "driver-helper"
        if assignment.worker.worker_type in DRIVER_HELPER_TYPES
        else "contract-worker"
    )
    today = timezone.localdate()

    if subject_is_blocked(assignment.worker, assignment.party, today, today):
        messages.error(
            request,
            "Cannot renew card: this worker or party is currently blacklisted or suspended.",
        )
        return redirect("card_list", card_group=redirect_group)

    try:
        duration = int(request.POST.get("duration", "0"))
    except ValueError:
        duration = 0

    if duration <= 0 or duration > 365:
        messages.error(request, "Enter a valid positive renewal duration.")
        return redirect("card_list", card_group=redirect_group)

    base_date = (
        assignment.valid_until
        if assignment.valid_until and assignment.valid_until >= today
        else today
    )
    new_until = base_date + timedelta(days=duration * 30)
    unit_label = f"{duration} month(s)"

    assignment.valid_until = new_until
    assignment.status = WorkerAssignment.Status.ACTIVE
    assignment.save(update_fields=["valid_until", "status", "updated_at"])
    messages.success(
        request,
        f"Renewed {assignment.worker.full_name} ({assignment.get_card_type_display()}) by {unit_label} — valid until {new_until:%d %b %Y}.",
    )
    return redirect("card_list", card_group=redirect_group)


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def worker_master_list(request, worker_type):
    if worker_type not in ("driver", "helper"):
        return redirect("admin_dashboard")
    kinds = (
        [Worker.WorkerTypes.DRIVER, Worker.WorkerTypes.BOTH]
        if worker_type == "driver"
        else [Worker.WorkerTypes.HELPER, Worker.WorkerTypes.BOTH]
    )
    qs = (
        Worker.objects.select_related("vendor", "vendor__user")
        .filter(worker_type__in=kinds)
        .prefetch_related("assignments__party", "assignments__truck")
    )
    if request.user.role == User.Roles.VENDOR:
        qs = qs.filter(vendor=_vendor(request))
    q = request.GET.get("q", "").strip()
    if q:
        qs = qs.filter(
            Q(full_name__icontains=q)
            | Q(worker_code__icontains=q)
            | Q(mobile__icontains=q)
        )
    return render(
        request,
        "accounts/workers/worker_list.html",
        {"workers": qs, "worker_type": worker_type, "q": q},
    )


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def admin_aadhaar_lookup(request):
    """Verify a browser-encrypted 12-digit Aadhaar token, check Blacklist/Suspension, and return worker data for autofill."""
    value = (
        request.GET.get("token")
        or request.GET.get("aadhaar_encrypted")
        or request.GET.get("aadhaar")
        or ""
    )
    try:
        token = normalize_token(value)
        digest = lookup_digest(token)
    except ValueError as exc:
        return JsonResponse({"success": False, "message": str(exc)}, status=400)

    qs = Worker.objects.filter(aadhaar_lookup_hash=digest, aadhaar_encrypted=token)
    if request.user.role == User.Roles.VENDOR and not request.user.is_superuser:
        qs = qs.filter(vendor=_vendor(request))

    worker = qs.first()
    if not worker:
        return JsonResponse(
            {
                "success": True,
                "found": False,
                "blocked": False,
                "message": "Aadhaar verified and clear. Complete the registration & pass form below.",
            }
        )

    today = timezone.localdate()
    is_blacklisted = BlacklistRecord.objects.filter(
        is_active=True, worker=worker
    ).exists()
    is_suspended = (
        SuspensionRecord.objects.filter(
            is_active=True, worker=worker, start_date__lte=today
        )
        .filter(Q(end_date__isnull=True) | Q(end_date__gte=today))
        .exists()
    )

    if is_blacklisted or is_suspended:
        block_type = "BLACKLISTED" if is_blacklisted else "SUSPENDED"
        return JsonResponse(
            {
                "success": True,
                "found": True,
                "blocked": True,
                "block_type": block_type,
                "worker_id": worker.pk,
                "worker_code": worker.worker_code,
                "full_name": worker.full_name,
                "message": (
                    f"BLOCKED: {worker.full_name} ({worker.worker_code}) is currently {block_type}. "
                    "Pass application is prohibited until the restriction is reverted."
                ),
            }
        )

    latest_assignment = worker.assignments.select_related(
        "party", "truck", "officer_in_charge"
    ).first()
    latest_licence = worker.driving_licences.first()
    latest_medical = worker.medical_records.first()
    latest_pass = GatePass.latest_for_worker(worker)
    current_application = latest_pass.current_application if latest_pass else None

    return JsonResponse(
        {
            "success": True,
            "found": True,
            "blocked": False,
            "worker_id": worker.pk,
            "worker_code": worker.worker_code,
            "full_name": worker.full_name,
            "worker_type": worker.worker_type,
            "aadhaar_last4": worker.aadhaar_last4,
            "has_photo": bool(worker.photo),
            "worker_data": {
                "full_name": worker.full_name,
                "father_name": worker.father_name or "",
                "email": worker.email or "",
                "identity_mark": worker.identity_mark or "",
                "date_of_birth": worker.date_of_birth.isoformat() if worker.date_of_birth else "",
                "gender": worker.gender or "",
                "blood_group": worker.blood_group or "",
                "mobile": worker.mobile or "",
                "address": worker.address or "",
                "worker_type": worker.worker_type or "",
                "designation": worker.designation or "",
                "designation_entity": worker.designation_entity_id or "",
                "skill_category": worker.skill_category or "",
                "skill_entity": worker.skill_entity_id or "",
                "joining_date": worker.joining_date.isoformat() if worker.joining_date else "",
                "emergency_contact_name": worker.emergency_contact_name or "",
                "emergency_contact_mobile": worker.emergency_contact_mobile or "",
                "party_id": latest_assignment.party_id if latest_assignment and latest_assignment.party_id else "",
                "truck_id": latest_assignment.truck_id if latest_assignment and latest_assignment.truck_id else "",
                "vendor_id": worker.vendor_id or "",
                "order_number": latest_assignment.order_number if latest_assignment else "",
                "card_type": latest_assignment.card_type if latest_assignment else "LIMITED",
                "officer_id": latest_assignment.officer_in_charge_id if latest_assignment and latest_assignment.officer_in_charge_id else "",
                "dl_number": latest_licence.licence_number if latest_licence else "",
                "issuing_rto": latest_licence.issuing_rto if latest_licence else "",
                "dl_valid_until": latest_licence.valid_until.isoformat() if latest_licence and latest_licence.valid_until else "",
                "hiv_test_status": (
                    "YES"
                    if latest_medical and latest_medical.hiv_test_status == WorkerMedicalRecord.TestStatus.COMPLETED
                    else (
                        "NO"
                        if latest_medical and latest_medical.hiv_test_status == WorkerMedicalRecord.TestStatus.NOT_REQUIRED
                        else ""
                    )
                ),
                "hiv_test_date": (
                    latest_medical.hiv_test_date.isoformat()
                    if latest_medical and latest_medical.hiv_test_date
                    else ""
                ),
            },
            "latest_pass": (
                {
                    "id": latest_pass.pk,
                    "pass_number": latest_pass.pass_number,
                    "valid_from": latest_pass.valid_from.isoformat(),
                    "valid_until": latest_pass.valid_until.isoformat(),
                    "is_active": latest_pass.is_active,
                }
                if latest_pass
                else None
            ),
            "latest_application": (
                {
                    "id": current_application.pk,
                    "assignment_id": current_application.assignment_id or "",
                    "assigned_officer_id": current_application.assigned_officer_id or "",
                    "pass_type": current_application.pass_type or "",
                    "purpose": current_application.purpose or "",
                }
                if current_application
                else None
            ),
            "message": f"Existing worker found ({worker.worker_code}) — details auto-filled.",
        }
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_worker_detail(request, worker_id):
    worker = get_object_or_404(
        Worker.objects.select_related("vendor", "vendor__user").prefetch_related(
            "assignments__party",
            "assignments__truck",
            "pass_applications__issued_pass",
            "pass_applications__renewed_pass",
            "blacklist_records",
            "suspension_records",
        ),
        pk=worker_id,
    )
    return render(
        request, "accounts/workers/worker_detail.html", {"worker": worker}
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_worker_list(request):
    qs = Worker.objects.select_related("vendor", "vendor__user").prefetch_related(
        "assignments__party"
    )
    q = request.GET.get("q", "").strip()
    kind = request.GET.get("type", "")
    if q:
        qs = qs.filter(
            Q(full_name__icontains=q)
            | Q(worker_code__icontains=q)
            | Q(vendor__company_name__icontains=q)
            | Q(mobile__icontains=q)
        )
    if kind:
        qs = qs.filter(worker_type=kind)
    return render(
        request,
        "accounts/workers/worker_list.html",
        {
            "workers": qs,
            "worker_type": "all",
            "q": q,
            "selected_type": kind,
            "worker_types": Worker.WorkerTypes.choices,
        },
    )


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def admin_worker_create(request, worker_id=None):
    """Unified Aadhaar-first worker registration + Party/TT/DL assignment + Gate Pass submission for Admin & Vendor."""
    is_vendor_user = (
        request.user.role == User.Roles.VENDOR and not request.user.is_superuser
    )
    current_vendor = _vendor(request) if is_vendor_user else None
    route_worker_id = worker_id

    aadhaar = (
        request.POST.get("aadhaar_number") or request.GET.get("aadhaar") or ""
    ).strip()
    worker_id = worker_id or request.GET.get("worker") or request.POST.get("worker_id")
    card_group = (
        request.GET.get("group") or request.POST.get("card_group") or ""
    ).strip()

    instance = None
    if worker_id:
        if is_vendor_user:
            instance = get_object_or_404(Worker, pk=worker_id, vendor=current_vendor)
        else:
            instance = get_object_or_404(Worker, pk=worker_id)

    existing_assignment = None
    latest_medical = None
    latest_licence = None
    latest_verification = None
    latest_oisd_training = None
    latest_application = None
    if instance:
        existing_assignment = (
            instance.assignments.select_related(
                "party", "truck", "officer_in_charge__user"
            )
            .order_by("-created_at", "-pk")
            .first()
        )
        latest_medical = instance.medical_records.order_by("-created_at", "-pk").first()
        latest_licence = instance.driving_licences.order_by("-created_at", "-pk").first()
        latest_verification = (
            instance.verifications.order_by("-created_at", "-pk").first()
        )
        latest_oisd_training = (
            instance.trainings.filter(
                training_type=WorkerTraining.TrainingTypes.OISD
            )
            .order_by("-created_at", "-pk")
            .first()
        )
        latest_application = (
            instance.pass_applications.select_related(
                "assigned_officer__user", "issued_pass", "renewed_pass"
            )
            .order_by("-created_at", "-pk")
            .first()
        )
    is_admin_edit = bool(instance and not is_vendor_user)
    is_vendor_edit = bool(
        instance and is_vendor_user and route_worker_id is not None
    )
    is_edit = is_admin_edit or is_vendor_edit

    form = WorkerForm(
        request.POST or None, request.FILES or None, instance=instance
    )
    if not request.POST and aadhaar and not instance:
        form.fields["aadhaar_number"].initial = aadhaar
    if not request.POST and not instance:
        if card_group == "driver-helper":
            form.fields["worker_type"].initial = Worker.WorkerTypes.DRIVER
        elif card_group == "contract-worker":
            form.fields["worker_type"].initial = Worker.WorkerTypes.CONTRACT

    parties = Party.objects.filter(is_active=True).prefetch_related(
        "authorised_vendors", "vendor", "trucks"
    )
    vendor_default_party = None
    if is_vendor_user:
        allowed_party_filter = (
            Q(vendor=current_vendor) | Q(authorised_vendors=current_vendor)
        )
        if existing_assignment and existing_assignment.party_id:
            allowed_party_filter |= Q(pk=existing_assignment.party_id)
        parties = parties.filter(allowed_party_filter).distinct()
        vendor_default_party = (
            (
                parties.filter(pk=existing_assignment.party_id).first()
                if existing_assignment and existing_assignment.party_id
                else None
            )
            or Party.objects.filter(vendor=current_vendor, is_active=True)
            .order_by("id")
            .first()
            or parties.first()
        )

    vendors = VendorProfile.objects.filter(
        status=VendorProfile.Status.ACTIVE
    ).order_by("company_name")
    officers = EmployeeProfile.objects.filter(
        is_active=True, user__is_active=True, user__role=User.Roles.EMPLOYEE
    ).select_related("user")
    locations = EntityMaster.objects.filter(
        is_active=True, category=EntityMaster.Categories.OTHER
    )

    selected_party = None
    if is_vendor_user:
        posted_party = request.POST.get("party") if request.method == "POST" else ""
        if posted_party:
            selected_party = parties.filter(pk=posted_party).first()
        if not selected_party and existing_assignment and existing_assignment.party_id:
            selected_party = parties.filter(pk=existing_assignment.party_id).first()
        selected_party = selected_party or vendor_default_party
    elif request.method == "POST" and request.POST.get("party"):
        selected_party = parties.filter(pk=request.POST.get("party")).first()
    elif existing_assignment and existing_assignment.party_id:
        selected_party = parties.filter(pk=existing_assignment.party_id).first()
    selected_party_id = selected_party.pk if selected_party else ""
    selected_truck_id = None
    if request.method == "POST" and request.POST.get("truck"):
        try:
            selected_truck_id = int(request.POST.get("truck"))
        except (TypeError, ValueError):
            selected_truck_id = None
    elif existing_assignment and existing_assignment.truck_id:
        selected_truck_id = existing_assignment.truck_id
    initial_trucks = (
        TTMaster.objects.filter(party=selected_party, is_active=True).order_by("tt_number")
        if selected_party
        else TTMaster.objects.none()
    )

    today = timezone.localdate()
    renew_enabled = request.method == "POST" and request.POST.get("renew_pass") == "1"
    renew_default_start = (
        max(today, latest_application.requested_end_date + timedelta(days=1))
        if latest_application and latest_application.requested_end_date
        else today
    )
    renew_default_end = renew_default_start + timedelta(days=29)
    renew_default_officer_id = (
        latest_application.assigned_officer_id
        if latest_application and latest_application.assigned_officer_id
        else (
            existing_assignment.officer_in_charge_id
            if existing_assignment and existing_assignment.officer_in_charge_id
            else ""
        )
    )
    renew_default_pass_type = (
        latest_application.pass_type
        if latest_application and latest_application.pass_type
        else GatePassApplication.PassTypes.TEMPORARY
    )
    renew_default_purpose = (
        latest_application.purpose
        if latest_application and latest_application.purpose
        else (
            f"Pass renewal for {instance.full_name} ({instance.worker_code})"
            if instance
            else ""
        )
    )
    renew_errors = []
    renew_officer = None
    renew_start = None
    renew_end = None
    renew_pass_type = (
        (request.POST.get("renew_pass_type") or "").strip()
        if request.method == "POST"
        else ""
    ) or renew_default_pass_type
    renew_purpose = (
        ((request.POST.get("renew_purpose") or "").strip() if request.method == "POST" else "")
        or renew_default_purpose
    )
    if renew_enabled:
        renew_officer_id = request.POST.get("renew_officer") or renew_default_officer_id
        renew_officer = (
            EmployeeProfile.objects.filter(
                pk=renew_officer_id,
                is_active=True,
                user__is_active=True,
                user__role=User.Roles.EMPLOYEE,
            )
            .select_related("user")
            .first()
            if renew_officer_id
            else None
        )
        if not renew_officer:
            renew_errors.append("Select an assigned officer to approve the pass renewal.")
        if renew_pass_type not in dict(GatePassApplication.PassTypes.choices):
            renew_pass_type = GatePassApplication.PassTypes.TEMPORARY
        try:
            renew_start = date.fromisoformat(
                request.POST.get("renew_start_date") or renew_default_start.isoformat()
            )
            renew_end = date.fromisoformat(
                request.POST.get("renew_end_date") or renew_default_end.isoformat()
            )
            if renew_start < today:
                renew_errors.append("Renewal start date cannot be in the past.")
            if renew_end < renew_start:
                renew_errors.append("Renewal end date cannot be before start date.")
            if (renew_end - renew_start).days + 1 > 30:
                renew_errors.append(
                    "Maximum gate pass validity is 1 month (30 days) per application."
                )
        except ValueError:
            renew_errors.append("Enter valid renewal start and end dates.")

    if is_vendor_user:
        redirect_back = (
            reverse("vendor_worker_edit", args=[instance.pk])
            if is_vendor_edit and instance
            else reverse("vendor_worker_apply_pass")
        )
    else:
        redirect_back = (
            f"{reverse('admin_worker_create')}?worker={instance.pk}"
            if is_admin_edit and instance
            else reverse("admin_worker_create")
        )

    if request.method == "POST" and form.is_valid() and renew_errors:
        for err in renew_errors:
            messages.error(request, err)
    elif request.method == "POST" and form.is_valid():
        if is_vendor_user:
            posted_party = request.POST.get("party")
            if posted_party:
                party = parties.filter(pk=posted_party).first()
                if not party:
                    messages.error(
                        request,
                        "Select a party linked to your vendor account.",
                    )
                    return redirect(redirect_back)
            else:
                party = selected_party or vendor_default_party
            if not party:
                messages.error(
                    request,
                    "No active Party is linked to your vendor account. Contact Admin.",
                )
                return redirect(redirect_back)
            vendor = current_vendor
        else:
            party_id = request.POST.get("party") or (
                existing_assignment.party_id if existing_assignment else None
            )
            party = parties.filter(pk=party_id).first()
            if not party:
                messages.error(request, "Select a valid party.")
                return redirect(redirect_back)
            vendor_id = request.POST.get("vendor") or None
            allowed = (
                party.authorised_vendors.filter(pk=vendor_id).first()
                if vendor_id
                else None
            )
            vendor = party.vendor or allowed
            if vendor_id and not vendor:
                messages.error(request, "Select a vendor authorised for this party.")
                return redirect(redirect_back)
            if vendor_id and vendor and vendor.pk != int(vendor_id):
                messages.error(
                    request, "The selected vendor is not authorised for this party."
                )
                return redirect(redirect_back)

        worker_type_val = form.cleaned_data.get("worker_type")
        is_driver = worker_type_val in (
            Worker.WorkerTypes.DRIVER,
            Worker.WorkerTypes.BOTH,
        )
        is_driver_or_helper = worker_type_val in DRIVER_HELPER_TYPES

        truck = None
        if is_driver_or_helper:
            truck_id = request.POST.get("truck") or None
            if truck_id:
                truck = TTMaster.objects.filter(
                    pk=truck_id, party=party, is_active=True
                ).first()
            if is_driver and not truck:
                messages.error(request, "Truck Number (TT) is required for a Driver.")
                return redirect(redirect_back)

        dl_number = request.POST.get("dl_number", "").strip()
        issuing_rto = request.POST.get("issuing_rto", "").strip()
        dl_valid_until = None
        if is_driver:
            if not dl_number and is_edit and latest_licence:
                dl_number = latest_licence.licence_number
            if not dl_number:
                messages.error(request, "Driving Licence Number is required for a Driver.")
                return redirect(redirect_back)
            if request.POST.get("dl_valid_until"):
                try:
                    dl_valid_until = date.fromisoformat(request.POST["dl_valid_until"])
                except ValueError:
                    messages.error(request, "Enter a valid Driving Licence validity date.")
                    return redirect(redirect_back)
            elif is_edit and latest_licence:
                dl_valid_until = latest_licence.valid_until

        card_type = (
            (request.POST.get("card_type") or "").strip()
            if request.method == "POST"
            else ""
        )
        if not card_type and existing_assignment:
            card_type = existing_assignment.card_type
        if not card_type:
            card_type = WorkerAssignment.CardTypes.LIMITED
        if card_type not in dict(WorkerAssignment.CardTypes.choices):
            messages.error(request, "Select a valid card type.")
            return redirect(redirect_back)

        officer_id = (
            (request.POST.get("officer") or "").strip()
            if request.method == "POST"
            else ""
        )
        if not officer_id and is_edit:
            officer_id = (
                (request.POST.get("renew_officer") or "").strip()
                or (
                    existing_assignment.officer_in_charge_id
                    if existing_assignment and existing_assignment.officer_in_charge_id
                    else None
                )
                or (
                    latest_application.assigned_officer_id
                    if latest_application and latest_application.assigned_officer_id
                    else None
                )
            )
        officer = (
            EmployeeProfile.objects.filter(
                pk=officer_id,
                is_active=True,
                user__is_active=True,
                user__role=User.Roles.EMPLOYEE,
            ).first()
            if officer_id
            else None
        )
        if not officer:
            messages.error(request, "Select an active IOCL officer in charge.")
            return redirect(redirect_back)

        try:
            if request.POST.get("valid_from"):
                valid_from = date.fromisoformat(request.POST["valid_from"])
            elif existing_assignment and existing_assignment.valid_from:
                valid_from = existing_assignment.valid_from
            else:
                valid_from = None
            if request.POST.get("valid_until"):
                valid_until = date.fromisoformat(request.POST["valid_until"])
            elif existing_assignment and existing_assignment.valid_until:
                valid_until = existing_assignment.valid_until
            else:
                valid_until = None
            if valid_from and valid_until and valid_until < valid_from:
                raise ValueError(
                    "Assignment validity end date cannot be before its start date."
                )
        except ValueError as exc:
            messages.error(request, str(exc) or "Enter valid assignment dates.")
            return redirect(redirect_back)

        hiv_raw = (request.POST.get("hiv_test_status") or "").strip().upper()
        if hiv_raw not in ("", "YES", "NO"):
            messages.error(request, "Select Yes or No for the HIV test.")
            return redirect(redirect_back)
        hiv_test_date = None
        if hiv_raw == "YES":
            raw_hiv_date = (request.POST.get("hiv_test_date") or "").strip()
            if not raw_hiv_date:
                messages.error(request, "Enter the HIV test date.")
                return redirect(redirect_back)
            hiv_test_date = _parse_optional_date(raw_hiv_date)
            if not hiv_test_date:
                messages.error(request, "Enter a valid HIV test date.")
                return redirect(redirect_back)
        hiv_status = {
            "YES": WorkerMedicalRecord.TestStatus.COMPLETED,
            "NO": WorkerMedicalRecord.TestStatus.NOT_REQUIRED,
        }.get(hiv_raw, WorkerMedicalRecord.TestStatus.NOT_RECORDED)
        eye_checkup_date = _parse_optional_date(request.POST.get("eye_checkup_date"))
        health_from = _parse_optional_date(request.POST.get("health_checkup_from"))
        health_to = _parse_optional_date(request.POST.get("health_checkup_to"))
        eyesight_result = (request.POST.get("eye_sight") or "").strip()
        order_number = request.POST.get("order_number", "").strip()
        police_raw = (request.POST.get("police_verification") or "").strip().upper()
        verification_status = {
            "YES": WorkerVerification.Status.VERIFIED,
            "NO": WorkerVerification.Status.REJECTED,
        }.get(police_raw, WorkerVerification.Status.NOT_SUBMITTED)
        police_station = (request.POST.get("police_station") or "").strip()
        pv_ref_number = (request.POST.get("pv_ref_number") or "").strip()
        pv_valid_from = _parse_optional_date(request.POST.get("pv_valid_from"))
        pv_valid_to = _parse_optional_date(request.POST.get("pv_valid_to"))

        def _posted_yes_no(name, fallback=""):
            raw = request.POST.get(name)
            if raw is None:
                return fallback or ""
            raw = raw.strip().upper()
            return raw if raw in ("YES", "NO") else ""

        def _posted_date(name, fallback=None):
            raw = request.POST.get(name)
            if raw is None:
                return fallback
            raw = raw.strip()
            if not raw:
                return None
            return _parse_optional_date(raw)

        form_j_value = _posted_yes_no("form_j", instance.form_j if instance else "")
        form_h_value = _posted_yes_no("form_h", instance.form_h if instance else "")
        induction_training_value = _posted_yes_no(
            "induction_training", instance.induction_training if instance else ""
        )
        induction_valid_until = _posted_date(
            "induction_valid_to",
            instance.induction_valid_until if instance else None,
        )
        if induction_training_value != "YES":
            induction_valid_until = None
        fallback_oisd_from = (
            (instance.oisd_valid_from if instance else None)
            or (latest_oisd_training.valid_from if latest_oisd_training else None)
        )
        fallback_oisd_to = (
            (instance.oisd_valid_until if instance else None)
            or (latest_oisd_training.valid_until if latest_oisd_training else None)
        )
        raw_oisd_from = request.POST.get("oisd_valid_from")
        raw_oisd_to = request.POST.get("oisd_valid_to")
        for field_label, raw_value in (
            ("OISD-154 Valid From", raw_oisd_from),
            ("OISD-154 Valid To", raw_oisd_to),
        ):
            if raw_value is not None and raw_value.strip():
                try:
                    date.fromisoformat(raw_value.strip())
                except ValueError:
                    messages.error(request, f"Enter a valid {field_label} date.")
                    return redirect(redirect_back)
        oisd_valid_from = _posted_date("oisd_valid_from", fallback_oisd_from)
        oisd_valid_to = _posted_date("oisd_valid_to", fallback_oisd_to)
        if oisd_valid_from and oisd_valid_to:
            if oisd_valid_to < oisd_valid_from:
                messages.error(
                    request,
                    "OISD-154 Valid To cannot be before OISD-154 Valid From.",
                )
                return redirect(redirect_back)

        apply_now = request.POST.get("apply_pass_now") == "1"
        pass_type = request.POST.get("pass_type", "").strip()
        purpose = request.POST.get("purpose", "").strip()
        location_note = request.POST.get("plant_location", "").strip()
        req_start = None
        req_end = None

        if apply_now:
            if pass_type not in dict(GatePassApplication.PassTypes.choices):
                messages.error(request, "Select a valid pass type to apply now.")
                return redirect(redirect_back)
            if not purpose:
                messages.error(
                    request, "Enter a purpose for the gate pass application."
                )
                return redirect(redirect_back)
            try:
                req_start = date.fromisoformat(request.POST.get("req_start_date", ""))
                req_end = date.fromisoformat(request.POST.get("req_end_date", ""))
                if req_start < timezone.localdate():
                    raise ValueError("Pass start date cannot be in the past.")
                if req_end < req_start:
                    raise ValueError("Pass end date cannot be before start date.")
                if (req_end - req_start).days + 1 > 30:
                    raise ValueError(
                        "A gate pass can be requested for a maximum of 1 month (30 days)."
                    )
            except ValueError as exc:
                messages.error(request, str(exc) or "Enter valid pass dates.")
                return redirect(redirect_back)

        with transaction.atomic():
            worker = form.save(commit=False)
            worker.vendor = vendor
            worker.form_j = form_j_value
            worker.form_h = form_h_value
            worker.induction_training = induction_training_value
            worker.induction_valid_until = induction_valid_until
            worker.oisd_valid_from = oisd_valid_from
            worker.oisd_valid_until = oisd_valid_to
            worker.save()
            form.save_m2m()

            supporting_doc = request.FILES.get("supporting_doc")
            if supporting_doc:
                WorkerDocument.objects.create(
                    worker=worker,
                    document_type=WorkerDocument.DocumentTypes.OTHER,
                    document=supporting_doc,
                    original_filename=supporting_doc.name,
                )

            check_start = req_start or valid_from or timezone.localdate()
            check_end = req_end or valid_until or check_start
            if subject_is_blocked(worker, party, check_start, check_end):
                messages.error(
                    request,
                    "This worker or party is currently blacklisted or suspended.",
                )
                return redirect(redirect_back)

            if is_driver and dl_number:
                if latest_licence:
                    latest_licence.licence_number = dl_number
                    latest_licence.issuing_rto = issuing_rto
                    latest_licence.valid_until = dl_valid_until
                    latest_licence.save(
                        update_fields=[
                            "licence_number",
                            "issuing_rto",
                            "valid_until",
                        ]
                    )
                else:
                    WorkerDrivingLicence.objects.update_or_create(
                        worker=worker,
                        licence_number=dl_number,
                        defaults={
                            "issuing_rto": issuing_rto,
                            "valid_until": dl_valid_until,
                        },
                    )

            assignment_defaults = {
                "party": party,
                "truck": truck,
                "party_name": party.name,
                "truck_number": truck.tt_number if truck else "",
                "order_number": order_number,
                "card_type": card_type,
                "officer_in_charge": officer,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "status": WorkerAssignment.Status.ACTIVE,
            }
            reuse_assignment = bool(
                existing_assignment and (is_admin_edit or is_vendor_edit)
            )
            if reuse_assignment:
                assignment = existing_assignment
                for field_name, field_value in assignment_defaults.items():
                    setattr(assignment, field_name, field_value)
                assignment.save()
            else:
                assignment = WorkerAssignment.objects.create(
                    worker=worker,
                    **assignment_defaults,
                )

            if reuse_assignment:
                # Keep the issued card / latest application validity and officer
                # in sync with worker/card edits on both Admin and Vendor sides.
                latest_pass = GatePass.latest_for_worker(worker)
                if latest_pass:
                    if valid_from:
                        latest_pass.valid_from = valid_from
                    if valid_until:
                        latest_pass.valid_until = valid_until
                    latest_pass.is_active = True
                    latest_pass.save(
                        update_fields=["valid_from", "valid_until", "is_active"]
                    )
                if latest_application:
                    changed = []
                    if valid_from:
                        latest_application.requested_start_date = valid_from
                        changed.append("requested_start_date")
                    if valid_until:
                        latest_application.requested_end_date = valid_until
                        changed.append("requested_end_date")
                    if officer and latest_application.assigned_officer_id != officer.pk:
                        latest_application.assigned_officer = officer
                        changed.append("assigned_officer")
                    if changed:
                        changed.append("updated_at")
                        latest_application.save(update_fields=changed)

            has_medical_data = any([
                hiv_status != WorkerMedicalRecord.TestStatus.NOT_RECORDED,
                hiv_test_date,
                eyesight_result,
                eye_checkup_date,
                health_from,
                health_to,
            ])
            if has_medical_data or latest_medical:
                medical_values = {
                    "hiv_test_status": hiv_status,
                    "hiv_test_date": hiv_test_date,
                    "eyesight_result": eyesight_result,
                    "eyesight_checkup_date": eye_checkup_date,
                    "medical_fitness_from": health_from,
                    "medical_fitness_until": health_to,
                    "recorded_by": request.user if request.user.is_authenticated else None,
                }
                if latest_medical:
                    for field_name, field_value in medical_values.items():
                        setattr(latest_medical, field_name, field_value)
                    latest_medical.save()
                else:
                    WorkerMedicalRecord.objects.create(
                        worker=worker,
                        **medical_values,
                    )

            has_verification_data = any([
                verification_status != WorkerVerification.Status.NOT_SUBMITTED,
                police_station,
                pv_ref_number,
                pv_valid_from,
                pv_valid_to,
            ])
            if has_verification_data or latest_verification:
                verification_values = {
                    "status": verification_status,
                    "police_station": police_station,
                    "reference_number": pv_ref_number,
                    "valid_from": pv_valid_from,
                    "valid_until": pv_valid_to,
                    "verified_by": request.user if request.user.is_authenticated else None,
                }
                if latest_verification:
                    for field_name, field_value in verification_values.items():
                        setattr(latest_verification, field_name, field_value)
                    latest_verification.save()
                else:
                    WorkerVerification.objects.create(
                        worker=worker,
                        **verification_values,
                    )

            should_sync_oisd = bool(
                oisd_valid_from
                or oisd_valid_to
                or "oisd_valid_from" in request.POST
                or "oisd_valid_to" in request.POST
            )
            if should_sync_oisd:
                if latest_oisd_training:
                    latest_oisd_training.training_type = (
                        WorkerTraining.TrainingTypes.OISD
                    )
                    latest_oisd_training.valid_from = oisd_valid_from
                    latest_oisd_training.valid_until = oisd_valid_to
                    if not latest_oisd_training.training_name:
                        latest_oisd_training.training_name = "OISD-154"
                    latest_oisd_training.save(
                        update_fields=[
                            "training_type",
                            "valid_from",
                            "valid_until",
                            "training_name",
                        ]
                    )
                elif oisd_valid_from or oisd_valid_to:
                    latest_oisd_training = WorkerTraining.objects.create(
                        worker=worker,
                        training_type=WorkerTraining.TrainingTypes.OISD,
                        training_name="OISD-154",
                        valid_from=oisd_valid_from,
                        valid_until=oisd_valid_to,
                    )

            renewal_application = None
            renewal_existing_pass = None
            if renew_enabled and renew_officer and renew_start and renew_end:
                renewal_existing_pass = GatePass.latest_for_worker(worker)
                if subject_is_blocked(worker, party, renew_start, renew_end):
                    messages.error(
                        request,
                        "Cannot submit renewal: this worker or party is currently blacklisted or suspended.",
                    )
                    return redirect(redirect_back)
                renewal_application = GatePassApplication.objects.create(
                    worker=worker,
                    assignment=assignment,
                    assigned_officer=renew_officer,
                    pass_type=renew_pass_type,
                    purpose=renew_purpose,
                    requested_start_date=renew_start,
                    requested_end_date=renew_end,
                    renewed_pass=renewal_existing_pass,
                    status=GatePassApplication.Status.PENDING,
                    submitted_at=timezone.now(),
                )

            if apply_now:
                full_purpose = (
                    f"[{location_note}] {purpose}" if location_note else purpose
                )
                existing_pass = GatePass.latest_for_worker(worker)
                GatePassApplication.objects.create(
                    worker=worker,
                    assignment=assignment,
                    assigned_officer=officer,
                    pass_type=pass_type,
                    purpose=full_purpose,
                    requested_start_date=req_start,
                    requested_end_date=req_end,
                    renewed_pass=existing_pass,
                    status=GatePassApplication.Status.PENDING,
                    submitted_at=timezone.now(),
                )

        if renewal_application:
            renew_message = (
                f"Worker updated and renewal application #{renewal_application.pk} sent to "
                f"{renew_officer.user.full_name}."
            )
            if renewal_existing_pass:
                renew_message += (
                    f" Existing pass number {renewal_existing_pass.pass_number} will be retained."
                )
            messages.success(request, renew_message)
        elif apply_now:
            messages.success(
                request,
                f"Worker {worker.full_name} saved and Gate Pass application submitted to {officer.user.full_name}.",
            )
        elif is_edit:
            messages.success(request, "Worker information updated successfully.")
        else:
            messages.success(
                request,
                "Worker saved and party assignment created.",
            )

        if is_vendor_user:
            target_group = (
                "driver-helper"
                if worker.worker_type in DRIVER_HELPER_TYPES
                else "contract-worker"
            )
            return redirect("card_list", card_group=target_group)
        return redirect("admin_worker_detail", worker_id=worker.pk)

    def _field_value(name, fallback=""):
        if request.method == "POST":
            return request.POST.get(name, "")
        return fallback or ""

    existing_hiv_status = ""
    if latest_medical:
        if latest_medical.hiv_test_status == WorkerMedicalRecord.TestStatus.COMPLETED:
            existing_hiv_status = "YES"
        elif latest_medical.hiv_test_status == WorkerMedicalRecord.TestStatus.NOT_REQUIRED:
            existing_hiv_status = "NO"
    existing_police_status = ""
    if latest_verification:
        if latest_verification.status == WorkerVerification.Status.VERIFIED:
            existing_police_status = "YES"
        elif latest_verification.status == WorkerVerification.Status.REJECTED:
            existing_police_status = "NO"
    selected_officer_id = _field_value(
        "officer",
        latest_application.assigned_officer_id
        if latest_application and latest_application.assigned_officer_id
        else (
            existing_assignment.officer_in_charge_id
            if existing_assignment and existing_assignment.officer_in_charge_id
            else ""
        ),
    )
    selected_vendor_id = _field_value(
        "vendor", instance.vendor_id if instance and instance.vendor_id else ""
    )
    selected_card_type = _field_value(
        "card_type",
        existing_assignment.card_type
        if existing_assignment
        else WorkerAssignment.CardTypes.LIMITED,
    )
    latest_issued_pass = None
    if (
        latest_application
        and latest_application.status == GatePassApplication.Status.APPROVED
    ):
        candidate_pass = latest_application.effective_pass
        if candidate_pass and candidate_pass.is_active:
            latest_issued_pass = candidate_pass

    existing_oisd_from = (
        (instance.oisd_valid_from if instance and instance.oisd_valid_from else None)
        or (latest_oisd_training.valid_from if latest_oisd_training else None)
    )
    existing_oisd_to = (
        (instance.oisd_valid_until if instance and instance.oisd_valid_until else None)
        or (latest_oisd_training.valid_until if latest_oisd_training else None)
    )
    editor_documents = (
        list(instance.documents.all().order_by("-uploaded_at", "-pk"))
        if instance
        else []
    )
    if request.method == "POST":
        effective_worker_type = (request.POST.get("worker_type") or "").strip()
    elif instance:
        effective_worker_type = instance.worker_type
    elif card_group == "driver-helper":
        effective_worker_type = Worker.WorkerTypes.DRIVER
    else:
        effective_worker_type = ""
    if not effective_worker_type and card_group == "driver-helper":
        effective_worker_type = Worker.WorkerTypes.DRIVER
    is_driver_helper_form = effective_worker_type in DRIVER_HELPER_TYPES

    return render(
        request,
        "accounts/workers/worker_form.html",
        {
            "form": form,
            "parties": parties,
            "vendor_default_party": vendor_default_party,
            "selected_party_id": selected_party_id,
            "selected_truck_id": selected_truck_id,
            "initial_trucks": initial_trucks,
            "vendors": vendors,
            "officers": officers,
            "locations": locations,
            "pass_types": GatePassApplication.PassTypes.choices,
            "card_types": WorkerAssignment.CardTypes.choices,
            "is_vendor_user": is_vendor_user,
            "is_vendor_edit": is_vendor_edit,
            "vendor_has_multiple_parties": is_vendor_user and parties.count() > 1,
            "heading": (
                "Edit Worker / Pass"
                if is_edit
                else (
                    "Apply for Driver / Helper Pass"
                    if card_group == "driver-helper"
                    else (
                        "Apply for Contract Worker / Guard Pass"
                        if card_group == "contract-worker"
                        else "Apply for Pass / Register Worker"
                    )
                )
            ),
            "submit_label": "Update Worker" if is_edit else "Save Worker",
            "aadhaar": aadhaar,
            "card_group": card_group,
            "existing_worker": instance,
            "existing_assignment": existing_assignment,
            "latest_medical": latest_medical,
            "latest_licence": latest_licence,
            "latest_verification": latest_verification,
            "latest_application": latest_application,
            "latest_issued_pass": latest_issued_pass,
            "renew_default_start": renew_default_start.isoformat(),
            "renew_default_end": renew_default_end.isoformat(),
            "renew_default_officer_id": renew_default_officer_id,
            "renew_default_pass_type": renew_default_pass_type,
            "renew_default_purpose": renew_default_purpose,
            "selected_officer_id": selected_officer_id,
            "selected_vendor_id": selected_vendor_id,
            "selected_card_type": selected_card_type,
            "selected_valid_from": _field_value(
                "valid_from",
                existing_assignment.valid_from.isoformat()
                if existing_assignment and existing_assignment.valid_from
                else timezone.localdate().isoformat(),
            ),
            "selected_valid_until": _field_value(
                "valid_until",
                existing_assignment.valid_until.isoformat()
                if existing_assignment and existing_assignment.valid_until
                else "",
            ),
            "selected_order_number": _field_value(
                "order_number",
                existing_assignment.order_number if existing_assignment else "",
            ),
            "selected_dl_number": _field_value(
                "dl_number",
                latest_licence.licence_number if latest_licence else "",
            ),
            "selected_issuing_rto": _field_value(
                "issuing_rto",
                latest_licence.issuing_rto if latest_licence else "",
            ),
            "selected_dl_valid_until": _field_value(
                "dl_valid_until",
                latest_licence.valid_until.isoformat()
                if latest_licence and latest_licence.valid_until
                else "",
            ),
            "selected_skill_category": _field_value(
                "skill_category",
                instance.skill_category if instance else "",
            ),
            "selected_eye_sight": _field_value(
                "eye_sight",
                latest_medical.eyesight_result
                if latest_medical and latest_medical.eyesight_result
                else "OK",
            ),
            "selected_eye_checkup_date": _field_value(
                "eye_checkup_date",
                latest_medical.eyesight_checkup_date.isoformat()
                if latest_medical and latest_medical.eyesight_checkup_date
                else "",
            ),
            "selected_health_from": _field_value(
                "health_checkup_from",
                latest_medical.medical_fitness_from.isoformat()
                if latest_medical and latest_medical.medical_fitness_from
                else "",
            ),
            "selected_health_to": _field_value(
                "health_checkup_to",
                latest_medical.medical_fitness_until.isoformat()
                if latest_medical and latest_medical.medical_fitness_until
                else "",
            ),
            "selected_hiv_status": _field_value(
                "hiv_test_status", existing_hiv_status
            ),
            "selected_hiv_date": _field_value(
                "hiv_test_date",
                latest_medical.hiv_test_date.isoformat()
                if latest_medical and latest_medical.hiv_test_date
                else "",
            ),
            "selected_police_verification": _field_value(
                "police_verification", existing_police_status
            ),
            "selected_police_station": _field_value(
                "police_station",
                latest_verification.police_station if latest_verification else "",
            ),
            "selected_pv_ref_number": _field_value(
                "pv_ref_number",
                latest_verification.reference_number if latest_verification else "",
            ),
            "selected_pv_valid_from": _field_value(
                "pv_valid_from",
                latest_verification.valid_from.isoformat()
                if latest_verification and latest_verification.valid_from
                else "",
            ),
            "selected_pv_valid_to": _field_value(
                "pv_valid_to",
                latest_verification.valid_until.isoformat()
                if latest_verification and latest_verification.valid_until
                else "",
            ),
            "selected_form_j": _field_value(
                "form_j", instance.form_j if instance else ""
            ),
            "selected_form_h": _field_value(
                "form_h", instance.form_h if instance else ""
            ),
            "selected_induction_training": _field_value(
                "induction_training",
                instance.induction_training if instance else "",
            ),
            "selected_induction_valid_to": _field_value(
                "induction_valid_to",
                instance.induction_valid_until.isoformat()
                if instance and instance.induction_valid_until
                else "",
            ),
            "selected_oisd_from": _field_value(
                "oisd_valid_from",
                existing_oisd_from.isoformat()
                if existing_oisd_from
                else timezone.localdate().isoformat(),
            ),
            "selected_oisd_to": _field_value(
                "oisd_valid_to",
                existing_oisd_to.isoformat() if existing_oisd_to else "",
            ),
            "editor_documents": editor_documents,
            "is_driver_helper_form": is_driver_helper_form,
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_apply_pass(request, worker_id):
    worker = get_object_or_404(Worker, pk=worker_id)
    assignments = worker.assignments.filter(
        status=WorkerAssignment.Status.ACTIVE
    ).select_related("party", "truck")
    if request.method == "POST":
        assignment = get_object_or_404(assignments, pk=request.POST.get("assignment"))
        pass_type = request.POST.get("pass_type")
        purpose = request.POST.get("purpose", "").strip()
        start = request.POST.get("start_date")
        end = request.POST.get("end_date")
        officer_id = request.POST.get("officer")
        errors = []
        if pass_type not in dict(GatePassApplication.PassTypes.choices):
            errors.append("Select a valid pass type.")
        if not purpose:
            errors.append("Purpose is required.")
        try:
            d1 = date.fromisoformat(start)
            d2 = date.fromisoformat(end)
            if d1 < timezone.localdate():
                errors.append("Start date cannot be in the past.")
            if d2 < d1:
                errors.append("End date cannot be before start date.")
            if (d2 - d1).days + 1 > 30:
                errors.append(
                    "A gate pass can be requested for a maximum of 1 month (30 days)."
                )
        except Exception:
            errors.append("Enter valid start and end dates.")
        officer = (
            get_object_or_404(
                EmployeeProfile, pk=officer_id, is_active=True, user__is_active=True
            )
            if officer_id
            else None
        )
        if not officer:
            errors.append("Select an active IOCL officer.")
        if errors:
            for error in errors:
                messages.error(request, error)
        else:
            if subject_is_blocked(worker, assignment.party, d1, d2):
                messages.error(
                    request,
                    "This worker or party is currently blacklisted/suspended. Application cannot be submitted.",
                )
            else:
                existing_pass = GatePass.latest_for_worker(worker)
                GatePassApplication.objects.create(
                    worker=worker,
                    assignment=assignment,
                    assigned_officer=officer,
                    pass_type=pass_type,
                    purpose=purpose,
                    requested_start_date=d1,
                    requested_end_date=d2,
                    renewed_pass=existing_pass,
                    status=GatePassApplication.Status.PENDING,
                    submitted_at=timezone.now(),
                )
                messages.success(
                    request,
                    "Gate-pass application submitted to the assigned officer.",
                )
                return redirect("admin_worker_detail", worker_id=worker.pk)
    return render(
        request,
        "accounts/workers/apply_pass.html",
        {
            "worker": worker,
            "assignments": assignments,
            "officers": EmployeeProfile.objects.filter(
                is_active=True, user__is_active=True, user__role=User.Roles.EMPLOYEE
            ).select_related("user"),
            "pass_types": GatePassApplication.PassTypes.choices,
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_application_list(request):
    qs = GatePassApplication.objects.select_related(
        "worker",
        "worker__vendor",
        "assigned_officer__user",
        "assignment__party",
        "issued_pass",
        "renewed_pass",
    )
    status = request.GET.get("status", "")
    q = request.GET.get("q", "").strip()
    if status:
        qs = qs.filter(status=status)
    if q:
        qs = qs.filter(
            Q(worker__full_name__icontains=q)
            | Q(worker__worker_code__icontains=q)
            | Q(assignment__party__name__icontains=q)
        )
    return render(
        request,
        "accounts/applications/admin_application_list.html",
        {
            "applications": qs,
            "selected_status": status,
            "statuses": GatePassApplication.Status.choices,
            "q": q,
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_application_detail(request, application_id):
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker",
            "worker__vendor",
            "worker__skill_entity",
            "worker__designation_entity",
            "assignment__party",
            "assignment__truck",
            "assigned_officer__user",
            "issued_pass",
            "renewed_pass",
        ).prefetch_related(
            "reviews__reviewed_by",
            "worker__documents",
            "worker__medical_records",
            "worker__verifications",
            "worker__trainings",
            "worker__driving_licences",
        ),
        pk=application_id,
    )
    worker = application.worker

    latest_medical = worker.medical_records.first()
    latest_verification = worker.verifications.first()
    latest_licence = worker.driving_licences.first()
    latest_training = worker.trainings.first()

    assignment = application.assignment
    effective_pass = application.effective_pass
    use_pass_dates = bool(
        effective_pass
        and application.status == GatePassApplication.Status.APPROVED
    )
    edit_valid_from = (
        effective_pass.valid_from if use_pass_dates else application.requested_start_date
    )
    edit_valid_until = (
        effective_pass.valid_until if use_pass_dates else application.requested_end_date
    )
    edit_officer_id = application.assigned_officer_id or (
        assignment.officer_in_charge_id if assignment else None
    )
    edit_card_type = (
        assignment.card_type if assignment else WorkerAssignment.CardTypes.LIMITED
    )

    return render(
        request,
        "accounts/applications/admin_application_detail.html",
        {
            "application": application,
            "worker": worker,
            "documents": worker.documents.all(),
            "latest_medical": latest_medical,
            "latest_verification": latest_verification,
            "latest_licence": latest_licence,
            "latest_training": latest_training,
            "pass_types": GatePassApplication.PassTypes.choices,
            "card_types": WorkerAssignment.CardTypes.choices,
            "edit_valid_from": edit_valid_from,
            "edit_valid_until": edit_valid_until,
            "edit_officer_id": edit_officer_id,
            "edit_card_type": edit_card_type,
            "edit_order_number": assignment.order_number if assignment else "",
            "officers": EmployeeProfile.objects.filter(
                is_active=True, user__is_active=True, user__role=User.Roles.EMPLOYEE
            ).select_related("user"),
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_worker_photo(request, worker_id):
    worker = get_object_or_404(Worker, pk=worker_id)
    if not worker.photo or not os.path.exists(worker.photo.path):
        raise Http404("Worker photo not found.")
    return FileResponse(open(worker.photo.path, "rb"))


@login_required
@role_required(User.Roles.ADMIN)
def admin_worker_document_download(request, worker_id, document_id):
    doc = get_object_or_404(WorkerDocument, pk=document_id, worker_id=worker_id)
    if not doc.document or not os.path.exists(doc.document.path):
        raise Http404("Document file not found.")
    return FileResponse(
        open(doc.document.path, "rb"),
        as_attachment=False,
        filename=doc.original_filename or os.path.basename(doc.document.name),
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def admin_application_delete(request, application_id):
    """Delete a gate pass application (and its issued pass if present)."""
    application = get_object_or_404(GatePassApplication, pk=application_id)
    worker_name = application.worker.full_name
    with transaction.atomic():
        if application.renewed_pass_id:
            application.delete()
        else:
            if application.renewal_applications.exists():
                messages.error(
                    request,
                    "Cannot delete this application because its pass has renewal applications. "
                    "Delete the renewal applications first.",
                )
                return redirect("admin_application_detail", application_id=application.pk)
            if hasattr(application, "issued_pass"):
                application.issued_pass.delete()
            application.delete()
    messages.success(request, f"Application #{application_id} for {worker_name} deleted.")
    return redirect("admin_application_list")


@login_required
@role_required(User.Roles.ADMIN)
def admin_application_print(request, application_id):
    """Render a print-ready gate pass / application sheet."""
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker",
            "worker__vendor",
            "assignment__party",
            "assignment__truck",
            "assigned_officer__user",
            "issued_pass",
            "renewed_pass",
        ),
        pk=application_id,
    )
    effective_pass = application.effective_pass
    if effective_pass:
        pass_application = effective_pass.current_application
        return render(
            request,
            "accounts/gate_pass_pdf.html",
            {
                "gate_pass": effective_pass,
                "application": pass_application,
                "worker": application.worker,
                "pass_data": build_gate_pass_data(effective_pass, pass_application),
                "auto_print": True,
                "page_mode": "print",
            },
        )
    return redirect(f"/portal/admin/applications/{application.pk}/?print=1")


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def admin_application_update_renew(request, application_id):
    """Edit pass details or renew validity directly from the application detail page."""
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker", "assignment__party", "issued_pass", "renewed_pass"
        ),
        pk=application_id,
    )
    action = request.POST.get("action", "edit").strip()

    if action == "renew":
        try:
            days = int(request.POST.get("renew_days", "7"))
        except ValueError:
            days = 0
        if days <= 0 or days > 365:
            messages.error(request, "Enter a valid number of days to renew (1–365).")
            return redirect("admin_application_detail", application_id=application.pk)

        today = timezone.localdate()
        base_end = max(application.requested_end_date, today)
        new_end = base_end + timedelta(days=days)

        if subject_is_blocked(
            application.worker,
            application.assignment.party if application.assignment else None,
            today,
            new_end,
        ):
            messages.error(request, "Cannot renew: worker or party is currently blacklisted/suspended.")
            return redirect("admin_application_detail", application_id=application.pk)

        application.requested_end_date = new_end
        application.save(update_fields=["requested_end_date", "updated_at"])

        effective_pass = application.effective_pass
        if effective_pass:
            effective_pass.valid_until = new_end
            effective_pass.is_active = True
            effective_pass.save(update_fields=["valid_until", "is_active"])

        if application.assignment:
            application.assignment.valid_until = new_end
            application.assignment.save(update_fields=["valid_until", "updated_at"])

        messages.success(
            request,
            f"Pass renewed by {days} day(s) — valid until {new_end:%d %b %Y}.",
        )
        return redirect("admin_application_detail", application_id=application.pk)

    # Standard edit
    pass_type = request.POST.get("pass_type", "").strip()
    purpose = request.POST.get("purpose", "").strip()
    start_str = request.POST.get("requested_start_date", "").strip()
    end_str = request.POST.get("requested_end_date", "").strip()
    officer_id = request.POST.get("assigned_officer", "").strip()
    card_type = request.POST.get("card_type", "").strip()
    order_number = request.POST.get("order_number", "").strip()

    try:
        d1 = date.fromisoformat(start_str)
        d2 = date.fromisoformat(end_str)
        if d2 < d1:
            raise ValueError("Card valid upto cannot be before valid from.")
    except ValueError as exc:
        messages.error(request, str(exc) or "Enter valid card validity dates.")
        return redirect("admin_application_detail", application_id=application.pk)

    if pass_type in dict(GatePassApplication.PassTypes.choices):
        application.pass_type = pass_type
    if purpose:
        application.purpose = purpose
    application.requested_start_date = d1
    application.requested_end_date = d2

    officer = None
    if officer_id:
        officer = EmployeeProfile.objects.filter(
            pk=officer_id, is_active=True, user__is_active=True
        ).first()
        if officer:
            application.assigned_officer = officer

    assignment = application.assignment
    if assignment:
        if card_type in dict(WorkerAssignment.CardTypes.choices):
            assignment.card_type = card_type
        assignment.order_number = order_number
        if officer:
            assignment.officer_in_charge = officer
        assignment.valid_from = d1
        assignment.valid_until = d2
        assignment.status = WorkerAssignment.Status.ACTIVE
        assignment.save()

    # Keep the issued/effective pass in sync with the edited card validity.
    effective_pass = application.effective_pass
    if effective_pass:
        effective_pass.valid_from = d1
        effective_pass.valid_until = d2
        effective_pass.is_active = True
        effective_pass.save(update_fields=["valid_from", "valid_until", "is_active"])

    application.save()
    messages.success(
        request,
        f"Application #{application.pk} updated — card valid {d1:%d %b %Y} to {d2:%d %b %Y}.",
    )
    return redirect("admin_application_detail", application_id=application.pk)


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def admin_review_application(request, application_id):
    """Allow Admin to Approve (and issue GatePass), Return, or Reject a worker's pass application."""
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker", "assignment__party", "renewed_pass"
        ),
        pk=application_id,
    )
    decision = request.POST.get("decision", "").strip().upper()
    remarks = request.POST.get("remarks", "").strip()

    decision_to_status = {
        GatePassReview.Decision.APPROVED: GatePassApplication.Status.APPROVED,
        GatePassReview.Decision.REJECTED: GatePassApplication.Status.REJECTED,
        GatePassReview.Decision.RETURNED: GatePassApplication.Status.RETURNED,
    }
    if decision not in decision_to_status:
        messages.error(request, "Invalid review decision.")
        return redirect("admin_application_detail", application_id=application.pk)

    if decision in (GatePassReview.Decision.REJECTED, GatePassReview.Decision.RETURNED) and not remarks:
        messages.error(request, "Remarks are required when returning or rejecting an application.")
        return redirect("admin_application_detail", application_id=application.pk)

    if decision == GatePassReview.Decision.APPROVED:
        party = application.assignment.party if application.assignment else None
        if subject_is_blocked(
            application.worker,
            party,
            application.requested_start_date,
            application.requested_end_date,
        ):
            messages.error(
                request,
                "Cannot approve: this worker or party is currently blacklisted or suspended.",
            )
            return redirect("admin_application_detail", application_id=application.pk)

    previous_status = application.status
    new_status = decision_to_status[decision]

    with transaction.atomic():
        application.status = new_status
        application.reviewed_by = request.user
        application.reviewed_at = timezone.now()
        application.review_remarks = remarks
        application.save(
            update_fields=[
                "status",
                "reviewed_by",
                "reviewed_at",
                "review_remarks",
                "updated_at",
            ]
        )

        GatePassReview.objects.create(
            application=application,
            reviewed_by=request.user,
            decision=decision,
            previous_status=previous_status,
            new_status=new_status,
            remarks=remarks,
        )

        if decision == GatePassReview.Decision.APPROVED:
            if application.renewed_pass_id:
                GatePass.objects.filter(pk=application.renewed_pass_id).update(
                    valid_from=application.requested_start_date,
                    valid_until=application.requested_end_date,
                    issued_by=request.user,
                    is_active=True,
                )
            else:
                GatePass.objects.update_or_create(
                    application=application,
                    defaults={
                        "valid_from": application.requested_start_date,
                        "valid_until": application.requested_end_date,
                        "issued_by": request.user,
                        "is_active": True,
                    },
                )
            if application.assignment_id:
                assignment_updates = {
                    "valid_from": application.requested_start_date,
                    "valid_until": application.requested_end_date,
                    "status": WorkerAssignment.Status.ACTIVE,
                }
                if application.assigned_officer_id:
                    assignment_updates["officer_in_charge_id"] = application.assigned_officer_id
                WorkerAssignment.objects.filter(pk=application.assignment_id).update(
                    **assignment_updates
                )

    if decision == GatePassReview.Decision.APPROVED:
        messages.success(request, f"Application #{application.pk} approved and Gate Pass issued.")
    elif decision == GatePassReview.Decision.RETURNED:
        messages.success(request, f"Application #{application.pk} returned for correction.")
    else:
        messages.success(request, f"Application #{application.pk} rejected.")

    return redirect("admin_application_detail", application_id=application.pk)


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def admin_worker_delete(request, worker_id):
    """Deactivate/remove a worker from the active card register."""
    worker = get_object_or_404(Worker, pk=worker_id)
    card_group = request.POST.get("card_group") or "driver-helper"
    worker.is_active = False
    worker.save(update_fields=["is_active", "updated_at"])
    messages.success(request, f"Worker {worker.full_name} ({worker.worker_code}) removed from active cards.")
    return redirect("card_list", card_group=card_group)