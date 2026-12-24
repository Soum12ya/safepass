"""Master Data views: Party Master, TT Master, Entity Master, and Users Hub."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from ..decorators import role_required
from ..forms import (
    EntityMasterForm,
    PartyForm,
    PartyUserCreateForm,
    TTMasterForm,
    VendorPartySelectionForm,
    VendorRegistrationForm,
    build_party_lookup,
)
from ..models import (
    EmployeeProfile,
    EntityMaster,
    Party,
    TTMaster,
    User,
    VendorProfile,
    VendorReview,
    Worker,
)

DEFAULT_PORTAL_PASSWORD = "iocl@123"


def _vendor(request):
    return get_object_or_404(
        VendorProfile, user=request.user, status=VendorProfile.Status.ACTIVE
    )


def _normalize_mobile(raw_phone):
    digits = "".join(ch for ch in (raw_phone or "") if ch.isdigit())[-10:]
    if len(digits) == 10 and digits[0] in "6789":
        return digits
    return "9000000000"


def _sync_all_vendors_into_party_table():
    """Ensure every standalone VendorProfile has a Party row.

    Vendors already linked to a Party through VendorProfile.parties (the
    party-based registration / multiple-user flow) are skipped so no duplicate
    Party row is created for them.
    """
    vendors = (
        VendorProfile.objects.select_related("user")
        .prefetch_related("parties")
        .all()
    )
    for vp in vendors:
        if vp.parties.exists():
            continue
        email = (vp.user.email if vp.user else "") or ""
        party, created = Party.objects.get_or_create(
            vendor=vp,
            defaults={
                "category_type": Party.Categories.OTHER,
                "origin_source": Party.Sources.SELF_REGISTERED,
                "name": vp.company_name,
                "email": email,
                "phone": vp.mobile or "",
                "party_type": Party.PartyTypes.CONTRACTOR,
                "address": vp.address or "",
                "is_active": vp.status == VendorProfile.Status.ACTIVE,
            },
        )
        if not created:
            expected_active = vp.status == VendorProfile.Status.ACTIVE
            if party.is_active != expected_active:
                party.is_active = expected_active
                party.save(update_fields=["is_active", "updated_at"])


def _ensure_party_vendor_login(party, created_by=None):
    """Create or link an active VENDOR User + VendorProfile from a Party Master record."""
    if not party.origin_source:
        party.origin_source = Party.Sources.PARTY_MASTER
        party.save(update_fields=["origin_source", "updated_at"])

    if party.vendor:
        vendor_profile = party.vendor
        user = vendor_profile.user
        if user and not user.is_active:
            user.is_active = True
            user.save(update_fields=["is_active"])
        if vendor_profile.status != VendorProfile.Status.ACTIVE:
            vendor_profile.status = VendorProfile.Status.ACTIVE
            vendor_profile.save(update_fields=["status", "updated_at"])
        return vendor_profile

    email = (party.email or "").strip().lower()
    if not email:
        slug = "".join(ch for ch in (party.name or "party").lower() if ch.isalnum()) or f"party{party.pk}"
        email = f"{slug}.p{party.pk}@party.local"

    mobile = _normalize_mobile(party.phone)
    user, created = User.objects.get_or_create(
        email=email,
        defaults={
            "full_name": party.name,
            "role": User.Roles.VENDOR,
            "is_active": True,
        },
    )
    if created:
        user.set_password(DEFAULT_PORTAL_PASSWORD)
        user.save()
    else:
        updates = []
        if user.role != User.Roles.VENDOR:
            user.role = User.Roles.VENDOR
            updates.append("role")
        if not user.is_active:
            user.is_active = True
            updates.append("is_active")
        if updates:
            user.save(update_fields=updates)

    sap_code = (party.sap_code or "").strip()
    vendor_code = (
        sap_code
        if sap_code and not VendorProfile.objects.filter(vendor_code=sap_code).exists()
        else None
    )

    vendor_profile, _ = VendorProfile.objects.get_or_create(
        user=user,
        defaults={
            "vendor_code": vendor_code,
            "company_name": party.name,
            "contact_person": party.name,
            "mobile": mobile,
            "address": party.address or "Indane LPG Bottling Plant, Karnal",
            "company_type": VendorProfile.CompanyTypes.PROPRIETORSHIP,
            "status": VendorProfile.Status.ACTIVE,
            "reviewed_by": created_by,
            "reviewed_at": timezone.now(),
            "review_remarks": "Auto-generated from Party Master.",
        },
    )
    if vendor_profile.status != VendorProfile.Status.ACTIVE:
        vendor_profile.status = VendorProfile.Status.ACTIVE
        vendor_profile.save(update_fields=["status", "updated_at"])

    party.vendor = vendor_profile
    party.save(update_fields=["vendor", "updated_at"])
    return vendor_profile


def _party_scope(request):
    qs = Party.objects.select_related("vendor").annotate(
        total_worker_count=Count("worker_assignments__worker", distinct=True),
        driver_count=Count(
            "worker_assignments__worker",
            filter=Q(
                worker_assignments__worker__worker_type__in=[
                    Worker.WorkerTypes.DRIVER,
                    Worker.WorkerTypes.BOTH,
                ]
            ),
            distinct=True,
        ),
        helper_count=Count(
            "worker_assignments__worker",
            filter=Q(
                worker_assignments__worker__worker_type__in=[
                    Worker.WorkerTypes.HELPER,
                    Worker.WorkerTypes.BOTH,
                ]
            ),
            distinct=True,
        ),
        contract_worker_count=Count(
            "worker_assignments__worker",
            filter=Q(
                worker_assignments__worker__worker_type__in=[
                    Worker.WorkerTypes.CONTRACT,
                    Worker.WorkerTypes.DAILY_WAGE,
                    Worker.WorkerTypes.TECHNICAL,
                    Worker.WorkerTypes.SUPERVISOR,
                    Worker.WorkerTypes.OTHER,
                ]
            ),
            distinct=True,
        ),
        tt_count=Count("trucks", distinct=True),
    )
    if request.user.role == User.Roles.VENDOR:
        v = _vendor(request)
        qs = qs.filter(Q(vendor=v) | Q(authorised_vendors=v)).distinct()
    return qs


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def party_list(request):
    if request.user.role == User.Roles.ADMIN or request.user.is_superuser:
        _sync_all_vendors_into_party_table()

    parties_qs = _party_scope(request)
    q = request.GET.get("q", "").strip()
    party_type = request.GET.get("party_type", "").strip()
    if q:
        parties_qs = parties_qs.filter(
            Q(name__icontains=q)
            | Q(sap_code__icontains=q)
            | Q(email__icontains=q)
            | Q(phone__icontains=q)
        )
    if party_type:
        parties_qs = parties_qs.filter(party_type=party_type)

    parties = list(parties_qs)
    for p in parties:
        if p.vendor_id and p.vendor:
            p.approval_status = p.vendor.status
        else:
            p.approval_status = (
                VendorProfile.Status.ACTIVE if p.is_active else VendorProfile.Status.SUSPENDED
            )
        p.is_pending_approval = p.approval_status in (
            VendorProfile.Status.PENDING,
            VendorProfile.Status.NEEDS_CORRECTION,
        )

    return render(
        request,
        "accounts/masters/party_list.html",
        {
            "parties": parties,
            "q": q,
            "party_type": party_type,
            "party_types": Party.PartyTypes.choices,
            "is_admin": request.user.role == User.Roles.ADMIN or request.user.is_superuser,
        },
    )


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def party_form(request, party_id=None):
    instance = (
        get_object_or_404(_party_scope(request), pk=party_id) if party_id else None
    )
    if (
        instance
        and request.user.role == User.Roles.VENDOR
        and instance.vendor_id != _vendor(request).pk
    ):
        messages.error(
            request,
            "You may view centrally authorised parties but cannot edit their master record.",
        )
        return redirect("party_list")
    if request.method == "POST":
        form = PartyForm(request.POST, instance=instance)
        if form.is_valid():
            with transaction.atomic():
                party = form.save(commit=False)
                if not party.origin_source:
                    party.origin_source = Party.Sources.PARTY_MASTER
                if request.user.role == User.Roles.VENDOR and not party_id:
                    party.vendor = _vendor(request)
                    party.created_by = request.user
                elif not party_id:
                    party.created_by = request.user
                party.save()
                if request.user.role == User.Roles.ADMIN or request.user.is_superuser:
                    _ensure_party_vendor_login(party, created_by=request.user)
            if (request.user.role == User.Roles.ADMIN or request.user.is_superuser) and party.vendor and party.vendor.user:
                messages.success(
                    request,
                    f"Party saved. Login: {party.vendor.user.email} (Default password: {DEFAULT_PORTAL_PASSWORD}).",
                )
            else:
                messages.success(request, "Party saved successfully.")
            return redirect("party_list")
    else:
        form = PartyForm(instance=instance)
    return render(
        request,
        "accounts/masters/master_form.html",
        {
            "form": form,
            "heading": "Edit Party" if instance else "Add Party",
            "back_url": "party_list",
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def party_approve(request, party_id):
    party = get_object_or_404(
        Party.objects.select_related("vendor", "vendor__user"),
        pk=party_id,
    )
    with transaction.atomic():
        if party.vendor:
            vendor = VendorProfile.objects.select_for_update().get(pk=party.vendor_id)
            prev_status = vendor.status
            vendor.status = VendorProfile.Status.ACTIVE
            vendor.reviewed_by = request.user
            vendor.reviewed_at = timezone.now()
            vendor.review_remarks = "Approved from Party Master list."
            vendor.save(
                update_fields=[
                    "status",
                    "reviewed_by",
                    "reviewed_at",
                    "review_remarks",
                    "updated_at",
                ]
            )
            if vendor.user and not vendor.user.is_active:
                vendor.user.is_active = True
                vendor.user.save(update_fields=["is_active"])
            VendorReview.objects.create(
                vendor=vendor,
                reviewed_by=request.user,
                decision=VendorReview.Decision.APPROVED,
                remarks="Approved from Party Master list.",
                previous_status=prev_status,
                new_status=VendorProfile.Status.ACTIVE,
            )

        party.is_active = True
        party.save(update_fields=["is_active", "updated_at"])

    messages.success(
        request,
        f"{party.name} approved. They can now log in with their email and password.",
    )
    return redirect("party_list")


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def party_detail(request, party_id):
    party = get_object_or_404(
        _party_scope(request).prefetch_related(
            "trucks",
            "worker_assignments__worker",
            "worker_assignments__officer_in_charge__user",
        ),
        pk=party_id,
    )
    assignments = party.worker_assignments.select_related(
        "worker", "worker__vendor", "truck", "officer_in_charge__user"
    ).order_by("-created_at")
    if request.user.role == User.Roles.VENDOR:
        assignments = assignments.filter(worker__vendor=_vendor(request))

    linked_users = Q(parties=party)
    if party.vendor_id:
        linked_users |= Q(pk=party.vendor_id)
    party_users = (
        VendorProfile.objects.filter(linked_users)
        .select_related("user")
        .distinct()
        .order_by("-created_at")
    )
    return render(
        request,
        "accounts/masters/party_detail.html",
        {
            "party": party,
            "party_users": party_users,
            "assignments": assignments,
            "drivers": assignments.filter(
                worker__worker_type__in=[
                    Worker.WorkerTypes.DRIVER,
                    Worker.WorkerTypes.BOTH,
                ]
            ),
            "helpers": assignments.filter(
                worker__worker_type__in=[
                    Worker.WorkerTypes.HELPER,
                    Worker.WorkerTypes.BOTH,
                ]
            ),
            "contract_workers": assignments.exclude(
                worker__worker_type__in=[
                    Worker.WorkerTypes.DRIVER,
                    Worker.WorkerTypes.HELPER,
                    Worker.WorkerTypes.BOTH,
                ]
            ),
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def party_toggle(request, party_id):
    party = get_object_or_404(_party_scope(request), pk=party_id)
    if (
        request.user.role == User.Roles.VENDOR
        and party.vendor_id != _vendor(request).pk
    ):
        messages.error(
            request,
            "Only the owning vendor or Admin can change this party status.",
        )
        return redirect("party_list")
    party.is_active = not party.is_active
    party.save(update_fields=["is_active", "updated_at"])
    messages.success(request, "Party status updated.")
    return redirect("party_list")


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def party_trucks_ajax(request, party_id):
    """Return active TTs (Tanker Trucks) registered under a given Party."""
    party = get_object_or_404(_party_scope(request), pk=party_id)
    trucks = list(
        TTMaster.objects.filter(party=party, is_active=True)
        .order_by("tt_number")
        .values("id", "tt_number", "capacity")
    )
    return JsonResponse({"success": True, "trucks": trucks})


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def tt_list(request):
    qs = TTMaster.objects.select_related("party").annotate(
        worker_count=Count("worker_assignments__worker", distinct=True)
    )
    if request.user.role == User.Roles.VENDOR:
        v = _vendor(request)
        qs = qs.filter(Q(party__vendor=v) | Q(party__authorised_vendors=v)).distinct()
    q = request.GET.get("q", "").strip()
    if q:
        qs = qs.filter(
            Q(party__sap_code__icontains=q)
            | Q(tt_number__icontains=q)
            | Q(party__name__icontains=q)
        )
    return render(
        request, "accounts/masters/tt_list.html", {"trucks": qs, "q": q}
    )


@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def tt_form(request, tt_id=None):
    instance = get_object_or_404(TTMaster, pk=tt_id) if tt_id else None
    vendor = _vendor(request) if request.user.role == User.Roles.VENDOR else None
    if (
        instance
        and vendor
        and not (
            instance.party.vendor_id == vendor.pk
            or instance.party.authorised_vendors.filter(pk=vendor.pk).exists()
        )
    ):
        return redirect("tt_list")
    if request.method == "POST":
        form = TTMasterForm(
            request.POST, instance=instance, vendor=vendor, admin_mode=not vendor
        )
    else:
        form = TTMasterForm(
            instance=instance, vendor=vendor, admin_mode=not vendor
        )
    if request.method == "POST" and form.is_valid():
        truck = form.save(commit=False)
        truck.created_by = request.user if not truck.pk else truck.created_by
        truck.full_clean()
        truck.save()
        messages.success(request, "TT / truck saved successfully.")
        return redirect("tt_list")
    return render(
        request,
        "accounts/masters/master_form.html",
        {
            "form": form,
            "heading": "Edit Truck" if instance else "Add Truck",
            "back_url": "tt_list",
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN, User.Roles.VENDOR)
def tt_toggle(request, tt_id):
    truck = get_object_or_404(TTMaster, pk=tt_id)
    if request.user.role == User.Roles.VENDOR:
        v = _vendor(request)
        if not (
            truck.party.vendor_id == v.pk
            or truck.party.authorised_vendors.filter(pk=v.pk).exists()
        ):
            return redirect("tt_list")
    truck.is_active = not truck.is_active
    truck.save(update_fields=["is_active", "updated_at"])
    messages.success(request, "TT status updated.")
    return redirect("tt_list")


@login_required
@role_required(User.Roles.ADMIN)
def entity_list(request):
    qs = EntityMaster.objects.all()
    q = request.GET.get("q", "").strip()
    if q:
        qs = qs.filter(Q(code__icontains=q) | Q(name__icontains=q))
    return render(
        request,
        "accounts/masters/entity_list.html",
        {
            "entities": qs,
            "q": q,
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def entity_form(request, entity_id=None):
    instance = (
        get_object_or_404(EntityMaster, pk=entity_id) if entity_id else None
    )
    form = EntityMasterForm(request.POST or None, instance=instance)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "Entity option saved.")
        return redirect("entity_list")
    return render(
        request,
        "accounts/masters/master_form.html",
        {
            "form": form,
            "heading": "Edit Entity" if instance else "Add Entity",
            "back_url": "entity_list",
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def entity_toggle(request, entity_id):
    obj = get_object_or_404(EntityMaster, pk=entity_id)
    obj.is_active = not obj.is_active
    obj.save(update_fields=["is_active", "updated_at"])
    return redirect("entity_list")


@login_required
@role_required(User.Roles.ADMIN)
def users_hub(request):
    """Master -> Users hub combining Officers/Employees and Vendor accounts."""
    officers = EmployeeProfile.objects.select_related("user").order_by("employee_id")
    vendors = VendorProfile.objects.select_related("user").order_by("-created_at")
    admins = User.objects.filter(
        Q(is_superuser=True) | Q(role=User.Roles.ADMIN)
    ).order_by("full_name")
    return render(
        request,
        "accounts/masters/users_hub.html",
        {
            "officers": officers,
            "vendors": vendors,
            "admins": admins,
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_vendor_create(request):
    form = VendorRegistrationForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            party = form.cleaned_data["party"]
            user = form.save()
            vendor = user.vendor_profile
            vendor.status = VendorProfile.Status.ACTIVE
            vendor.reviewed_by = request.user
            vendor.reviewed_at = timezone.now()
            vendor.review_remarks = "Created directly by Admin."
            vendor.save(
                update_fields=[
                    "status",
                    "reviewed_by",
                    "reviewed_at",
                    "review_remarks",
                    "updated_at",
                ]
            )
            if not party.vendor_id:
                party.vendor = vendor
                party.save(update_fields=["vendor", "updated_at"])
            VendorReview.objects.create(
                vendor=vendor,
                reviewed_by=request.user,
                decision=VendorReview.Decision.APPROVED,
                remarks="Created and activated by Admin.",
                previous_status=VendorProfile.Status.PENDING,
                new_status=VendorProfile.Status.ACTIVE,
            )
        messages.success(
            request,
            f"User ID {user.email} created and activated under {party.name}.",
        )
        return redirect("admin_vendor_detail", vendor_id=vendor.pk)
    party_data = build_party_lookup(form.fields["party"].queryset)
    return render(
        request,
        "accounts/admin_vendor_create.html",
        {"form": form, "party_data": party_data},
    )


@login_required
@role_required(User.Roles.ADMIN)
def party_add_user(request, party_id):
    """Admin: add an additional active Vendor user ID under a Party."""
    party = get_object_or_404(Party, pk=party_id)
    form = PartyUserCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            user = form.save(party=party, created_by=request.user)
        messages.success(
            request,
            f"User ID {user.email} created under {party.name} "
            f"(Vendor Code: {user.vendor_profile.vendor_code}).",
        )
        return redirect("party_detail", party_id=party.pk)
    return render(
        request,
        "accounts/masters/party_add_user.html",
        {"party": party, "form": form},
    )


@login_required
@role_required(User.Roles.ADMIN)
def vendor_party_access(request, vendor_id):
    vendor = get_object_or_404(
        VendorProfile.objects.select_related("user"), pk=vendor_id
    )
    form = VendorPartySelectionForm(request.POST or None, vendor=vendor)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(
            request, "Authorised party access updated for this vendor."
        )
        return redirect("vendor_party_access", vendor_id=vendor.pk)
    return render(
        request,
        "accounts/masters/vendor_party_access.html",
        {"vendor": vendor, "form": form},
    )