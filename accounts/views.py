import os
import secrets
import logging
from datetime import date, timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout, get_user_model
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import make_password, check_password
from django.contrib.auth.tokens import default_token_generator
from django.core.mail import EmailMultiAlternatives, send_mail
from django.db import transaction, models
from django.db.models import OuterRef, Q, Subquery
from django.shortcuts import render, redirect, get_object_or_404
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.http import require_POST, require_GET
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.core.exceptions import ValidationError

from .forms import (
    RoleAuthenticationForm,
    VendorRegistrationForm,
    build_party_lookup,
    OTPForm,
    NewPasswordForm,
    EmployeeCreateForm,
    WorkerForm,
    WorkerDocumentForm,
    GatePassDetailsForm,
    WorkerMedicalRecordForm,
)
from .models import (
    PasswordResetOTP,
    VendorProfile,
    EmployeeProfile,
    VendorReview,
    Worker,
    WorkerDocument,
    WorkerMedicalRecord,
    GatePassApplication,
    GatePass,
    GatePassReview,
    Party,
    TTMaster,
    WorkerAssignment,
)
from .decorators import role_required
from .operations.services.aadhaar import lookup_digest, normalize_token
from .operations.services.gate_pass import build_gate_pass_data
from .operations.services.restrictions import subject_is_blocked

logger = logging.getLogger(__name__)
User = get_user_model()

OTP_TTL_MINUTES = 10
OTP_RESEND_SECONDS = 60
OTP_MAX_ATTEMPTS = 5
OTP_MAX_REQUESTS_PER_WINDOW = 3

DRIVER_HELPER_TYPES = (
    Worker.WorkerTypes.DRIVER,
    Worker.WorkerTypes.HELPER,
    Worker.WorkerTypes.BOTH,
)


def _card_group_for_worker(worker):
    if worker and worker.worker_type in DRIVER_HELPER_TYPES:
        return "driver-helper"
    return "contract-worker"


def redirect_by_role(user):
    if user.role == User.Roles.ADMIN or user.is_superuser:
        return redirect("admin_dashboard")
    if user.role == User.Roles.EMPLOYEE:
        return redirect("employee_dashboard")
    if user.role == User.Roles.VENDOR:
        return redirect("vendor_dashboard")
    return redirect("login")


def _get_active_vendor(request):
    return get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )


def _aadhaar_lookup_hash(token):
    """Return the database lookup digest for a browser-encrypted token."""
    return lookup_digest(token)


# =========================================================
# AUTH & PASSWORD RECOVERY
# =========================================================

def login_view(request):
    if request.user.is_authenticated:
        return redirect_by_role(request.user)
    form = RoleAuthenticationForm(request, data=request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.get_user()
        login(request, user)
        return redirect_by_role(user)
    return render(request, "accounts/login.html", {"form": form})


@require_POST
def logout_view(request):
    logout(request)
    request.session.flush()
    return redirect("login")


def _build_vendor_activation_url(request, user):
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    return request.build_absolute_uri(
        reverse("activate_vendor", kwargs={"uidb64": uid, "token": token})
    )


def send_vendor_activation_email(request, user, party):
    """Send the email-verification / activation link for a new vendor login."""
    activation_url = _build_vendor_activation_url(request, user)
    context = {
        "contact_person": user.full_name,
        "party_name": party.name,
        "activation_url": activation_url,
        "vendor_code": getattr(user.vendor_profile, "vendor_code", ""),
    }
    subject = render_to_string(
        "accounts/emails/vendor_activation_subject.txt", context
    ).strip()
    text_body = render_to_string(
        "accounts/emails/vendor_activation.txt", context
    )
    html_body = render_to_string(
        "accounts/emails/vendor_activation.html", context
    )
    message = EmailMultiAlternatives(
        subject,
        text_body,
        settings.DEFAULT_FROM_EMAIL,
        [user.email],
    )
    message.attach_alternative(html_body, "text/html")
    message.send(fail_silently=False)
    return activation_url


def register_vendor(request):
    if request.user.is_authenticated:
        return redirect_by_role(request.user)

    form = VendorRegistrationForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                user = form.save()
        except Exception:
            logger.exception("Vendor registration failed while saving account or documents.")
            messages.error(
                request,
                "Registration could not be completed. Please check the uploaded documents and try again.",
            )
        else:
            party = form.cleaned_data["party"]
            try:
                send_vendor_activation_email(request, user, party)
            except Exception:
                logger.exception(
                    "Vendor registration succeeded but the activation email failed for %s.",
                    user.email,
                )
                messages.warning(
                    request,
                    f"Registration completed for {party.name}. Your Vendor Code is "
                    f"{user.vendor_profile.vendor_code}, but the verification email "
                    "could not be sent. Please contact support@safepass.subhita.com.",
                )
            else:
                messages.success(
                    request,
                    f"Registration completed for {party.name}. A verification link "
                    f"has been sent to {user.email}. Click the link to activate your "
                    "login and sign in directly.",
                )
            return redirect("login")

    party_data = build_party_lookup(form.fields["party"].queryset)
    return render(
        request,
        "accounts/register.html",
        {"form": form, "party_data": party_data},
    )


def activate_vendor(request, uidb64, token):
    """Activate a self-registered vendor after the emailed link is clicked."""
    user = None
    try:
        uid = urlsafe_base64_decode(uidb64).decode()
        user = User.objects.select_related("vendor_profile").filter(pk=uid).first()
    except (ValueError, TypeError, OverflowError, UnicodeDecodeError):
        user = None

    if user is None or not default_token_generator.check_token(user, token):
        messages.error(
            request,
            "This activation link is invalid or has expired. Please contact "
            "support@safepass.subhita.com for help.",
        )
        return redirect("login")

    vendor = getattr(user, "vendor_profile", None)
    if vendor is None:
        messages.error(
            request,
            "No vendor profile is linked to this account. Please contact support.",
        )
        return redirect("login")

    with transaction.atomic():
        if not user.is_active:
            user.is_active = True
            user.save(update_fields=["is_active"])
        if vendor.status != VendorProfile.Status.ACTIVE:
            vendor.status = VendorProfile.Status.ACTIVE
            vendor.reviewed_at = timezone.now()
            vendor.review_remarks = "Email address verified by vendor."
            vendor.save(
                update_fields=[
                    "status",
                    "reviewed_at",
                    "review_remarks",
                    "updated_at",
                ]
            )

    login(
        request,
        user,
        backend="accounts.backends.RoleBasedAuthenticationBackend",
    )
    messages.success(
        request,
        f"Email verified successfully. Welcome, {user.full_name}. "
        "Your account is now active.",
    )
    return redirect("vendor_dashboard")


def forgot_password(request):
    if request.user.is_authenticated:
        return redirect_by_role(request.user)

    if request.method == "POST":
        email = request.POST.get("email", "").strip().lower()
        request.session.pop("password_reset_user_id", None)
        request.session.pop("password_reset_otp_id", None)

        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user:
            now = timezone.now()
            recent = PasswordResetOTP.objects.filter(
                user=user, created_at__gte=now - timedelta(minutes=15)
            ).count()
            latest = PasswordResetOTP.objects.filter(user=user).first()

            if recent >= OTP_MAX_REQUESTS_PER_WINDOW:
                messages.error(request, "Too many OTP requests. Please try again after 15 minutes.")
                return render(request, "accounts/forgot_password.html")

            if latest and (now - latest.created_at).total_seconds() < OTP_RESEND_SECONDS:
                messages.error(request, "Please wait one minute before requesting another OTP.")
                return render(request, "accounts/forgot_password.html")

            code = f"{secrets.randbelow(1000000):06d}"
            otp = PasswordResetOTP.objects.create(
                user=user,
                otp_hash=make_password(code),
                expires_at=now + timedelta(minutes=OTP_TTL_MINUTES),
            )
            body = (
                f"Hello {user.full_name},\n\n"
                f"Your password reset OTP is: {code}\n"
                f"It expires in {OTP_TTL_MINUTES} minutes and can be used only once.\n\n"
                "If you did not request this, ignore this email."
            )
            try:
                send_mail(
                    "Gate Pass Portal – Password Reset OTP",
                    body,
                    settings.DEFAULT_FROM_EMAIL,
                    [user.email],
                    fail_silently=False,
                )
            except Exception:
                otp.delete()
                logger.exception("Password reset OTP email delivery failed.")
                messages.error(request, "OTP email could not be sent. Check the server logs.")
                return render(request, "accounts/forgot_password.html")

            request.session["password_reset_user_id"] = user.pk
            request.session["password_reset_otp_id"] = otp.pk

        messages.info(request, "If an active account exists for that email, an OTP has been sent.")
        return redirect("verify_otp")

    return render(request, "accounts/forgot_password.html")


def verify_otp(request):
    uid = request.session.get("password_reset_user_id")
    oid = request.session.get("password_reset_otp_id")
    if not uid or not oid:
        messages.error(request, "Start the password reset process first.")
        return redirect("forgot_password")

    record = PasswordResetOTP.objects.filter(pk=oid, user_id=uid).first()
    if not record or record.consumed_at or record.verified_at or record.is_expired:
        messages.error(request, "This OTP is no longer valid. Request a new OTP.")
        return redirect("forgot_password")

    form = OTPForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        record.attempts += 1
        if record.attempts > OTP_MAX_ATTEMPTS:
            record.save(update_fields=["attempts"])
            messages.error(request, "Too many incorrect attempts. Request a new OTP.")
            return redirect("forgot_password")

        if check_password(form.cleaned_data["otp"], record.otp_hash):
            record.verified_at = timezone.now()
            record.save(update_fields=["attempts", "verified_at"])
            return redirect("reset_password")

        record.save(update_fields=["attempts"])
        messages.error(request, "Incorrect OTP. Please try again.")

    return render(request, "accounts/verify_otp.html", {"form": form})


def reset_password(request):
    uid = request.session.get("password_reset_user_id")
    oid = request.session.get("password_reset_otp_id")
    record = (
        PasswordResetOTP.objects.filter(pk=oid, user_id=uid).first()
        if uid and oid
        else None
    )
    if not record or not record.verified_at or record.consumed_at or record.is_expired:
        messages.error(request, "OTP verification is required. Please start again.")
        return redirect("forgot_password")

    user = User.objects.filter(pk=uid, is_active=True).first()
    if not user:
        messages.error(request, "Account not found or inactive.")
        return redirect("forgot_password")

    form = NewPasswordForm(user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        form.save()
        record.consumed_at = timezone.now()
        record.save(update_fields=["consumed_at"])
        request.session.pop("password_reset_user_id", None)
        request.session.pop("password_reset_otp_id", None)
        messages.success(request, "Password changed successfully. You can now log in.")
        return redirect("login")

    return render(request, "accounts/reset_password.html", {"form": form})


# =========================================================
# VENDOR DASHBOARD
# =========================================================

@login_required
@role_required(User.Roles.VENDOR)
def vendor_dashboard(request):
    profile = get_object_or_404(VendorProfile, user=request.user)
    workers = Worker.objects.filter(vendor=profile)
    today = timezone.localdate()

    recent_applications = (
        GatePassApplication.objects.filter(worker__vendor=profile)
        .select_related(
            "worker",
            "worker__vendor",
            "assignment__party",
            "assignment__truck",
            "assigned_officer",
            "issued_pass",
            "renewed_pass",
        )
        .order_by("-created_at", "-id")[:5]
    )

    context = {
        "profile": profile,
        "total_workers": workers.count(),
        "active_workers": workers.filter(is_active=True).count(),
        "inactive_workers": workers.filter(is_active=False).count(),
        "recent_applications": recent_applications,
        "today": today,
        "total_trucks": TTMaster.objects.filter(
            Q(party__vendor=profile) | Q(party__authorised_vendors=profile)
        )
        .distinct()
        .count(),
    }
    return render(request, "accounts/vendor_dashboard.html", context)


# =========================================================
# ADMIN: VENDOR & EMPLOYEE MANAGEMENT
# =========================================================

@login_required
@role_required(User.Roles.ADMIN)
def admin_vendor_list(request):
    vendors = VendorProfile.objects.select_related("user", "reviewed_by").prefetch_related("operations")
    search = request.GET.get("q", "").strip()
    selected_status = request.GET.get("status", "").strip()

    if search:
        vendors = vendors.filter(
            Q(vendor_code__icontains=search)
            | Q(company_name__icontains=search)
            | Q(contact_person__icontains=search)
            | Q(user__email__icontains=search)
            | Q(mobile__icontains=search)
        )

    valid_statuses = [choice[0] for choice in VendorProfile.Status.choices]
    if selected_status in valid_statuses:
        vendors = vendors.filter(status=selected_status)
    else:
        selected_status = ""

    return render(
        request,
        "accounts/admin_vendor_list.html",
        {
            "vendors": vendors,
            "search": search,
            "selected_status": selected_status,
            "status_choices": VendorProfile.Status.choices,
            "total_vendors": VendorProfile.objects.count(),
            "pending_vendors": VendorProfile.objects.filter(status=VendorProfile.Status.PENDING).count(),
            "correction_vendors": VendorProfile.objects.filter(status=VendorProfile.Status.NEEDS_CORRECTION).count(),
            "active_vendors": VendorProfile.objects.filter(status=VendorProfile.Status.ACTIVE).count(),
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_vendor_detail(request, vendor_id):
    vendor = get_object_or_404(
        VendorProfile.objects.select_related("user", "reviewed_by").prefetch_related(
            "operations", "reviews__reviewed_by"
        ),
        pk=vendor_id,
    )
    return render(request, "accounts/admin_vendor_detail.html", {"vendor": vendor})


@login_required
@role_required(User.Roles.ADMIN)
def admin_review_vendor(request, vendor_id):
    if request.method != "POST":
        return redirect("admin_vendor_detail", vendor_id=vendor_id)

    decision = request.POST.get("decision", "").strip()
    remarks = request.POST.get("remarks", "").strip()

    allowed_decisions = {
        VendorReview.Decision.APPROVED,
        VendorReview.Decision.REJECTED,
        VendorReview.Decision.RETURNED,
        VendorReview.Decision.SUSPENDED,
        VendorReview.Decision.REACTIVATED,
    }
    if decision not in allowed_decisions:
        messages.error(request, "Invalid vendor review decision.")
        return redirect("admin_vendor_detail", vendor_id=vendor_id)

    if decision in {
        VendorReview.Decision.REJECTED,
        VendorReview.Decision.RETURNED,
        VendorReview.Decision.SUSPENDED,
    } and not remarks:
        messages.error(request, "Remarks are required for this decision.")
        return redirect("admin_vendor_detail", vendor_id=vendor_id)

    status_mapping = {
        VendorReview.Decision.APPROVED: VendorProfile.Status.ACTIVE,
        VendorReview.Decision.REJECTED: VendorProfile.Status.REJECTED,
        VendorReview.Decision.RETURNED: VendorProfile.Status.NEEDS_CORRECTION,
        VendorReview.Decision.SUSPENDED: VendorProfile.Status.SUSPENDED,
        VendorReview.Decision.REACTIVATED: VendorProfile.Status.ACTIVE,
    }
    allowed_transitions = {
        VendorReview.Decision.APPROVED: {VendorProfile.Status.PENDING, VendorProfile.Status.NEEDS_CORRECTION},
        VendorReview.Decision.REJECTED: {VendorProfile.Status.PENDING, VendorProfile.Status.NEEDS_CORRECTION},
        VendorReview.Decision.RETURNED: {VendorProfile.Status.PENDING, VendorProfile.Status.NEEDS_CORRECTION},
        VendorReview.Decision.SUSPENDED: {VendorProfile.Status.ACTIVE},
        VendorReview.Decision.REACTIVATED: {VendorProfile.Status.SUSPENDED},
    }

    with transaction.atomic():
        vendor = get_object_or_404(VendorProfile.objects.select_for_update(), pk=vendor_id)
        previous_status = vendor.status
        if previous_status not in allowed_transitions[decision]:
            messages.error(request, "This action is not allowed for the vendor's current status.")
            return redirect("admin_vendor_detail", vendor_id=vendor_id)

        new_status = status_mapping[decision]
        vendor.status = new_status
        vendor.reviewed_by = request.user
        vendor.reviewed_at = timezone.now()
        vendor.review_remarks = remarks
        vendor.save(
            update_fields=["status", "reviewed_by", "reviewed_at", "review_remarks", "updated_at"]
        )

        if new_status == VendorProfile.Status.ACTIVE:
            linked_parties = vendor.parties.all()
            if linked_parties.exists():
                # Party-based registration already links the user ID to an
                # existing Party Master record; do not create a duplicate row.
                linked_parties.filter(is_active=False).update(is_active=True)
            else:
                party, created = Party.objects.get_or_create(
                    vendor=vendor,
                    defaults={
                        "category_type": Party.Categories.OTHER,
                        "origin_source": Party.Sources.SELF_REGISTERED,
                        "name": vendor.company_name,
                        "email": vendor.user.email,
                        "phone": vendor.mobile,
                        "party_type": Party.PartyTypes.CONTRACTOR,
                        "address": vendor.address,
                        "is_active": True,
                        "created_by": request.user,
                    },
                )
                if not created and not party.is_active:
                    party.is_active = True
                    party.save(update_fields=["is_active", "updated_at"])
        elif new_status in {VendorProfile.Status.REJECTED, VendorProfile.Status.SUSPENDED}:
            Party.objects.filter(vendor=vendor).update(is_active=False)

        VendorReview.objects.create(
            vendor=vendor,
            reviewed_by=request.user,
            decision=decision,
            remarks=remarks,
            previous_status=previous_status,
            new_status=new_status,
        )

    decision_messages = {
        VendorReview.Decision.APPROVED: "Vendor approved successfully.",
        VendorReview.Decision.REJECTED: "Vendor application rejected.",
        VendorReview.Decision.RETURNED: "Vendor application returned for correction.",
        VendorReview.Decision.SUSPENDED: "Vendor suspended successfully.",
        VendorReview.Decision.REACTIVATED: "Vendor reactivated successfully.",
    }
    messages.success(request, decision_messages[decision])
    return redirect("admin_vendor_detail", vendor_id=vendor_id)


@login_required
@role_required(User.Roles.ADMIN)
def admin_employee_list(request):
    employees = EmployeeProfile.objects.select_related("user").order_by("employee_id")
    return render(
        request,
        "accounts/admin_employee_list.html",
        {
            "employees": employees,
            "total_employees": employees.count(),
            "active_employees": employees.filter(is_active=True, user__is_active=True).count(),
            "inactive_employees": employees.filter(
                models.Q(is_active=False) | models.Q(user__is_active=False)
            ).count(),
        },
    )


@login_required
@role_required(User.Roles.ADMIN)
def admin_employee_create(request):
    form = EmployeeCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        messages.success(
            request,
            f"Employee account created for {user.employee_profile.employee_id} "
            "with the configured default password.",
        )
        return redirect("admin_employee_list")
    return render(request, "accounts/admin_employee_create.html", {"form": form})


@login_required
@require_POST
@role_required(User.Roles.ADMIN)
def admin_employee_toggle_status(request, employee_id):
    employee = get_object_or_404(EmployeeProfile.objects.select_related("user"), pk=employee_id)
    should_activate = not (employee.is_active and employee.user.is_active)
    employee.is_active = should_activate
    employee.user.is_active = should_activate
    employee.save(update_fields=["is_active", "updated_at"])
    employee.user.save(update_fields=["is_active"])
    if should_activate:
        messages.success(request, f"Employee {employee.employee_id} has been activated.")
    else:
        messages.warning(request, f"Employee {employee.employee_id} has been deactivated.")
    return redirect("admin_employee_list")


# =========================================================
# EMPLOYEE PORTAL
# =========================================================

@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_dashboard(request):
    employee = get_object_or_404(EmployeeProfile.objects.select_related("user"), user=request.user, is_active=True)
    applications = (
        GatePassApplication.objects.filter(assigned_officer=employee)
        .select_related("worker", "worker__vendor", "worker__vendor__user", "issued_pass", "renewed_pass")
        .order_by("-created_at")
    )
    today = timezone.localdate()
    horizon = today + timedelta(days=7)
    latest_officer_app_id = GatePassApplication.objects.filter(
        worker_id=OuterRef("worker_id"), assigned_officer=employee
    ).order_by("-created_at", "-pk").values("pk")[:1]
    latest_officer_pass_number = GatePass.objects.filter(
        application__worker_id=OuterRef("worker_id"),
        application__assigned_officer=employee,
    ).order_by("-issued_at", "-pk").values("pass_number")[:1]
    officer_assignments = (
        WorkerAssignment.objects.select_related(
            "worker", "party", "truck", "officer_in_charge__user"
        )
        .filter(
            Q(officer_in_charge=employee)
            | Q(worker__pass_applications__assigned_officer=employee)
        )
        .distinct()
        .annotate(
            officer_application_id=Subquery(latest_officer_app_id),
            officer_pass_number=Subquery(latest_officer_pass_number),
        )
        .filter(status=WorkerAssignment.Status.ACTIVE, valid_until__isnull=False)
    )
    officer_passes = (
        GatePass.objects.select_related(
            "application__worker",
            "application__assignment__party",
            "application__assignment__truck",
        )
        .filter(application__assigned_officer=employee, is_active=True)
    )

    def _days_exceeded(valid_until):
        if not valid_until:
            return 0
        return max((today - valid_until).days, 0)

    def _days_left(valid_until):
        if not valid_until:
            return 0
        return max((valid_until - today).days, 0)

    def _build_due_rows(assignments_qs, status_label, expired):
        rows = []
        seen_application_ids = set()
        seen_assignment_ids = set()
        for a in assignments_qs:
            seen_assignment_ids.add(a.pk)
            if a.officer_application_id:
                seen_application_ids.add(a.officer_application_id)
            rows.append(
                {
                    "worker": a.worker,
                    "party": a.party,
                    "truck": a.truck,
                    "valid_until": a.valid_until,
                    "card_type": a.get_card_type_display(),
                    "application_id": a.officer_application_id,
                    "pass_number": a.officer_pass_number,
                    "order_number": a.order_number,
                    "status": status_label,
                    "days_exceeded": _days_exceeded(a.valid_until) if expired else 0,
                    "days_left": _days_left(a.valid_until) if not expired else 0,
                }
            )
        if expired:
            due_passes = officer_passes.filter(valid_until__lt=today).order_by("valid_until", "-issued_at")
        else:
            due_passes = officer_passes.filter(
                valid_until__gte=today, valid_until__lte=horizon
            ).order_by("valid_until", "-issued_at")
        for gp in due_passes:
            assignment = gp.application.assignment
            if gp.application_id in seen_application_ids:
                continue
            if assignment and assignment.pk in seen_assignment_ids:
                continue
            if gp.application_id:
                seen_application_ids.add(gp.application_id)
            if assignment:
                seen_assignment_ids.add(assignment.pk)
            rows.append(
                {
                    "worker": gp.application.worker,
                    "party": assignment.party if assignment else None,
                    "truck": assignment.truck if assignment else None,
                    "valid_until": gp.valid_until,
                    "card_type": assignment.get_card_type_display() if assignment else "—",
                    "application_id": gp.application_id,
                    "pass_number": gp.pass_number,
                    "order_number": assignment.order_number if assignment else "",
                    "status": status_label,
                    "days_exceeded": _days_exceeded(gp.valid_until) if expired else 0,
                    "days_left": _days_left(gp.valid_until) if not expired else 0,
                }
            )
        return rows

    expired_cards = _build_due_rows(
        officer_assignments.filter(valid_until__lt=today).order_by("valid_until", "-pk"),
        "EXPIRED",
        True,
    )
    expiring_cards = _build_due_rows(
        officer_assignments.filter(
            valid_until__gte=today, valid_until__lte=horizon
        ).order_by("valid_until", "-pk"),
        "EXPIRING SOON",
        False,
    )

    return render(
        request,
        "accounts/employee_dashboard.html",
        {
            "employee": employee,
            "total_applications": applications.count(),
            "pending_applications": applications.filter(status=GatePassApplication.Status.PENDING).count(),
            "returned_applications": applications.filter(status=GatePassApplication.Status.RETURNED).count(),
            "approved_applications": applications.filter(status=GatePassApplication.Status.APPROVED).count(),
            "rejected_applications": applications.filter(status=GatePassApplication.Status.REJECTED).count(),
            "recent_applications": applications[:5],
            "today": today,
            "expired_cards": expired_cards,
            "expiring_cards": expiring_cards,
            "expired_card_count": len(expired_cards),
            "expiring_card_count": len(expiring_cards),
        },
    )


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_applications(request):
    employee = get_object_or_404(EmployeeProfile.objects.select_related("user"), user=request.user, is_active=True)
    applications = (
        GatePassApplication.objects.filter(assigned_officer=employee)
        .select_related("worker", "worker__vendor", "worker__vendor__user")
        .order_by("-created_at")
    )

    search = request.GET.get("q", "").strip()
    if search:
        search_filter = (
            Q(worker__full_name__icontains=search)
            | Q(worker__vendor__company_name__icontains=search)
            | Q(pass_type__icontains=search)
            | Q(purpose__icontains=search)
        )
        if search.isdigit():
            search_filter |= Q(pk=int(search))
        applications = applications.filter(search_filter)

    selected_status = request.GET.get("status", "").strip()
    valid_statuses = [choice[0] for choice in GatePassApplication.Status.choices]
    if selected_status in valid_statuses:
        applications = applications.filter(status=selected_status)
    else:
        selected_status = ""

    return render(
        request,
        "accounts/employee_applications.html",
        {
            "employee": employee,
            "applications": applications,
            "search": search,
            "selected_status": selected_status,
            "status_choices": GatePassApplication.Status.choices,
            "total_results": applications.count(),
        },
    )


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_application_detail(request, application_id):
    employee = get_object_or_404(EmployeeProfile.objects.select_related("user"), user=request.user, is_active=True)
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker", "worker__vendor", "worker__vendor__user",
            "assigned_officer", "reviewed_by", "assignment",
            "issued_pass", "renewed_pass",
        ).prefetch_related("worker__documents", "reviews__reviewed_by"),
        pk=application_id,
        assigned_officer=employee,
    )
    worker = application.worker
    issued_pass = application.effective_pass

    return render(
        request,
        "accounts/employee_application_detail.html",
        {
            "employee": employee,
            "application": application,
            "worker": worker,
            "vendor": worker.vendor,
            "documents": worker.documents.all(),
            "medical_records": (
                WorkerMedicalRecord.objects.filter(worker=worker)
                .defer("hiv_test_status", "hiv_test_date")
                .order_by("-pk")
            ),
            "review_history": application.reviews.all(),
            "issued_pass": issued_pass,
            "requested_total_days": (
                (application.requested_end_date - application.requested_start_date).days + 1
                if application.requested_start_date and application.requested_end_date
                else None
            ),
        },
    )


def _file_response(file_field, *, as_attachment=False, filename=None, content_type=None, not_found_msg="File not found."):
    if not file_field:
        raise Http404(not_found_msg)
    try:
        handle = file_field.open("rb")
    except (FileNotFoundError, OSError, ValueError):
        raise Http404(not_found_msg)

    if content_type:
        response = FileResponse(handle, content_type=content_type)
        response["Content-Disposition"] = "inline"
    else:
        response = FileResponse(handle, as_attachment=as_attachment, filename=filename)
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_worker_document_download(request, application_id, document_id):
    employee = get_object_or_404(EmployeeProfile, user=request.user, is_active=True)
    application = get_object_or_404(GatePassApplication.objects.select_related("worker"), pk=application_id, assigned_officer=employee)
    document = get_object_or_404(WorkerDocument, pk=document_id, worker=application.worker)
    filename = os.path.basename(document.original_filename or document.document.name) if document.document else None
    return _file_response(document.document, as_attachment=True, filename=filename, not_found_msg="Document file not found.")


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_worker_photo(request, application_id):
    employee = get_object_or_404(EmployeeProfile, user=request.user, is_active=True)
    application = get_object_or_404(GatePassApplication.objects.select_related("worker"), pk=application_id, assigned_officer=employee)
    photo = application.worker.photo
    content_type = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}.get(
        os.path.splitext(photo.name)[1].lower() if photo else ""
    )
    if not content_type:
        raise Http404("Unsupported photograph format.")
    return _file_response(photo, content_type=content_type, not_found_msg="Worker photograph not found.")


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_medical_document_download(request, application_id, record_id):
    employee = get_object_or_404(EmployeeProfile, user=request.user, is_active=True)
    application = get_object_or_404(GatePassApplication.objects.select_related("worker"), pk=application_id, assigned_officer=employee)
    record = get_object_or_404(WorkerMedicalRecord, pk=record_id, worker=application.worker)
    filename = os.path.basename(record.medical_fitness_document.name) if record.medical_fitness_document else None
    return _file_response(record.medical_fitness_document, as_attachment=True, filename=filename, not_found_msg="Medical fitness certificate not found.")


@login_required
@role_required(User.Roles.EMPLOYEE)
@require_POST
def employee_review_application(request, application_id):
    employee = get_object_or_404(EmployeeProfile.objects.select_related("user"), user=request.user, is_active=True)
    decision = request.POST.get("decision", "").strip().upper()
    remarks = request.POST.get("remarks", "").strip()

    allowed_decisions = {
        GatePassReview.Decision.APPROVED,
        GatePassReview.Decision.REJECTED,
        GatePassReview.Decision.RETURNED,
    }
    if decision not in allowed_decisions:
        messages.error(request, "Invalid review decision.")
        return redirect("employee_application_detail", application_id=application_id)

    if decision in {GatePassReview.Decision.REJECTED, GatePassReview.Decision.RETURNED} and not remarks:
        messages.error(request, "Remarks are required when rejecting or returning an application.")
        return redirect("employee_application_detail", application_id=application_id)

    try:
        with transaction.atomic():
            application = get_object_or_404(
                GatePassApplication.objects.select_for_update().select_related(
                    "worker", "assigned_officer", "assignment__party", "renewed_pass"
                ),
                pk=application_id,
                assigned_officer=employee,
            )
            if application.status != GatePassApplication.Status.PENDING:
                messages.error(request, "This application is no longer pending review.")
                return redirect("employee_application_detail", application_id=application_id)

            previous_status = application.status
            if decision == GatePassReview.Decision.APPROVED:
                start_date = application.requested_start_date
                end_date = application.requested_end_date
                linked_party = application.assignment.party if application.assignment_id and application.assignment else None
                if subject_is_blocked(application.worker, linked_party, start_date, end_date):
                    messages.error(request, "Cannot approve: this worker or party is blacklisted or suspended for the requested period.")
                    return redirect("employee_application_detail", application_id=application_id)

                today = timezone.localdate()
                if start_date < today:
                    messages.error(request, "Cannot approve: the requested start date is in the past.")
                    return redirect("employee_application_detail", application_id=application_id)
                if end_date < start_date:
                    messages.error(request, "Cannot approve: the end date precedes the start date.")
                    return redirect("employee_application_detail", application_id=application_id)
                if (end_date - start_date).days + 1 > 30:
                    messages.error(request, "Cannot approve: maximum gate pass validity is 1 month (30 days).")
                    return redirect("employee_application_detail", application_id=application_id)
                if GatePass.objects.filter(application=application).exists():
                    messages.error(request, "A gate pass has already been issued for this application.")
                    return redirect("employee_application_detail", application_id=application_id)

                new_status = GatePassApplication.Status.APPROVED
                if application.renewed_pass_id:
                    locked_pass = GatePass.objects.select_for_update().get(
                        pk=application.renewed_pass_id
                    )
                    locked_pass.valid_from = start_date
                    locked_pass.valid_until = end_date
                    locked_pass.issued_by = request.user
                    locked_pass.is_active = True
                    locked_pass.save(
                        update_fields=["valid_from", "valid_until", "issued_by", "is_active"]
                    )
                else:
                    GatePass.objects.create(
                        application=application,
                        valid_from=start_date,
                        valid_until=end_date,
                        issued_by=request.user,
                        is_active=True,
                    )
                if application.assignment_id:
                    assignment_updates = {
                        "valid_from": start_date,
                        "valid_until": end_date,
                        "status": WorkerAssignment.Status.ACTIVE,
                    }
                    if application.assigned_officer_id:
                        assignment_updates["officer_in_charge_id"] = application.assigned_officer_id
                    WorkerAssignment.objects.filter(pk=application.assignment_id).update(
                        **assignment_updates
                    )
                success_message = "Application approved. Gate pass has been issued."
            elif decision == GatePassReview.Decision.REJECTED:
                new_status = GatePassApplication.Status.REJECTED
                success_message = "Gate pass application rejected."
            else:
                new_status = GatePassApplication.Status.RETURNED
                success_message = "Application returned to the vendor for correction."

            application.status = new_status
            application.reviewed_by = request.user
            application.reviewed_at = timezone.now()
            application.review_remarks = remarks
            application.save(update_fields=["status", "reviewed_by", "reviewed_at", "review_remarks", "updated_at"])

            GatePassReview.objects.create(
                application=application,
                reviewed_by=request.user,
                decision=decision,
                previous_status=previous_status,
                new_status=new_status,
                remarks=remarks,
            )

        messages.success(request, success_message)
    except Exception:
        logger.exception("Error reviewing gate pass application %s", application_id)
        messages.error(request, "An unexpected error occurred while reviewing the application.")

    return redirect("employee_application_detail", application_id=application_id)


# =========================================================
# VENDOR PORTAL — WORKERS & RENEWALS
# =========================================================

@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_apply_pass(request):
    vendor = _get_active_vendor(request)
    existing_worker = None
    existing_pass = None
    aadhaar_token = (
        request.POST.get("aadhaar_encrypted", "").strip() if request.method == "POST" else ""
    )

    if request.method == "POST" and aadhaar_token:
        try:
            lookup_hash = _aadhaar_lookup_hash(aadhaar_token)
            matches = Worker.objects.filter(vendor=vendor, aadhaar_lookup_hash=lookup_hash)
            if matches.count() > 1:
                raise ValidationError("Multiple worker records match this ID. Contact the administrator.")
            existing_worker = matches.first()
            if existing_worker and not existing_worker.is_active:
                raise ValidationError("This worker is inactive. Contact the administrator.")
            if existing_worker:
                existing_pass = GatePass.latest_for_worker(existing_worker)
        except (ValueError, RuntimeError, ValidationError) as exc:
            worker_form = WorkerForm(request.POST, request.FILES, vendor=vendor)
            worker_form.add_error("aadhaar_number", str(exc))
            return render(
                request,
                "accounts/vendor_worker_apply_pass.html",
                {
                    "vendor": vendor,
                    "worker_form": worker_form,
                    "pass_form": GatePassDetailsForm(request.POST, vendor=vendor, worker=None),
                    "document_form": WorkerDocumentForm(request.POST, request.FILES, prefix="document"),
                    "medical_form": WorkerMedicalRecordForm(request.POST, request.FILES),
                },
            )

    worker_form = WorkerForm(request.POST or None, request.FILES or None, instance=existing_worker, vendor=vendor)
    pass_form = GatePassDetailsForm(request.POST or None, vendor=vendor, worker=existing_worker)
    document_form = WorkerDocumentForm(request.POST or None, request.FILES or None, prefix="document")
    medical_form = WorkerMedicalRecordForm(request.POST or None, request.FILES or None)

    if request.method == "POST":
        doc_uploaded = bool(request.FILES.get("document-document"))
        doc_valid = document_form.is_valid() if doc_uploaded else True
        if worker_form.is_valid() and pass_form.is_valid() and doc_valid and medical_form.is_valid():
            try:
                with transaction.atomic():
                    worker = worker_form.save(commit=False)
                    if worker.pk and worker.vendor_id != vendor.pk:
                        raise ValidationError("Worker does not belong to this vendor.")
                    if not worker.pk:
                        worker.vendor = vendor
                        worker.is_active = True
                    worker.save()
                    worker_form.save_m2m()

                    supporting_doc = request.FILES.get("supporting_doc")
                    if supporting_doc:
                        WorkerDocument.objects.create(
                            worker=worker,
                            document_type=WorkerDocument.DocumentTypes.OTHER,
                            document=supporting_doc,
                            original_filename=supporting_doc.name,
                        )
                    med = medical_form.cleaned_data
                    if any([
                        med.get("eyesight_result"),
                        med.get("eyesight_checkup_date"),
                        med.get("medical_fitness_from"),
                        med.get("medical_fitness_until"),
                        bool(request.FILES.get("medical_fitness_document")),
                    ]):
                        record = medical_form.save(commit=False)
                        record.worker = worker
                        record.recorded_by = request.user
                        record.full_clean()
                        record.save()

                    pass_data = pass_form.cleaned_data
                    selected_assignment = pass_data.get("assignment")
                    if selected_assignment and selected_assignment.worker_id != worker.pk:
                        raise ValidationError("The selected assignment does not belong to this worker.")
                    if selected_assignment and subject_is_blocked(
                        worker, selected_assignment.party,
                        pass_data["requested_start_date"], pass_data["requested_end_date"],
                    ):
                        raise ValidationError("This worker or party is blacklisted or suspended for the requested period.")

                    application = GatePassApplication.objects.create(
                        worker=worker,
                        assignment=selected_assignment,
                        assigned_officer=pass_data["assigned_officer"],
                        pass_type=pass_data["pass_type"],
                        purpose=pass_data["purpose"],
                        requested_start_date=pass_data["requested_start_date"],
                        requested_end_date=pass_data["requested_end_date"],
                        renewed_pass=existing_pass,
                        status=GatePassApplication.Status.PENDING,
                        submitted_at=timezone.now(),
                    )

                if existing_pass:
                    messages.success(
                        request,
                        f"Worker updated and pass renewal application #{application.pk} submitted "
                        f"for existing pass {existing_pass.pass_number}. The same pass number will be retained.",
                    )
                else:
                    messages.success(request, f"Worker saved and gate-pass application #{application.pk} submitted.")
                return redirect("card_list", card_group=_card_group_for_worker(worker))
            except (ValidationError, ValueError) as exc:
                worker_form.add_error(None, exc)
            except Exception:
                logger.exception("Combined worker and gate-pass submission failed. Vendor ID: %s", vendor.pk)
                messages.error(request, "Unable to submit the application. Please check the details and try again.")

    return render(
        request,
        "accounts/vendor_worker_apply_pass.html",
        {
            "vendor": vendor,
            "worker_form": worker_form,
            "pass_form": pass_form,
            "document_form": document_form,
            "medical_form": medical_form,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_detail(request, worker_id):
    vendor = _get_active_vendor(request)
    worker = get_object_or_404(
        Worker.objects.prefetch_related(
            "documents",
            "assignments__party",
            "assignments__truck",
            "assignments__officer_in_charge__user",
            "pass_applications__issued_pass",
            "pass_applications__renewed_pass",
        ),
        pk=worker_id,
        vendor=vendor,
    )
    latest_assignment = (
        worker.assignments.select_related("party", "truck", "officer_in_charge__user")
        .order_by("-created_at", "-pk")
        .first()
    )
    latest_licence = worker.driving_licences.order_by("-created_at", "-pk").first()
    latest_medical = worker.medical_records.order_by("-created_at", "-pk").first()
    latest_verification = worker.verifications.order_by("-created_at", "-pk").first()
    return render(
        request,
        "accounts/vendor_worker_detail.html",
        {
            "vendor": vendor,
            "worker": worker,
            "latest_assignment": latest_assignment,
            "latest_licence": latest_licence,
            "latest_medical": latest_medical,
            "latest_verification": latest_verification,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_edit(request, worker_id):
    from .operations import transactions as ops_transactions

    return ops_transactions.admin_worker_create(request, worker_id=worker_id)


@login_required
@role_required(User.Roles.VENDOR)
@require_POST
def vendor_worker_toggle_status(request, worker_id):
    vendor = _get_active_vendor(request)
    worker = get_object_or_404(Worker, pk=worker_id, vendor=vendor)
    worker.is_active = not worker.is_active
    worker.save(update_fields=["is_active", "updated_at"])
    if worker.is_active:
        messages.success(request, f"{worker.full_name} has been activated.")
    else:
        messages.warning(request, f"{worker.full_name} has been deactivated.")
    return redirect("vendor_worker_detail", worker_id=worker.pk)


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_document_upload(request, worker_id):
    vendor = _get_active_vendor(request)
    worker = get_object_or_404(Worker, pk=worker_id, vendor=vendor)
    form = WorkerDocumentForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        document = form.save(commit=False)
        document.worker = worker
        try:
            document.full_clean()
            document.save()
            messages.success(request, "Worker document uploaded successfully.")
            return redirect("vendor_worker_detail", worker_id=worker.pk)
        except ValidationError as exc:
            form.add_error(None, exc)
    return render(request, "accounts/vendor_worker_document_upload.html", {"vendor": vendor, "worker": worker, "form": form})


@login_required
@role_required(User.Roles.VENDOR)
@require_GET
def vendor_worker_aadhaar_lookup(request):
    vendor = _get_active_vendor(request)
    aadhaar_token = (
        request.GET.get("token")
        or request.GET.get("aadhaar_encrypted")
        or request.GET.get("aadhaar")
        or ""
    )
    try:
        token = normalize_token(aadhaar_token)
        lookup_hash = _aadhaar_lookup_hash(token)
    except ValueError as exc:
        return JsonResponse({"success": False, "found": False, "message": str(exc)}, status=400)

    matches = Worker.objects.filter(vendor=vendor, aadhaar_lookup_hash=lookup_hash)
    if matches.count() > 1:
        return JsonResponse({"success": False, "found": False, "message": "Multiple worker records match this ID."}, status=409)

    worker = matches.first()
    if worker and not worker.is_active:
        return JsonResponse({"success": False, "found": False, "message": "The matching worker record is inactive."}, status=409)
    if not worker:
        return JsonResponse({"success": True, "found": False, "message": "No existing worker found."})

    existing_pass = GatePass.latest_for_worker(worker)
    current_application = existing_pass.current_application if existing_pass else None

    return JsonResponse({
        "success": True,
        "found": True,
        "message": "Existing worker found.",
        "has_photo": bool(worker.photo),
        "worker": {
            "id": worker.pk,
            "worker_code": worker.worker_code,
            "full_name": worker.full_name,
            "father_name": worker.father_name,
            "email": worker.email,
            "identity_mark": worker.identity_mark,
            "skill_category": worker.skill_category,
            "date_of_birth": worker.date_of_birth.isoformat() if worker.date_of_birth else "",
            "gender": worker.gender,
            "blood_group": worker.blood_group,
            "mobile": worker.mobile,
            "address": worker.address,
            "worker_type": worker.worker_type,
            "designation": worker.designation,
            "joining_date": worker.joining_date.isoformat() if worker.joining_date else "",
            "emergency_contact_name": worker.emergency_contact_name,
            "emergency_contact_mobile": worker.emergency_contact_mobile,
            "aadhaar_last4": worker.aadhaar_last4,
        },
        "latest_pass": (
            {
                "id": existing_pass.pk,
                "pass_number": existing_pass.pass_number,
                "valid_from": existing_pass.valid_from.isoformat(),
                "valid_until": existing_pass.valid_until.isoformat(),
                "is_active": existing_pass.is_active,
            }
            if existing_pass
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
    })


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_document_download(request, worker_id, document_id):
    vendor = _get_active_vendor(request)
    worker = get_object_or_404(Worker, pk=worker_id, vendor=vendor)
    document = get_object_or_404(WorkerDocument, pk=document_id, worker=worker)
    filename = os.path.basename(document.original_filename or document.document.name) if document.document else None
    return _file_response(document.document, as_attachment=True, filename=filename, not_found_msg="Document file not found.")


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_photo(request, worker_id):
    vendor = _get_active_vendor(request)
    worker = get_object_or_404(Worker, pk=worker_id, vendor=vendor)
    content_type = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}.get(
        os.path.splitext(worker.photo.name)[1].lower() if worker.photo else ""
    )
    if not content_type:
        raise Http404("Unsupported photograph format.")
    return _file_response(worker.photo, content_type=content_type, not_found_msg="Worker photograph not found.")


from pathlib import Path

from django.conf import settings
from django.http import HttpResponse, Http404


def _serve_bundled_js(filename):
    """Return a JS file bundled in the project's static/js directory.

    Serving these through a Django view (instead of relying on /static/)
    keeps them working on cPanel Passenger hosting where /static/ may not
    be aliased to the project or collectstatic may not have been run.
    """
    js_path = Path(settings.BASE_DIR) / "static" / "js" / filename
    try:
        content = js_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise Http404("JavaScript asset not found.") from exc
    response = HttpResponse(content, content_type="application/javascript; charset=utf-8")
    response["Cache-Control"] = "public, max-age=300"
    return response


def aadhaar_crypto_js(request):
    return _serve_bundled_js("aadhaar_crypto.js")


def form_validation_js(request):
    return _serve_bundled_js("form_validation.js")


# =========================================================
# GATE PASS PDF
# =========================================================

@login_required
@role_required(User.Roles.ADMIN, User.Roles.VENDOR, User.Roles.EMPLOYEE)
def gate_pass_pdf(request, pass_id):
    """Render a printable gate pass page.

    The pass is built in the browser from JSON data so no server-side PDF
    library is required. The page provides a print / save-as-PDF action.
    """
    gate_pass = get_object_or_404(
        GatePass.objects.select_related(
            "application__worker__vendor__user",
            "application__assignment",
            "application__assigned_officer__user",
            "issued_by",
        ),
        pk=pass_id,
        is_active=True,
        application__status=GatePassApplication.Status.APPROVED,
    )
    application = gate_pass.current_application
    worker = application.worker
    vendor = worker.vendor

    if request.user.is_superuser or request.user.role == User.Roles.ADMIN:
        pass
    elif request.user.role == User.Roles.VENDOR:
        get_object_or_404(
            VendorProfile,
            pk=vendor.pk,
            user=request.user,
            status=VendorProfile.Status.ACTIVE,
        )
    elif request.user.role == User.Roles.EMPLOYEE:
        employee = get_object_or_404(EmployeeProfile, user=request.user, is_active=True)
        if application.assigned_officer_id != employee.pk:
            raise Http404("You are not authorized to access this gate pass.")
    else:
        raise Http404("Gate pass not available.")

    mode = request.GET.get("mode", "view").strip().lower()
    return render(
        request,
        "accounts/gate_pass_pdf.html",
        {
            "gate_pass": gate_pass,
            "application": application,
            "worker": worker,
            "vendor": vendor,
            "pass_data": build_gate_pass_data(gate_pass, application),
            "auto_print": mode in {"print", "download"},
            "page_mode": mode,
        },
    )