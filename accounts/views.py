import os
import hashlib
import hmac
import secrets
import logging
import base64
import mimetypes
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout, get_user_model
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import make_password, check_password
from django.core.mail import send_mail
from django.db import transaction, models
from django.db.models import Q
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST, require_GET
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.core.exceptions import ValidationError

from .forms import (
    RoleAuthenticationForm,
    VendorRegistrationForm,
    OTPForm,
    NewPasswordForm,
    EmployeeCreateForm,
    WorkerForm,
    WorkerDocumentForm,
    GatePassApplicationForm,
    GatePassDetailsForm,
)

from .models import (
    PasswordResetOTP,
    VendorProfile,
    VendorSupportingDocument,
    EmployeeProfile,
    VendorReview,
    Worker,
    WorkerDocument,
    GatePassApplication,
    GatePass,
    GatePassReview,
)

from .decorators import role_required

logger = logging.getLogger(__name__)

User = get_user_model()

OTP_TTL_MINUTES = 10
OTP_RESEND_SECONDS = 60
OTP_MAX_ATTEMPTS = 5
OTP_MAX_REQUESTS_PER_WINDOW = 3


# =========================================================
# COMMON HELPERS
# =========================================================

def redirect_by_role(user):

    if user.role == User.Roles.ADMIN or user.is_superuser:
        return redirect("admin_dashboard")

    if user.role == User.Roles.EMPLOYEE:
        return redirect("employee_dashboard")

    if user.role == User.Roles.VENDOR:
        return redirect("vendor_dashboard")

    if user.role == User.Roles.PLANT_MANAGER:
        return redirect("admin_dashboard")

    return redirect("login")


# =========================================================
# LOGIN
# =========================================================

def login_view(request):

    if request.user.is_authenticated:
        return redirect_by_role(request.user)

    if request.method == 'POST':

        form = RoleAuthenticationForm(
            request,
            data=request.POST
        )

        if form.is_valid():

            user = form.get_user()
            login(request, user)

            return redirect_by_role(user)

    else:
        form = RoleAuthenticationForm(request)

    return render(
        request,
        'accounts/login.html',
        {'form': form}
    )


# =========================================================
# LOGOUT
# =========================================================

@require_POST
def logout_view(request):

    logout(request)
    request.session.flush()

    return redirect('login')


# =========================================================
# VENDOR REGISTRATION
# =========================================================


def register_vendor(request):

    if request.user.is_authenticated:
        return redirect_by_role(request.user)

    form = VendorRegistrationForm(
        request.POST or None,
        request.FILES or None,
    )

    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                user = form.save()
        except Exception:
            logger.exception(
                "Vendor registration failed while saving the account or supporting documents."
            )
            messages.error(
                request,
                "Registration could not be completed. Please check the uploaded documents and try again.",
            )
        else:
            messages.success(
                request,
                f"Registration completed. Your Vendor Code is "
                f"{user.vendor_profile.vendor_code}. "
                f"Your profile is pending Admin verification.",
            )
            login(request, user)
            return redirect("vendor_dashboard")

    return render(
        request,
        "accounts/register.html",
        {"form": form},
    )


# =========================================================
# FORGOT PASSWORD
# =========================================================

def forgot_password(request):

    if request.user.is_authenticated:
        return redirect_by_role(request.user)

    if request.method == 'POST':

        email = request.POST.get('email', '').strip().lower()

        request.session.pop('password_reset_user_id', None)
        request.session.pop('password_reset_otp_id', None)

        user = User.objects.filter(
            email__iexact=email,
            is_active=True
        ).first()

        if user:

            now = timezone.now()

            recent = PasswordResetOTP.objects.filter(
                user=user,
                created_at__gte=now - timedelta(minutes=15)
            ).count()

            latest = PasswordResetOTP.objects.filter(
                user=user
            ).first()

            if recent >= OTP_MAX_REQUESTS_PER_WINDOW:

                messages.error(
                    request,
                    'Too many OTP requests. Please try again after 15 minutes.'
                )

                return render(
                    request,
                    'accounts/forgot_password.html'
                )

            if latest and (
                now - latest.created_at
            ).total_seconds() < OTP_RESEND_SECONDS:

                messages.error(
                    request,
                    'Please wait one minute before requesting another OTP.'
                )

                return render(
                    request,
                    'accounts/forgot_password.html'
                )

            code = f'{secrets.randbelow(1000000):06d}'

            otp = PasswordResetOTP.objects.create(
                user=user,
                otp_hash=make_password(code),
                expires_at=now + timedelta(minutes=OTP_TTL_MINUTES)
            )

            body = (
                f'Hello {user.full_name},\n\n'
                f'Your password reset OTP is: {code}\n'
                f'It expires in {OTP_TTL_MINUTES} minutes '
                f'and can be used only once.\n\n'
                f'If you did not request this, ignore this email.'
            )

            try:

                send_mail(
                    'IOCL Karnal Gate Pass – Password Reset OTP',
                    body,
                    settings.DEFAULT_FROM_EMAIL,
                    [user.email],
                    fail_silently=False
                )

            except Exception:

                otp.delete()

                logging.getLogger(__name__).exception(
                    'Password reset OTP email delivery failed.'
                )

                messages.error(
                    request,
                    'OTP email could not be sent. '
                    'Check the server terminal for the email error.'
                )

                return render(
                    request,
                    'accounts/forgot_password.html'
                )

            request.session['password_reset_user_id'] = user.pk
            request.session['password_reset_otp_id'] = otp.pk

        messages.info(
            request,
            'If an active account exists for that email, an OTP has been sent.'
        )

        return redirect('verify_otp')

    return render(
        request,
        'accounts/forgot_password.html'
    )


# =========================================================
# VERIFY OTP
# =========================================================

def verify_otp(request):

    uid = request.session.get('password_reset_user_id')
    oid = request.session.get('password_reset_otp_id')

    if not uid or not oid:

        messages.error(
            request,
            'Start the password reset process first.'
        )

        return redirect('forgot_password')

    record = PasswordResetOTP.objects.filter(
        pk=oid,
        user_id=uid
    ).first()

    if (
        not record
        or record.consumed_at
        or record.verified_at
        or record.is_expired
    ):

        messages.error(
            request,
            'This OTP is no longer valid. Request a new OTP.'
        )

        return redirect('forgot_password')

    form = OTPForm(request.POST or None)

    if request.method == 'POST' and form.is_valid():

        record.attempts += 1

        if record.attempts > OTP_MAX_ATTEMPTS:

            record.save(update_fields=['attempts'])

            messages.error(
                request,
                'Too many incorrect attempts. Request a new OTP.'
            )

            return redirect('forgot_password')

        if check_password(
            form.cleaned_data['otp'],
            record.otp_hash
        ):

            record.verified_at = timezone.now()

            record.save(
                update_fields=['attempts', 'verified_at']
            )

            return redirect('reset_password')

        record.save(update_fields=['attempts'])

        messages.error(
            request,
            'Incorrect OTP. Please try again.'
        )

    return render(
        request,
        'accounts/verify_otp.html',
        {'form': form}
    )


# =========================================================
# RESET PASSWORD
# =========================================================

def reset_password(request):

    uid = request.session.get('password_reset_user_id')
    oid = request.session.get('password_reset_otp_id')

    record = (
        PasswordResetOTP.objects.filter(
            pk=oid,
            user_id=uid
        ).first()
        if uid and oid
        else None
    )

    if (
        not record
        or not record.verified_at
        or record.consumed_at
        or record.is_expired
    ):

        messages.error(
            request,
            'OTP verification is required. Please start again.'
        )

        return redirect('forgot_password')

    user = User.objects.filter(
        pk=uid,
        is_active=True
    ).first()

    if not user:

        messages.error(
            request,
            'Account not found or inactive.'
        )

        return redirect('forgot_password')

    form = NewPasswordForm(
        user,
        request.POST or None
    )

    if request.method == 'POST' and form.is_valid():

        form.save()

        record.consumed_at = timezone.now()
        record.save(update_fields=['consumed_at'])

        request.session.pop('password_reset_user_id', None)
        request.session.pop('password_reset_otp_id', None)

        messages.success(
            request,
            'Password changed successfully. You can now log in.'
        )

        return redirect('login')

    return render(
        request,
        'accounts/reset_password.html',
        {'form': form}
    )


# =========================================================
# VENDOR DASHBOARD
# =========================================================


@login_required
@role_required(User.Roles.VENDOR)
def vendor_dashboard(request):
    profile = get_object_or_404(
        VendorProfile,
        user=request.user,
    )

    workers = Worker.objects.filter(vendor=profile)
    today = timezone.localdate()

    recent_applications = (
        GatePassApplication.objects
        .filter(worker__vendor=profile)
        .select_related(
            "worker",
            "assigned_officer",
            "issued_pass",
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
    }

    return render(
        request,
        "accounts/vendor_dashboard.html",
        context,
    )

# =========================================================
# ADMIN DASHBOARD
# =========================================================


@login_required
@role_required(User.Roles.ADMIN)
def admin_dashboard(request):

    # Latest registered vendors
    recent_vendors = (
        VendorProfile.objects
        .select_related("user")
        .order_by("-created_at")[:8]
    )

    # Vendor statistics
    context = {
        "total_vendors": VendorProfile.objects.count(),

        "pending_vendors": VendorProfile.objects.filter(
            status=VendorProfile.Status.PENDING
        ).count(),

        "correction_vendors": VendorProfile.objects.filter(
            status=VendorProfile.Status.NEEDS_CORRECTION
        ).count(),

        "active_vendors": VendorProfile.objects.filter(
            status=VendorProfile.Status.ACTIVE
        ).count(),

        "rejected_vendors": VendorProfile.objects.filter(
            status=VendorProfile.Status.REJECTED
        ).count(),

        "recent_vendors": recent_vendors,
    }

    return render(
        request,
        "accounts/admin_dashboard.html",
        context
    )


# =========================================================
# ADMIN: VENDOR LIST
# =========================================================

@login_required
@role_required(User.Roles.ADMIN)
def admin_vendor_list(request):

    vendors = VendorProfile.objects.select_related(
        'user',
        'reviewed_by'
    ).prefetch_related('operations')

    search = request.GET.get('q', '').strip()
    selected_status = request.GET.get('status', '').strip()

    if search:

        vendors = vendors.filter(
            Q(vendor_code__icontains=search)
            | Q(company_name__icontains=search)
            | Q(contact_person__icontains=search)
            | Q(user__email__icontains=search)
            | Q(mobile__icontains=search)
        )

    valid_statuses = [
        choice[0]
        for choice in VendorProfile.Status.choices
    ]

    if selected_status in valid_statuses:
        vendors = vendors.filter(status=selected_status)
    else:
        selected_status = ''

    context = {
        'vendors': vendors,
        'search': search,
        'selected_status': selected_status,
        'status_choices': VendorProfile.Status.choices,

        'total_vendors': VendorProfile.objects.count(),

        'pending_vendors': VendorProfile.objects.filter(
            status=VendorProfile.Status.PENDING
        ).count(),

        'correction_vendors': VendorProfile.objects.filter(
            status=VendorProfile.Status.NEEDS_CORRECTION
        ).count(),

        'active_vendors': VendorProfile.objects.filter(
            status=VendorProfile.Status.ACTIVE
        ).count(),
    }

    return render(
        request,
        'accounts/admin_vendor_list.html',
        context
    )


# =========================================================
# ADMIN: VENDOR DETAILS
# =========================================================

@login_required
@role_required(User.Roles.ADMIN)
def admin_vendor_detail(request, vendor_id):

    vendor = get_object_or_404(
        VendorProfile.objects.select_related(
            'user',
            'reviewed_by'
        ).prefetch_related(
            'operations',
            'reviews__reviewed_by'
        ),
        pk=vendor_id
    )

    return render(
        request,
        'accounts/admin_vendor_detail.html',
        {'vendor': vendor}
    )


# =========================================================
# ADMIN: REVIEW VENDOR
# =========================================================

@login_required
@role_required(User.Roles.ADMIN)
def admin_review_vendor(request, vendor_id):

    if request.method != 'POST':

        return redirect(
            'admin_vendor_detail',
            vendor_id=vendor_id
        )

    decision = request.POST.get('decision', '').strip()
    remarks = request.POST.get('remarks', '').strip()

    allowed_decisions = {
        VendorReview.Decision.APPROVED,
        VendorReview.Decision.REJECTED,
        VendorReview.Decision.RETURNED,
        VendorReview.Decision.SUSPENDED,
        VendorReview.Decision.REACTIVATED,
    }

    if decision not in allowed_decisions:

        messages.error(
            request,
            'Invalid vendor review decision.'
        )

        return redirect(
            'admin_vendor_detail',
            vendor_id=vendor_id
        )

    if decision in {
        VendorReview.Decision.REJECTED,
        VendorReview.Decision.RETURNED,
        VendorReview.Decision.SUSPENDED,
    } and not remarks:

        messages.error(
            request,
            'Remarks are required for this decision.'
        )

        return redirect(
            'admin_vendor_detail',
            vendor_id=vendor_id
        )

    status_mapping = {
        VendorReview.Decision.APPROVED:
            VendorProfile.Status.ACTIVE,

        VendorReview.Decision.REJECTED:
            VendorProfile.Status.REJECTED,

        VendorReview.Decision.RETURNED:
            VendorProfile.Status.NEEDS_CORRECTION,

        VendorReview.Decision.SUSPENDED:
            VendorProfile.Status.SUSPENDED,

        VendorReview.Decision.REACTIVATED:
            VendorProfile.Status.ACTIVE,
    }

    with transaction.atomic():

        vendor = get_object_or_404(
            VendorProfile.objects.select_for_update(),
            pk=vendor_id
        )

        previous_status = vendor.status

        allowed_transitions = {
            VendorReview.Decision.APPROVED: {
                VendorProfile.Status.PENDING,
                VendorProfile.Status.NEEDS_CORRECTION,
            },

            VendorReview.Decision.REJECTED: {
                VendorProfile.Status.PENDING,
                VendorProfile.Status.NEEDS_CORRECTION,
            },

            VendorReview.Decision.RETURNED: {
                VendorProfile.Status.PENDING,
                VendorProfile.Status.NEEDS_CORRECTION,
            },

            VendorReview.Decision.SUSPENDED: {
                VendorProfile.Status.ACTIVE,
            },

            VendorReview.Decision.REACTIVATED: {
                VendorProfile.Status.SUSPENDED,
            },
        }

        if previous_status not in allowed_transitions[decision]:

            messages.error(
                request,
                'This action is not allowed for the vendor current status.'
            )

            return redirect(
                'admin_vendor_detail',
                vendor_id=vendor_id
            )

        new_status = status_mapping[decision]

        vendor.status = new_status
        vendor.reviewed_by = request.user
        vendor.reviewed_at = timezone.now()
        vendor.review_remarks = remarks

        vendor.save(
            update_fields=[
                'status',
                'reviewed_by',
                'reviewed_at',
                'review_remarks',
                'updated_at',
            ]
        )

        VendorReview.objects.create(
            vendor=vendor,
            reviewed_by=request.user,
            decision=decision,
            remarks=remarks,
            previous_status=previous_status,
            new_status=new_status,
        )

    decision_messages = {
        VendorReview.Decision.APPROVED:
            'Vendor approved successfully.',

        VendorReview.Decision.REJECTED:
            'Vendor application rejected.',

        VendorReview.Decision.RETURNED:
            'Vendor application returned for correction.',

        VendorReview.Decision.SUSPENDED:
            'Vendor suspended successfully.',

        VendorReview.Decision.REACTIVATED:
            'Vendor reactivated successfully.',
    }

    messages.success(
        request,
        decision_messages[decision]
    )

    return redirect(
        'admin_vendor_detail',
        vendor_id=vendor_id
    )


# =========================================================
# ADMIN: EMPLOYEE ACCOUNT MANAGEMENT
# =========================================================

@role_required(User.Roles.ADMIN)
def admin_employee_list(request):

    employees = (
        EmployeeProfile.objects
        .select_related("user")
        .order_by("employee_id")
    )

    return render(
        request,
        "accounts/admin_employee_list.html",
        {
            "employees": employees,

            "total_employees": employees.count(),

            "active_employees": employees.filter(
                is_active=True,
                user__is_active=True,
            ).count(),

            "inactive_employees": employees.filter(
                models.Q(is_active=False)
                | models.Q(user__is_active=False)
            ).count(),
        },
    )


@role_required(User.Roles.ADMIN)
def admin_employee_create(request):

    if request.method == "POST":

        form = EmployeeCreateForm(request.POST)

        if form.is_valid():

            user = form.save()

            messages.success(
                request,
                f"Employee account created successfully for "
                f"{user.employee_profile.employee_id}. "
                f"The initial password is the configured default password."
            )

            return redirect("admin_employee_list")

    else:
        form = EmployeeCreateForm()

    return render(
        request,
        "accounts/admin_employee_create.html",
        {"form": form},
    )


@require_POST
@role_required(User.Roles.ADMIN)
def admin_employee_toggle_status(request, employee_id):

    employee = get_object_or_404(
        EmployeeProfile.objects.select_related("user"),
        pk=employee_id,
    )

    # Deactivate if both records are active; otherwise reactivate.
    should_activate = not (
        employee.is_active and employee.user.is_active
    )

    employee.is_active = should_activate
    employee.user.is_active = should_activate

    employee.save(
        update_fields=["is_active", "updated_at"]
    )

    employee.user.save(
        update_fields=["is_active"]
    )

    if should_activate:

        messages.success(
            request,
            f"Employee {employee.employee_id} has been activated."
        )

    else:

        messages.warning(
            request,
            f"Employee {employee.employee_id} has been deactivated."
        )

    return redirect("admin_employee_list")


# =========================================================
# EMPLOYEE DASHBOARD
# =========================================================


@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_dashboard(request):

    employee = get_object_or_404(
        EmployeeProfile.objects.select_related('user'),
        user=request.user,
        is_active=True,
    )

    # Only applications assigned to the logged-in employee.
    applications = (
        GatePassApplication.objects
        .filter(assigned_officer=employee)
        .select_related(
            'worker',
            'worker__vendor',
            'worker__vendor__user',
            'issued_pass',
        )
        .order_by('-created_at')
    )

    context = {
        'employee': employee,

        'total_applications': applications.count(),

        'pending_applications': applications.filter(
            status=GatePassApplication.Status.PENDING
        ).count(),

        'returned_applications': applications.filter(
            status=GatePassApplication.Status.RETURNED
        ).count(),

        'approved_applications': applications.filter(
            status=GatePassApplication.Status.APPROVED
        ).count(),

        'rejected_applications': applications.filter(
            status=GatePassApplication.Status.REJECTED
        ).count(),

        # Only the five latest assigned applications.
        'recent_applications': applications[:5],
    }

    return render(
        request,
        'accounts/employee_dashboard.html',
        context,
    )


# =========================================================
# EMPLOYEE: ASSIGNED APPLICATIONS
# =========================================================

@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_applications(request):

    employee = get_object_or_404(
        EmployeeProfile.objects.select_related('user'),
        user=request.user,
        is_active=True,
    )

    # An employee can access only their assigned applications.
    applications = (
        GatePassApplication.objects
        .filter(assigned_officer=employee)
        .select_related(
            'worker',
            'worker__vendor',
            'worker__vendor__user',
        )
        .order_by('-created_at')
    )

    # Search
    search = request.GET.get('q', '').strip()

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

    # Status filter
    selected_status = request.GET.get('status', '').strip()

    valid_statuses = [
        choice[0]
        for choice in GatePassApplication.Status.choices
    ]

    if selected_status in valid_statuses:

        applications = applications.filter(
            status=selected_status
        )

    else:
        selected_status = ''

    context = {
        'employee': employee,
        'applications': applications,
        'search': search,
        'selected_status': selected_status,
        'status_choices': GatePassApplication.Status.choices,
        'total_results': applications.count(),
    }

    return render(
        request,
        'accounts/employee_applications.html',
        context,
    )


# =========================================================
# EMPLOYEE: APPLICATION DETAILS
# =========================================================

@login_required
@role_required(User.Roles.EMPLOYEE)
def employee_application_detail(request, application_id):

    employee = get_object_or_404(
        EmployeeProfile.objects.select_related('user'),
        user=request.user,
        is_active=True,
    )

    # Security:
    # Only the employee assigned to this application can open it.
    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            'worker',
            'worker__vendor',
            'worker__vendor__user',
            'assigned_officer',
            'reviewed_by',
        ).prefetch_related(
            'worker__documents',
            'reviews__reviewed_by',
        ),
        pk=application_id,
        assigned_officer=employee,
    )

    issued_pass = GatePass.objects.filter(
        application=application
    ).first()

    context = {
        'employee': employee,
        'application': application,
        'worker': application.worker,
        'vendor': application.worker.vendor,
        'documents': application.worker.documents.all(),
        'review_history': application.reviews.all(),
        'issued_pass': issued_pass,
    }

    return render(
        request,
        'accounts/employee_application_detail.html',
        context,
    )


# =========================================================
# VENDOR: WORKER MANAGEMENT
# =========================================================


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_apply_pass(request):
    """
    Single workflow:
    1. Accept Aadhaar and worker details.
    2. Find an existing worker belonging to this vendor.
    3. Update the existing worker or create a new worker.
    4. Create a new gate-pass application.
    """

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker_form = WorkerForm(
        request.POST or None,
        request.FILES or None,
    )

    pass_form = GatePassDetailsForm(
        request.POST or None,
    )

    document_form = WorkerDocumentForm(
        request.POST or None,
        request.FILES or None,
        prefix="document",
    )

    if request.method == "POST":

        aadhaar = request.POST.get(
            "aadhaar_number", ""
        ).strip()

        if (
            not aadhaar.isdigit()
            or len(aadhaar) != 12
        ):
            worker_form.add_error(
                "aadhaar_number",
                "Enter a valid 12-digit Aadhaar number.",
            )

        else:

            lookup_key = getattr(
                settings,
                "AADHAAR_LOOKUP_KEY",
                None,
            )

            if not lookup_key:
                messages.error(
                    request,
                    "Aadhaar lookup configuration is missing.",
                )

            else:

                lookup_hash = hmac.new(
                    lookup_key.encode(),
                    aadhaar.encode(),
                    hashlib.sha256,
                ).hexdigest()

                matching_workers = Worker.objects.filter(
                    vendor=vendor,
                    aadhaar_lookup_hash=lookup_hash,
                )

                worker_count = matching_workers.count()

                if worker_count > 1:
                    worker_form.add_error(
                        "aadhaar_number",
                        "Multiple workers have this Aadhaar record. "
                        "Please contact the administrator.",
                    )

                else:

                    existing_worker = (
                        matching_workers.first()
                    )

                    if (
                        existing_worker
                        and not existing_worker.is_active
                    ):
                        worker_form.add_error(
                            "aadhaar_number",
                            "This worker is inactive. "
                            "Please contact the administrator.",
                        )

                    else:

                        if existing_worker:
                            worker_form = WorkerForm(
                                request.POST,
                                request.FILES,
                                instance=existing_worker,
                            )

                        worker_valid = worker_form.is_valid()
                        pass_valid = pass_form.is_valid()

                        document_uploaded = bool(
                            request.FILES.get(
                                "document-document"
                            )
                        )

                        document_valid = True

                        if document_uploaded:
                            document_valid = (
                                document_form.is_valid()
                            )

                        if (
                            worker_valid
                            and pass_valid
                            and document_valid
                        ):

                            try:
                                with transaction.atomic():

                                    worker = worker_form.save(
                                        commit=False
                                    )

                                    if not worker.pk:
                                        worker.vendor = vendor
                                        worker.is_active = True

                                    elif worker.vendor_id != vendor.pk:
                                        raise ValidationError(
                                            "Worker does not belong "
                                            "to this vendor."
                                        )

                                    worker.save()

                                    worker_form.save_m2m()

                                    if document_uploaded:
                                        document = (
                                            document_form.save(
                                                commit=False
                                            )
                                        )

                                        document.worker = worker
                                        document.full_clean()
                                        document.save()

                                    pass_data = (
                                        pass_form.cleaned_data
                                    )

                                    application = (
                                        GatePassApplication.objects.create(
                                            worker=worker,
                                            assigned_officer=(
                                                pass_data[
                                                    "assigned_officer"
                                                ]
                                            ),
                                            pass_type=(
                                                pass_data["pass_type"]
                                            ),
                                            purpose=(
                                                pass_data["purpose"]
                                            ),
                                            requested_start_date=(
                                                pass_data[
                                                    "requested_start_date"
                                                ]
                                            ),
                                            requested_end_date=(
                                                pass_data[
                                                    "requested_end_date"
                                                ]
                                            ),
                                            status=(
                                                GatePassApplication
                                                .Status.PENDING
                                            ),
                                            submitted_at=timezone.now(),
                                        )
                                    )

                                messages.success(
                                    request,
                                    "Worker information saved and "
                                    f"gate-pass application "
                                    f"#{application.pk} submitted "
                                    "successfully.",
                                )

                                return redirect(
                                    "vendor_application_list"
                                )

                            except ValidationError as exc:
                                worker_form.add_error(
                                    None,
                                    exc,
                                )

                            except Exception:
                                logger.exception(
                                    "Combined worker and gate-pass "
                                    "submission failed. Vendor ID: %s",
                                    vendor.pk,
                                )

                                messages.error(
                                    request,
                                    "Unable to submit the application. "
                                    "Please check the entered details "
                                    "and try again.",
                                )

    context = {
        "vendor": vendor,
        "worker_form": worker_form,
        "pass_form": pass_form,
        "document_form": document_form,
    }

    return render(
        request,
        "accounts/vendor_worker_apply_pass.html",
        context,
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_list(request):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    workers = Worker.objects.filter(
        vendor=vendor
    ).order_by("-created_at")

    search = request.GET.get("q", "").strip()

    if search:
        workers = workers.filter(
            Q(full_name__icontains=search)
            | Q(worker_code__icontains=search)
            | Q(mobile__icontains=search)
            | Q(designation__icontains=search)
        )

    selected_status = request.GET.get(
        "status", ""
    ).strip()

    if selected_status == "ACTIVE":
        workers = workers.filter(is_active=True)

    elif selected_status == "INACTIVE":
        workers = workers.filter(is_active=False)

    else:
        selected_status = ""

    context = {
        "vendor": vendor,
        "workers": workers,
        "search": search,
        "selected_status": selected_status,
        "total_workers": Worker.objects.filter(
            vendor=vendor
        ).count(),
    }

    return render(
        request,
        "accounts/vendor_workers.html",
        context,
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_create(request):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    if request.method == "POST":
        form = WorkerForm(
            request.POST,
            request.FILES,
        )

        if form.is_valid():
            worker = form.save(commit=False)
            worker.vendor = vendor
            worker.is_active = True
            worker.save()

            messages.success(
                request,
                f"Worker {worker.full_name} "
                f"({worker.worker_code}) added successfully.",
            )

            return redirect(
                "vendor_worker_detail",
                worker_id=worker.pk,
            )

    else:
        form = WorkerForm()

    return render(
        request,
        "accounts/vendor_worker_form.html",
        {
            "form": form,
            "page_title": "Add New Worker",
            "button_text": "Save Worker",
            "vendor": vendor,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_detail(request, worker_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker.objects.prefetch_related("documents"),
        pk=worker_id,
        vendor=vendor,
    )

    return render(
        request,
        "accounts/vendor_worker_detail.html",
        {
            "vendor": vendor,
            "worker": worker,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_edit(request, worker_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker,
        pk=worker_id,
        vendor=vendor,
    )

    if request.method == "POST":
        form = WorkerForm(
            request.POST,
            request.FILES,
            instance=worker,
        )

        if form.is_valid():
            form.save()

            messages.success(
                request,
                "Worker information updated successfully.",
            )

            return redirect(
                "vendor_worker_detail",
                worker_id=worker.pk,
            )

    else:
        form = WorkerForm(instance=worker)

    return render(
        request,
        "accounts/vendor_worker_form.html",
        {
            "form": form,
            "page_title": "Edit Worker",
            "button_text": "Update Worker",
            "vendor": vendor,
            "worker": worker,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
@require_POST
def vendor_worker_toggle_status(request, worker_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker,
        pk=worker_id,
        vendor=vendor,
    )

    worker.is_active = not worker.is_active

    worker.save(update_fields=[
        "is_active",
        "updated_at",
    ])

    if worker.is_active:
        messages.success(
            request,
            f"{worker.full_name} has been activated.",
        )
    else:
        messages.warning(
            request,
            f"{worker.full_name} has been deactivated.",
        )

    return redirect(
        "vendor_worker_detail",
        worker_id=worker.pk,
    )


# =========================================================
# VENDOR: WORKER DOCUMENT MANAGEMENT
# =========================================================

@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_document_upload(request, worker_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker,
        pk=worker_id,
        vendor=vendor,
    )

    if request.method == "POST":
        form = WorkerDocumentForm(
            request.POST,
            request.FILES,
        )

        if form.is_valid():
            document = form.save(commit=False)
            document.worker = worker

            try:
                document.full_clean()
                document.save()

                messages.success(
                    request,
                    "Worker document uploaded successfully.",
                )

                return redirect(
                    "vendor_worker_detail",
                    worker_id=worker.pk,
                )

            except ValidationError as exc:
                form.add_error(None, exc)

    else:
        form = WorkerDocumentForm()

    return render(
        request,
        "accounts/vendor_worker_document_upload.html",
        {
            "vendor": vendor,
            "worker": worker,
            "form": form,
        },
    )

# =========================================================
# VENDOR: SECURE WORKER LOOKUP BY AADHAAR
# =========================================================

@login_required
@role_required(User.Roles.VENDOR)
@require_GET
def vendor_worker_aadhaar_lookup(request):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    aadhaar_number = request.GET.get(
        "aadhaar",
        "",
    ).strip()

    if (
        not aadhaar_number.isdigit()
        or len(aadhaar_number) != 12
    ):
        return JsonResponse(
            {
                "success": False,
                "message": "Enter a valid 12-digit Aadhaar number.",
            },
            status=400,
        )

    lookup_key = getattr(
        settings,
        "AADHAAR_LOOKUP_KEY",
        None,
    )

    if not lookup_key:
        return JsonResponse(
            {
                "success": False,
                "message": "Aadhaar lookup is not configured.",
            },
            status=500,
        )

    lookup_hash = hmac.new(
        lookup_key.encode("utf-8"),
        aadhaar_number.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    worker = Worker.objects.filter(
        vendor=vendor,
        aadhaar_lookup_hash=lookup_hash,
    ).first()

    if not worker:
        return JsonResponse({
            "success": True,
            "found": False,
            "message": "No existing worker found. Please enter new worker details.",
        })

    return JsonResponse({
        "success": True,
        "found": True,
        "message": "Existing worker found.",
        "worker": {
            "id": worker.pk,
            "worker_code": worker.worker_code,
            "full_name": worker.full_name,
            "date_of_birth": (
                worker.date_of_birth.isoformat()
                if worker.date_of_birth else ""
            ),
            "gender": worker.gender,
            "blood_group": worker.blood_group,
            "mobile": worker.mobile,
            "address": worker.address,
            "worker_type": worker.worker_type,
            "designation": worker.designation,
            "joining_date": (
                worker.joining_date.isoformat()
                if worker.joining_date else ""
            ),
            "emergency_contact_name": worker.emergency_contact_name,
            "emergency_contact_mobile": worker.emergency_contact_mobile,
            "aadhaar_last4": worker.aadhaar_last4,
        },
    })

@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_document_download(request, worker_id, document_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker,
        pk=worker_id,
        vendor=vendor,
    )

    document = get_object_or_404(
        WorkerDocument,
        pk=document_id,
        worker=worker,
    )

    if not document.document:
        raise Http404("Document file not found.")

    try:
        file_handle = document.document.open("rb")
    except (FileNotFoundError, OSError, ValueError):
        raise Http404("Document file is unavailable.")

    filename = (
        os.path.basename(document.original_filename)
        if document.original_filename
        else os.path.basename(document.document.name)
    )

    response = FileResponse(
        file_handle,
        as_attachment=True,
        filename=filename,
    )

    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"

    return response

@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_photo(request, worker_id):

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    worker = get_object_or_404(
        Worker,
        pk=worker_id,
        vendor=vendor,
    )

    if not worker.photo:
        raise Http404("Worker photograph not found.")

    try:
        file_handle = worker.photo.open("rb")
    except (FileNotFoundError, OSError, ValueError):
        raise Http404("Worker photograph is unavailable.")

    extension = os.path.splitext(worker.photo.name)[1].lower()

    content_types = {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
    }

    content_type = content_types.get(extension)

    if not content_type:
        file_handle.close()
        raise Http404("Unsupported photograph format.")

    response = FileResponse(
        file_handle,
        content_type=content_type,
    )

    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"
    response["Content-Disposition"] = "inline"

    return response


@login_required
@role_required(User.Roles.VENDOR)
def vendor_application_create(request):
    """
    Allow an approved vendor to submit a gate pass application
    for one of their active workers.
    """

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    if request.method == "POST":
        form = GatePassApplicationForm(
            request.POST,
            vendor=vendor,
        )

        if form.is_valid():
            application = form.save(commit=False)

            # Set protected fields on the server.
            application.status = GatePassApplication.Status.PENDING
            application.submitted_at = timezone.now()

            application.save()

            messages.success(
                request,
                f"Gate pass application #{application.id} "
                "has been submitted successfully.",
            )

            return redirect("vendor_application_list")

        messages.error(
            request,
            "Please correct the errors in the application form.",
        )

    else:
        form = GatePassApplicationForm(vendor=vendor)

    context = {
        "form": form,
        "vendor": vendor,
    }

    return render(
        request,
        "accounts/vendor_application_create.html",
        context,
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_application_list(request):
    """
    Display only applications belonging to the logged-in vendor.

    Approved passes are available for download and printing only
    while the issued pass is active and within its validity dates.
    """

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    today = timezone.localdate()

    applications = (
        GatePassApplication.objects
        .filter(worker__vendor=vendor)
        .select_related(
            "worker",
            "assigned_officer",
            "reviewed_by",
            "issued_pass",
        )
        .order_by("-created_at", "-id")
    )

    context = {
        "vendor": vendor,
        "applications": applications,
        "today": today,
    }

    return render(
        request,
        "accounts/vendor_application_list.html",
        context,
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_application_detail(request, application_id):
    """
    Display an application belonging to the logged-in vendor.
    """

    vendor = get_object_or_404(
        VendorProfile,
        user=request.user,
        status=VendorProfile.Status.ACTIVE,
    )

    application = get_object_or_404(
        GatePassApplication.objects.select_related(
            "worker",
            "worker__vendor",
            "assigned_officer",
            "reviewed_by",
        ).prefetch_related(
            "worker__documents",
            "reviews__reviewed_by",
        ),
        pk=application_id,
        worker__vendor=vendor,
    )

    issued_pass = GatePass.objects.filter(
        application=application,
        is_active=True,
    ).first()

    context = {
        "vendor": vendor,
        "application": application,
        "worker": application.worker,
        "documents": application.worker.documents.all(),
        "review_history": application.reviews.all(),
        "issued_pass": issued_pass,
    }

    return render(
        request,
        "accounts/vendor_application_detail.html",
        context,
    )


@login_required
@role_required(User.Roles.EMPLOYEE)
@require_POST
def employee_review_application(request, application_id):
    """
    Allow only the assigned active IOCL employee to review
    an application.

    Decisions:
    - APPROVED: Issue a GatePass.
    - REJECTED: Reject the application.
    - RETURNED: Return it for vendor correction.
    """

    employee = get_object_or_404(
        EmployeeProfile.objects.select_related("user"),
        user=request.user,
        is_active=True,
    )

    decision = request.POST.get("decision", "").strip().upper()
    remarks = request.POST.get("remarks", "").strip()

    allowed_decisions = {
        GatePassReview.Decision.APPROVED,
        GatePassReview.Decision.REJECTED,
        GatePassReview.Decision.RETURNED,
    }

    if decision not in allowed_decisions:
        messages.error(request, "Invalid review decision.")
        return redirect(
            "employee_application_detail",
            application_id=application_id,
        )

    if decision in {
        GatePassReview.Decision.REJECTED,
        GatePassReview.Decision.RETURNED,
    } and not remarks:
        messages.error(
            request,
            "Remarks are required when rejecting or returning an application.",
        )
        return redirect(
            "employee_application_detail",
            application_id=application_id,
        )

    try:
        with transaction.atomic():

            # Lock the application to prevent simultaneous reviews.
            application = get_object_or_404(
                GatePassApplication.objects.select_for_update().select_related(
                    "worker",
                    "assigned_officer",
                ),
                pk=application_id,
                assigned_officer=employee,
            )

            # Only pending applications can be reviewed.
            if application.status != GatePassApplication.Status.PENDING:
                messages.error(
                    request,
                    "This application is no longer pending review.",
                )
                return redirect(
                    "employee_application_detail",
                    application_id=application_id,
                )

            previous_status = application.status

            if decision == GatePassReview.Decision.APPROVED:

                start_date = application.requested_start_date
                end_date = application.requested_end_date

                # Validate validity again on the server.
                today = timezone.localdate()

                if start_date < today:
                    messages.error(
                        request,
                        "Cannot approve: the requested start date is in the past.",
                    )
                    return redirect(
                        "employee_application_detail",
                        application_id=application_id,
                    )

                if end_date < start_date:
                    messages.error(
                        request,
                        "Cannot approve: the end date precedes the start date.",
                    )
                    return redirect(
                        "employee_application_detail",
                        application_id=application_id,
                    )

                total_days = (end_date - start_date).days + 1

                if total_days > 7:
                    messages.error(
                        request,
                        "Cannot approve: maximum gate pass validity is 7 days.",
                    )
                    return redirect(
                        "employee_application_detail",
                        application_id=application_id,
                    )

                # Prevent duplicate pass issuance.
                if GatePass.objects.filter(
                    application=application
                ).exists():
                    messages.error(
                        request,
                        "A gate pass has already been issued for this application.",
                    )
                    return redirect(
                        "employee_application_detail",
                        application_id=application_id,
                    )

                new_status = GatePassApplication.Status.APPROVED

                # Issue the actual gate pass record.
                GatePass.objects.create(
                    application=application,
                    valid_from=start_date,
                    valid_until=end_date,
                    issued_by=request.user,
                    is_active=True,
                )

                success_message = (
                    "Application approved. Gate pass has been issued."
                )

            elif decision == GatePassReview.Decision.REJECTED:

                new_status = GatePassApplication.Status.REJECTED

                success_message = "Gate pass application rejected."

            else:

                new_status = GatePassApplication.Status.RETURNED

                success_message = (
                    "Application returned to the vendor for correction."
                )

            # Update application status and review information.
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

            # Record the complete review history.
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
        logging.exception(
            "Error reviewing gate pass application %s",
            application_id,
        )
        messages.error(
            request,
            "An unexpected error occurred while reviewing the application. "
            "No changes were saved. Please try again.",
        )

    return redirect(
        "employee_application_detail",
        application_id=application_id,
    )




@login_required
@role_required(User.Roles.VENDOR, User.Roles.EMPLOYEE)
def gate_pass_pdf(request, pass_id):
    """
    Generate an approved gate pass PDF.

    ?mode=download -> Download PDF
    ?mode=view     -> Open PDF in browser
    ?mode=print    -> Open PDF in browser for printing
    """

    # Find the issued pass first.
    gate_pass = get_object_or_404(
        GatePass.objects.select_related(
            "application",
            "application__worker",
            "application__worker__vendor",
            "application__worker__vendor__user",
            "application__assigned_officer",
            "application__assigned_officer__user",
            "issued_by",
        ),
        pk=pass_id,
        is_active=True,
        application__status=GatePassApplication.Status.APPROVED,
    )

    application = gate_pass.application
    worker = application.worker
    vendor = worker.vendor

    # --------------------------------------------------
    # ACCESS CONTROL
    # --------------------------------------------------

    if request.user.role == User.Roles.VENDOR:

        get_object_or_404(
            VendorProfile,
            pk=vendor.pk,
            user=request.user,
            status=VendorProfile.Status.ACTIVE,
        )

    elif request.user.role == User.Roles.EMPLOYEE:

        employee = get_object_or_404(
            EmployeeProfile,
            user=request.user,
            is_active=True,
        )

        if application.assigned_officer_id != employee.pk:
            raise Http404(
                "You are not authorized to access this gate pass."
            )

    else:
        raise Http404("Gate pass not available.")

    # --------------------------------------------------
    # VALIDITY CHECK
    # --------------------------------------------------

    # --------------------------------------------------
    # WORKER PHOTO
    # --------------------------------------------------

    worker_photo_data = ""

    if worker.photo:
        try:
            with worker.photo.open("rb") as photo_file:
                photo_bytes = photo_file.read()

            mime_type, _ = mimetypes.guess_type(worker.photo.name)

            if mime_type not in ("image/jpeg", "image/png"):
                mime_type = "image/jpeg"

            encoded_photo = base64.b64encode(
                photo_bytes
            ).decode("ascii")

            worker_photo_data = (
                f"data:{mime_type};base64,{encoded_photo}"
            )

        except (FileNotFoundError, OSError, ValueError):
            logger.exception(
                "Could not read worker photo. Worker ID: %s",
                worker.pk,
            )

    # --------------------------------------------------
    # MEDICAL FITNESS DOCUMENT
    # --------------------------------------------------

    has_medical_certificate = worker.documents.filter(
        document_type=WorkerDocument.DocumentTypes.MEDICAL_FITNESS
    ).exists()

    # --------------------------------------------------
    # TEMPLATE CONTEXT
    # --------------------------------------------------

    context = {
        "gate_pass": gate_pass,
        "application": application,
        "worker": worker,
        "vendor": vendor,
        "officer": application.assigned_officer,
        "worker_photo_data": worker_photo_data,
        "has_medical_certificate": has_medical_certificate,
        "generated_at": timezone.localtime(),
    }

    # --------------------------------------------------
    # GENERATE PDF
    # --------------------------------------------------

    try:
        from weasyprint import HTML

        html_response = render(
            request,
            "accounts/gate_pass_pdf.html",
            context,
        )

        pdf_bytes = HTML(
            string=html_response.content.decode("utf-8"),
            base_url=request.build_absolute_uri("/"),
        ).write_pdf()

    except ImportError:
        logger.exception("WeasyPrint is not installed.")

        messages.error(
            request,
            "PDF generation is not configured. Contact the administrator.",
        )

        if request.user.role == User.Roles.VENDOR:
            return redirect(
                "vendor_application_detail",
                application_id=application.pk,
            )

        return redirect(
            "employee_application_detail",
            application_id=application.pk,
        )

    except Exception:
        logger.exception(
            "Gate pass PDF generation failed. Pass ID: %s",
            gate_pass.pk,
        )

        messages.error(
            request,
            "Unable to generate the gate pass PDF. Please try again.",
        )

        if request.user.role == User.Roles.VENDOR:
            return redirect(
                "vendor_application_detail",
                application_id=application.pk,
            )

        return redirect(
            "employee_application_detail",
            application_id=application.pk,
        )

    filename = f"{gate_pass.pass_number}.pdf"
    mode = request.GET.get("mode", "view").strip().lower()

    # --------------------------------------------------
    # PRINT MODE
    # --------------------------------------------------

    if mode == "print":

        encoded_pdf = base64.b64encode(
            pdf_bytes
        ).decode("ascii")

        print_page = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>Print Gate Pass</title>
            <style>
                html, body {{
                    margin: 0;
                    padding: 0;
                    width: 100%;
                    height: 100%;
                    font-family: Arial, sans-serif;
                }}

                .toolbar {{
                    padding: 12px;
                    text-align: center;
                    background: #f1f5f9;
                }}

                button {{
                    padding: 10px 22px;
                    border: 0;
                    border-radius: 6px;
                    background: #07539b;
                    color: white;
                    font-weight: bold;
                    cursor: pointer;
                }}

                iframe {{
                    display: block;
                    width: 100%;
                    height: calc(100% - 50px);
                    border: 0;
                }}

                @media print {{
                    .toolbar {{
                        display: none;
                    }}

                    iframe {{
                        width: 100%;
                        height: 100%;
                    }}
                }}
            </style>
        </head>
        <body>
            <div class="toolbar">
                <button onclick="printPass()">Print Gate Pass</button>
            </div>

            <iframe id="passFrame"></iframe>

            <script>
                const pdfData = "{encoded_pdf}";
                const byteCharacters = atob(pdfData);
                const byteNumbers = new Array(byteCharacters.length);

                for (let i = 0; i < byteCharacters.length; i++) {{
                    byteNumbers[i] = byteCharacters.charCodeAt(i);
                }}

                const byteArray = new Uint8Array(byteNumbers);
                const pdfBlob = new Blob(
                    [byteArray],
                    {{ type: "application/pdf" }}
                );

                const pdfUrl = URL.createObjectURL(pdfBlob);
                const frame = document.getElementById("passFrame");

                frame.src = pdfUrl;

                function printPass() {{
                    frame.contentWindow.focus();
                    frame.contentWindow.print();
                }}

                frame.onload = function () {{
                    setTimeout(printPass, 1000);
                }};
            </script>
        </body>
        </html>
        """

        response = HttpResponse(
            print_page,
            content_type="text/html",
        )

        response["Cache-Control"] = "private, no-store"
        response["X-Content-Type-Options"] = "nosniff"

        return response

    # --------------------------------------------------
    # DOWNLOAD OR BROWSER VIEW
    # --------------------------------------------------

    response = HttpResponse(
        pdf_bytes,
        content_type="application/pdf",
    )

    if mode == "download":
        response["Content-Disposition"] = (
            f'attachment; filename="{filename}"'
        )
    else:
        response["Content-Disposition"] = (
            f'inline; filename="{filename}"'
        )

    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"

    return response
