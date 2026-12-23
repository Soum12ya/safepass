from django import forms
from django.contrib.auth.forms import AuthenticationForm, SetPasswordForm
from django.contrib.auth import get_user_model, authenticate
from django.core.exceptions import ValidationError
from .models import ( 
    VendorProfile, 
    VendorSupportingDocument,
    Operation,
    Party,
    TTMaster,
    EntityMaster,
    EmployeeProfile,
    Worker,
    WorkerDocument,
    WorkerMedicalRecord,
    WorkerVerification,
    WorkerTraining,
    WorkerDrivingLicence,
    WorkerAssignment,
    GatePassApplication,
)
from pathlib import Path
from django.db import transaction, models
from django.utils import timezone
from .aadhaar_tokens import normalize_token as normalize_aadhaar_token


def validate_upload(uploaded_file):
    """Validate uploaded worker compliance documents.

    Accepted formats: PDF, JPG, JPEG and PNG. Maximum size: 5 MB.
    """
    if not uploaded_file:
        return uploaded_file

    allowed_extensions = {".pdf", ".jpg", ".jpeg", ".png"}
    max_size = 5 * 1024 * 1024  # 5 MB

    extension = Path(uploaded_file.name).suffix.lower()
    if extension not in allowed_extensions:
        raise ValidationError(
            "Only PDF, JPG, JPEG and PNG files are allowed."
        )

    if uploaded_file.size > max_size:
        raise ValidationError("File size must not exceed 5 MB.")

    return uploaded_file

User = get_user_model()



class RoleAuthenticationForm(AuthenticationForm):
    """Authenticate employees, administrators and vendors by User ID.

    Employees may use their official Employee Code or registered email.
    Administrators use their registered email.
    Vendors may use their Vendor Code, registered email or mobile number.
    The account type is detected automatically; no login_type field is needed.
    """

    error_messages = {
        "invalid_login": (
            "Invalid User ID or password. Please check your credentials."
        ),
        "inactive": "This account is inactive. Please contact the administrator.",
    }

    username = forms.CharField(
        label="User ID",
        widget=forms.TextInput(attrs={
            "placeholder": "Enter your User ID",
            "autocomplete": "username",
            "autocapitalize": "none",
            "spellcheck": "false",
        }),
    )

    password = forms.CharField(
        label="Password",
        strip=False,
        widget=forms.PasswordInput(attrs={
            "placeholder": "Enter your password",
            "autocomplete": "current-password",
        }),
    )

    def clean(self):
        # Deliberately use Form.clean rather than AuthenticationForm.clean,
        # because the parent implementation authenticates by username only.
        cleaned_data = super(AuthenticationForm, self).clean()

        identifier = (cleaned_data.get("username") or "").strip()
        password = cleaned_data.get("password")

        if not identifier or not password:
            return cleaned_data

        candidates = {}

        # 1. Resolve an official IOCL Employee Code.
        employee = (
            EmployeeProfile.objects
            .select_related("user")
            .filter(employee_id__iexact=identifier)
            .first()
        )
        if employee:
            candidates[employee.user_id] = employee.user

        # 2. Resolve an administrator, employee or legacy plant manager by email.
        email_user = User.objects.filter(email__iexact=identifier).first()
        if email_user and (
            email_user.role in (
                User.Roles.ADMIN,
                User.Roles.EMPLOYEE,
                User.Roles.PLANT_MANAGER,
            )
            or email_user.is_superuser
        ):
            candidates[email_user.pk] = email_user

        # 3. Resolve vendor by email, Vendor Code or registered mobile.
        # Reject a mobile identifier shared by multiple vendor profiles.
        vendor_matches = VendorProfile.objects.filter(
            models.Q(user__email__iexact=identifier)
            | models.Q(vendor_code__iexact=identifier)
            | models.Q(mobile=identifier)
        ).select_related("user")

        if vendor_matches.count() == 1:
            vendor = vendor_matches.first()
            if (
                vendor.user.role == User.Roles.VENDOR
                and vendor.status == VendorProfile.Status.ACTIVE
            ):
                candidates[vendor.user_id] = vendor.user

        # 4. Check password and account-specific activation state.
        authenticated_users = []

        for candidate in candidates.values():
            if not candidate.is_active or not candidate.check_password(password):
                continue

            if candidate.is_superuser or candidate.role == User.Roles.ADMIN:
                authenticated_users.append(candidate)
                continue

            if candidate.role == User.Roles.EMPLOYEE:
                is_active_employee = EmployeeProfile.objects.filter(
                    user=candidate,
                    is_active=True,
                ).exists()
                if is_active_employee:
                    authenticated_users.append(candidate)
                continue

            if candidate.role == User.Roles.PLANT_MANAGER:
                authenticated_users.append(candidate)
                continue

            if candidate.role == User.Roles.VENDOR:
                is_active_vendor = VendorProfile.objects.filter(
                    user=candidate,
                    status=VendorProfile.Status.ACTIVE,
                ).exists()
                if is_active_vendor:
                    authenticated_users.append(candidate)

        # More than one matching account is ambiguous and must not authenticate.
        if len(authenticated_users) != 1:
            self.user_cache = None
            raise self.get_invalid_login_error()

        user = authenticated_users[0]
        self.user_cache = user
        self.confirm_login_allowed(user)
        return cleaned_data


class MultipleFileInput(forms.ClearableFileInput):
    allow_multiple_selected = True


class MultipleFileField(forms.FileField):
    widget = MultipleFileInput

    def clean(self, data, initial=None):
        if not data:
            if self.required:
                raise ValidationError("Please select at least one file.")
            return []
        files = data if isinstance(data, (list, tuple)) else [data]
        return [
            super(MultipleFileField, self).clean(uploaded_file, initial)
            for uploaded_file in files if uploaded_file
        ]


def build_party_lookup(parties):
    """Return JSON-friendly party details used by registration auto-fill."""
    lookup = {}
    for party in parties:
        lookup[str(party.pk)] = {
            "name": party.name or "",
            "sap_code": party.sap_code or "",
            "category": (
                party.category_entity.name
                if party.category_entity_id
                else party.get_category_type_display()
            ),
            "address": party.address or "",
        }
    return lookup


class VendorRegistrationForm(forms.Form):
    """Register a user ID under an existing Party Master party."""

    party = forms.ModelChoiceField(
        queryset=Party.objects.none(),
        label="Select Party",
        empty_label="Select party",
        widget=forms.Select(attrs={"required": "required"}),
    )
    contact_person = forms.CharField(
        max_length=160,
        label="Authorised Contact Person",
        widget=forms.TextInput(attrs={"placeholder": "Enter contact person name"}),
    )
    email = forms.EmailField(
        label="Email",
        widget=forms.EmailInput(attrs={"placeholder": "Enter login email"}),
    )
    mobile = forms.CharField(
        max_length=10,
        label="Mobile number",
        widget=forms.TextInput(attrs={
            "placeholder": "10-digit mobile number",
            "inputmode": "numeric",
        }),
    )
    supporting_documents = MultipleFileField(
        required=False,
        label="Supporting documents (upload or capture)",
        widget=MultipleFileInput(attrs={
            "accept": ".pdf,.jpg,.jpeg,.png,image/*",
            "multiple": True,
        }),
        help_text=(
            "Choose files from your device or use the camera option on a "
            "supported mobile browser. Accepted: PDF, JPG, JPEG and PNG; "
            "maximum 5 MB per file."
        ),
    )
    password1 = forms.CharField(
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        label="Create password",
    )
    password2 = forms.CharField(
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        label="Confirm password",
    )

    MAX_DOCUMENT_SIZE = 5 * 1024 * 1024
    MAX_DOCUMENT_COUNT = 10
    ALLOWED_EXTENSIONS = {".pdf", ".jpg", ".jpeg", ".png"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        party_field = self.fields["party"]
        party_field.queryset = (
            Party.objects.filter(is_active=True)
            .select_related("category_entity")
            .order_by("name")
        )
        party_field.label_from_instance = (
            lambda obj: f"{obj.name} ({obj.sap_code})" if obj.sap_code else obj.name
        )

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError("An account with this email already exists.")
        return email

    def clean_mobile(self):
        value = self.cleaned_data["mobile"].strip()
        if not value.isdigit() or len(value) != 10 or value[0] not in "6789":
            raise ValidationError("Enter a valid 10-digit Indian mobile number.")
        return value

    def _validate_documents(self, files, field_name):
        for uploaded_file in files:
            extension = Path(uploaded_file.name).suffix.lower()
            if extension not in self.ALLOWED_EXTENSIONS:
                self.add_error(field_name, "Only PDF, JPG, JPEG and PNG files are accepted.")
                break
            if uploaded_file.size > self.MAX_DOCUMENT_SIZE:
                self.add_error(field_name, f"Each document must be 5 MB or smaller: {uploaded_file.name}")
                break
        return files

    def clean_supporting_documents(self):
        files = self.cleaned_data.get("supporting_documents", [])
        files = self._validate_documents(files, "supporting_documents")
        if len(files) > self.MAX_DOCUMENT_COUNT:
            raise ValidationError(
                f"You can submit a maximum of {self.MAX_DOCUMENT_COUNT} supporting documents."
            )
        return files

    def clean(self):
        data = super().clean()
        if (
            data.get("password1")
            and data.get("password2")
            and data["password1"] != data["password2"]
        ):
            self.add_error("password2", "The passwords do not match.")
        return data

    @transaction.atomic
    def save(self):
        data = self.cleaned_data
        party = data["party"]
        user = User.objects.create_user(
            email=data["email"],
            password=data["password1"],
            full_name=data["contact_person"].strip(),
            role=User.Roles.VENDOR,
        )
        profile = VendorProfile.objects.create(
            user=user,
            company_name=party.name,
            contact_person=data["contact_person"].strip(),
            mobile=data["mobile"],
            address=(party.address or "Indane LPG Bottling Plant, Karnal").strip(),
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
        )
        profile.vendor_code = f"IOCL-KBP-V{profile.pk:05d}"
        profile.save(update_fields=["vendor_code"])
        # Link this user ID to the selected Party without creating a new party.
        profile.parties.add(party)

        uploaded_files = data.get("supporting_documents", [])
        for uploaded_file in uploaded_files:
            VendorSupportingDocument.objects.create(
                vendor=profile,
                document=uploaded_file,
            )
        return user


class PartyUserCreateForm(forms.Form):
    """Admin: create an additional Vendor user ID under a Party."""

    full_name = forms.CharField(
        max_length=160,
        label="Contact Person Name",
        widget=forms.TextInput(attrs={"placeholder": "Enter contact person name"}),
    )
    email = forms.EmailField(
        label="Email",
        widget=forms.EmailInput(attrs={"placeholder": "Enter login email"}),
    )
    mobile = forms.CharField(
        max_length=10,
        label="Mobile Number",
        widget=forms.TextInput(attrs={
            "placeholder": "10-digit mobile number",
            "inputmode": "numeric",
        }),
    )
    password = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
    )

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError("An account with this email already exists.")
        return email

    def clean_mobile(self):
        value = self.cleaned_data["mobile"].strip()
        if not value.isdigit() or len(value) != 10 or value[0] not in "6789":
            raise ValidationError("Enter a valid 10-digit Indian mobile number.")
        return value

    @transaction.atomic
    def save(self, party, created_by=None):
        data = self.cleaned_data
        user = User.objects.create_user(
            email=data["email"],
            password=data["password"],
            full_name=data["full_name"].strip(),
            role=User.Roles.VENDOR,
        )
        profile = VendorProfile.objects.create(
            user=user,
            company_name=party.name,
            contact_person=data["full_name"].strip(),
            mobile=data["mobile"],
            address=(party.address or "Indane LPG Bottling Plant, Karnal").strip(),
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
            reviewed_by=created_by,
            reviewed_at=timezone.now(),
            review_remarks="User ID created under Party Master.",
        )
        profile.vendor_code = f"IOCL-KBP-V{profile.pk:05d}"
        profile.save(update_fields=["vendor_code"])
        profile.parties.add(party)
        return user


class OTPForm(forms.Form):
    otp = forms.CharField(min_length=6, max_length=6, label='6-digit OTP', widget=forms.TextInput(attrs={'inputmode':'numeric','autocomplete':'one-time-code','placeholder':'Enter 6-digit OTP'}))
    def clean_otp(self):
        value = self.cleaned_data['otp']
        if not value.isdigit(): raise ValidationError('OTP must contain six digits.')
        return value

class NewPasswordForm(SetPasswordForm):
    new_password1 = forms.CharField(label='New password', widget=forms.PasswordInput(attrs={'autocomplete':'new-password'}))
    new_password2 = forms.CharField(label='Confirm new password', widget=forms.PasswordInput(attrs={'autocomplete':'new-password'}))

class EmployeeCreateForm(forms.Form):
    employee_id = forms.CharField(
        max_length=40,
        label="IOCL Employee Code",
        widget=forms.TextInput(attrs={
            "placeholder": "Enter the official IOCL employee code",
            "autocomplete": "off",
        }),
    )

    full_name = forms.CharField(
        max_length=160,
        label="Employee full name",
    )

    email = forms.EmailField(
        label="Registered email address",
    )

    mobile = forms.CharField(
        max_length=10,
        label="Mobile number",
    )

    department = forms.CharField(
        max_length=120,
        required=False,
        label="Department",
    )

    designation = forms.CharField(
        max_length=120,
        required=False,
        label="Designation",
    )

    def clean_employee_id(self):
        employee_id = self.cleaned_data["employee_id"].strip()

        if EmployeeProfile.objects.filter(
            employee_id__iexact=employee_id
        ).exists():
            raise ValidationError(
                "An account with this IOCL Employee Code already exists."
            )

        return employee_id

    def clean_email(self):
        email = self.cleaned_data["email"].strip().lower()

        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError(
                "An account with this email address already exists."
            )

        return email

    def clean_mobile(self):
        mobile = self.cleaned_data["mobile"].strip()

        if (
            not mobile.isdigit()
            or len(mobile) != 10
            or mobile[0] not in "6789"
        ):
            raise ValidationError(
                "Enter a valid 10-digit Indian mobile number."
            )

        return mobile

    @transaction.atomic
    def save(self):
        data = self.cleaned_data

        user = User.objects.create_user(
            email=data["email"],
            password="iocl@123",
            full_name=data["full_name"].strip(),
            role=User.Roles.EMPLOYEE,
            is_active=True,
            must_change_password=False,
        )

        EmployeeProfile.objects.create(
            user=user,
            employee_id=data["employee_id"],
            mobile=data["mobile"],
            department=data.get("department", "").strip(),
            designation=data.get("designation", "").strip(),
            is_active=True,
        )

        return user



class WorkerForm(forms.ModelForm):
    """Worker details form with Aadhaar-first workflow support.

    The view should validate Aadhaar before showing this form. Existing worker
    records can be edited without re-entering the Aadhaar number.
    """

    aadhaar_number = forms.CharField(
        label="Aadhaar Card Number",
        required=False,
        max_length=12,
        widget=forms.TextInput(attrs={
            "placeholder": "Enter 12-digit Aadhaar number",
            "inputmode": "numeric",
            "maxlength": "12",
            "autocomplete": "off",
        }),
        help_text="Aadhaar is encrypted in your browser before it is saved.",
    )
    aadhaar_encrypted = forms.CharField(
        required=False,
        widget=forms.HiddenInput(attrs={"autocomplete": "off"}),
    )

    skill_entity = forms.ModelChoiceField(
        queryset=EntityMaster.objects.none(),
        required=False,
        label="Skill Category",
        empty_label="Select skill category",
    )
    designation_entity = forms.ModelChoiceField(
        queryset=EntityMaster.objects.none(),
        required=False,
        label="Designation",
        empty_label="Select designation",
    )

    class Meta:
        model = Worker
        fields = [
            "full_name",
            "father_name",
            "email",
            "identity_mark",
            "photo",
            "date_of_birth",
            "gender",
            "blood_group",
            "mobile",
            "address",
            "worker_type",
            "designation",
            "skill_category",
            "joining_date",
            "emergency_contact_name",
            "emergency_contact_mobile",
        ]
        widgets = {
            "full_name": forms.TextInput(attrs={"placeholder": "Enter worker's full name"}),
            "father_name": forms.TextInput(attrs={"placeholder": "Enter father's name"}),
            "email": forms.EmailInput(attrs={"placeholder": "Worker email address (optional)"}),
            "identity_mark": forms.TextInput(attrs={"placeholder": "Visible identification mark (optional)"}),
            "date_of_birth": forms.DateInput(attrs={"type": "date"}),
            "gender": forms.Select(),
            "mobile": forms.TextInput(attrs={
                "placeholder": "10-digit mobile number",
                "inputmode": "numeric",
                "maxlength": "10",
            }),
            "address": forms.Textarea(attrs={"rows": 3, "placeholder": "Enter complete residential address"}),
            "worker_type": forms.Select(),
            "designation": forms.TextInput(attrs={"placeholder": "Select a designation below or enter a designation"}),
            "joining_date": forms.DateInput(attrs={"type": "date"}),
            "emergency_contact_name": forms.TextInput(attrs={"placeholder": "Emergency contact person's name"}),
            "emergency_contact_mobile": forms.TextInput(attrs={
                "placeholder": "10-digit mobile number",
                "inputmode": "numeric",
                "maxlength": "10",
            }),
            "photo": forms.ClearableFileInput(attrs={"accept": ".jpg,.jpeg,.png,image/*"}),
            "blood_group": forms.Select(),
        }

    def __init__(self, *args, vendor=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.vendor = vendor

        self.fields["skill_entity"].queryset = EntityMaster.objects.filter(
            category=EntityMaster.Categories.SKILL_CATEGORY,
            is_active=True,
        ).order_by("display_order", "name")
        self.fields["designation_entity"].queryset = EntityMaster.objects.filter(
            category=EntityMaster.Categories.DESIGNATION,
            is_active=True,
        ).order_by("display_order", "name")

        # Keep legacy fields available for compatibility with existing records.
        # A selected master value is copied into these fields during save().
        self.fields["worker_type"].required = True
        self.fields["father_name"].required = True
        self.fields["designation"].required = True

        self.fields["photo"].required = not bool(
            self.instance and self.instance.pk and self.instance.photo
        )
        self.fields["blood_group"].required = True

        if self.instance and self.instance.pk:
            self.initial["skill_entity"] = self.instance.skill_entity_id
            self.initial["designation_entity"] = self.instance.designation_entity_id
            if self.instance.aadhaar_last4:
                self.fields["aadhaar_number"].help_text = (
                    f"Aadhaar ending in XXXX-{self.instance.aadhaar_last4}. "
                    "Leave blank to retain the existing number."
                )

    def clean_photo(self):
        photo = self.cleaned_data.get("photo")
        if not photo:
            if self.instance and self.instance.pk and self.instance.photo:
                return self.instance.photo
            raise ValidationError("Worker photograph is required.")
        if photo.size > 5 * 1024 * 1024:
            raise ValidationError("Worker photograph cannot exceed 5 MB.")
        if Path(photo.name).suffix.lower() not in {".jpg", ".jpeg", ".png"}:
            raise ValidationError("Only JPG, JPEG and PNG photographs are allowed.")
        return photo

    def clean_aadhaar_number(self):
        aadhaar = (self.cleaned_data.get("aadhaar_number") or "").strip()
        if aadhaar and (
            not aadhaar.isascii() or not aadhaar.isdigit() or len(aadhaar) != 12
        ):
            raise ValidationError("Enter a valid 12-digit Aadhaar number.")
        return aadhaar

    def clean(self):
        cleaned = super().clean()
        token = (cleaned.get("aadhaar_encrypted") or "").strip()
        plain = (cleaned.get("aadhaar_number") or "").strip()
        has_existing = bool(
            self.instance and self.instance.pk and self.instance.aadhaar_encrypted
        )

        if token:
            try:
                cleaned["aadhaar_encrypted"] = normalize_aadhaar_token(token)
            except ValueError as exc:
                self.add_error("aadhaar_encrypted", str(exc))
        elif plain:
            self.add_error(
                "aadhaar_number",
                "Aadhaar encryption failed in the browser. Enable JavaScript and try again.",
            )
        elif not has_existing:
            self.add_error("aadhaar_number", "Aadhaar Card Number is mandatory.")
        return cleaned

    def clean_mobile(self):
        mobile = self.cleaned_data["mobile"].strip()
        if not mobile.isdigit() or len(mobile) != 10 or mobile[0] not in "6789":
            raise ValidationError("Enter a valid 10-digit Indian mobile number.")
        return mobile

    def clean_emergency_contact_mobile(self):
        mobile = (self.cleaned_data.get("emergency_contact_mobile") or "").strip()
        if mobile and (
            not mobile.isdigit() or len(mobile) != 10 or mobile[0] not in "6789"
        ):
            raise ValidationError("Enter a valid 10-digit emergency contact number.")
        return mobile

    def clean_date_of_birth(self):
        from datetime import date
        dob = self.cleaned_data["date_of_birth"]
        if dob >= date.today():
            raise ValidationError("Date of birth must be in the past.")
        return dob

    def save(self, commit=True):
        old_skill_category = self.initial.get("skill_category")
        old_designation = self.initial.get("designation")
        old_skill_entity = self.initial.get("skill_entity")
        old_designation_entity = self.initial.get("designation_entity")
        worker = super().save(commit=False)
        aadhaar_token = self.cleaned_data.get("aadhaar_encrypted")
        skill = self.cleaned_data.get("skill_entity")
        designation_entity = self.cleaned_data.get("designation_entity")

        if aadhaar_token:
            worker.set_aadhaar_token(aadhaar_token)

        if skill:
            worker.skill_entity = skill
            worker.skill_category = skill.name
        elif self.cleaned_data.get("skill_category") == old_skill_category:
            worker.skill_entity_id = old_skill_entity
        else:
            worker.skill_entity = None

        if designation_entity:
            worker.designation_entity = designation_entity
            worker.designation = designation_entity.name
        elif self.cleaned_data.get("designation") == old_designation:
            worker.designation_entity_id = old_designation_entity
        else:
            worker.designation_entity = None

        if commit:
            worker.save()
            self.save_m2m()
        return worker


class WorkerDocumentForm(forms.ModelForm):

    class Meta:
        model = WorkerDocument
        fields = [
            "document_type",
            "document",
        ]

        widgets = {
            "document_type": forms.Select(),
            "document": forms.ClearableFileInput(attrs={
                "accept": ".pdf,.jpg,.jpeg,.png",
            }),
        }

        labels = {
            "document_type": "Document Category",
            "document": "Choose Document File",
        }

    def clean_document(self):
        uploaded_file = self.cleaned_data.get("document")

        if not uploaded_file:
            raise ValidationError("Please select a document.")

        # Additional defensive size check.
        if uploaded_file.size > 5 * 1024 * 1024:
            raise ValidationError(
                "File size must not exceed 5 MB."
            )

        return uploaded_file



class GatePassApplicationForm(forms.ModelForm):

    class Meta:
        model = GatePassApplication

        fields = [
            "worker",
            "assigned_officer",
            "assignment",
            "pass_type",
            "purpose",
            "requested_start_date",
            "requested_end_date",
        ]

        widgets = {
            "worker": forms.Select(attrs={
                "class": "form-control",
            }),

            "assigned_officer": forms.Select(attrs={
                "class": "form-control",
            }),

            "assignment": forms.Select(attrs={
                "class": "form-control",
            }),

            "pass_type": forms.Select(attrs={
                "class": "form-control",
            }),

            "purpose": forms.Textarea(attrs={
                "rows": 4,
                "placeholder": "Explain the purpose of this gate pass.",
            }),

            "requested_start_date": forms.DateInput(attrs={
                "type": "date",
                "class": "form-control",
            }),

            "requested_end_date": forms.DateInput(attrs={
                "type": "date",
                "class": "form-control",
            }),
        }

        labels = {
            "worker": "Select Worker",
            "assigned_officer": "IOCL Approving Officer",
            "assignment": "Worker Assignment (optional)",
            "pass_type": "Gate Pass Type",
            "purpose": "Purpose of Visit / Work",
            "requested_start_date": "Valid From",
            "requested_end_date": "Valid Until",
        }

    def __init__(self, *args, vendor=None, **kwargs):
        super().__init__(*args, **kwargs)

        # Only workers belonging to this vendor.
        self.fields["worker"].queryset = (
            Worker.objects.filter(
                vendor=vendor,
                is_active=True,
            ).order_by("full_name")
            if vendor else Worker.objects.none()
        )

        # Only active IOCL employees can receive applications.
        self.fields["assignment"].queryset = (
            WorkerAssignment.objects.filter(
                worker__vendor=vendor,
                worker__is_active=True,
                status=WorkerAssignment.Status.ACTIVE,
            ).select_related("worker").order_by("-created_at")
            if vendor else WorkerAssignment.objects.none()
        )

        self.fields["assigned_officer"].queryset = (
            EmployeeProfile.objects.filter(
                is_active=True,
                user__is_active=True,
                user__role="EMPLOYEE",
            ).select_related("user").order_by("employee_id")
        )

        self.fields["worker"].empty_label = "Choose a worker"
        self.fields["assigned_officer"].empty_label = "Choose an IOCL officer"

    def clean(self):
        cleaned_data = super().clean()

        start_date = cleaned_data.get("requested_start_date")
        end_date = cleaned_data.get("requested_end_date")
        worker = cleaned_data.get("worker")
        assignment = cleaned_data.get("assignment")

        if assignment and worker and assignment.worker_id != worker.pk:
            self.add_error(
                "assignment",
                "Select an assignment belonging to the selected worker.",
            )

        today = timezone.localdate()

        if start_date and start_date < today:
            self.add_error(
                "requested_start_date",
                "Start date cannot be in the past.",
            )

        if start_date and end_date:

            if end_date < start_date:
                self.add_error(
                    "requested_end_date",
                    "End date cannot be before the start date.",
                )

            else:
                total_days = (end_date - start_date).days + 1

                if total_days > 7:
                    self.add_error(
                        "requested_end_date",
                        "A gate pass can be issued for a maximum of 7 days.",
                    )

        return cleaned_data


class GatePassDetailsForm(forms.Form):

    assignment = forms.ModelChoiceField(
        queryset=WorkerAssignment.objects.none(),
        required=False,
        label="Worker Assignment (optional)",
        empty_label="No specific assignment",
        widget=forms.Select(attrs={"class": "form-control"}),
    )

    assigned_officer = forms.ModelChoiceField(
        queryset=EmployeeProfile.objects.none(),
        label="IOCL Approving Officer",
        empty_label="Choose an IOCL officer",
        widget=forms.Select(attrs={
            "class": "form-control",
        }),
    )

    pass_type = forms.ChoiceField(
        choices=GatePassApplication.PassTypes.choices,
        label="Gate Pass Type",
        widget=forms.Select(attrs={
            "class": "form-control",
        }),
    )

    purpose = forms.CharField(
        label="Purpose of Visit / Work",
        widget=forms.Textarea(attrs={
            "rows": 3,
            "placeholder": "Explain the purpose of this gate pass.",
            "class": "form-control",
        }),
    )

    requested_start_date = forms.DateField(
        label="Valid From",
        widget=forms.DateInput(attrs={
            "type": "date",
            "class": "form-control",
        }),
    )

    requested_end_date = forms.DateField(
        label="Valid Until",
        widget=forms.DateInput(attrs={
            "type": "date",
            "class": "form-control",
        }),
    )

    def __init__(self, *args, vendor=None, worker=None, **kwargs):
        super().__init__(*args, **kwargs)

        self.fields["assignment"].queryset = (
            WorkerAssignment.objects.filter(
                worker__vendor=vendor,
                worker=worker,
                worker__is_active=True,
                status=WorkerAssignment.Status.ACTIVE,
            ).order_by("-created_at")
            if vendor and worker else WorkerAssignment.objects.none()
        )

        self.fields["assigned_officer"].queryset = (
            EmployeeProfile.objects.filter(
                is_active=True,
                user__is_active=True,
                user__role=User.Roles.EMPLOYEE,
            )
            .select_related("user")
            .order_by("employee_id")
        )

    def clean(self):
        cleaned_data = super().clean()

        start_date = cleaned_data.get("requested_start_date")
        end_date = cleaned_data.get("requested_end_date")

        today = timezone.localdate()

        if start_date and start_date < today:
            self.add_error(
                "requested_start_date",
                "Start date cannot be in the past.",
            )

        if start_date and end_date:

            if end_date < start_date:
                self.add_error(
                    "requested_end_date",
                    "End date cannot be before the start date.",
                )

            else:
                total_days = (end_date - start_date).days + 1

                if total_days > 7:
                    self.add_error(
                        "requested_end_date",
                        "A gate pass can be issued for a maximum of 7 days.",
                    )

        return cleaned_data


# =========================================================
# ADDITIONAL WORKER COMPLIANCE / VERIFICATION FORMS
# =========================================================

class WorkerMedicalRecordForm(forms.ModelForm):
    """Vendor-submitted medical fitness information; excludes HIV data."""

    class Meta:
        model = WorkerMedicalRecord
        fields = [
            "eyesight_result",
            "eyesight_checkup_date",
            "medical_fitness_from",
            "medical_fitness_until",
            "medical_fitness_document",
        ]
        widgets = {
            "eyesight_checkup_date": forms.DateInput(attrs={"type": "date"}),
            "medical_fitness_from": forms.DateInput(attrs={"type": "date"}),
            "medical_fitness_until": forms.DateInput(attrs={"type": "date"}),
            "eyesight_result": forms.TextInput(attrs={
                "placeholder": "Enter only the required fitness outcome",
            }),
            "medical_fitness_document": forms.ClearableFileInput(attrs={
                "accept": ".pdf,.jpg,.jpeg,.png",
            }),
        }

    def clean(self):
        cleaned = super().clean()
        start = cleaned.get("medical_fitness_from")
        end = cleaned.get("medical_fitness_until")
        if start and end and end < start:
            self.add_error(
                "medical_fitness_until",
                "Medical fitness end date cannot be before its start date.",
            )
        uploaded = cleaned.get("medical_fitness_document")
        if uploaded and not isinstance(uploaded, str):
            validate_upload(uploaded)
        return cleaned


class WorkerVerificationForm(forms.ModelForm):
    class Meta:
        model = WorkerVerification
        fields = [
            "status",
            "police_station",
            "reference_name",
            "reference_number",
            "valid_from",
            "valid_until",
            "document",
            "remarks",
        ]
        widgets = {
            "valid_from": forms.DateInput(attrs={"type": "date"}),
            "valid_until": forms.DateInput(attrs={"type": "date"}),
            "remarks": forms.Textarea(attrs={"rows": 3}),
            "document": forms.ClearableFileInput(attrs={
                "accept": ".pdf,.jpg,.jpeg,.png",
            }),
        }

    def clean(self):
        cleaned = super().clean()
        start = cleaned.get("valid_from")
        end = cleaned.get("valid_until")
        if start and end and end < start:
            self.add_error(
                "valid_until",
                "Verification end date cannot be before its start date.",
            )
        return cleaned


class WorkerTrainingForm(forms.ModelForm):
    class Meta:
        model = WorkerTraining
        fields = [
            "training_type",
            "training_name",
            "certificate_number",
            "valid_from",
            "valid_until",
            "document",
            "remarks",
        ]
        widgets = {
            "valid_from": forms.DateInput(attrs={"type": "date"}),
            "valid_until": forms.DateInput(attrs={"type": "date"}),
            "remarks": forms.Textarea(attrs={"rows": 3}),
            "document": forms.ClearableFileInput(attrs={
                "accept": ".pdf,.jpg,.jpeg,.png",
            }),
        }

    def clean(self):
        cleaned = super().clean()
        start = cleaned.get("valid_from")
        end = cleaned.get("valid_until")
        if start and end and end < start:
            self.add_error(
                "valid_until",
                "Training end date cannot be before its start date.",
            )
        return cleaned


class WorkerDrivingLicenceForm(forms.ModelForm):
    class Meta:
        model = WorkerDrivingLicence
        fields = [
            "licence_number",
            "issuing_rto",
            "issue_date",
            "valid_from",
            "valid_until",
            "vehicle_classes",
            "document",
        ]
        widgets = {
            "issue_date": forms.DateInput(attrs={"type": "date"}),
            "valid_from": forms.DateInput(attrs={"type": "date"}),
            "valid_until": forms.DateInput(attrs={"type": "date"}),
            "document": forms.ClearableFileInput(attrs={
                "accept": ".pdf,.jpg,.jpeg,.png",
            }),
        }

    def clean(self):
        cleaned = super().clean()
        start = cleaned.get("valid_from")
        end = cleaned.get("valid_until")
        if start and end and end < start:
            self.add_error(
                "valid_until",
                "Licence end date cannot be before its start date.",
            )
        return cleaned


class WorkerAssignmentForm(forms.ModelForm):
    class Meta:
        model = WorkerAssignment
        fields = [
            "party",
            "truck",
            "order_number",
            "card_type",
            "officer_in_charge",
            "valid_from",
            "valid_until",
            "status",
        ]
        widgets = {
            "valid_from": forms.DateInput(attrs={"type": "date"}),
            "valid_until": forms.DateInput(attrs={"type": "date"}),
            "order_number": forms.TextInput(attrs={"placeholder": "Enter work order number"}),
        }

    def __init__(self, *args, vendor=None, worker=None, admin_mode=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.vendor = vendor
        self.worker = worker
        self.admin_mode = admin_mode

        parties = Party.objects.filter(is_active=True)
        if vendor and not admin_mode:
            parties = parties.filter(
                models.Q(vendor=vendor) | models.Q(authorised_vendors=vendor)
            ).distinct()
        elif not admin_mode:
            parties = Party.objects.none()
        self.fields["party"].queryset = parties.order_by("name")
        self.fields["party"].required = False
        self.fields["party"].empty_label = "Select party"

        trucks = TTMaster.objects.filter(is_active=True)
        if vendor and not admin_mode:
            trucks = trucks.filter(
                models.Q(party__vendor=vendor) |
                models.Q(party__authorised_vendors=vendor)
            ).distinct()
        elif not admin_mode:
            trucks = TTMaster.objects.none()
        self.fields["truck"].queryset = trucks.select_related("party").order_by("tt_number")
        self.fields["truck"].required = False
        self.fields["truck"].empty_label = "Select truck"

        self.fields["officer_in_charge"].queryset = EmployeeProfile.objects.filter(
            is_active=True,
            user__is_active=True,
            user__role=User.Roles.EMPLOYEE,
        ).select_related("user").order_by("employee_id")
        self.fields["officer_in_charge"].required = False

    def clean(self):
        cleaned = super().clean()
        party = cleaned.get("party")
        truck = cleaned.get("truck")
        start = cleaned.get("valid_from")
        end = cleaned.get("valid_until")

        if truck and party and truck.party_id != party.pk:
            self.add_error("truck", "Select a truck registered under the selected party.")
        if truck and not party:
            cleaned["party"] = truck.party
        if start and end and end < start:
            self.add_error("valid_until", "Assignment end date cannot be before its start date.")
        return cleaned

    def save(self, commit=True):
        assignment = super().save(commit=False)
        if assignment.party:
            assignment.party_name = assignment.party.name
        if assignment.truck:
            assignment.truck_number = assignment.truck.tt_number
        if commit:
            assignment.save()
            self.save_m2m()
        return assignment



# =========================================================
# PARTY / TRUCK / ENTITY MASTER FORMS
# =========================================================

class PartyForm(forms.ModelForm):
    """Create or edit a contractor, transporter or service-provider party."""

    class Meta:
        model = Party
        fields = [
            "category_entity",
            "sap_code",
            "name",
            "email",
            "phone",
            "party_type",
            "address",
            "is_active",
        ]
        labels = {
            "category_entity": "Category Type",
        }
        widgets = {
            "address": forms.Textarea(attrs={"rows": 3}),
            "sap_code": forms.TextInput(attrs={"placeholder": "Enter SAP code"}),
            "name": forms.TextInput(attrs={"placeholder": "Enter party / contractor name"}),
            "phone": forms.TextInput(attrs={"placeholder": "Contact number"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["category_entity"].queryset = EntityMaster.objects.filter(
            is_active=True,
            category=EntityMaster.Categories.OTHER,
        ).order_by("name")
        category_field = self.fields["category_entity"]
        category_field.empty_label = "Select category type"
        category_field.required = False
        category_field.help_text = (
            "Options come from Masters > Entity (SAP Code and Name)."
        )
        category_field.label_from_instance = (
            lambda obj: f"{obj.code} - {obj.name}" if obj.code else obj.name
        )
        # The legacy category_type column is still required by the database.
        # New parties created from this form default to "Other".
        if not self.instance.pk and not self.instance.category_type:
            self.instance.category_type = Party.Categories.OTHER

    def save(self, commit=True):
        self.instance.category_type = (
            self.instance.category_type or Party.Categories.OTHER
        )
        return super().save(commit=commit)

    def clean_sap_code(self):
        value = (self.cleaned_data.get("sap_code") or "").strip().upper()
        if value:
            qs = Party.objects.filter(sap_code__iexact=value)
            if self.instance and self.instance.pk:
                qs = qs.exclude(pk=self.instance.pk)
            if qs.exists():
                raise ValidationError("This SAP code is already registered.")
        return value or None

    def clean_phone(self):
        return (self.cleaned_data.get("phone") or "").strip()


class TTMasterForm(forms.ModelForm):
    """Register a tanker truck under a party."""

    class Meta:
        model = TTMaster
        fields = [
            "party",
            "tt_number",
            "capacity",
            "engine_number",
            "chassis_number",
            "calibration_date",
            "fitness_validity",
            "green_card_status",
            "valid_from",
            "valid_until",
            "is_active",
        ]
        widgets = {
            "calibration_date": forms.DateInput(attrs={"type": "date"}),
            "fitness_validity": forms.DateInput(attrs={"type": "date"}),
            "valid_from": forms.DateInput(attrs={"type": "date"}),
            "valid_until": forms.DateInput(attrs={"type": "date"}),
            "tt_number": forms.TextInput(attrs={"placeholder": "Enter truck registration number"}),
            "capacity": forms.TextInput(attrs={"placeholder": "e.g. 12 KL"}),
        }

    def __init__(self, *args, vendor=None, admin_mode=False, **kwargs):
        super().__init__(*args, **kwargs)
        parties = Party.objects.filter(is_active=True)
        if vendor and not admin_mode:
            parties = parties.filter(
                models.Q(vendor=vendor) | models.Q(authorised_vendors=vendor)
            ).distinct()
        elif not admin_mode:
            parties = Party.objects.none()
        self.fields["party"].queryset = parties.order_by("name")
        self.fields["party"].empty_label = "Select party"

    def clean_tt_number(self):
        value = (self.cleaned_data["tt_number"] or "").strip().upper()
        qs = TTMaster.objects.filter(tt_number__iexact=value)
        if self.instance and self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise ValidationError("This truck number is already registered.")
        return value

    def clean(self):
        cleaned = super().clean()
        calibration = cleaned.get("calibration_date")
        fitness = cleaned.get("fitness_validity")
        start = cleaned.get("valid_from")
        end = cleaned.get("valid_until")
        if calibration and fitness and fitness < calibration:
            self.add_error("fitness_validity", "Fitness validity cannot be before calibration date.")
        if start and end and end < start:
            self.add_error("valid_until", "Truck validity end date cannot be before its start date.")
        return cleaned


class EntityMasterForm(forms.ModelForm):
    """Simple Entity master with SAP code and name only."""

    class Meta:
        model = EntityMaster
        fields = [
            "code",
            "name",
        ]
        labels = {
            "code": "SAP Code",
            "name": "Name",
        }
        widgets = {
            "code": forms.TextInput(attrs={"placeholder": "Enter SAP code"}),
            "name": forms.TextInput(attrs={"placeholder": "Enter entity name"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance.pk:
            # The category column is still required by the database and by
            # existing worker dropdowns; new simple entities use "Other".
            self.instance.category = EntityMaster.Categories.OTHER
        self.fields["code"].required = True
        self.fields["name"].required = True

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        category = self.instance.category or EntityMaster.Categories.OTHER
        qs = EntityMaster.objects.filter(
            category=category,
            name__iexact=name,
        )
        if self.instance and self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise ValidationError("This entity already exists.")
        return name


class VendorPartySelectionForm(forms.Form):
    """Select which centrally managed parties a vendor is authorised to use."""

    parties = forms.ModelMultipleChoiceField(
        queryset=Party.objects.none(),
        required=False,
        widget=forms.CheckboxSelectMultiple,
        label="Authorised parties",
    )

    def __init__(self, *args, vendor=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.vendor = vendor
        self.fields["parties"].queryset = Party.objects.filter(
            vendor__isnull=True,
            is_active=True,
        ).order_by("name")
        if vendor and not self.is_bound:
            self.initial["parties"] = vendor.parties.values_list("pk", flat=True)

    def save(self):
        if not self.vendor:
            raise ValueError("A vendor profile is required to save party permissions.")
        self.vendor.parties.set(self.cleaned_data["parties"])
        return self.vendor
