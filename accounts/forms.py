from django import forms
from django.contrib.auth.forms import AuthenticationForm, SetPasswordForm
from django.contrib.auth import get_user_model, authenticate
from django.core.exceptions import ValidationError
from .models import ( 
    VendorProfile, 
    VendorSupportingDocument,
    Operation, 
    EmployeeProfile,
    Worker,
    WorkerDocument,
    GatePassApplication,
)
from pathlib import Path
from django.db import transaction, models
from django.utils import timezone

User = get_user_model()



class RoleAuthenticationForm(AuthenticationForm):

    LOGIN_CHOICES = (
        ("EMPLOYEE", "Employee Login"),
        ("VENDOR", "Vendor Login"),
    )

    error_messages = {
        "invalid_login": (
            "Invalid login ID or password. "
            "Check your credentials and selected account type."
        ),
        "inactive": "This account is inactive. Please contact the administrator.",
    }

    login_type = forms.ChoiceField(
        choices=LOGIN_CHOICES,
        initial="EMPLOYEE",
        widget=forms.RadioSelect,
        label="Login as",
    )

    username = forms.CharField(
        label="Login ID",
        widget=forms.TextInput(attrs={
            "placeholder": "Enter your Employee ID or email",
            "autocomplete": "username",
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
        cleaned_data = super(AuthenticationForm, self).clean()

        identifier = cleaned_data.get("username", "").strip()
        password = cleaned_data.get("password")
        login_type = cleaned_data.get("login_type")

        if not identifier or not password or not login_type:
            return cleaned_data

        user = None

        if login_type == "EMPLOYEE":

            # First: resolve an official IOCL Employee Code.
            employee = (
                EmployeeProfile.objects
                .select_related("user")
                .filter(employee_id__iexact=identifier)
                .first()
            )

            if employee and employee.is_active:
                user = employee.user

            # Second: resolve an employee/admin using registered email.
            if user is None:
                candidate = User.objects.filter(
                    email__iexact=identifier
                ).first()

                if candidate and candidate.role in (
                    User.Roles.ADMIN,
                    User.Roles.EMPLOYEE,
                    User.Roles.PLANT_MANAGER,
                ):
                    user = candidate

                elif candidate and candidate.is_superuser:
                    user = candidate

        elif login_type == "VENDOR":

            # Vendor can use email, vendor code or registered mobile.
            matches = VendorProfile.objects.filter(
                models.Q(user__email__iexact=identifier)
                | models.Q(vendor_code__iexact=identifier)
                | models.Q(mobile=identifier)
            ).select_related("user")

            # Avoid ambiguous login if multiple vendors share a mobile.
            if matches.count() == 1:
                vendor = matches.first()

                if (
                    vendor.user.role == User.Roles.VENDOR
                    and vendor.status == VendorProfile.Status.ACTIVE
                ):
                    user = vendor.user

        # Verify password and account status.
        if (
            user is None
            or not user.is_active
            or not user.check_password(password)
        ):
            self.user_cache = None
            raise self.get_invalid_login_error()

        # Employee profiles must also be active.
        if user.role == User.Roles.EMPLOYEE:
            if not EmployeeProfile.objects.filter(
                user=user,
                is_active=True,
            ).exists():
                self.user_cache = None
                raise self.get_invalid_login_error()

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


class VendorRegistrationForm(forms.Form):
    company_name = forms.CharField(max_length=200, label="Company / Contractor name")
    contact_person = forms.CharField(max_length=160, label="Authorised contact person")
    email = forms.EmailField(label="Business email")
    mobile = forms.CharField(max_length=10, label="Mobile number")
    address = forms.CharField(
        label="Registered address",
        widget=forms.Textarea(attrs={"rows": 3}),
    )
    gst_number = forms.CharField(max_length=15, required=False, label="GST number (if applicable)")
    pan_number = forms.CharField(max_length=10, required=False, label="PAN number (if applicable)")
    company_type = forms.ChoiceField(
        choices=VendorProfile.CompanyTypes.choices,
        label="Business constitution",
    )
    aadhaar_number = forms.CharField(
        min_length=12,
        max_length=12,
        required=True,
        label="Aadhaar number",
        widget=forms.TextInput(attrs={
            "placeholder": "Enter 12-digit Aadhaar number",
            "inputmode": "numeric",
            "maxlength": "12",
            "autocomplete": "off",
        }),
        help_text="Mandatory. Visible only to authorised Admin users.",
    )
    operations_description = forms.CharField(
        required=True,
        label="Operations your company has worked on",
        widget=forms.Textarea(attrs={
            "rows": 5,
            "placeholder": (
                "Describe the operations your company has performed and "
                "the corresponding work details. Example: Electrical "
                "maintenance – industrial wiring, panel installation and repair."
            ),
        }),
        help_text="Describe your company's work experience and services.",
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

    def clean_gst_number(self):
        return self.cleaned_data.get("gst_number", "").strip().upper()

    def clean_pan_number(self):
        value = self.cleaned_data.get("pan_number", "").strip().upper()
        if value and len(value) != 10:
            raise ValidationError("PAN should contain 10 characters.")
        return value

    def clean_aadhaar_number(self):
        value = self.cleaned_data.get("aadhaar_number", "").strip()
        if not value.isdigit() or len(value) != 12:
            raise ValidationError("Enter a valid 12-digit Aadhaar number.")
        return value

    def clean_operations_description(self):
        value = self.cleaned_data.get("operations_description", "").strip()
        if not value:
            raise ValidationError("Please describe the operations your company has worked on.")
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
        user = User.objects.create_user(
            email=data["email"],
            password=data["password1"],
            full_name=data["contact_person"].strip(),
            role=User.Roles.VENDOR,
        )
        profile = VendorProfile.objects.create(
            user=user,
            company_name=data["company_name"].strip(),
            contact_person=data["contact_person"].strip(),
            mobile=data["mobile"],
            address=data["address"].strip(),
            gst_number=data.get("gst_number", ""),
            pan_number=data.get("pan_number", ""),
            company_type=data["company_type"],
            aadhaar_number=data["aadhaar_number"],
            operations_description=data["operations_description"],
        )
        profile.vendor_code = f"IOCL-KBP-V{profile.pk:05d}"
        profile.save(update_fields=["vendor_code"])

        uploaded_files = data.get("supporting_documents", [])
        for uploaded_file in uploaded_files:
            VendorSupportingDocument.objects.create(
                vendor=profile,
                document=uploaded_file,
            )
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
            password="Comsysit@123",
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
        help_text="Aadhaar number is encrypted before being saved.",
    )

    class Meta:
        model = Worker

        fields = [
            "full_name",
            "photo",
            "date_of_birth",
            "gender",
            "blood_group",
            "mobile",
            "address",
            "worker_type",
            "designation",
            "joining_date",
            "emergency_contact_name",
            "emergency_contact_mobile",
        ]

        widgets = {
            "full_name": forms.TextInput(attrs={
                "placeholder": "Enter worker's full name",
            }),
            "date_of_birth": forms.DateInput(attrs={
                "type": "date",
            }),
            "gender": forms.Select(),
            "mobile": forms.TextInput(attrs={
                "placeholder": "10-digit mobile number",
                "inputmode": "numeric",
                "maxlength": "10",
            }),
            "address": forms.Textarea(attrs={
                "rows": 3,
                "placeholder": "Enter complete residential address",
            }),
            "worker_type": forms.Select(),
            "designation": forms.TextInput(attrs={
                "placeholder": "e.g. Technician, Electrician, Driver",
            }),
            "joining_date": forms.DateInput(attrs={
                "type": "date",
            }),
            "emergency_contact_name": forms.TextInput(attrs={
                "placeholder": "Emergency contact person's name",
            }),
            "emergency_contact_mobile": forms.TextInput(attrs={
                "placeholder": "10-digit mobile number",
                "inputmode": "numeric",
                "maxlength": "10",
            }),
            "photo": forms.ClearableFileInput(attrs={
                "accept": ".jpg,.jpeg,.png",
            }),
            "blood_group": forms.Select(),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # Photograph is mandatory for a new worker.
        # During editing, an existing photograph can be retained.
        self.fields["photo"].required = not bool(
            self.instance and self.instance.pk and self.instance.photo
        )

        self.fields["blood_group"].required = True

        if self.instance and self.instance.pk:
            if self.instance.aadhaar_last4:
                self.fields["aadhaar_number"].help_text = (
                    "Aadhaar ending in XXXX-"
                    f"{self.instance.aadhaar_last4}. "
                    "Leave blank to keep the existing number."
                )

    def clean_photo(self):
        photo = self.cleaned_data.get("photo")

        if not photo:
            if self.instance and self.instance.pk and self.instance.photo:
                return self.instance.photo

            raise ValidationError("Worker photograph is required.")

        if photo.size > 5 * 1024 * 1024:
            raise ValidationError(
                "Worker photograph cannot exceed 5 MB."
            )

        extension = Path(photo.name).suffix.lower()

        if extension not in [".jpg", ".jpeg", ".png"]:
            raise ValidationError(
                "Only JPG, JPEG and PNG photographs are allowed."
            )

        return photo

    def clean_aadhaar_number(self):
        aadhaar = self.cleaned_data.get(
            "aadhaar_number", ""
        ).strip()

        # Allow an unchanged Aadhaar number when editing.
        if not aadhaar:
            if (
                self.instance
                and self.instance.pk
                and self.instance.aadhaar_encrypted
            ):
                return ""

            raise ValidationError(
                "Aadhaar Card Number is mandatory."
            )

        if not aadhaar.isdigit() or len(aadhaar) != 12:
            raise ValidationError(
                "Enter a valid 12-digit Aadhaar number."
            )

        return aadhaar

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

    def clean_emergency_contact_mobile(self):
        mobile = self.cleaned_data.get(
            "emergency_contact_mobile", ""
        ).strip()

        if mobile and (
            not mobile.isdigit()
            or len(mobile) != 10
            or mobile[0] not in "6789"
        ):
            raise ValidationError(
                "Enter a valid 10-digit emergency contact number."
            )

        return mobile

    def clean_date_of_birth(self):
        from datetime import date

        dob = self.cleaned_data["date_of_birth"]

        if dob >= date.today():
            raise ValidationError(
                "Date of birth must be in the past."
            )

        return dob

    def save(self, commit=True):
        worker = super().save(commit=False)

        aadhaar = self.cleaned_data.get("aadhaar_number")

        if aadhaar:
            worker.set_aadhaar_number(aadhaar)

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

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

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
