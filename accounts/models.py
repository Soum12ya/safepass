import os
import hashlib
import hmac
from django.db import models
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin
from django.utils import timezone
from django.core.validators import RegexValidator
from .managers import UserManager
import uuid
from pathlib import Path
from django.core.validators import (
    FileExtensionValidator,
    MaxValueValidator,
)
from cryptography.fernet import Fernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

# =========================================================
# USER MODEL
# =========================================================

class User(AbstractBaseUser, PermissionsMixin):

    class Roles(models.TextChoices):
        ADMIN = 'ADMIN', 'Administrator'
        EMPLOYEE = 'EMPLOYEE', 'IOCL Employee'
        VENDOR = 'VENDOR', 'Vendor / Contractor'

        PLANT_MANAGER = 'PLANT_MANAGER', 'Legacy Plant Manager'

    email = models.EmailField(unique=True)
    full_name = models.CharField(max_length=160)

    role = models.CharField(
        max_length=20,
        choices=Roles.choices,
        default=Roles.VENDOR
    )

    is_staff = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    must_change_password = models.BooleanField(default=False)

    date_joined = models.DateTimeField(default=timezone.now)

    objects = UserManager()

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['full_name']

    def __str__(self):
        return f'{self.full_name} ({self.email})'


# =========================================================
# OPERATION MODEL
# =========================================================

class Operation(models.Model):

    name = models.CharField(max_length=100, unique=True)

    slug = models.SlugField(max_length=110, unique=True)

    description = models.CharField(
        max_length=255,
        blank=True
    )

    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ['name']

    def __str__(self):
        return self.name


# =========================================================
# VENDOR PROFILE
# =========================================================

class VendorProfile(models.Model):

    class Status(models.TextChoices):
        PENDING = 'PENDING', 'Pending verification'
        NEEDS_CORRECTION = 'NEEDS_CORRECTION', 'Needs correction'
        ACTIVE = 'ACTIVE', 'Active'
        REJECTED = 'REJECTED', 'Rejected'
        SUSPENDED = 'SUSPENDED', 'Suspended'

    class CompanyTypes(models.TextChoices):
        PROPRIETORSHIP = 'PROPRIETORSHIP', 'Proprietorship'
        PARTNERSHIP = 'PARTNERSHIP', 'Partnership'
        LLP = 'LLP', 'Limited Liability Partnership'
        PRIVATE_LIMITED = 'PRIVATE_LIMITED', 'Private Limited'
        PUBLIC_LIMITED = 'PUBLIC_LIMITED', 'Public Limited'
        OTHER = 'OTHER', 'Other'

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='vendor_profile'
    )

    vendor_code = models.CharField(
        max_length=30,
        unique=True,
        null=True,
        blank=True
    )

    company_name = models.CharField(max_length=200)

    contact_person = models.CharField(max_length=160)

    mobile = models.CharField(
        max_length=10,
        validators=[
            RegexValidator(
                r'^[6-9]\d{9}$',
                'Enter a valid 10-digit Indian mobile number.'
            )
        ]
    )

    address = models.TextField()

    gst_number = models.CharField(max_length=15, blank=True)

    pan_number = models.CharField(max_length=10, blank=True)

    # Vendor identity details. Restrict access to authorised Admin users.
    aadhaar_number = models.CharField(
        max_length=12,
        blank=True,
        default="",
        validators=[
            RegexValidator(
                regex=r'^\d{12}$',
                message='Enter a valid 12-digit Aadhaar number.',
            )
        ],
    )

    operations_description = models.TextField(blank=True, default="")

    company_type = models.CharField(
        max_length=30,
        choices=CompanyTypes.choices
    )

    operations = models.ManyToManyField(
        Operation,
        related_name='vendors',
        blank=True
    )

    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING
    )

    # Approval information
    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_vendors'
    )

    reviewed_at = models.DateTimeField(
        null=True,
        blank=True
    )

    review_remarks = models.TextField(
        blank=True
    )

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f'{self.company_name} - '
            f'{self.vendor_code or "Code pending"}'
        )


# =========================================================
# VENDOR APPROVAL HISTORY
# =========================================================

class VendorReview(models.Model):

    class Decision(models.TextChoices):
        APPROVED = 'APPROVED', 'Approved'
        REJECTED = 'REJECTED', 'Rejected'
        RETURNED = 'RETURNED', 'Returned for correction'
        SUSPENDED = 'SUSPENDED', 'Suspended'
        REACTIVATED = 'REACTIVATED', 'Reactivated'

    vendor = models.ForeignKey(
        VendorProfile,
        on_delete=models.CASCADE,
        related_name='reviews'
    )

    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='vendor_review_actions'
    )

    decision = models.CharField(
        max_length=15,
        choices=Decision.choices
    )

    remarks = models.TextField(blank=True)

    previous_status = models.CharField(
        max_length=20,
        choices=VendorProfile.Status.choices
    )

    new_status = models.CharField(
        max_length=20,
        choices=VendorProfile.Status.choices
    )

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f'{self.vendor.company_name} - '
            f'{self.get_decision_display()}'
        )


# =========================================================
# PASSWORD RESET OTP
# =========================================================

class PasswordResetOTP(models.Model):

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='password_reset_otps'
    )

    otp_hash = models.CharField(max_length=128)

    created_at = models.DateTimeField(auto_now_add=True)

    expires_at = models.DateTimeField()

    attempts = models.PositiveSmallIntegerField(default=0)

    verified_at = models.DateTimeField(
        null=True,
        blank=True
    )

    consumed_at = models.DateTimeField(
        null=True,
        blank=True
    )

    class Meta:
        ordering = ['-created_at']

    @property
    def is_expired(self):
        return timezone.now() >= self.expires_at

    def __str__(self):
        return f'Password OTP - {self.user.email}'


# =========================================================
# WORKER DOCUMENT VALIDATION
# =========================================================

ALLOWED_DOCUMENT_EXTENSIONS = ['pdf', 'jpg', 'jpeg', 'png']

def validate_document_size(file):
    """
    Maximum upload size: 5 MB.
    """
    max_size = 5 * 1024 * 1024

    if file.size > max_size:
        from django.core.exceptions import ValidationError
        raise ValidationError(
            'Document size cannot exceed 5 MB.'
        )



def vendor_supporting_document_path(instance, filename):
    extension = Path(filename).suffix.lower()
    return (
        f"private/vendor_documents/vendor_{instance.vendor_id}/"
        f"{uuid.uuid4().hex}{extension}"
    )


class VendorSupportingDocument(models.Model):
    """Supporting files submitted during vendor onboarding."""

    vendor = models.ForeignKey(
        VendorProfile,
        on_delete=models.CASCADE,
        related_name="supporting_documents",
    )
    document = models.FileField(
        upload_to=vendor_supporting_document_path,
        validators=[
            FileExtensionValidator(
                allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS
            ),
            validate_document_size,
        ],
    )
    original_filename = models.CharField(max_length=255, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]

    def save(self, *args, **kwargs):
        if self.document and not self.original_filename:
            self.original_filename = Path(self.document.name).name
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.vendor.company_name} - {self.original_filename or 'Supporting document'}"


ALLOWED_PHOTO_EXTENSIONS = ["jpg", "jpeg", "png"]


def validate_worker_photo_size(file):
    max_size = 5 * 1024 * 1024

    if file.size > max_size:
        from django.core.exceptions import ValidationError
        raise ValidationError(
            "Worker photograph cannot exceed 5 MB."
        )


def worker_photo_path(instance, filename):
    extension = Path(filename).suffix.lower()

    return (
        f"private/worker_photos/"
        f"vendor_{instance.vendor_id}/"
        f"worker_{instance.pk or 'new'}/"
        f"{uuid.uuid4().hex}{extension}"
    )

def worker_document_path(instance, filename):
    """
    Organise documents by vendor and worker.
    These files must be stored privately in production.
    """
    extension = Path(filename).suffix.lower()

    return (
        f'private/worker_documents/'
        f'vendor_{instance.worker.vendor_id}/'
        f'worker_{instance.worker_id}/'
        f'{uuid.uuid4().hex}{extension}'
    )


# =========================================================
# WORKER
# =========================================================

class Worker(models.Model):

    class Gender(models.TextChoices):
        MALE = 'MALE', 'Male'
        FEMALE = 'FEMALE', 'Female'
        OTHER = 'OTHER', 'Other'

    class BloodGroups(models.TextChoices):
        A_POSITIVE = "A+", "A+"
        A_NEGATIVE = "A-", "A-"
        B_POSITIVE = "B+", "B+"
        B_NEGATIVE = "B-", "B-"
        AB_POSITIVE = "AB+", "AB+"
        AB_NEGATIVE = "AB-", "AB-"
        O_POSITIVE = "O+", "O+"
        O_NEGATIVE = "O-", "O-"
        UNKNOWN = "UNKNOWN", "Unknown"       

    class WorkerTypes(models.TextChoices):
        CONTRACT = 'CONTRACT', 'Contract Worker'
        DAILY_WAGE = 'DAILY_WAGE', 'Daily Wage Worker'
        TECHNICAL = 'TECHNICAL', 'Technical Worker'
        SUPERVISOR = 'SUPERVISOR', 'Supervisor'
        DRIVER = 'DRIVER', 'Driver'
        HELPER = 'HELPER', 'Helper'
        OTHER = 'OTHER', 'Other'

    vendor = models.ForeignKey(
        VendorProfile,
        on_delete=models.PROTECT,
        related_name='workers'
    )

    worker_code = models.CharField(
        max_length=30,
        unique=True,
        blank=True
    )

    full_name = models.CharField(max_length=160)

    photo = models.ImageField(
        upload_to=worker_photo_path,
        blank=True,
        validators=[
            FileExtensionValidator(
                allowed_extensions=ALLOWED_PHOTO_EXTENSIONS
            ),
            validate_worker_photo_size,
        ],
    )

    blood_group = models.CharField(
        max_length=10,
        choices=BloodGroups.choices,
        blank=True,
        default="",
    )

    # Aadhaar is stored encrypted. Never store the full number as plaintext.
    aadhaar_encrypted = models.TextField(
        blank=True,
        default="",
        editable=False,
    )

    aadhaar_last4 = models.CharField(
        max_length=4,
        blank=True,
        default="",
        editable=False,
    )

    aadhaar_lookup_hash = models.CharField(
        max_length=64,
        blank=True,
        default="",
        editable=False,
        db_index=True,
    )

    def generate_aadhaar_lookup_hash(self, aadhaar_number):
        """
        Generate a deterministic keyed hash for exact Aadhaar lookup.
        The full Aadhaar number is never stored in this field.
        """
        lookup_key = getattr(
            settings,
            "AADHAAR_LOOKUP_KEY",
            None,
        )

        if not lookup_key:
            raise ImproperlyConfigured(
                "AADHAAR_LOOKUP_KEY is not configured."
            )

        normalized_aadhaar = aadhaar_number.strip()

        if (
            not normalized_aadhaar.isdigit()
            or len(normalized_aadhaar) != 12
        ):
            raise ValueError("A valid 12-digit Aadhaar number is required.")

        return hmac.new(
            lookup_key.encode("utf-8"),
            normalized_aadhaar.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def set_aadhaar_number(self, aadhaar_number):
        """
        Encrypt Aadhaar and store a separate keyed lookup hash.
        Never store the full Aadhaar number as plaintext.
        """
        aadhaar_number = aadhaar_number.strip()

        if (
            not aadhaar_number.isdigit()
            or len(aadhaar_number) != 12
        ):
            raise ValueError("A valid 12-digit Aadhaar number is required.")

        encryption_key = getattr(
            settings,
            "AADHAAR_ENCRYPTION_KEY",
            None,
        )

        if not encryption_key:
            raise ImproperlyConfigured(
                "AADHAAR_ENCRYPTION_KEY is not configured."
            )

        try:
            cipher = Fernet(encryption_key.encode())
        except Exception as exc:
            raise ImproperlyConfigured(
                "Invalid Aadhaar encryption key."
            ) from exc

        self.aadhaar_encrypted = cipher.encrypt(
            aadhaar_number.encode()
        ).decode()

        self.aadhaar_last4 = aadhaar_number[-4:]

        self.aadhaar_lookup_hash = (
            self.generate_aadhaar_lookup_hash(aadhaar_number)
        )

    def get_aadhaar_number(self):
        """
        Decrypt Aadhaar only when explicitly required by an
        authorized operation. Avoid using this in templates.
        """
        if not self.aadhaar_encrypted:
            return None

        encryption_key = getattr(
            settings,
            "AADHAAR_ENCRYPTION_KEY",
            None,
        )

        if not encryption_key:
            raise ImproperlyConfigured(
                "AADHAAR_ENCRYPTION_KEY is not configured."
            )

        cipher = Fernet(encryption_key.encode())

        return cipher.decrypt(
            self.aadhaar_encrypted.encode()
        ).decode()

    date_of_birth = models.DateField()

    gender = models.CharField(
        max_length=10,
        choices=Gender.choices
    )

    mobile = models.CharField(
        max_length=10,
        validators=[
            RegexValidator(
                r'^[6-9]\d{9}$',
                'Enter a valid 10-digit Indian mobile number.'
            )
        ]
    )

    address = models.TextField()

    worker_type = models.CharField(
        max_length=20,
        choices=WorkerTypes.choices
    )

    designation = models.CharField(max_length=120)

    joining_date = models.DateField()

    emergency_contact_name = models.CharField(
        max_length=160,
        blank=True
    )

    emergency_contact_mobile = models.CharField(
        max_length=10,
        blank=True
    )

    is_active = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['vendor', 'full_name']),
        ]

    def save(self, *args, **kwargs):
        if not self.worker_code:
            super().save(*args, **kwargs)
            self.worker_code = f'IOCL-W{self.pk:06d}'
            super().save(update_fields=['worker_code'])
            return

        super().save(*args, **kwargs)

    def __str__(self):
        return f'{self.worker_code or "New worker"} - {self.full_name}'


# =========================================================
# WORKER DOCUMENTS
# =========================================================

class WorkerDocument(models.Model):

    class DocumentTypes(models.TextChoices):
        AADHAAR_CARD = "AADHAAR_CARD", "Aadhaar Card Copy"
        PAN_CARD = "PAN_CARD", "PAN Card Copy"
        VOTER_ID = "VOTER_ID", "Voter ID"
        DRIVING_LICENSE = "DRIVING_LICENSE", "Driving Licence"
        PASSPORT = "PASSPORT", "Passport"
        ID_PROOF = "ID_PROOF", "Other Identity Proof"
        ADDRESS_PROOF = "ADDRESS_PROOF", "Address Proof"
        POLICE_VERIFICATION = "POLICE_VERIFICATION", "Police Verification"
        MEDICAL_FITNESS = "MEDICAL_FITNESS", "Medical Fitness Certificate"
        SKILL_CERTIFICATE = "SKILL_CERTIFICATE", "Skill Certificate"
        OTHER = "OTHER", "Other Document"

    worker = models.ForeignKey(
        Worker,
        on_delete=models.CASCADE,
        related_name='documents'
    )

    document_type = models.CharField(
        max_length=30,
        choices=DocumentTypes.choices
    )

    document = models.FileField(
        upload_to=worker_document_path,
        validators=[
            FileExtensionValidator(
                allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS
            ),
            validate_document_size,
        ]
    )

    original_filename = models.CharField(
        max_length=255,
        blank=True
    )

    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-uploaded_at']

    def save(self, *args, **kwargs):
        if self.document and not self.original_filename:
            self.original_filename = Path(
                self.document.name
            ).name

        super().save(*args, **kwargs)

    def __str__(self):
        return (
            f'{self.worker.full_name} - '
            f'{self.get_document_type_display()}'
        )


# =========================================================
# GATE PASS APPLICATION
# =========================================================

class GatePassApplication(models.Model):

    class PassTypes(models.TextChoices):
        TEMPORARY = 'TEMPORARY', 'Temporary Pass'
        REGULAR = 'REGULAR', 'Regular Pass'
        VISITOR = 'VISITOR', 'Visitor Pass'
        VEHICLE = 'VEHICLE', 'Vehicle-related Pass'

    class Status(models.TextChoices):
        DRAFT = 'DRAFT', 'Draft'
        PENDING = 'PENDING', 'Pending Approval'
        RETURNED = 'RETURNED', 'Returned for Correction'
        APPROVED = 'APPROVED', 'Approved'
        REJECTED = 'REJECTED', 'Rejected'

    assigned_officer = models.ForeignKey(
        'EmployeeProfile',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_applications'
    )
    
    worker = models.ForeignKey(
        Worker,
        on_delete=models.PROTECT,
        related_name='pass_applications'
    )

    pass_type = models.CharField(
        max_length=20,
        choices=PassTypes.choices
    )

    purpose = models.TextField()

    requested_start_date = models.DateField()

    requested_end_date = models.DateField()

    status = models.CharField(
        max_length=15,
        choices=Status.choices,
        default=Status.DRAFT
    )

    submitted_at = models.DateTimeField(
        null=True,
        blank=True
    )

    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_pass_applications'
    )

    reviewed_at = models.DateTimeField(
        null=True,
        blank=True
    )

    review_remarks = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f'{self.worker.full_name} - '
            f'{self.get_pass_type_display()}'
        )


# =========================================================
# GATE PASS REVIEW HISTORY
# =========================================================

class GatePassReview(models.Model):

    class Decision(models.TextChoices):
        APPROVED = 'APPROVED', 'Approved'
        REJECTED = 'REJECTED', 'Rejected'
        RETURNED = 'RETURNED', 'Returned for Correction'

    application = models.ForeignKey(
        GatePassApplication,
        on_delete=models.CASCADE,
        related_name='reviews'
    )

    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='gate_pass_review_actions'
    )

    decision = models.CharField(
        max_length=15,
        choices=Decision.choices
    )

    previous_status = models.CharField(
        max_length=15,
        choices=GatePassApplication.Status.choices
    )

    new_status = models.CharField(
        max_length=15,
        choices=GatePassApplication.Status.choices
    )

    remarks = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return (
            f'{self.application_id} - '
            f'{self.get_decision_display()}'
        )


# =========================================================
# ISSUED GATE PASS
# =========================================================

def generate_pass_number():
    return f'IOCL-GP-{uuid.uuid4().hex[:10].upper()}'


class GatePass(models.Model):

    application = models.OneToOneField(
        GatePassApplication,
        on_delete=models.PROTECT,
        related_name='issued_pass'
    )

    pass_number = models.CharField(
        max_length=40,
        unique=True,
        default=generate_pass_number
    )

    valid_from = models.DateField()

    valid_until = models.DateField()

    issued_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name='issued_gate_passes'
    )

    issued_at = models.DateTimeField(auto_now_add=True)

    is_active = models.BooleanField(default=True)

    def __str__(self):
        return self.pass_number


# =========================================================
# IOCL EMPLOYEE PROFILE
# =========================================================

class EmployeeProfile(models.Model):

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='employee_profile'
    )

    employee_id = models.CharField(
        max_length=40,
        unique=True
    )

    department = models.CharField(
        max_length=120,
        blank=True
    )

    designation = models.CharField(
        max_length=120,
        blank=True
    )

    mobile = models.CharField(
        max_length=10,
        validators=[
            RegexValidator(
                r'^[6-9]\d{9}$',
                'Enter a valid 10-digit Indian mobile number.'
            )
        ]
    )

    is_active = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['employee_id']

    def __str__(self):
        return f'{self.employee_id} - {self.user.full_name}'
