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


def _normalize_aadhaar(value):
    value = (value or "").strip().replace(" ", "").replace("-", "")
    if not value.isascii() or not value.isdigit() or len(value) != 12:
        raise ValueError("A valid 12-digit Aadhaar number is required.")
    return value


def _aadhaar_cipher():
    key = getattr(settings, "AADHAAR_ENCRYPTION_KEY", None)
    if not key:
        raise ImproperlyConfigured("AADHAAR_ENCRYPTION_KEY is not configured.")
    try:
        return Fernet(key.encode("utf-8"))
    except Exception as exc:
        raise ImproperlyConfigured("Invalid Aadhaar encryption key.") from exc


def _aadhaar_hmac(value):
    key = getattr(settings, "AADHAAR_LOOKUP_KEY", None)
    if not key:
        raise ImproperlyConfigured("AADHAAR_LOOKUP_KEY is not configured.")
    normalized = _normalize_aadhaar(value)
    return hmac.new(
        key.encode("utf-8"), normalized.encode("utf-8"), hashlib.sha256
    ).hexdigest()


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
    # New secure representation. aadhaar_number above is a legacy field kept
    # temporarily so existing records can be backfilled in a later migration.
    aadhaar_encrypted = models.TextField(blank=True, default="", editable=False)
    aadhaar_last4 = models.CharField(max_length=4, blank=True, default="", editable=False)
    aadhaar_lookup_hash = models.CharField(
        max_length=64, blank=True, default="", editable=False, db_index=True
    )

    def set_aadhaar_number(self, aadhaar_number):
        normalized = _normalize_aadhaar(aadhaar_number)
        self.aadhaar_encrypted = _aadhaar_cipher().encrypt(
            normalized.encode("utf-8")
        ).decode("utf-8")
        self.aadhaar_last4 = normalized[-4:]
        self.aadhaar_lookup_hash = _aadhaar_hmac(normalized)
        # New submissions must not write Aadhaar into the legacy plaintext field.
        self.aadhaar_number = ""

    def get_aadhaar_number(self):
        if not self.aadhaar_encrypted:
            return None
        return _aadhaar_cipher().decrypt(
            self.aadhaar_encrypted.encode("utf-8")
        ).decode("utf-8")

    @staticmethod
    def generate_aadhaar_lookup_hash(aadhaar_number):
        return _aadhaar_hmac(aadhaar_number)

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

    # Parties this vendor is authorised to operate for. Admin-created parties
    # can be assigned to one or more vendors through the admin workflow.
    parties = models.ManyToManyField(
        "Party",
        related_name="authorised_vendors",
        blank=True,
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
# PARTY / CONTRACTOR MASTER
# =========================================================

class Party(models.Model):
    """Contractor, transporter or other operating party at the plant.

    vendor is nullable so Admin can create centrally managed parties. A party
    owned by a vendor is restricted to that vendor by the views/forms layer.
    """

    class Categories(models.TextChoices):
        PMCC = "PMCC", "PMCC"
        HAULAGE = "HAULAGE", "Haulage"
        TRANSPORTER = "TRANSPORTER", "Transporter"
        SECURITY = "SECURITY", "Security"
        MAINTENANCE = "MAINTENANCE", "Maintenance"
        OTHER = "OTHER", "Other"

    class PartyTypes(models.TextChoices):
        CONTRACTOR = "CONTRACTOR", "Contractor"
        TRANSPORTER = "TRANSPORTER", "Transporter"
        SERVICE_PROVIDER = "SERVICE_PROVIDER", "Service Provider"
        OTHER = "OTHER", "Other"

    vendor = models.ForeignKey(
        VendorProfile,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="owned_parties",
        help_text="Leave blank for a centrally managed Admin party.",
    )
    category_type = models.CharField(max_length=20, choices=Categories.choices)
    sap_code = models.CharField(max_length=40, unique=True, null=True, blank=True, default=None)
    name = models.CharField(max_length=200)
    email = models.EmailField(blank=True, default="")
    phone = models.CharField(max_length=15, blank=True, default="")
    party_type = models.CharField(
        max_length=25, choices=PartyTypes.choices, default=PartyTypes.CONTRACTOR
    )
    address = models.TextField(blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_parties",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Sources(models.TextChoices):
        PARTY_MASTER = "PARTY_MASTER", "Party Master"
        SELF_REGISTERED = "SELF_REGISTERED", "Self Registered"

    origin_source = models.CharField(
        max_length=20,
        choices=Sources.choices,
        default=Sources.PARTY_MASTER,
    )

    class Meta:
        ordering = ["name"]
        indexes = [models.Index(fields=["vendor", "name"])]

    def __str__(self):
        return f"{self.name} ({self.sap_code or self.get_category_type_display()})"


# =========================================================
# TT / TRUCK MASTER
# =========================================================

class TTMaster(models.Model):
    """Tanker truck registered against a Party."""

    party = models.ForeignKey(
        Party, on_delete=models.PROTECT, related_name="trucks"
    )
    tt_number = models.CharField(max_length=30, unique=True)
    capacity = models.CharField(max_length=40, blank=True, default="")
    engine_number = models.CharField(max_length=80, blank=True, default="")
    chassis_number = models.CharField(max_length=80, blank=True, default="")
    calibration_date = models.DateField(null=True, blank=True)
    fitness_validity = models.DateField(null=True, blank=True)
    green_card_status = models.CharField(max_length=30, blank=True, default="")
    valid_from = models.DateField(null=True, blank=True)
    valid_until = models.DateField(null=True, blank=True)
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_trucks",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["tt_number"]
        indexes = [models.Index(fields=["party", "tt_number"])]

    def clean(self):
        from django.core.exceptions import ValidationError
        errors = {}
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            errors["valid_until"] = "Truck validity end date cannot be before its start date."
        if self.calibration_date and self.fitness_validity and self.fitness_validity < self.calibration_date:
            errors["fitness_validity"] = "Fitness validity cannot be before the calibration date."
        if errors:
            raise ValidationError(errors)

    def __str__(self):
        return f"{self.tt_number} - {self.party.name}"


# =========================================================
# CONFIGURABLE ENTITY / DROPDOWN MASTER
# =========================================================

class EntityMaster(models.Model):
    """Admin-managed choices used by worker and gate-pass forms."""

    class Categories(models.TextChoices):
        WORKER_TYPE = "WORKER_TYPE", "Worker Type"
        DESIGNATION = "DESIGNATION", "Designation"
        SKILL_CATEGORY = "SKILL_CATEGORY", "Skill Category"
        CARD_TYPE = "CARD_TYPE", "Card Type"
        OTHER = "OTHER", "Other"

    category = models.CharField(max_length=30, choices=Categories.choices)
    name = models.CharField(max_length=120)
    code = models.SlugField(max_length=140, blank=True, default="")
    description = models.CharField(max_length=255, blank=True, default="")
    is_active = models.BooleanField(default=True)
    display_order = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["category", "display_order", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["category", "name"], name="uniq_entity_category_name"
            )
        ]

    def __str__(self):
        return f"{self.get_category_display()} - {self.name}"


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
        BOTH = 'BOTH', 'Driver & Helper'
        OTHER = 'OTHER', 'Other'

    vendor = models.ForeignKey(
        VendorProfile,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='workers'
    )

    worker_code = models.CharField(
        max_length=30,
        unique=True,
        blank=True
    )

    full_name = models.CharField(max_length=160)

    # Additional worker identity and contact details.
    father_name = models.CharField(max_length=160, blank=True, default="")
    email = models.EmailField(blank=True, default="")
    identity_mark = models.CharField(max_length=255, blank=True, default="")
    skill_category = models.CharField(max_length=120, blank=True, default="")
    skill_entity = models.ForeignKey(
        EntityMaster,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="workers_with_skill",
        limit_choices_to={"category": EntityMaster.Categories.SKILL_CATEGORY},
    )
    designation_entity = models.ForeignKey(
        EntityMaster,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="workers_with_designation",
        limit_choices_to={"category": EntityMaster.Categories.DESIGNATION},
    )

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
# WORKER MEDICAL RECORDS
# =========================================================

class WorkerMedicalRecord(models.Model):
    """Restricted medical screening and fitness metadata for a worker."""

    class TestStatus(models.TextChoices):
        NOT_RECORDED = "NOT_RECORDED", "Not recorded"
        COMPLETED = "COMPLETED", "Completed"
        NOT_REQUIRED = "NOT_REQUIRED", "Not required"

    worker = models.ForeignKey(Worker, on_delete=models.CASCADE, related_name="medical_records")
    hiv_test_status = models.CharField(max_length=20, choices=TestStatus.choices, default=TestStatus.NOT_RECORDED)
    hiv_test_date = models.DateField(null=True, blank=True)
    eyesight_result = models.CharField(max_length=120, blank=True, default="")
    eyesight_checkup_date = models.DateField(null=True, blank=True)
    medical_fitness_from = models.DateField(null=True, blank=True)
    medical_fitness_until = models.DateField(null=True, blank=True)
    medical_fitness_document = models.FileField(upload_to="private/worker_medical/", blank=True, validators=[FileExtensionValidator(allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS), validate_document_size])
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="worker_medical_records")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        """Validate medical fitness dates. File validators run on model validation."""
        from django.core.exceptions import ValidationError

        super().clean()
        if (
            self.medical_fitness_from
            and self.medical_fitness_until
            and self.medical_fitness_until < self.medical_fitness_from
        ):
            raise ValidationError({
                "medical_fitness_until":
                    "Medical fitness end date cannot be before its start date."
            })

    def __str__(self):
        return f"Medical record - {self.worker.worker_code}"


# =========================================================
# WORKER POLICE VERIFICATION HISTORY
# =========================================================

class WorkerVerification(models.Model):
    class Status(models.TextChoices):
        NOT_SUBMITTED = "NOT_SUBMITTED", "Not submitted"
        PENDING = "PENDING", "Pending verification"
        VERIFIED = "VERIFIED", "Verified"
        REJECTED = "REJECTED", "Rejected"
        EXPIRED = "EXPIRED", "Expired"

    worker = models.ForeignKey(Worker, on_delete=models.CASCADE, related_name="verifications")
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NOT_SUBMITTED)
    police_station = models.CharField(max_length=160, blank=True, default="")
    reference_name = models.CharField(max_length=160, blank=True, default="")
    reference_number = models.CharField(max_length=100, blank=True, default="")
    valid_from = models.DateField(null=True, blank=True)
    valid_until = models.DateField(null=True, blank=True)
    document = models.FileField(upload_to="private/worker_verification/", blank=True, validators=[FileExtensionValidator(allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS), validate_document_size])
    verified_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="worker_verifications")
    remarks = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValidationError({"valid_until": "Verification end date cannot be before its start date."})

    def __str__(self):
        return f"Police verification - {self.worker.worker_code}"


# =========================================================
# WORKER TRAINING HISTORY
# =========================================================

class WorkerTraining(models.Model):
    class TrainingTypes(models.TextChoices):
        HGV = "HGV", "HGV Training"
        OISD = "OISD", "OISD Training"
        OTHER = "OTHER", "Other Training"

    worker = models.ForeignKey(Worker, on_delete=models.CASCADE, related_name="trainings")
    training_type = models.CharField(max_length=20, choices=TrainingTypes.choices)
    training_name = models.CharField(max_length=160, blank=True, default="")
    certificate_number = models.CharField(max_length=100, blank=True, default="")
    valid_from = models.DateField(null=True, blank=True)
    valid_until = models.DateField(null=True, blank=True)
    document = models.FileField(upload_to="private/worker_training/", blank=True, validators=[FileExtensionValidator(allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS), validate_document_size])
    remarks = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValidationError({"valid_until": "Training end date cannot be before its start date."})

    def __str__(self):
        return f"{self.get_training_type_display()} - {self.worker.worker_code}"


# =========================================================
# WORKER DRIVING LICENCE RECORDS
# =========================================================

class WorkerDrivingLicence(models.Model):
    worker = models.ForeignKey(Worker, on_delete=models.CASCADE, related_name="driving_licences")
    licence_number = models.CharField(max_length=60)
    issuing_rto = models.CharField(max_length=160, blank=True, default="")
    issue_date = models.DateField(null=True, blank=True)
    valid_from = models.DateField(null=True, blank=True)
    valid_until = models.DateField(null=True, blank=True)
    vehicle_classes = models.CharField(max_length=120, blank=True, default="")
    document = models.FileField(upload_to="private/worker_licences/", blank=True, validators=[FileExtensionValidator(allowed_extensions=ALLOWED_DOCUMENT_EXTENSIONS), validate_document_size])
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValidationError({"valid_until": "Licence end date cannot be before its start date."})

    def __str__(self):
        return f"{self.licence_number} - {self.worker.worker_code}"


# =========================================================
# WORKER ASSIGNMENTS / PARTY / ORDER / TRUCK
# =========================================================

class WorkerAssignment(models.Model):
    class CardTypes(models.TextChoices):
        LIMITED = "LIMITED", "Limited"
        TEMPORARY = "TEMPORARY", "Temporary"
        PERMANENT = "PERMANENT", "Permanent"

    class Status(models.TextChoices):
        ACTIVE = "ACTIVE", "Active"
        COMPLETED = "COMPLETED", "Completed"
        CANCELLED = "CANCELLED", "Cancelled"

    worker = models.ForeignKey(Worker, on_delete=models.CASCADE, related_name="assignments")
    party = models.ForeignKey(
        "Party", on_delete=models.PROTECT, null=True, blank=True, related_name="worker_assignments"
    )
    truck = models.ForeignKey(
        "TTMaster", on_delete=models.PROTECT, null=True, blank=True, related_name="worker_assignments"
    )
    # Legacy snapshot fields retained so existing records and templates continue to work.
    party_name = models.CharField(max_length=200, blank=True, default="")
    order_number = models.CharField(max_length=100, blank=True, default="")
    truck_number = models.CharField(max_length=30, blank=True, default="")
    card_type = models.CharField(max_length=20, choices=CardTypes.choices, default=CardTypes.LIMITED)
    officer_in_charge = models.ForeignKey("EmployeeProfile", on_delete=models.SET_NULL, null=True, blank=True, related_name="worker_assignments")
    valid_from = models.DateField(null=True, blank=True)
    valid_until = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.ACTIVE)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValidationError({"valid_until": "Assignment end date cannot be before its start date."})

    def __str__(self):
        return f"{self.worker.worker_code} - {self.order_number or 'Assignment'}"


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

    assignment = models.ForeignKey(
        "WorkerAssignment",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="pass_applications",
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


# =========================================================
# BLACKLIST AND SUSPENSION REGISTERS
# =========================================================

class BlacklistRecord(models.Model):
    """Auditable blacklist entry for a party or an individual worker."""
    party = models.ForeignKey(Party, on_delete=models.PROTECT, null=True, blank=True, related_name='blacklist_records')
    worker = models.ForeignKey(Worker, on_delete=models.PROTECT, null=True, blank=True, related_name='blacklist_records')
    reason = models.TextField()
    remarks = models.TextField(blank=True, default='')
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='created_blacklist_records')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reverted_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='reverted_blacklist_records')
    reverted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [models.CheckConstraint(condition=(models.Q(party__isnull=False, worker__isnull=True) | models.Q(party__isnull=True, worker__isnull=False)), name='blacklist_exactly_one_subject')]

    def __str__(self):
        return f"Blacklist: {self.party or self.worker}"


class SuspensionRecord(models.Model):
    """Time-bounded suspension entry for a party or worker."""
    party = models.ForeignKey(Party, on_delete=models.PROTECT, null=True, blank=True, related_name='suspension_records')
    worker = models.ForeignKey(Worker, on_delete=models.PROTECT, null=True, blank=True, related_name='suspension_records')
    reason = models.TextField()
    start_date = models.DateField()
    end_date = models.DateField(null=True, blank=True)
    remarks = models.TextField(blank=True, default='')
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='created_suspension_records')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reinstated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='reinstated_suspension_records')
    reinstated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [models.CheckConstraint(condition=(models.Q(party__isnull=False, worker__isnull=True) | models.Q(party__isnull=True, worker__isnull=False)), name='suspension_exactly_one_subject')]

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.end_date and self.end_date < self.start_date:
            raise ValidationError({'end_date': 'Suspension end date cannot be before start date.'})

    def __str__(self):
        return f"Suspension: {self.party or self.worker}"
