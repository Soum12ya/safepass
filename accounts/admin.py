
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.utils.translation import gettext_lazy as _

from .models import (
    User,
    VendorProfile,
    EmployeeProfile,
    VendorReview,
    Operation,
    PasswordResetOTP,
    Worker,
    WorkerDocument,
    GatePassApplication,
    GatePassReview,
    GatePass,
)


# =========================================================
# USER ADMIN
# =========================================================

@admin.register(User)
class UserAdmin(BaseUserAdmin):

    ordering = ('email',)

    list_display = (
        'email',
        'full_name',
        'role',
        'is_active',
        'is_staff',
    )

    list_filter = (
        'role',
        'is_active',
        'is_staff',
    )

    search_fields = (
        'email',
        'full_name',
    )

    fieldsets = (
        (None, {
            'fields': ('email', 'password')
        }),

        (_('Personal info'), {
            'fields': ('full_name',)
        }),

        (_('Permissions'), {
            'fields': (
                'role',
                'is_active',
                'is_staff',
                'is_superuser',
                'groups',
                'user_permissions',
            )
        }),

        (_('Important dates'), {
            'fields': (
                'last_login',
                'date_joined',
            )
        }),
    )

    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': (
                'email',
                'full_name',
                'role',
                'password1',
                'password2',
            ),
        }),
    )

    username_field = 'email'

# =========================================================
# Employee PROFILE ADMIN
# =========================================================


@admin.register(EmployeeProfile)
class EmployeeProfileAdmin(admin.ModelAdmin):

    list_display = (
        'employee_id',
        'user',
        'department',
        'designation',
        'mobile',
        'is_active',
    )

    list_filter = (
        'department',
        'is_active',
    )

    search_fields = (
        'employee_id',
        'user__full_name',
        'user__email',
        'mobile',
    )


# =========================================================
# VENDOR PROFILE ADMIN
# =========================================================

@admin.register(VendorProfile)
class VendorProfileAdmin(admin.ModelAdmin):

    list_display = (
        'vendor_code',
        'company_name',
        'contact_person',
        'mobile',
        'status',
        'reviewed_by',
        'created_at',
    )

    list_filter = (
        'status',
        'company_type',
        'created_at',
    )

    search_fields = (
        'vendor_code',
        'company_name',
        'contact_person',
        'user__email',
    )

    filter_horizontal = ('operations',)

    readonly_fields = (
        'vendor_code',
        'created_at',
        'updated_at',
        'reviewed_at',
    )


# =========================================================
# VENDOR REVIEW HISTORY ADMIN
# =========================================================

@admin.register(VendorReview)
class VendorReviewAdmin(admin.ModelAdmin):

    list_display = (
        'vendor',
        'decision',
        'reviewed_by',
        'previous_status',
        'new_status',
        'created_at',
    )

    list_filter = (
        'decision',
        'previous_status',
        'new_status',
        'created_at',
    )

    search_fields = (
        'vendor__company_name',
        'vendor__vendor_code',
        'reviewed_by__email',
        'remarks',
    )

    readonly_fields = (
        'vendor',
        'reviewed_by',
        'decision',
        'remarks',
        'previous_status',
        'new_status',
        'created_at',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


# =========================================================
# OPERATION ADMIN
# =========================================================

@admin.register(Operation)
class OperationAdmin(admin.ModelAdmin):

    list_display = (
        'name',
        'slug',
        'is_active',
    )

    list_filter = ('is_active',)

    search_fields = ('name', 'slug')

    prepopulated_fields = {
        'slug': ('name',)
    }


# =========================================================
# PASSWORD RESET OTP ADMIN
# =========================================================

@admin.register(PasswordResetOTP)
class OTPAdmin(admin.ModelAdmin):

    list_display = (
        'user',
        'created_at',
        'expires_at',
        'attempts',
        'verified_at',
        'consumed_at',
    )

    readonly_fields = (
        'user',
        'otp_hash',
        'created_at',
        'expires_at',
        'attempts',
        'verified_at',
        'consumed_at',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False



@admin.register(Worker)
class WorkerAdmin(admin.ModelAdmin):
    list_display = (
        'worker_code',
        'full_name',
        'vendor',
        'worker_type',
        'mobile',
        'is_active',
        'created_at',
    )

    list_filter = ('worker_type', 'gender', 'is_active')

    search_fields = (
        'worker_code',
        'full_name',
        'vendor__company_name',
        'mobile',
    )


@admin.register(WorkerDocument)
class WorkerDocumentAdmin(admin.ModelAdmin):
    list_display = (
        'worker',
        'document_type',
        'original_filename',
        'uploaded_at',
    )

    list_filter = ('document_type', 'uploaded_at')

    search_fields = (
        'worker__full_name',
        'worker__worker_code',
        'worker__vendor__company_name',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(GatePassApplication)
class GatePassApplicationAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'worker',
        'pass_type',
        'status',
        'submitted_at',
        'reviewed_by',
    )

    list_filter = ('status', 'pass_type')

    search_fields = (
        'worker__full_name',
        'worker__worker_code',
        'worker__vendor__company_name',
    )


@admin.register(GatePassReview)
class GatePassReviewAdmin(admin.ModelAdmin):
    list_display = (
        'application',
        'decision',
        'reviewed_by',
        'created_at',
    )

    readonly_fields = (
        'application',
        'decision',
        'reviewed_by',
        'previous_status',
        'new_status',
        'remarks',
        'created_at',
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(GatePass)
class GatePassAdmin(admin.ModelAdmin):
    list_display = (
        'pass_number',
        'application',
        'valid_from',
        'valid_until',
        'issued_by',
        'is_active',
    )

    list_filter = ('is_active', 'valid_from', 'valid_until')

    search_fields = (
        'pass_number',
        'application__worker__full_name',
        'application__worker__worker_code',
    )

    readonly_fields = (
        'pass_number',
        'application',
        'valid_from',
        'valid_until',
        'issued_by',
        'issued_at',
    )


from .models import Party, TTMaster, EntityMaster, BlacklistRecord, SuspensionRecord
for model in (Party, TTMaster, EntityMaster, BlacklistRecord, SuspensionRecord):
    try:
        admin.site.register(model)
    except admin.sites.AlreadyRegistered:
        pass
