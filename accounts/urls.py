
from django.urls import path
from . import views


urlpatterns = [

    # ==========================================
    # AUTHENTICATION
    # ==========================================

    path(
        '',
        views.login_view,
        name='login'
    ),

    path(
        'logout/',
        views.logout_view,
        name='logout'
    ),

    # ==========================================
    # VENDOR REGISTRATION AND DASHBOARD
    # ==========================================

    path(
        'register/',
        views.register_vendor,
        name='register_vendor'
    ),

    path(
        'portal/vendor/dashboard/',
        views.vendor_dashboard,
        name='vendor_dashboard'
    ),

    # ==========================================
    # PASSWORD RECOVERY
    # ==========================================

    path(
        'password/forgot/',
        views.forgot_password,
        name='forgot_password'
    ),

    path(
        'password/verify/',
        views.verify_otp,
        name='verify_otp'
    ),

    path(
        'password/reset/',
        views.reset_password,
        name='reset_password'
    ),

    # ==========================================
    # ADMIN DASHBOARD
    # ==========================================

    path(
        'portal/admin/dashboard/',
        views.admin_dashboard,
        name='admin_dashboard'
    ),

    # ==========================================
    # ADMIN VENDOR MANAGEMENT
    # ==========================================

    path(
        'portal/admin/vendors/',
        views.admin_vendor_list,
        name='admin_vendor_list'
    ),

    path(
        'portal/admin/vendors/<int:vendor_id>/',
        views.admin_vendor_detail,
        name='admin_vendor_detail'
    ),

    path(
        'portal/admin/vendors/<int:vendor_id>/review/',
        views.admin_review_vendor,
        name='admin_review_vendor'
    ),

    # ==========================================
    # ADMIN EMPLOYEE MANAGEMENT
    # ==========================================

    path(
        'portal/admin/employees/',
        views.admin_employee_list,
        name='admin_employee_list'
    ),

    path(
        'portal/admin/employees/create/',
        views.admin_employee_create,
        name='admin_employee_create'
    ),

    path(
        'portal/admin/employees/<int:employee_id>/toggle-status/',
        views.admin_employee_toggle_status,
        name='admin_employee_toggle_status'
    ),

    # ==========================================
    # EMPLOYEE DASHBOARD
    # ==========================================

    path(
        'portal/employee/dashboard/',
        views.employee_dashboard,
        name='employee_dashboard'
    ),

    # ==========================================
    # EMPLOYEE APPLICATIONS
    # ==========================================

    path(
        'portal/employee/applications/',
        views.employee_applications,
        name='employee_applications'
    ),

    path(
        'portal/employee/applications/<int:application_id>/',
        views.employee_application_detail,
        name='employee_application_detail'
    ),

    path(
        'portal/employee/applications/<int:application_id>/review/',
        views.employee_review_application,
        name='employee_review_application'
    ),

    # ==========================================
    # VENDOR WORKER MANAGEMENT
    # ==========================================

    path(
        'portal/vendor/workers/',
        views.vendor_worker_list,
        name='vendor_worker_list'
    ),

    path(
        'portal/vendor/workers/add/',
        views.vendor_worker_create,
        name='vendor_worker_create'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/',
        views.vendor_worker_detail,
        name='vendor_worker_detail'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/edit/',
        views.vendor_worker_edit,
        name='vendor_worker_edit'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/toggle-status/',
        views.vendor_worker_toggle_status,
        name='vendor_worker_toggle_status'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/documents/upload/',
        views.vendor_worker_document_upload,
        name='vendor_worker_document_upload'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/documents/<int:document_id>/download/',
        views.vendor_worker_document_download,
        name='vendor_worker_document_download'
    ),

    path(
        'portal/vendor/workers/<int:worker_id>/photo/',
        views.vendor_worker_photo,
        name='vendor_worker_photo'
    ),

    # ==========================================
    # VENDOR GATE PASS APPLICATIONS
    # ==========================================

    path(
        'portal/vendor/applications/',
        views.vendor_application_list,
        name='vendor_application_list'
    ),

    path(
        'portal/vendor/applications/create/',
        views.vendor_application_create,
        name='vendor_application_create'
    ),

    path(
        'portal/vendor/applications/<int:application_id>/',
        views.vendor_application_detail,
        name='vendor_application_detail'
    ),

    # ==========================================
    # GATE PASS PDF
    # ==========================================

    path(
        'portal/gate-passes/<int:pass_id>/pdf/',
        views.gate_pass_pdf,
        name='gate_pass_pdf'
    ),

    # ==========================================
    # VENDOR AADHAAR LOOKUP
    # ==========================================

    path(
        'portal/vendor/workers/aadhaar-lookup/',
        views.vendor_worker_aadhaar_lookup,
        name='vendor_worker_aadhaar_lookup'
    ),

    # ==========================================
    # COMBINED WORKER REGISTRATION + PASS APPLICATION
    # ==========================================

    path(
        'portal/vendor/workers/apply-pass/',
        views.vendor_worker_apply_pass,
        name='vendor_worker_apply_pass'
    ),

]
