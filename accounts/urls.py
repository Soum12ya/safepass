from django.urls import path

from . import views
from .operations import dashboard as ops_dashboard
from .operations import masters as ops_masters
from .operations import reports as ops_reports
from .operations import restrictions as ops_restrictions
from .operations import transactions as ops_transactions


urlpatterns = [
    # ------------------------------------------------------------------
    # Authentication and vendor registration
    # ------------------------------------------------------------------
    path('', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('register/', views.register_vendor, name='register_vendor'),
    path('register/activate/<str:uidb64>/<str:token>/', views.activate_vendor, name='activate_vendor'),

    # Browser JS served through Django (works even if /static/ is not aliased)
    path('js/aadhaar-crypto.js', views.aadhaar_crypto_js, name='aadhaar_crypto_js'),
    path('js/form-validation.js', views.form_validation_js, name='form_validation_js'),

    # Password recovery
    path('password/forgot/', views.forgot_password, name='forgot_password'),
    path('password/verify/', views.verify_otp, name='verify_otp'),
    path('password/reset/', views.reset_password, name='reset_password'),

    # ------------------------------------------------------------------
    # Admin portal — HOME / Dashboard
    # ------------------------------------------------------------------
    path('portal/admin/dashboard/', ops_dashboard.admin_dashboard, name='admin_dashboard'),

    # ------------------------------------------------------------------
    # Admin portal — TRANSACTIONS (Cards, Workers, Applications)
    # ------------------------------------------------------------------
    path('portal/transactions/cards/<str:card_group>/', ops_transactions.card_list, name='card_list'),
    path('portal/transactions/cards/renew/<int:assignment_id>/', ops_transactions.renew_card, name='renew_card'),

    path('portal/admin/workers/', ops_transactions.admin_worker_list, name='admin_worker_list'),
    path('portal/admin/workers/create/', ops_transactions.admin_worker_create, name='admin_worker_create'),
    path('portal/admin/workers/aadhaar-lookup/', ops_transactions.admin_aadhaar_lookup, name='admin_aadhaar_lookup'),
    path('portal/admin/workers/<int:worker_id>/', ops_transactions.admin_worker_detail, name='admin_worker_detail'),
    path('portal/admin/workers/<int:worker_id>/apply-pass/', ops_transactions.admin_apply_pass, name='admin_apply_pass'),
    path('portal/admin/workers/<int:worker_id>/delete/', ops_transactions.admin_worker_delete, name='admin_worker_delete'),
    path('portal/admin/workers/<int:worker_id>/photo/', ops_transactions.admin_worker_photo, name='admin_worker_photo'),
    path('portal/admin/workers/<int:worker_id>/documents/<int:document_id>/download/', ops_transactions.admin_worker_document_download, name='admin_worker_document_download'),
    path('portal/workers/<str:worker_type>/', ops_transactions.worker_master_list, name='worker_master_list'),

    path('portal/admin/applications/', ops_transactions.admin_application_list, name='admin_application_list'),
    path('portal/admin/applications/<int:application_id>/', ops_transactions.admin_application_detail, name='admin_application_detail'),
    path('portal/admin/applications/<int:application_id>/delete/', ops_transactions.admin_application_delete, name='admin_application_delete'),
    path('portal/admin/applications/<int:application_id>/print/', ops_transactions.admin_application_print, name='admin_application_print'),
    path('portal/admin/applications/<int:application_id>/update/', ops_transactions.admin_application_update_renew, name='admin_application_update_renew'),
    path('portal/admin/applications/<int:application_id>/review/', ops_transactions.admin_review_application, name='admin_review_application'),

    # ------------------------------------------------------------------
    # Reports (Admin & Officer)
    # ------------------------------------------------------------------
    path('portal/admin/reports/operations/', ops_reports.operations_reports, name='operations_reports'),

    # ------------------------------------------------------------------
    # Blacklist & Suspension (Admin & Officer)
    # ------------------------------------------------------------------
    path('portal/admin/restrictions/<str:restriction_type>/', ops_restrictions.restriction_list, name='restriction_list'),
    path('portal/admin/restrictions/<str:restriction_type>/add/', ops_restrictions.restriction_create, name='restriction_create'),
    path('portal/admin/restrictions/<str:restriction_type>/<int:record_id>/toggle/', ops_restrictions.restriction_toggle, name='restriction_toggle'),

    # ------------------------------------------------------------------
    # Masters & User Management (Party, TT, Entity, Vendors, Employees)
    # ------------------------------------------------------------------
    path('portal/masters/parties/', ops_masters.party_list, name='party_list'),
    path('portal/masters/parties/add/', ops_masters.party_form, name='party_add'),
    path('portal/masters/parties/<int:party_id>/', ops_masters.party_detail, name='party_detail'),
    path('portal/masters/parties/<int:party_id>/edit/', ops_masters.party_form, name='party_edit'),
    path('portal/masters/parties/<int:party_id>/toggle/', ops_masters.party_toggle, name='party_toggle'),
    path('portal/masters/parties/<int:party_id>/approve/', ops_masters.party_approve, name='party_approve'),
    path('portal/masters/parties/<int:party_id>/users/add/', ops_masters.party_add_user, name='party_add_user'),
    path('portal/masters/parties/<int:party_id>/trucks/', ops_masters.party_trucks_ajax, name='party_trucks_ajax'),

    path('portal/masters/tt/', ops_masters.tt_list, name='tt_list'),
    path('portal/masters/tt/add/', ops_masters.tt_form, name='tt_add'),
    path('portal/masters/tt/<int:tt_id>/edit/', ops_masters.tt_form, name='tt_edit'),
    path('portal/masters/tt/<int:tt_id>/toggle/', ops_masters.tt_toggle, name='tt_toggle'),

    path('portal/admin/masters/entities/', ops_masters.entity_list, name='entity_list'),
    path('portal/admin/masters/entities/add/', ops_masters.entity_form, name='entity_add'),
    path('portal/admin/masters/entities/<int:entity_id>/edit/', ops_masters.entity_form, name='entity_edit'),
    path('portal/admin/masters/entities/<int:entity_id>/toggle/', ops_masters.entity_toggle, name='entity_toggle'),

    path('portal/admin/masters/users/', ops_masters.users_hub, name='users_hub'),
    path('portal/admin/vendors/', views.admin_vendor_list, name='admin_vendor_list'),
    path('portal/admin/vendors/create/', ops_masters.admin_vendor_create, name='admin_vendor_create'),
    path('portal/admin/vendors/<int:vendor_id>/', views.admin_vendor_detail, name='admin_vendor_detail'),
    path('portal/admin/vendors/<int:vendor_id>/review/', views.admin_review_vendor, name='admin_review_vendor'),
    path('portal/admin/vendors/<int:vendor_id>/party-access/', ops_masters.vendor_party_access, name='vendor_party_access'),

    path('portal/admin/employees/', views.admin_employee_list, name='admin_employee_list'),
    path('portal/admin/employees/create/', views.admin_employee_create, name='admin_employee_create'),
    path('portal/admin/employees/<int:employee_id>/toggle-status/', views.admin_employee_toggle_status, name='admin_employee_toggle_status'),

    # ------------------------------------------------------------------
    # Employee portal
    # ------------------------------------------------------------------
    path('portal/employee/dashboard/', views.employee_dashboard, name='employee_dashboard'),
    path('portal/employee/applications/', views.employee_applications, name='employee_applications'),
    path('portal/employee/applications/<int:application_id>/', views.employee_application_detail, name='employee_application_detail'),
    path('portal/employee/applications/<int:application_id>/review/', views.employee_review_application, name='employee_review_application'),
    path('portal/employee/applications/<int:application_id>/workers/photo/', views.employee_worker_photo, name='employee_worker_photo'),
    path('portal/employee/applications/<int:application_id>/workers/documents/<int:document_id>/download/', views.employee_worker_document_download, name='employee_worker_document_download'),
    path('portal/employee/applications/<int:application_id>/medical-records/<int:record_id>/download/', views.employee_medical_document_download, name='employee_medical_document_download'),

    # ------------------------------------------------------------------
    # Vendor portal
    # ------------------------------------------------------------------
    path('portal/vendor/dashboard/', views.vendor_dashboard, name='vendor_dashboard'),
    path('portal/vendor/workers/aadhaar-lookup/', views.vendor_worker_aadhaar_lookup, name='vendor_worker_aadhaar_lookup'),
    path('portal/vendor/workers/apply-pass/', ops_transactions.admin_worker_create, name='vendor_worker_apply_pass'),
    path('portal/vendor/workers/<int:worker_id>/', views.vendor_worker_detail, name='vendor_worker_detail'),
    path('portal/vendor/workers/<int:worker_id>/edit/', ops_transactions.admin_worker_create, name='vendor_worker_edit'),
    path('portal/vendor/workers/<int:worker_id>/toggle-status/', views.vendor_worker_toggle_status, name='vendor_worker_toggle_status'),
    path('portal/vendor/workers/<int:worker_id>/documents/upload/', views.vendor_worker_document_upload, name='vendor_worker_document_upload'),
    path('portal/vendor/workers/<int:worker_id>/documents/<int:document_id>/download/', views.vendor_worker_document_download, name='vendor_worker_document_download'),
    path('portal/vendor/workers/<int:worker_id>/photo/', views.vendor_worker_photo, name='vendor_worker_photo'),

    # Gate-pass PDF
    path('portal/gate-passes/<int:pass_id>/pdf/', views.gate_pass_pdf, name='gate_pass_pdf'),
]