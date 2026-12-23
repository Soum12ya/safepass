"""Admin Dashboard matching E-SafePass 9-KPI layout and 7-day issued tables."""
from datetime import timedelta
from django.contrib.auth.decorators import login_required
from django.db.models import OuterRef, Q, Subquery
from django.shortcuts import render
from django.utils import timezone

from ..decorators import role_required
from ..models import (
    BlacklistRecord,
    EmployeeProfile,
    GatePass,
    GatePassApplication,
    Party,
    SuspensionRecord,
    TTMaster,
    User,
    VendorProfile,
    Worker,
    WorkerAssignment,
)

DRIVER_HELPER_TYPES = [
    Worker.WorkerTypes.DRIVER,
    Worker.WorkerTypes.HELPER,
    Worker.WorkerTypes.BOTH,
]

CONTRACT_WORKER_TYPES = [
    Worker.WorkerTypes.CONTRACT,
    Worker.WorkerTypes.DAILY_WAGE,
    Worker.WorkerTypes.TECHNICAL,
    Worker.WorkerTypes.SUPERVISOR,
    Worker.WorkerTypes.OTHER,
]


def _renewal_due_count(worker_types, today, horizon):
    """Count active assignments or issued passes expiring within 7 days or already expired."""
    due_assignments = (
        WorkerAssignment.objects.filter(
            worker__worker_type__in=worker_types,
            worker__is_active=True,
            status=WorkerAssignment.Status.ACTIVE,
            valid_until__isnull=False,
            valid_until__lte=horizon,
        )
        .values("worker_id")
        .distinct()
        .count()
    )
    due_passes = (
        GatePass.objects.filter(
            application__worker__worker_type__in=worker_types,
            is_active=True,
            valid_until__lte=horizon,
        )
        .values("application__worker_id")
        .distinct()
        .count()
    )
    return max(due_assignments, due_passes)


@login_required
@role_required(User.Roles.ADMIN)
def admin_dashboard(request):
    today = timezone.localdate()
    seven_days_ago = today - timedelta(days=7)
    renew_horizon = today + timedelta(days=7)

    # Row 1: Driver / Helper KPIs
    driver_helper_total = Worker.objects.filter(
        worker_type__in=DRIVER_HELPER_TYPES
    ).count()
    driver_helper_limited = WorkerAssignment.objects.filter(
        worker__worker_type__in=DRIVER_HELPER_TYPES,
        status=WorkerAssignment.Status.ACTIVE,
        card_type=WorkerAssignment.CardTypes.LIMITED,
    ).count()
    driver_helper_permanent = WorkerAssignment.objects.filter(
        worker__worker_type__in=DRIVER_HELPER_TYPES,
        status=WorkerAssignment.Status.ACTIVE,
        card_type=WorkerAssignment.CardTypes.PERMANENT,
    ).count()

    # Row 2: Contract Worker / Guard KPIs
    contract_worker_total = Worker.objects.filter(
        worker_type__in=CONTRACT_WORKER_TYPES
    ).count()
    contract_worker_limited = WorkerAssignment.objects.filter(
        worker__worker_type__in=CONTRACT_WORKER_TYPES,
        status=WorkerAssignment.Status.ACTIVE,
        card_type=WorkerAssignment.CardTypes.LIMITED,
    ).count()
    contract_worker_permanent = WorkerAssignment.objects.filter(
        worker__worker_type__in=CONTRACT_WORKER_TYPES,
        status=WorkerAssignment.Status.ACTIVE,
        card_type=WorkerAssignment.CardTypes.PERMANENT,
    ).count()

    # Row 3: Blacklist & Renewal KPIs
    blacklist_total = BlacklistRecord.objects.filter(is_active=True).count()
    suspension_total = SuspensionRecord.objects.filter(is_active=True).count()
    renew_driver_count = _renewal_due_count(DRIVER_HELPER_TYPES, today, renew_horizon)
    renew_contract_count = _renewal_due_count(CONTRACT_WORKER_TYPES, today, renew_horizon)

    latest_application_id = GatePassApplication.objects.filter(
        worker_id=OuterRef("worker_id")
    ).order_by("-created_at", "-pk").values("pk")[:1]
    latest_pass_number = GatePass.objects.filter(
        application__worker_id=OuterRef("worker_id")
    ).order_by("-issued_at", "-pk").values("pass_number")[:1]

    # Cards whose validity has expired or is about to expire.
    card_due_base = (
        WorkerAssignment.objects.select_related(
            "worker",
            "party",
            "truck",
            "officer_in_charge__user",
        )
        .annotate(
            latest_application_id=Subquery(latest_application_id),
            latest_pass_number=Subquery(latest_pass_number),
        )
        .filter(
            status=WorkerAssignment.Status.ACTIVE,
            valid_until__isnull=False,
        )
    )
    expired_cards_qs = card_due_base.filter(valid_until__lt=today).order_by(
        "valid_until", "-pk"
    )
    expiring_cards_qs = card_due_base.filter(
        valid_until__gte=today, valid_until__lte=renew_horizon
    ).order_by("valid_until", "-pk")
    expired_card_count = expired_cards_qs.count()
    expiring_card_count = expiring_cards_qs.count()
    expired_cards = expired_cards_qs[:25]
    expiring_cards = expiring_cards_qs[:25]

    # Issued in last 7 days: Driver / Helper
    recent_driver_passes = (
        GatePass.objects.select_related(
            "application__worker",
            "application__assignment__party",
            "application__assignment__truck",
        )
        .filter(
            application__worker__worker_type__in=DRIVER_HELPER_TYPES,
            issued_at__date__gte=seven_days_ago,
        )
        .order_by("-issued_at")[:15]
    )

    # Issued in last 7 days: Contract Worker / Guard
    recent_contract_passes = (
        GatePass.objects.select_related(
            "application__worker",
            "application__assignment__party",
        )
        .filter(
            application__worker__worker_type__in=CONTRACT_WORKER_TYPES,
            issued_at__date__gte=seven_days_ago,
        )
        .order_by("-issued_at")[:15]
    )

    # Fallback: recent active assignments from last 7 days if no formal GatePass issued yet
    recent_driver_assignments = (
        WorkerAssignment.objects.select_related("worker", "party", "truck")
        .annotate(latest_application_id=Subquery(latest_application_id))
        .filter(
            worker__worker_type__in=DRIVER_HELPER_TYPES,
            created_at__date__gte=seven_days_ago,
        )
        .order_by("-created_at")[:15]
    )
    recent_contract_assignments = (
        WorkerAssignment.objects.select_related("worker", "party")
        .annotate(latest_application_id=Subquery(latest_application_id))
        .filter(
            worker__worker_type__in=CONTRACT_WORKER_TYPES,
            created_at__date__gte=seven_days_ago,
        )
        .order_by("-created_at")[:15]
    )

    # Latest 5 gate pass applications across every status.
    recent_applications = (
        GatePassApplication.objects.select_related(
            "worker",
            "worker__vendor",
            "assignment__party",
            "assignment__truck",
            "assigned_officer__user",
            "issued_pass",
            "renewed_pass",
        )
        .order_by("-created_at", "-pk")[:5]
    )

    # Vendor & Master summary (preserves existing admin dashboard visibility)
    recent_vendors = (
        VendorProfile.objects.select_related("user").order_by("-created_at")[:6]
    )

    context = {
        # 9-Card KPI Grid (matches E-SafePass dashboard screenshot)
        "driver_helper_total": driver_helper_total,
        "driver_helper_limited": driver_helper_limited,
        "driver_helper_permanent": driver_helper_permanent,
        "contract_worker_total": contract_worker_total,
        "contract_worker_limited": contract_worker_limited,
        "contract_worker_permanent": contract_worker_permanent,
        "blacklist_total": blacklist_total,
        "suspension_total": suspension_total,
        "renew_driver_count": renew_driver_count,
        "renew_contract_count": renew_contract_count,
        # Expired / expiring card validity
        "today": today,
        "renew_horizon": renew_horizon,
        "expired_cards": expired_cards,
        "expiring_cards": expiring_cards,
        "expired_card_count": expired_card_count,
        "expiring_card_count": expiring_card_count,
        # 7-Day Issued Tables
        "recent_driver_passes": recent_driver_passes,
        "recent_contract_passes": recent_contract_passes,
        "recent_driver_assignments": recent_driver_assignments,
        "recent_contract_assignments": recent_contract_assignments,
        "recent_applications": recent_applications,
        # Existing Vendor & Operations summary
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
        "total_parties": Party.objects.count(),
        "total_trucks": TTMaster.objects.count(),
        "total_workers": Worker.objects.count(),
        "pending_passes": GatePassApplication.objects.filter(
            status=GatePassApplication.Status.PENDING
        ).count(),
        "total_officers": EmployeeProfile.objects.filter(
            is_active=True, user__is_active=True
        ).count(),
    }

    return render(request, "accounts/admin_dashboard.html", context)
