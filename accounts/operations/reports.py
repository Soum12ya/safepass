"""Operations & Ledger Reports for Admin and Officer (Employee)."""
import csv
from datetime import date

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone

from ..decorators import role_required
from ..models import (
    BlacklistRecord,
    EmployeeProfile,
    GatePassApplication,
    Party,
    SuspensionRecord,
    TTMaster,
    User,
    Worker,
)

DRIVER_HELPER_TYPES = [
    Worker.WorkerTypes.DRIVER,
    Worker.WorkerTypes.HELPER,
    Worker.WorkerTypes.BOTH,
]

CONTRACT_GUARD_TYPES = [
    Worker.WorkerTypes.CONTRACT,
    Worker.WorkerTypes.DAILY_WAGE,
    Worker.WorkerTypes.TECHNICAL,
    Worker.WorkerTypes.SUPERVISOR,
    Worker.WorkerTypes.OTHER,
]

ADMIN_REPORT_TABS = [
    ("party_master", "Party Master Report"),
    ("tt_master", "TT Master Report"),
    ("driver_helper_ledger", "Driver / Helper Ledger"),
    ("contract_guard_ledger", "Contract Worker / Guard Ledger"),
    ("contract_training", "Contract Worker Training Report"),
    ("officer_assigned_report", "Officer Assigned Report"),
    ("blacklist_report", "Blacklist Report"),
    ("suspension_report", "Suspension Report"),
]

EMPLOYEE_REPORT_TABS = [
    ("officer_assigned_report", "Officer Assigned Report"),
    ("driver_helper_ledger", "Driver / Helper Ledger"),
    ("contract_guard_ledger", "Contract Worker / Guard Ledger"),
    ("contract_training", "Contract Worker Training Report"),
]


def _is_admin_user(user):
    return bool(getattr(user, "is_superuser", False) or getattr(user, "role", None) == User.Roles.ADMIN)


def _officer_workers_qs(user):
    """Work-related workers assigned to this officer."""
    return (
        Worker.objects.filter(
            Q(pass_applications__assigned_officer__user=user)
            | Q(assignments__officer_in_charge__user=user)
        )
        .distinct()
    )


def _parse_date(raw):
    if not raw:
        return None
    try:
        return date.fromisoformat(raw.strip())
    except ValueError:
        return None


def _build_report(
    report_type,
    from_date,
    to_date,
    ledger_mode="LIMITED",
    user=None,
    officer_id=None,
):
    is_admin = _is_admin_user(user) if user else True
    title = "Driver / Helper Ledger"
    columns = []
    rows = []

    if report_type == "party_master" and is_admin:
        title = "Party Master Report"
        columns = [
            "ID",
            "Full Name",
            "SAP Code",
            "Phone",
            "Email",
            "Address",
            "Party Type",
            "Category",
            "Status",
        ]
        qs = Party.objects.order_by("pk")
        if from_date:
            qs = qs.filter(created_at__date__gte=from_date)
        if to_date:
            qs = qs.filter(created_at__date__lte=to_date)
        for p in qs:
            rows.append([
                p.pk,
                p.name,
                p.sap_code or "—",
                p.phone or "—",
                p.email or "—",
                p.address or "—",
                p.get_party_type_display(),
                p.category_entity.name if p.category_entity_id else p.get_category_type_display(),
                "Active" if p.is_active else "Inactive",
            ])

    elif report_type == "tt_master" and is_admin:
        title = "TT Master Report"
        columns = [
            "ID",
            "Party",
            "SAP Code",
            "TT Number",
            "Capacity",
            "Engine No",
            "Chassis No",
            "Fitness Date",
            "Green Card",
            "Valid Until",
        ]
        qs = TTMaster.objects.select_related("party").order_by("pk")
        if from_date:
            qs = qs.filter(Q(valid_from__gte=from_date) | Q(created_at__date__gte=from_date))
        if to_date:
            qs = qs.filter(Q(valid_until__lte=to_date) | Q(created_at__date__lte=to_date))
        for t in qs:
            rows.append([
                t.pk,
                t.party.name if t.party else "—",
                t.party.sap_code if t.party and t.party.sap_code else "—",
                t.tt_number,
                t.capacity or "—",
                t.engine_number or "—",
                t.chassis_number or "—",
                t.fitness_validity.strftime("%d-%m-%Y") if t.fitness_validity else "—",
                t.green_card_status or "—",
                t.valid_until.strftime("%d-%m-%Y") if t.valid_until else "—",
            ])

    elif report_type == "officer_assigned_report":
        officer = None
        if is_admin:
            if officer_id:
                officer = (
                    EmployeeProfile.objects.filter(pk=officer_id)
                    .select_related("user")
                    .first()
                )
        else:
            officer = (
                EmployeeProfile.objects.filter(user=user)
                .select_related("user")
                .first()
            )
        if officer:
            officer_name = officer.user.full_name or officer.employee_id
            title = (
                f"Officer Assigned Report — {officer.employee_id} · {officer_name}"
            )
        else:
            title = "Officer Assigned Report"
        columns = [
            "Application ID",
            "Officer",
            "Worker Code",
            "Worker Name",
            "Worker Type",
            "Party / TT",
            "Tender / Order No",
            "Card Type",
            "Pass Type",
            "Valid From",
            "Valid Until",
            "Days Exceeded / Left",
            "Status",
            "Submitted On",
        ]
        if officer or is_admin:
            qs = GatePassApplication.objects.select_related(
                "worker",
                "assignment__party",
                "assignment__truck",
                "assignment__officer_in_charge__user",
                "assigned_officer__user",
                "issued_pass",
                "renewed_pass",
            )
            if officer:
                qs = qs.filter(
                    Q(assigned_officer=officer)
                    | Q(assignment__officer_in_charge=officer)
                ).distinct()
            else:
                qs = qs.filter(
                    Q(assigned_officer__isnull=False)
                    | Q(assignment__officer_in_charge__isnull=False)
                ).distinct()
            if from_date:
                qs = qs.filter(created_at__date__gte=from_date)
            if to_date:
                qs = qs.filter(created_at__date__lte=to_date)
            today = timezone.localdate()
            for app in qs.order_by("-created_at", "-pk"):
                assignment = app.assignment
                issued_pass = app.effective_pass
                valid_from = (
                    (assignment.valid_from if assignment else None)
                    or (issued_pass.valid_from if issued_pass else None)
                    or app.requested_start_date
                )
                valid_until = (
                    (assignment.valid_until if assignment else None)
                    or (issued_pass.valid_until if issued_pass else None)
                    or app.requested_end_date
                )
                if valid_until:
                    delta = (valid_until - today).days
                    if delta < 0:
                        days_text = f"Exceeded {abs(delta)} day(s)"
                    elif delta == 0:
                        days_text = "Expires today"
                    else:
                        days_text = f"{delta} day(s) left"
                else:
                    days_text = "—"
                assigned_officer = app.assigned_officer or (
                    assignment.officer_in_charge if assignment else None
                )
                officer_label = (
                    f"{assigned_officer.employee_id} - "
                    f"{assigned_officer.user.full_name}"
                    if assigned_officer
                    else "—"
                )
                party_text = "—"
                if assignment:
                    if assignment.party:
                        party_text = assignment.party.name
                    elif assignment.party_name:
                        party_text = assignment.party_name
                    if assignment.truck:
                        party_text = f"{party_text} · {assignment.truck.tt_number}"
                rows.append(
                    [
                        f"#{app.pk}",
                        officer_label,
                        app.worker.worker_code,
                        app.worker.full_name,
                        app.worker.get_worker_type_display(),
                        party_text,
                        assignment.order_number
                        if assignment and assignment.order_number
                        else "—",
                        assignment.get_card_type_display()
                        if assignment
                        else "—",
                        app.get_pass_type_display(),
                        valid_from.strftime("%d-%m-%Y") if valid_from else "—",
                        valid_until.strftime("%d-%m-%Y") if valid_until else "—",
                        days_text,
                        app.get_status_display(),
                        app.created_at.strftime("%d-%m-%Y")
                        if app.created_at
                        else "—",
                    ]
                )

    elif report_type in ("driver_helper_ledger", "contract_guard_ledger", "contract_training"):
        is_dh = report_type == "driver_helper_ledger"
        if report_type == "driver_helper_ledger":
            title = f"Driver / Helper Ledger ({ledger_mode.title()})"
            type_filter = DRIVER_HELPER_TYPES
        elif report_type == "contract_guard_ledger":
            title = f"Contract Worker / Guard Ledger ({ledger_mode.title()})"
            type_filter = CONTRACT_GUARD_TYPES
        else:
            title = "Contract Worker Training Report"
            type_filter = CONTRACT_GUARD_TYPES

        columns = [
            "Worker Code",
            "Full Name",
            "Type",
            "Party",
            "TT / Order No",
            "Card Type",
            "ID Last 4",
            "Valid From",
            "Valid Until",
        ]
        base_workers = Worker.objects.all() if is_admin else _officer_workers_qs(user)
        qs = (
            base_workers.select_related("vendor")
            .filter(worker_type__in=type_filter)
            .prefetch_related(
                "assignments__party",
                "assignments__truck",
                "pass_applications__issued_pass",
                "pass_applications__renewed_pass",
            )
            .order_by("-created_at")
        )
        if from_date:
            qs = qs.filter(created_at__date__gte=from_date)
        if to_date:
            qs = qs.filter(created_at__date__lte=to_date)

        for w in qs:
            a = w.assignments.first()
            app = w.pass_applications.first()
            gp = app.effective_pass if app else None

            raw_card = (a.card_type if a else "") or (app.pass_type if app else "")
            if report_type in ("driver_helper_ledger", "contract_guard_ledger") and ledger_mode:
                if ledger_mode == "LIMITED" and raw_card and raw_card not in ("LIMITED", "TEMPORARY", "REGULAR"):
                    continue
                if ledger_mode == "PERMANENT" and raw_card and raw_card not in ("PERMANENT", "REGULAR"):
                    continue

            v_from = (
                (a.valid_from if a and a.valid_from else None)
                or (gp.valid_from if gp else (app.requested_start_date if app else None))
            )
            v_until = (
                (a.valid_until if a and a.valid_until else None)
                or (gp.valid_until if gp else (app.requested_end_date if app else None))
            )

            tt_or_order = (
                (a.truck.tt_number if a and a.truck else (a.truck_number if a and a.truck_number else "—"))
                if is_dh
                else (a.order_number if a and a.order_number else "—")
            )

            rows.append([
                w.worker_code,
                w.full_name,
                w.get_worker_type_display(),
                (
                    a.party.name
                    if a and a.party
                    else (a.party_name if a and a.party_name else (w.vendor.company_name if w.vendor else "—"))
                ),
                tt_or_order,
                (a.get_card_type_display() if a else (app.get_pass_type_display() if app else ledger_mode.title())),
                f"XXXX-XXXX-{w.aadhaar_last4 or '----'}",
                v_from.strftime("%d-%m-%Y") if v_from else "—",
                v_until.strftime("%d-%m-%Y") if v_until else "—",
            ])

    elif report_type == "blacklist_report" and is_admin:
        title = "Blacklist Report"
        columns = ["ID", "Subject", "Type", "Reason", "Effective Date", "Status"]
        qs = BlacklistRecord.objects.select_related("worker", "party").order_by("-created_at")
        if from_date:
            qs = qs.filter(created_at__date__gte=from_date)
        if to_date:
            qs = qs.filter(created_at__date__lte=to_date)
        for b in qs:
            subj = (
                b.worker.full_name
                if b.worker
                else (b.party.name if b.party else "—")
            )
            rows.append([
                b.pk,
                subj,
                b.get_target_type_display(),
                b.reason or "—",
                b.created_at.strftime("%d-%m-%Y") if b.created_at else "—",
                "Active" if b.is_active else "Reverted",
            ])

    elif report_type == "suspension_report" and is_admin:
        title = "Suspension Report"
        columns = ["ID", "Subject", "Type", "Reason", "Start Date", "End Date", "Status"]
        qs = SuspensionRecord.objects.select_related("worker", "party").order_by("-created_at")
        if from_date:
            qs = qs.filter(start_date__gte=from_date)
        if to_date:
            qs = qs.filter(start_date__lte=to_date)
        for s in qs:
            subj = (
                s.worker.full_name
                if s.worker
                else (s.party.name if s.party else "—")
            )
            rows.append([
                s.pk,
                subj,
                s.get_target_type_display(),
                s.reason or "—",
                s.start_date.strftime("%d-%m-%Y") if s.start_date else "—",
                s.end_date.strftime("%d-%m-%Y") if s.end_date else "Indefinite",
                "Active" if s.is_active else "Lifted",
            ])

    return title, columns, rows


@login_required
@role_required(User.Roles.ADMIN, User.Roles.EMPLOYEE)
def operations_reports(request):
    is_admin = _is_admin_user(request.user)
    active_tabs = ADMIN_REPORT_TABS if is_admin else EMPLOYEE_REPORT_TABS
    default_report = "party_master" if is_admin else "driver_helper_ledger"
    valid_keys = {k for k, _ in active_tabs}

    report_type = request.GET.get("report", default_report).strip()
    if report_type not in valid_keys:
        report_type = default_report

    from_str = request.GET.get("from_date", "").strip()
    to_str = request.GET.get("to_date", "").strip()
    officer_id = request.GET.get("officer", "").strip()
    if not is_admin:
        officer_id = ""
    ledger_mode = request.GET.get("ledger_mode", "LIMITED").strip().upper()
    if ledger_mode not in ("LIMITED", "PERMANENT"):
        ledger_mode = "LIMITED"

    generated = request.GET.get("generate") == "1" or request.GET.get("export") == "csv"
    from_date = _parse_date(from_str)
    to_date = _parse_date(to_str)

    report_title, columns, rows = (
        _build_report(
            report_type,
            from_date,
            to_date,
            ledger_mode=ledger_mode,
            user=request.user,
            officer_id=officer_id,
        )
        if generated
        else (dict(active_tabs)[report_type], [], [])
    )

    if request.GET.get("export") == "csv":
        response = HttpResponse(content_type="text/csv")
        response["Content-Disposition"] = f'attachment; filename="{report_type}_report.csv"'
        writer = csv.writer(response)
        writer.writerow(columns)
        for r in rows:
            writer.writerow(r)
        return response

    worker_pool = Worker.objects.all() if is_admin else _officer_workers_qs(request.user)
    assigned_pool = GatePassApplication.objects.all() if is_admin else GatePassApplication.objects.filter(
        Q(assigned_officer__user=request.user)
        | Q(assignment__officer_in_charge__user=request.user)
    ).distinct()
    counts = {
        "party_master": Party.objects.count(),
        "tt_master": TTMaster.objects.count(),
        "driver_helper_ledger": worker_pool.filter(worker_type__in=DRIVER_HELPER_TYPES).count(),
        "contract_guard_ledger": worker_pool.filter(worker_type__in=CONTRACT_GUARD_TYPES).count(),
        "contract_training": worker_pool.filter(worker_type__in=CONTRACT_GUARD_TYPES).count(),
        "officer_assigned_report": assigned_pool.filter(
            Q(assigned_officer__isnull=False)
            | Q(assignment__officer_in_charge__isnull=False)
        ).distinct().count(),
        "blacklist_report": BlacklistRecord.objects.filter(is_active=True).count(),
        "suspension_report": SuspensionRecord.objects.filter(is_active=True).count(),
    }
    officers = (
        EmployeeProfile.objects.filter(
            is_active=True,
            user__is_active=True,
            user__role=User.Roles.EMPLOYEE,
        )
        .select_related("user")
        .order_by("employee_id")
        if is_admin
        else EmployeeProfile.objects.none()
    )

    return render(
        request,
        "accounts/reports/operations_reports.html",
        {
            "report_tabs": [(k, lbl, counts.get(k, 0)) for k, lbl in active_tabs],
            "report_type": report_type,
            "report_title": report_title,
            "from_date": from_str,
            "to_date": to_str,
            "officer_id": officer_id,
            "officers": officers,
            "ledger_mode": ledger_mode,
            "generated": generated,
            "columns": columns,
            "rows": rows,
        },
    )