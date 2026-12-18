"""Blacklist and Suspension register views (Admin and Officer)."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from ..decorators import role_required
from ..forms_portal import BlacklistRecordForm, SuspensionRecordForm
from ..models import BlacklistRecord, SuspensionRecord, User, Worker


def _is_admin_user(user):
    return bool(getattr(user, "is_superuser", False) or getattr(user, "role", None) == User.Roles.ADMIN)


def _officer_workers_qs(user):
    """Workers tied to this officer's assigned applications or assignments."""
    if _is_admin_user(user):
        return Worker.objects.all()
    return (
        Worker.objects.filter(
            Q(pass_applications__assigned_officer__user=user)
            | Q(assignments__officer_in_charge__user=user)
        )
        .distinct()
    )


def _find_worker_by_id_input(raw_id, allowed_workers_qs):
    digits = "".join(ch for ch in (raw_id or "") if ch.isdigit())
    if len(digits) != 12:
        return None, "invalid"
    last4 = digits[-4:]
    matches = list(
        allowed_workers_qs.filter(aadhaar_last4=last4).order_by("-created_at")
    )
    if len(matches) == 1:
        return matches[0], "ok"
    if len(matches) > 1:
        return None, "ambiguous"
    return None, "not_found"


def _create_worker_blacklist(worker, reason, user):
    create_kwargs = {
        "worker": worker,
        "reason": reason,
        "is_active": True,
        "created_by": user,
    }
    try:
        field = BlacklistRecord._meta.get_field("target_type")
        if field.choices:
            worker_choice = next(
                (val for val, _ in field.choices if "WORKER" in str(val).upper()),
                field.choices[0][0],
            )
            create_kwargs["target_type"] = worker_choice
        elif field.default is not field.empty_values[0]:
            create_kwargs["target_type"] = field.default
        else:
            create_kwargs["target_type"] = "WORKER"
    except Exception:
        pass
    return BlacklistRecord.objects.create(**create_kwargs)


@login_required
@role_required(User.Roles.ADMIN, User.Roles.EMPLOYEE)
def restriction_list(request, restriction_type):
    if restriction_type not in ("blacklist", "suspension"):
        return redirect("admin_dashboard" if _is_admin_user(request.user) else "employee_dashboard")

    is_admin = _is_admin_user(request.user)
    officer_workers = _officer_workers_qs(request.user)

    if restriction_type == "blacklist":
        model = BlacklistRecord
        heading = "Blacklist"
        template_name = "accounts/restrictions/blacklist_list.html"
        records = model.objects.select_related("party", "worker", "created_by", "reverted_by")
        if not is_admin:
            records = records.filter(
                Q(worker__in=officer_workers) | Q(created_by=request.user)
            ).distinct()
    else:
        model = SuspensionRecord
        heading = "Suspension Register"
        template_name = "accounts/restrictions/restriction_list.html"
        records = model.objects.select_related("party", "worker", "created_by")
        if not is_admin:
            records = records.filter(
                Q(worker__in=officer_workers) | Q(created_by=request.user)
            ).distinct()

    q = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status", "").strip()

    if q:
        q_filter = (
            Q(party__name__icontains=q)
            | Q(worker__full_name__icontains=q)
            | Q(worker__worker_code__icontains=q)
            | Q(worker__aadhaar_last4__icontains=q)
            | Q(reason__icontains=q)
        )
        digits = "".join(ch for ch in q if ch.isdigit())
        if len(digits) >= 4:
            q_filter |= Q(worker__aadhaar_last4__icontains=digits[-4:])
        records = records.filter(q_filter)

    if status_filter == "active":
        records = records.filter(is_active=True)
    elif status_filter == "reverted":
        records = records.filter(is_active=False)

    all_workers = (
        officer_workers.filter(is_active=True).order_by("full_name")
        if restriction_type == "blacklist"
        else Worker.objects.none()
    )

    return render(
        request,
        template_name,
        {
            "records": records,
            "all_workers": all_workers,
            "restriction_type": restriction_type,
            "heading": heading,
            "q": q,
            "status_filter": status_filter,
        },
    )


@login_required
@role_required(User.Roles.ADMIN, User.Roles.EMPLOYEE)
def restriction_create(request, restriction_type):
    if restriction_type not in ("blacklist", "suspension"):
        return redirect("admin_dashboard" if _is_admin_user(request.user) else "employee_dashboard")

    is_admin = _is_admin_user(request.user)
    officer_workers = _officer_workers_qs(request.user)

    if restriction_type == "blacklist":
        if request.method != "POST":
            return redirect("restriction_list", restriction_type="blacklist")

        worker_id = (request.POST.get("worker_id") or "").strip()
        aadhaar_manual = (request.POST.get("aadhaar_manual") or "").strip()

        if not worker_id and aadhaar_manual:
            matched_worker, status = _find_worker_by_id_input(aadhaar_manual, officer_workers)
            if status == "invalid":
                messages.error(request, "Enter a valid 12-digit ID number.")
                return redirect("restriction_list", restriction_type="blacklist")
            if status == "ambiguous":
                messages.error(
                    request,
                    "Multiple workers share those last 4 digits; please select the worker from the list.",
                )
                return redirect("restriction_list", restriction_type="blacklist")
            if not matched_worker:
                messages.error(request, "No matching worker found under your records.")
                return redirect("restriction_list", restriction_type="blacklist")
            worker_id = str(matched_worker.pk)

        if not worker_id:
            messages.error(request, "Select a worker or enter a 12-digit ID number.")
            return redirect("restriction_list", restriction_type="blacklist")

        worker = get_object_or_404(officer_workers, pk=worker_id)
        if BlacklistRecord.objects.filter(worker=worker, is_active=True).exists():
            messages.warning(
                request,
                f"{worker.full_name} ({worker.worker_code}) is already actively blacklisted.",
            )
            return redirect("restriction_list", restriction_type="blacklist")

        default_reason = (
            "Blacklisted directly by Admin."
            if is_admin
            else f"Blacklisted by Officer ({request.user.full_name or request.user.email})."
        )
        reason = (request.POST.get("reason") or default_reason).strip()
        _create_worker_blacklist(worker, reason, request.user)
        messages.success(
            request,
            f"{worker.full_name} ({worker.worker_code}) has been added to the Blacklist.",
        )
        return redirect("restriction_list", restriction_type="blacklist")

    form = SuspensionRecordForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        obj = form.save(commit=False)
        obj.created_by = request.user
        obj.save()
        messages.success(request, "Restriction record saved.")
        return redirect("restriction_list", restriction_type=restriction_type)

    return render(
        request,
        "accounts/restrictions/restriction_form.html",
        {
            "form": form,
            "heading": "Add to Suspension",
            "restriction_type": restriction_type,
        },
    )


@login_required
@require_POST
@role_required(User.Roles.ADMIN, User.Roles.EMPLOYEE)
def restriction_toggle(request, restriction_type, record_id):
    if restriction_type not in ("blacklist", "suspension"):
        return redirect("admin_dashboard" if _is_admin_user(request.user) else "employee_dashboard")

    model = BlacklistRecord if restriction_type == "blacklist" else SuspensionRecord
    obj = get_object_or_404(model, pk=record_id)
    obj.is_active = not obj.is_active

    if restriction_type == "blacklist":
        if not obj.is_active:
            obj.reverted_by = request.user
            obj.reverted_at = timezone.now()
        else:
            obj.reverted_by = None
            obj.reverted_at = None
    elif not obj.is_active:
        obj.reinstated_by = request.user
        obj.reinstated_at = timezone.now()

    obj.save()
    messages.success(request, "Restriction status updated.")
    return redirect("restriction_list", restriction_type=restriction_type)