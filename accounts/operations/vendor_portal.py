from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.shortcuts import get_object_or_404, render

from ..decorators import role_required
from ..models import (
    GatePassApplication,
    Party,
    User,
    VendorProfile,
    Worker,
)


def _active_vendor(request):
    return get_object_or_404(
        VendorProfile, user=request.user, status=VendorProfile.Status.ACTIVE
    )


def _vendor_parties(vendor):
    return Party.objects.filter(
        Q(vendor=vendor) | Q(authorised_vendors=vendor)
    ).distinct().order_by("name")


def _auto_party_for_vendor(vendor):
    parties = _vendor_parties(vendor)
    owned = parties.filter(vendor=vendor).first()
    if owned:
        return owned
    first_party = parties.first()
    if first_party:
        return first_party
    # Treat vendor and party as the same entity when no party record exists yet
    party, _ = Party.objects.get_or_create(
        vendor=vendor,
        name=vendor.company_name,
        defaults={
            "party_type": Party.PartyTypes.CONTRACTOR,
            "phone": vendor.mobile or "",
            "email": vendor.user.email or "",
            "address": vendor.address or "",
            "created_by": vendor.user,
            "is_active": True,
        },
    )
    return party


@login_required
@role_required(User.Roles.VENDOR)
def vendor_worker_list(request):
    vendor = _active_vendor(request)
    base_qs = (
        Worker.objects.filter(vendor=vendor)
        .prefetch_related("pass_applications__issued_pass", "pass_applications__renewed_pass")
        .order_by("-created_at")
    )

    q = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status_filter", "").strip().lower()

    workers = base_qs
    if q:
        q_filter = (
            Q(full_name__icontains=q)
            | Q(worker_code__icontains=q)
            | Q(mobile__icontains=q)
            | Q(worker_type__icontains=q)
            | Q(designation__icontains=q)
            | Q(aadhaar_last4__icontains=q)
        )
        digits = "".join(ch for ch in q if ch.isdigit())
        if len(digits) >= 4:
            q_filter |= Q(aadhaar_last4__icontains=digits[-4:])
        workers = workers.filter(q_filter)

    if status_filter == "active":
        workers = workers.filter(is_active=True)
    elif status_filter == "inactive":
        workers = workers.filter(is_active=False)

    return render(
        request,
        "accounts/vendor_worker_list.html",
        {
            "workers": workers,
            "total_count": base_qs.count(),
            "active_count": base_qs.filter(is_active=True).count(),
            "inactive_count": base_qs.filter(is_active=False).count(),
            "q": q,
            "status_filter": status_filter,
        },
    )


@login_required
@role_required(User.Roles.VENDOR)
def vendor_application_list(request):
    vendor = _active_vendor(request)
    qs = (
        GatePassApplication.objects.filter(vendor=vendor)
        .select_related("worker", "assigned_officer__user", "issued_pass", "renewed_pass")
        .order_by("-created_at")
    )

    q = request.GET.get("q", "").strip()
    status = request.GET.get("status", "").strip().upper()

    if q:
        q_filter = (
            Q(worker__full_name__icontains=q)
            | Q(worker__worker_code__icontains=q)
            | Q(worker__worker_type__icontains=q)
            | Q(worker__aadhaar_last4__icontains=q)
            | Q(pass_type__icontains=q)
        )
        if q.lstrip("#").isdigit():
            q_filter |= Q(pk=int(q.lstrip("#")))
        digits = "".join(ch for ch in q if ch.isdigit())
        if len(digits) >= 4:
            q_filter |= Q(worker__aadhaar_last4__icontains=digits[-4:])
        qs = qs.filter(q_filter)

    if status:
        qs = qs.filter(status=status)

    return render(
        request,
        "accounts/vendor_application_list.html",
        {
            "applications": qs,
            "q": q,
            "status": status,
        },
    )