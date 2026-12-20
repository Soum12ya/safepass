"""Serialize gate pass details for browser-side rendering and printing.

The pass page is rendered in the browser from JSON data. No server-side PDF
engine is required; users can print the page or save it as a PDF from the
browser's print dialog.
"""
import base64
import logging
import mimetypes

from django.utils import timezone

from ...models import WorkerDocument

logger = logging.getLogger(__name__)


def _photo_data_url(worker):
    if not worker.photo:
        return ""
    try:
        with worker.photo.open("rb") as photo_file:
            photo_bytes = photo_file.read()
    except (FileNotFoundError, OSError, ValueError):
        logger.exception("Could not read worker photo. Worker ID: %s", worker.pk)
        return ""

    mime_type, _ = mimetypes.guess_type(worker.photo.name)
    if mime_type not in ("image/jpeg", "image/png"):
        mime_type = "image/jpeg"
    encoded = base64.b64encode(photo_bytes).decode("ascii")
    return f"data:{mime_type};base64,{encoded}"


def _date_iso(value):
    if not value:
        return ""
    if hasattr(value, "date") and not isinstance(value, str):
        if timezone.is_aware(value):
            value = timezone.localtime(value)
        return value.date().isoformat()
    return value.isoformat()


def build_gate_pass_data(gate_pass, application=None):
    """Return JSON-serializable data used to render a gate pass in the browser."""
    application = application or gate_pass.current_application
    worker = application.worker
    vendor = worker.vendor
    officer = application.assigned_officer
    assignment = application.assignment

    has_medical_certificate = worker.documents.filter(
        document_type=WorkerDocument.DocumentTypes.MEDICAL_FITNESS
    ).exists()

    order_number = application.pk
    if assignment and assignment.order_number:
        order_number = assignment.order_number

    return {
        "pass_number": gate_pass.pass_number,
        "valid_from": _date_iso(gate_pass.valid_from),
        "valid_until": _date_iso(gate_pass.valid_until),
        "issued_at": _date_iso(gate_pass.issued_at),
        "application_id": application.pk,
        "order_number": order_number,
        "pass_type": application.get_pass_type_display(),
        "purpose": application.purpose or "Not recorded",
        "has_medical_certificate": has_medical_certificate,
        "worker": {
            "full_name": worker.full_name or "",
            "worker_code": worker.worker_code or "",
            "date_of_birth": _date_iso(worker.date_of_birth),
            "designation": worker.designation or "Not recorded",
            "worker_type": worker.get_worker_type_display() or "Not recorded",
            "blood_group": worker.get_blood_group_display() or "Not recorded",
            "mobile": worker.mobile or "Not recorded",
            "address": worker.address or "Not recorded",
            "photo_data_url": _photo_data_url(worker),
        },
        "vendor": {
            "company_name": vendor.company_name if vendor else "Admin-managed",
        },
        "officer": {
            "name": (
                officer.user.full_name
                if officer and officer.user
                else "Not available"
            ),
            "employee_id": officer.employee_id if officer else "Not available",
        },
    }
