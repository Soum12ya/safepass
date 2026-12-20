import base64
import tempfile
from datetime import timedelta

from django.core.files.base import ContentFile
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import (
    EmployeeProfile,
    GatePass,
    GatePassApplication,
    Party,
    User,
    VendorProfile,
    Worker,
    WorkerAssignment,
)


def make_token(last4, fill=b"x"):
    payload = base64.urlsafe_b64encode(fill * 40).decode().rstrip("=")
    return f"ja1:{last4}:{payload}"


class AadhaarRenewalFlowTests(TestCase):
    def setUp(self):
        self._media_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._media_dir.cleanup)
        self._media_override = override_settings(MEDIA_ROOT=self._media_dir.name)
        self._media_override.enable()
        self.addCleanup(self._media_override.disable)
        self.admin_user = User.objects.create_user(
            email="admin@example.com", password="pass12345",
            full_name="Admin User", role=User.Roles.ADMIN,
        )
        self.vendor_user = User.objects.create_user(
            email="vendor@example.com", password="pass12345",
            full_name="Vendor User", role=User.Roles.VENDOR,
        )
        self.vendor = VendorProfile.objects.create(
            user=self.vendor_user,
            vendor_code="V0001",
            company_name="Test Vendor",
            contact_person="Vendor User",
            mobile="9876543210",
            address="Vendor Address",
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
        )
        self.party = Party.objects.create(
            vendor=self.vendor,
            category_type=Party.Categories.OTHER,
            name="Test Party",
            is_active=True,
        )
        self.employee_user = User.objects.create_user(
            email="officer@example.com", password="pass12345",
            full_name="Officer User", role=User.Roles.EMPLOYEE,
        )
        self.employee = EmployeeProfile.objects.create(
            user=self.employee_user,
            employee_id="EMP001",
            mobile="9123456789",
            is_active=True,
        )
        self.token = make_token("1234", b"a")
        self.worker = Worker.objects.create(
            vendor=self.vendor,
            full_name="Old Worker Name",
            father_name="Father One",
            date_of_birth=timezone.localdate() - timedelta(days=10000),
            gender=Worker.Gender.MALE,
            blood_group=Worker.BloodGroups.O_POSITIVE,
            mobile="9876500000",
            address="Old Address",
            worker_type=Worker.WorkerTypes.CONTRACT,
            designation="Worker",
            joining_date=timezone.localdate() - timedelta(days=100),
        )
        self.worker.photo.save("existing.jpg", ContentFile(b"jpgdata"), save=True)
        self.worker.set_aadhaar_token(self.token)
        self.worker.save()
        self.assignment = WorkerAssignment.objects.create(
            worker=self.worker,
            party=self.party,
            order_number="ORD-1",
            card_type=WorkerAssignment.CardTypes.LIMITED,
            officer_in_charge=self.employee,
            valid_from=timezone.localdate(),
            valid_until=timezone.localdate() + timedelta(days=10),
        )
        self.old_app = GatePassApplication.objects.create(
            worker=self.worker,
            assignment=self.assignment,
            assigned_officer=self.employee,
            pass_type=GatePassApplication.PassTypes.TEMPORARY,
            purpose="Old purpose",
            requested_start_date=timezone.localdate(),
            requested_end_date=timezone.localdate() + timedelta(days=5),
            status=GatePassApplication.Status.APPROVED,
            submitted_at=timezone.now(),
        )
        self.old_pass = GatePass.objects.create(
            application=self.old_app,
            pass_number="KEEP-123",
            valid_from=timezone.localdate(),
            valid_until=timezone.localdate() + timedelta(days=5),
            issued_by=self.admin_user,
            is_active=True,
        )

    def _worker_post_data(self):
        return {
            "worker_id": self.worker.pk,
            "aadhaar_encrypted": self.token,
            "card_group": "contract-worker",
            "full_name": "Updated Worker Name",
            "father_name": "Father Updated",
            "email": "worker@example.com",
            "identity_mark": "mark",
            "skill_category": "Fitter",
            "date_of_birth": (timezone.localdate() - timedelta(days=10000)).isoformat(),
            "gender": Worker.Gender.MALE,
            "blood_group": Worker.BloodGroups.O_POSITIVE,
            "mobile": "9876500001",
            "address": "New Address",
            "worker_type": Worker.WorkerTypes.CONTRACT,
            "designation": "Fitter",
            "joining_date": (timezone.localdate() - timedelta(days=50)).isoformat(),
            "emergency_contact_name": "Emergency",
            "emergency_contact_mobile": "9876500002",
            "officer": self.employee.pk,
        }

    def test_vendor_lookup_and_renewal_keeps_pass_number(self):
        client = Client()
        client.force_login(self.vendor_user)
        lookup = client.get(
            reverse("vendor_worker_aadhaar_lookup"),
            {"token": self.token},
            HTTP_X_REQUESTED_WITH="XMLHttpRequest",
        )
        self.assertEqual(lookup.status_code, 200)
        data = lookup.json()
        self.assertTrue(data["found"])
        self.assertTrue(data["has_photo"])
        self.assertEqual(data["latest_pass"]["pass_number"], "KEEP-123")
        self.assertEqual(data["latest_application"]["pass_type"], "TEMPORARY")

        post_data = self._worker_post_data()
        post_data.update({
            "apply_pass_now": "1",
            "card_type": WorkerAssignment.CardTypes.LIMITED,
            "valid_from": timezone.localdate().isoformat(),
            "valid_until": (timezone.localdate() + timedelta(days=25)).isoformat(),
            "pass_type": GatePassApplication.PassTypes.REGULAR,
            "purpose": "Updated renewal purpose",
            "req_start_date": timezone.localdate().isoformat(),
            "req_end_date": (timezone.localdate() + timedelta(days=20)).isoformat(),
        })
        resp = client.post(reverse("vendor_worker_apply_pass"), post_data)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        self.worker.refresh_from_db()
        new_app = GatePassApplication.objects.exclude(pk=self.old_app.pk).latest("pk")
        self.assertEqual(new_app.worker_id, self.worker.pk)
        self.assertEqual(self.worker.full_name, "Updated Worker Name")
        self.assertEqual(new_app.status, GatePassApplication.Status.PENDING)
        self.assertEqual(new_app.renewed_pass_id, self.old_pass.pk)
        self.assertEqual(new_app.pass_type, GatePassApplication.PassTypes.REGULAR)
        self.assertEqual(new_app.purpose, "Updated renewal purpose")

        # Employee approves: same pass number is retained and validity updated.
        emp_client = Client()
        emp_client.force_login(self.employee_user)
        approve = emp_client.post(
            reverse("employee_review_application", args=[new_app.pk]),
            {"decision": "APPROVED", "remarks": "ok"},
        )
        self.assertEqual(approve.status_code, 302)
        self.assertEqual(GatePass.objects.filter(pk=self.old_pass.pk).count(), 1)
        self.old_pass.refresh_from_db()
        new_app.refresh_from_db()
        self.assertEqual(new_app.status, GatePassApplication.Status.APPROVED)
        self.assertEqual(self.old_pass.pass_number, "KEEP-123")
        self.assertEqual(self.old_pass.valid_until, timezone.localdate() + timedelta(days=20))
        self.assertEqual(GatePass.objects.count(), 1)
        self.assertEqual(self.old_pass.current_application.pk, new_app.pk)
        self.assertEqual(new_app.effective_pass.pk, self.old_pass.pk)

    def test_admin_lookup_and_apply_keeps_pass_number(self):
        client = Client()
        client.force_login(self.admin_user)
        lookup = client.get(
            reverse("admin_aadhaar_lookup"),
            {"token": self.token},
            HTTP_X_REQUESTED_WITH="XMLHttpRequest",
        )
        self.assertEqual(lookup.status_code, 200)
        data = lookup.json()
        self.assertTrue(data["found"])
        self.assertTrue(data["has_photo"])
        self.assertEqual(data["latest_pass"]["pass_number"], "KEEP-123")

        post_data = self._worker_post_data()
        post_data.update({
            "party": self.party.pk,
            "vendor": self.vendor.pk,
            "card_type": WorkerAssignment.CardTypes.LIMITED,
            "officer": self.employee.pk,
            "valid_from": timezone.localdate().isoformat(),
            "valid_until": (timezone.localdate() + timedelta(days=25)).isoformat(),
            "apply_pass_now": "1",
            "pass_type": GatePassApplication.PassTypes.REGULAR,
            "purpose": "Admin updated purpose",
            "req_start_date": timezone.localdate().isoformat(),
            "req_end_date": (timezone.localdate() + timedelta(days=20)).isoformat(),
        })
        resp = client.post(reverse("admin_worker_create"), post_data)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        new_app = GatePassApplication.objects.exclude(pk=self.old_app.pk).latest("pk")
        self.assertEqual(new_app.renewed_pass_id, self.old_pass.pk)
        self.assertEqual(new_app.worker_id, self.worker.pk)

        approve = client.post(
            reverse("admin_review_application", args=[new_app.pk]),
            {"decision": "APPROVED", "remarks": "ok"},
        )
        self.assertEqual(approve.status_code, 302)
        self.assertEqual(GatePass.objects.count(), 1)
        self.old_pass.refresh_from_db()
        self.assertEqual(self.old_pass.pass_number, "KEEP-123")
        self.assertEqual(self.old_pass.valid_until, timezone.localdate() + timedelta(days=20))

    def test_vendor_edit_renewal_links_existing_pass(self):
        client = Client()
        client.force_login(self.vendor_user)
        post_data = {
            "full_name": "Edited Name",
            "father_name": "Edited Father",
            "email": "edited@example.com",
            "identity_mark": "mark",
            "date_of_birth": (timezone.localdate() - timedelta(days=10000)).isoformat(),
            "gender": Worker.Gender.MALE,
            "blood_group": Worker.BloodGroups.O_POSITIVE,
            "mobile": "9876500001",
            "address": "Edited Address",
            "worker_type": Worker.WorkerTypes.CONTRACT,
            "designation": "Fitter",
            "joining_date": (timezone.localdate() - timedelta(days=50)).isoformat(),
            "renew_pass": "1",
            "renew_pass_type": GatePassApplication.PassTypes.REGULAR,
            "renew_start_date": (timezone.localdate() + timedelta(days=1)).isoformat(),
            "renew_end_date": (timezone.localdate() + timedelta(days=20)).isoformat(),
            "renew_officer": self.employee.pk,
            "renew_purpose": "Vendor renewal",
        }
        resp = client.post(
            reverse("vendor_worker_edit", args=[self.worker.pk]), post_data
        )
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        new_app = GatePassApplication.objects.exclude(pk=self.old_app.pk).latest("pk")
        self.assertEqual(new_app.renewed_pass_id, self.old_pass.pk)
        self.assertEqual(self.worker.__class__.objects.get(pk=self.worker.pk).full_name, "Edited Name")

    def test_gate_pass_page_renders_from_browser_data(self):
        vendor_client = Client()
        vendor_client.force_login(self.vendor_user)
        resp = vendor_client.get(reverse("gate_pass_pdf", args=[self.old_pass.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"].split(";")[0], "text/html")
        html = resp.content.decode()
        self.assertIn('id="gate-pass-data"', html)
        self.assertIn("KEEP-123", html)
        self.assertIn("Print / Save PDF", html)
        self.assertIn("window.print()", html)
        self.assertNotIn("weasyprint", html.lower())
        self.assertNotIn("application/pdf", html.lower())

        admin_client = Client()
        admin_client.force_login(self.admin_user)
        admin_resp = admin_client.get(
            reverse("admin_application_print", args=[self.old_app.pk])
        )
        self.assertEqual(admin_resp.status_code, 200)
        admin_html = admin_resp.content.decode()
        self.assertIn('id="gate-pass-data"', admin_html)
        self.assertIn("KEEP-123", admin_html)
        self.assertIn('"order_number"', admin_html)

    def test_aadhaar_crypto_script_is_served_by_django(self):
        """cPanel Passenger does not serve /static/ unless Django does it."""
        for url_name in ("aadhaar_crypto_js", "form_validation_js"):
            resp = Client().get(reverse(url_name))
            self.assertEqual(resp.status_code, 200)
            self.assertIn("javascript", resp["Content-Type"])
            self.assertGreater(len(resp.content), 100)

        resp = Client().get("/static/js/aadhaar_crypto.js")
        self.assertEqual(resp.status_code, 200)
        if getattr(resp, "streaming", False):
            body = b"".join(resp.streaming_content)
        else:
            body = resp.content
        self.assertIn(b"window.AadhaarCrypto", body)

    def test_templates_contain_validation_wiring(self):
        vendor_client = Client()
        vendor_client.force_login(self.vendor_user)
        resp = vendor_client.get(reverse("vendor_worker_apply_pass"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn(reverse("aadhaar_crypto_js"), html)
        self.assertIn(reverse("form_validation_js"), html)
        for url in [
            reverse("vendor_worker_apply_pass"),
            reverse("vendor_worker_edit", args=[self.worker.pk]),
        ]:
            resp = vendor_client.get(url)
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode()
            self.assertIn("novalidate", html)
            self.assertIn("data-step-error", html)
            self.assertIn("form-validation.js", html)
            self.assertIn("SafePassValidation", html)

        admin_client = Client()
        admin_client.force_login(self.admin_user)
        resp = admin_client.get(reverse("admin_worker_create"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("novalidate", html)
        self.assertIn("data-step-error", html)
        self.assertIn("form-validation.js", html)
        self.assertIn("SafePassValidation", html)
