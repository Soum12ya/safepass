import base64
import io
import tempfile
from datetime import date, timedelta
from unittest.mock import patch
from urllib.parse import urlparse

from PIL import Image
from django.core import mail
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import (
    EmployeeProfile,
    EntityMaster,
    GatePass,
    GatePassApplication,
    Party,
    TTMaster,
    User,
    VendorProfile,
    Worker,
    WorkerAssignment,
    WorkerDocument,
    WorkerDrivingLicence,
    WorkerMedicalRecord,
    WorkerTraining,
    WorkerVerification,
)


def make_token(last4, fill=b"x"):
    payload = base64.urlsafe_b64encode(fill * 40).decode().rstrip("=")
    return f"ja1:{last4}:{payload}"


def make_test_photo(name="photo.png"):
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), (200, 30, 30)).save(buffer, format="PNG")
    return SimpleUploadedFile(name, buffer.getvalue(), content_type="image/png")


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

    def test_vendor_edit_renewal_removes_purpose_and_enforces_oisd_and_card_validity_script(self):
        client = Client()
        client.force_login(self.vendor_user)
        url = reverse("vendor_worker_edit", args=[self.worker.pk])
        html = client.get(url).content.decode()
        self.assertIn('id="id_renew_pass"', html)
        self.assertIn('id="id_renew_officer"', html)
        self.assertNotIn('id="id_renew_purpose"', html)
        self.assertNotIn('name="renew_purpose"', html)
        self.assertNotIn("Purpose of Entry", html)
        self.assertNotIn("id_renew_purpose", html)
        self.assertIn('id="id_oisd_valid_to"', html)
        self.assertIn("oisdValidityHint", html)
        self.assertIn("getOisdError", html)
        self.assertIn("addDays(fromDate, 30)", html)
        self.assertIn("oisdToInput.value = formatIsoDate(addDays(fromDate, 30))", html)
        self.assertIn("you can extend Valid To manually", html)
        self.assertIn("applyCardTypeValidity", html)
        self.assertIn("type === 'LIMITED'", html)
        self.assertIn("type === 'PERMANENT'", html)
        self.assertIn("months = 1", html)
        self.assertIn("months = 6", html)

    def test_vendor_edit_renewal_without_purpose_uses_default_purpose(self):
        client = Client()
        client.force_login(self.vendor_user)
        post_data = {
            "full_name": "Edited Without Purpose",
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
        }
        resp = client.post(
            reverse("vendor_worker_edit", args=[self.worker.pk]), post_data
        )
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        new_app = GatePassApplication.objects.exclude(pk=self.old_app.pk).latest("pk")
        self.assertEqual(new_app.purpose, self.old_app.purpose)
        self.assertEqual(new_app.renewed_pass_id, self.old_pass.pk)

    def test_oisd_valid_to_defaults_to_30_days_and_can_be_extended_manually(self):
        client = Client()
        client.force_login(self.admin_user)
        oisd_from = date(2026, 1, 15)
        extended_oisd_to = date(2026, 4, 30)
        base_post = self._worker_post_data()
        base_post.update(
            {
                "party": self.party.pk,
                "vendor": self.vendor.pk,
                "card_type": WorkerAssignment.CardTypes.LIMITED,
                "officer": self.employee.pk,
                "valid_from": self.assignment.valid_from.isoformat(),
                "valid_until": self.assignment.valid_until.isoformat(),
                "oisd_valid_from": oisd_from.isoformat(),
                "oisd_valid_to": extended_oisd_to.isoformat(),
            }
        )
        resp = client.post(reverse("admin_worker_create"), base_post)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        self.worker.refresh_from_db()
        self.assertEqual(self.worker.oisd_valid_from, oisd_from)
        self.assertEqual(self.worker.oisd_valid_until, extended_oisd_to)

        invalid_post = dict(base_post)
        invalid_post["full_name"] = "Should Not Save"
        invalid_post["oisd_valid_to"] = date(2026, 1, 14).isoformat()
        resp = client.post(reverse("admin_worker_create"), invalid_post)
        self.assertEqual(resp.status_code, 302)
        self.worker.refresh_from_db()
        self.assertEqual(self.worker.full_name, "Updated Worker Name")
        self.assertEqual(self.worker.oisd_valid_from, oisd_from)
        self.assertEqual(self.worker.oisd_valid_until, extended_oisd_to)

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
        self.assertIn("Skill Option", html)
        self.assertIn("Designation Option", html)


    def _make_second_officer(self):
        user = User.objects.create_user(
            email="officer2@example.com",
            password="pass12345",
            full_name="Officer Two",
            role=User.Roles.EMPLOYEE,
        )
        return EmployeeProfile.objects.create(
            user=user,
            employee_id="EMP002",
            mobile="9123456780",
            is_active=True,
        )

    def _make_worker_with_assignment(self, name, valid_until, worker_type=Worker.WorkerTypes.CONTRACT):
        worker = Worker.objects.create(
            vendor=self.vendor,
            full_name=name,
            father_name="Father",
            date_of_birth=timezone.localdate() - timedelta(days=9000),
            gender=Worker.Gender.MALE,
            blood_group=Worker.BloodGroups.O_POSITIVE,
            mobile="9876511111",
            address="Address",
            worker_type=worker_type,
            designation="Worker",
            joining_date=timezone.localdate() - timedelta(days=30),
        )
        assignment = WorkerAssignment.objects.create(
            worker=worker,
            party=self.party,
            order_number="ORD-SECOND",
            card_type=WorkerAssignment.CardTypes.LIMITED,
            officer_in_charge=self.employee,
            valid_from=timezone.localdate() - timedelta(days=20),
            valid_until=valid_until,
        )
        return worker, assignment

    def test_vendor_worker_edit_prefills_all_data_and_updates_in_place(self):
        officer2 = self._make_second_officer()
        truck = TTMaster.objects.create(
            party=self.party,
            tt_number="MH12VH5678",
            capacity="18T",
            is_active=True,
        )
        self.worker.worker_type = Worker.WorkerTypes.DRIVER
        self.worker.skill_category = "Fitter"
        self.worker.save()
        self.assignment.truck = truck
        self.assignment.officer_in_charge = officer2
        self.assignment.save()
        self.old_app.assigned_officer = officer2
        self.old_app.assignment = self.assignment
        self.old_app.save()
        self.old_pass.application = self.old_app
        self.old_pass.save()
        WorkerDrivingLicence.objects.create(
            worker=self.worker,
            licence_number="DL-VENDOR-OLD",
            issuing_rto="RTO Vendor Old",
            valid_until=timezone.localdate() + timedelta(days=60),
        )
        WorkerMedicalRecord.objects.create(
            worker=self.worker,
            hiv_test_status=WorkerMedicalRecord.TestStatus.COMPLETED,
            hiv_test_date=timezone.localdate() - timedelta(days=2),
            eyesight_result="6/6",
            medical_fitness_from=timezone.localdate() - timedelta(days=1),
            medical_fitness_until=timezone.localdate() + timedelta(days=30),
        )
        WorkerVerification.objects.create(
            worker=self.worker,
            status=WorkerVerification.Status.VERIFIED,
            police_station="Vendor Old Police Station",
            reference_number="PV-VENDOR-OLD",
            valid_from=timezone.localdate() - timedelta(days=1),
            valid_until=timezone.localdate() + timedelta(days=90),
        )

        client = Client()
        client.force_login(self.vendor_user)
        url = reverse("vendor_worker_edit", args=[self.worker.pk])
        page = client.get(url)
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self.assertIn("Edit Worker / Pass", html)
        self.assertIn("ORD-1", html)
        self.assertIn(f'value="{self.assignment.valid_until.isoformat()}"', html)
        self.assertIn(f'<option value="{officer2.pk}" selected>', html)
        self.assertIn("Fitter", html)
        self.assertIn("DL-VENDOR-OLD", html)
        self.assertIn("Vendor Old Police Station", html)
        self.assertIn('value="PV-VENDOR-OLD"', html)
        self.assertIn('id="id_renew_pass"', html)
        self.assertNotIn("Skill Option", html)
        self.assertNotIn("Designation Option", html)

        new_valid_from = timezone.localdate() - timedelta(days=2)
        new_valid_until = timezone.localdate() + timedelta(days=42)
        post_data = self._worker_post_data()
        post_data.update(
            {
                "party": self.party.pk,
                "truck": truck.pk,
                "worker_type": Worker.WorkerTypes.DRIVER,
                "order_number": "ORD-VENDOR-NEW",
                "skill_category": "Welder",
                "card_type": WorkerAssignment.CardTypes.PERMANENT,
                "officer": officer2.pk,
                "valid_from": new_valid_from.isoformat(),
                "valid_until": new_valid_until.isoformat(),
                "dl_number": "DL-VENDOR-NEW",
                "issuing_rto": "RTO Vendor New",
                "dl_valid_until": (timezone.localdate() + timedelta(days=120)).isoformat(),
                "health_checkup_from": (timezone.localdate() - timedelta(days=1)).isoformat(),
                "health_checkup_to": (timezone.localdate() + timedelta(days=30)).isoformat(),
                "eye_sight": "6/9",
                "hiv_test_status": "YES",
                "hiv_test_date": (timezone.localdate() - timedelta(days=3)).isoformat(),
                "police_verification": "YES",
                "police_station": "Vendor New Police Station",
                "pv_ref_number": "PV-VENDOR-NEW",
                "pv_valid_from": timezone.localdate().isoformat(),
                "pv_valid_to": (timezone.localdate() + timedelta(days=180)).isoformat(),
            }
        )
        resp = client.post(url, post_data)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])

        self.worker.refresh_from_db()
        self.assertEqual(self.worker.full_name, "Updated Worker Name")
        self.assertEqual(self.worker.skill_category, "Welder")
        self.assertEqual(WorkerAssignment.objects.filter(worker=self.worker).count(), 1)
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.order_number, "ORD-VENDOR-NEW")
        self.assertEqual(self.assignment.card_type, WorkerAssignment.CardTypes.PERMANENT)
        self.assertEqual(self.assignment.officer_in_charge_id, officer2.pk)
        self.assertEqual(self.assignment.valid_from, new_valid_from)
        self.assertEqual(self.assignment.valid_until, new_valid_until)
        self.old_pass.refresh_from_db()
        self.assertEqual(self.old_pass.valid_from, new_valid_from)
        self.assertEqual(self.old_pass.valid_until, new_valid_until)
        self.old_app.refresh_from_db()
        self.assertEqual(self.old_app.requested_start_date, new_valid_from)
        self.assertEqual(self.old_app.requested_end_date, new_valid_until)
        self.assertEqual(self.old_app.assigned_officer_id, officer2.pk)
        self.assertEqual(WorkerDrivingLicence.objects.filter(worker=self.worker).count(), 1)
        licence = WorkerDrivingLicence.objects.get(worker=self.worker)
        self.assertEqual(licence.licence_number, "DL-VENDOR-NEW")
        self.assertEqual(WorkerMedicalRecord.objects.filter(worker=self.worker).count(), 1)
        medical = WorkerMedicalRecord.objects.get(worker=self.worker)
        self.assertEqual(medical.eyesight_result, "6/9")
        self.assertEqual(medical.hiv_test_status, WorkerMedicalRecord.TestStatus.COMPLETED)
        self.assertEqual(WorkerVerification.objects.filter(worker=self.worker).count(), 1)
        verification = WorkerVerification.objects.get(worker=self.worker)
        self.assertEqual(verification.police_station, "Vendor New Police Station")
        self.assertEqual(verification.reference_number, "PV-VENDOR-NEW")

    def test_admin_worker_edit_prefills_all_data_and_updates_in_place(self):
        officer2 = self._make_second_officer()
        truck = TTMaster.objects.create(
            party=self.party,
            tt_number="MH12AB1234",
            capacity="20T",
            is_active=True,
        )
        self.worker.worker_type = Worker.WorkerTypes.DRIVER
        self.worker.skill_category = "Fitter"
        self.worker.save()
        self.assignment.truck = truck
        self.assignment.officer_in_charge = officer2
        self.assignment.save()
        self.old_app.assigned_officer = officer2
        self.old_app.save()
        self.old_app.assignment = self.assignment
        self.old_app.save()
        self.old_pass.application = self.old_app
        self.old_pass.save()
        WorkerDrivingLicence.objects.create(
            worker=self.worker,
            licence_number="DL-OLD",
            issuing_rto="RTO Old",
            valid_until=timezone.localdate() + timedelta(days=60),
        )
        WorkerMedicalRecord.objects.create(
            worker=self.worker,
            hiv_test_status=WorkerMedicalRecord.TestStatus.COMPLETED,
            hiv_test_date=timezone.localdate() - timedelta(days=2),
            eyesight_result="6/6",
            medical_fitness_from=timezone.localdate() - timedelta(days=1),
            medical_fitness_until=timezone.localdate() + timedelta(days=30),
        )
        WorkerVerification.objects.create(
            worker=self.worker,
            status=WorkerVerification.Status.VERIFIED,
            police_station="Old Police Station",
            reference_number="PV-OLD",
            valid_from=timezone.localdate() - timedelta(days=1),
            valid_until=timezone.localdate() + timedelta(days=90),
        )

        client = Client()
        client.force_login(self.admin_user)
        page = client.get(
            reverse("admin_worker_create") + f"?worker={self.worker.pk}"
        )
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self.assertIn("Edit Worker / Pass", html)
        self.assertIn("ORD-1", html)
        self.assertIn(f'value="{self.assignment.valid_until.isoformat()}"', html)
        self.assertIn(f'<option value="{officer2.pk}" selected>', html)
        self.assertIn(f'<option value="{self.vendor.pk}" selected>', html)
        self.assertIn('value="Fitter"', html)
        self.assertIn("DL-OLD", html)
        self.assertIn("Old Police Station", html)
        self.assertIn('value="PV-OLD"', html)

        new_valid_from = timezone.localdate() - timedelta(days=2)
        new_valid_until = timezone.localdate() + timedelta(days=40)
        post_data = self._worker_post_data()
        post_data.update(
            {
                "party": self.party.pk,
                "vendor": self.vendor.pk,
                "truck": truck.pk,
                "worker_type": Worker.WorkerTypes.DRIVER,
                "order_number": "ORD-NEW",
                "skill_category": "Welder",
                "card_type": WorkerAssignment.CardTypes.PERMANENT,
                "officer": officer2.pk,
                "valid_from": new_valid_from.isoformat(),
                "valid_until": new_valid_until.isoformat(),
                "dl_number": "DL-NEW",
                "issuing_rto": "RTO New",
                "dl_valid_until": (timezone.localdate() + timedelta(days=120)).isoformat(),
                "health_checkup_from": (timezone.localdate() - timedelta(days=1)).isoformat(),
                "health_checkup_to": (timezone.localdate() + timedelta(days=30)).isoformat(),
                "eye_sight": "6/9",
                "hiv_test_status": "YES",
                "hiv_test_date": (timezone.localdate() - timedelta(days=3)).isoformat(),
                "police_verification": "YES",
                "police_station": "New Police Station",
                "pv_ref_number": "PV-NEW",
                "pv_valid_from": timezone.localdate().isoformat(),
                "pv_valid_to": (timezone.localdate() + timedelta(days=180)).isoformat(),
            }
        )
        resp = client.post(reverse("admin_worker_create"), post_data)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])

        self.worker.refresh_from_db()
        self.assertEqual(self.worker.full_name, "Updated Worker Name")
        self.assertEqual(self.worker.skill_category, "Welder")
        self.assertEqual(WorkerAssignment.objects.filter(worker=self.worker).count(), 1)
        self.assignment.refresh_from_db()
        self.assertEqual(self.assignment.order_number, "ORD-NEW")
        self.assertEqual(self.assignment.card_type, WorkerAssignment.CardTypes.PERMANENT)
        self.assertEqual(self.assignment.officer_in_charge_id, officer2.pk)
        self.assertEqual(self.assignment.valid_from, new_valid_from)
        self.assertEqual(self.assignment.valid_until, new_valid_until)
        self.old_pass.refresh_from_db()
        self.assertEqual(self.old_pass.pass_number, "KEEP-123")
        self.assertEqual(self.old_pass.valid_from, new_valid_from)
        self.assertEqual(self.old_pass.valid_until, new_valid_until)
        self.assertTrue(self.old_pass.is_active)
        self.old_app.refresh_from_db()
        self.assertEqual(self.old_app.requested_start_date, new_valid_from)
        self.assertEqual(self.old_app.requested_end_date, new_valid_until)
        self.assertEqual(WorkerDrivingLicence.objects.filter(worker=self.worker).count(), 1)
        licence = WorkerDrivingLicence.objects.get(worker=self.worker)
        self.assertEqual(licence.licence_number, "DL-NEW")
        self.assertEqual(WorkerMedicalRecord.objects.filter(worker=self.worker).count(), 1)
        medical = WorkerMedicalRecord.objects.get(worker=self.worker)
        self.assertEqual(medical.eyesight_result, "6/9")
        self.assertEqual(medical.hiv_test_status, WorkerMedicalRecord.TestStatus.COMPLETED)
        self.assertEqual(WorkerVerification.objects.filter(worker=self.worker).count(), 1)
        verification = WorkerVerification.objects.get(worker=self.worker)
        self.assertEqual(verification.police_station, "New Police Station")
        self.assertEqual(verification.reference_number, "PV-NEW")

    def test_worker_edit_shows_existing_step2_and_step3_data(self):
        today = timezone.localdate()
        oisd_from = today - timedelta(days=10)
        oisd_to = today + timedelta(days=80)
        induction_until = today + timedelta(days=60)
        self.worker.form_j = "YES"
        self.worker.form_h = "NO"
        self.worker.induction_training = "YES"
        self.worker.induction_valid_until = induction_until
        self.worker.save()
        training = WorkerTraining.objects.create(
            worker=self.worker,
            training_type=WorkerTraining.TrainingTypes.OISD,
            training_name="OISD-154",
            valid_from=oisd_from,
            valid_until=oisd_to,
        )
        document = WorkerDocument.objects.create(
            worker=self.worker,
            document_type=WorkerDocument.DocumentTypes.ID_PROOF,
            document=SimpleUploadedFile(
                "existing-proof.pdf",
                b"%PDF-1.4 existing proof",
                content_type="application/pdf",
            ),
            original_filename="existing-proof.pdf",
        )

        for client_user, url_name, doc_url_name, photo_url_name in [
            (
                self.vendor_user,
                "vendor_worker_edit",
                "vendor_worker_document_download",
                "vendor_worker_photo",
            ),
            (
                self.admin_user,
                "admin_worker_create",
                "admin_worker_document_download",
                "admin_worker_photo",
            ),
        ]:
            client = Client()
            client.force_login(client_user)
            if url_name == "admin_worker_create":
                url = reverse(url_name) + f"?worker={self.worker.pk}"
            else:
                url = reverse(url_name, args=[self.worker.pk])
            resp = client.get(url)
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode()
            self.assertEqual(resp.context["selected_form_j"], "YES")
            self.assertEqual(resp.context["selected_form_h"], "NO")
            self.assertEqual(resp.context["selected_induction_training"], "YES")
            self.assertEqual(
                resp.context["selected_induction_valid_to"],
                induction_until.isoformat(),
            )
            self.assertEqual(
                resp.context["selected_oisd_from"], oisd_from.isoformat()
            )
            self.assertEqual(resp.context["selected_oisd_to"], oisd_to.isoformat())
            self.assertIn(
                reverse(photo_url_name, args=[self.worker.pk]), html
            )
            self.assertIn("ef-photo-preview", html)
            self.assertIn("existing-proof.pdf", html)
            self.assertIn(
                reverse(doc_url_name, args=[self.worker.pk, document.pk]), html
            )

        new_oisd_from = today - timedelta(days=2)
        new_oisd_to = today + timedelta(days=90)
        post_data = self._worker_post_data()
        post_data.update(
            {
                "party": self.party.pk,
                "vendor": self.vendor.pk,
                "card_type": WorkerAssignment.CardTypes.LIMITED,
                "officer": self.employee.pk,
                "valid_from": self.assignment.valid_from.isoformat(),
                "valid_until": self.assignment.valid_until.isoformat(),
                "form_j": "NO",
                "form_h": "YES",
                "induction_training": "YES",
                "induction_valid_to": induction_until.isoformat(),
                "oisd_valid_from": new_oisd_from.isoformat(),
                "oisd_valid_to": new_oisd_to.isoformat(),
            }
        )
        client = Client()
        client.force_login(self.admin_user)
        resp = client.post(reverse("admin_worker_create"), post_data)
        self.assertEqual(resp.status_code, 302, resp.content[:1000])
        self.worker.refresh_from_db()
        self.assertEqual(self.worker.form_j, "NO")
        self.assertEqual(self.worker.form_h, "YES")
        self.assertEqual(self.worker.induction_training, "YES")
        self.assertEqual(self.worker.induction_valid_until, induction_until)
        self.assertEqual(self.worker.oisd_valid_from, new_oisd_from)
        self.assertEqual(self.worker.oisd_valid_until, new_oisd_to)
        training.refresh_from_db()
        self.assertEqual(training.valid_from, new_oisd_from)
        self.assertEqual(training.valid_until, new_oisd_to)
        self.assertEqual(
            WorkerTraining.objects.filter(
                worker=self.worker,
                training_type=WorkerTraining.TrainingTypes.OISD,
            ).count(),
            1,
        )
        self.assertTrue(
            WorkerDocument.objects.filter(
                worker=self.worker, original_filename="existing-proof.pdf"
            ).exists()
        )

    def test_admin_application_edit_syncs_card_validity_type_order_and_officer(self):
        officer2 = self._make_second_officer()
        client = Client()
        client.force_login(self.admin_user)
        new_from = timezone.localdate() - timedelta(days=1)
        new_until = timezone.localdate() + timedelta(days=15)
        resp = client.post(
            reverse("admin_application_update_renew", args=[self.old_app.pk]),
            {
                "action": "edit",
                "pass_type": GatePassApplication.PassTypes.REGULAR,
                "requested_start_date": new_from.isoformat(),
                "requested_end_date": new_until.isoformat(),
                "assigned_officer": officer2.pk,
                "card_type": WorkerAssignment.CardTypes.PERMANENT,
                "order_number": "ORD-APP-EDIT",
                "purpose": "Edited purpose",
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.old_app.refresh_from_db()
        self.assignment.refresh_from_db()
        self.old_pass.refresh_from_db()
        self.assertEqual(self.old_app.pass_type, GatePassApplication.PassTypes.REGULAR)
        self.assertEqual(self.old_app.purpose, "Edited purpose")
        self.assertEqual(self.old_app.requested_start_date, new_from)
        self.assertEqual(self.old_app.requested_end_date, new_until)
        self.assertEqual(self.old_app.assigned_officer_id, officer2.pk)
        self.assertEqual(self.assignment.valid_from, new_from)
        self.assertEqual(self.assignment.valid_until, new_until)
        self.assertEqual(self.assignment.card_type, WorkerAssignment.CardTypes.PERMANENT)
        self.assertEqual(self.assignment.order_number, "ORD-APP-EDIT")
        self.assertEqual(self.assignment.officer_in_charge_id, officer2.pk)
        self.assertEqual(self.old_pass.valid_from, new_from)
        self.assertEqual(self.old_pass.valid_until, new_until)
        self.assertTrue(self.old_pass.is_active)

        page = client.get(reverse("admin_application_detail", args=[self.old_app.pk]))
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        self.assertIn("Card Valid From", html)
        self.assertIn("Card Valid Upto", html)
        self.assertIn(f'value="{new_from.isoformat()}"', html)
        self.assertIn(f'value="{new_until.isoformat()}"', html)
        self.assertIn('value="ORD-APP-EDIT"', html)
        self.assertIn(f'<option value="{officer2.pk}" selected>', html)
        self.assertIn('value="PERMANENT" selected', html)

    def test_card_list_shows_expired_status_and_validity_filters(self):
        self.assignment.valid_until = timezone.localdate() - timedelta(days=1)
        self.assignment.save()
        self.old_pass.valid_until = timezone.localdate() - timedelta(days=1)
        self.old_pass.save()
        expiring_worker, _ = self._make_worker_with_assignment(
            "Expiring Worker", timezone.localdate() + timedelta(days=3)
        )
        client = Client()
        client.force_login(self.admin_user)
        url = reverse("card_list", args=["contract-worker"])
        html = client.get(url).content.decode()
        self.assertIn("EXPIRED", html)
        self.assertIn("EXPIRING SOON", html)
        self.assertIn("Expiring Worker".upper(), html)

        expired_html = client.get(url, {"validity": "expired"}).content.decode()
        self.assertIn("Old Worker Name".upper(), expired_html)
        self.assertNotIn("Expiring Worker".upper(), expired_html)

        expiring_html = client.get(url, {"validity": "expiring"}).content.decode()
        self.assertIn("Expiring Worker".upper(), expiring_html)
        self.assertNotIn("Old Worker Name".upper(), expiring_html)

        self.assertTrue(self.assignment.is_expired)
        self.assertEqual(self.assignment.validity_status, "EXPIRED")
        self.assertEqual(
            WorkerAssignment.objects.get(worker=expiring_worker).validity_status,
            "EXPIRING",
        )

    def test_admin_dashboard_shows_expired_cards_and_clickable_pass_links(self):
        self.assignment.valid_until = timezone.localdate() - timedelta(days=1)
        self.assignment.save()
        self.old_pass.valid_until = timezone.localdate() - timedelta(days=1)
        self.old_pass.save()
        expiring_worker, _ = self._make_worker_with_assignment(
            "Expiring Worker", timezone.localdate() + timedelta(days=2)
        )
        client = Client()
        client.force_login(self.admin_user)
        resp = client.get(reverse("admin_dashboard"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("EXPIRED / EXPIRING CARD VALIDITY", html)
        self.assertIn("Old Worker Name".upper(), html)
        self.assertIn("Expiring Worker".upper(), html)
        self.assertIn("EXPIRED", html)
        self.assertIn("EXPIRING SOON", html)
        detail_url = reverse("admin_application_detail", args=[self.old_app.pk])
        self.assertIn(f'href="{detail_url}"', html)

    def test_admin_dashboard_shows_latest_five_applications_with_all_statuses(self):
        statuses = [
            GatePassApplication.Status.PENDING,
            GatePassApplication.Status.APPROVED,
            GatePassApplication.Status.REJECTED,
            GatePassApplication.Status.RETURNED,
            GatePassApplication.Status.DRAFT,
        ]
        now = timezone.now()
        created = []
        for index, status in enumerate(statuses):
            application = GatePassApplication.objects.create(
                worker=self.worker,
                assignment=self.assignment,
                assigned_officer=self.employee,
                pass_type=GatePassApplication.PassTypes.REGULAR,
                purpose=f"Dashboard status test {status}",
                requested_start_date=timezone.localdate(),
                requested_end_date=timezone.localdate() + timedelta(days=10),
                status=status,
                submitted_at=now,
            )
            GatePassApplication.objects.filter(pk=application.pk).update(
                created_at=now + timedelta(seconds=index + 1)
            )
            created.append(application)

        client = Client()
        client.force_login(self.admin_user)
        resp = client.get(reverse("admin_dashboard"))
        self.assertEqual(resp.status_code, 200)
        recent_ids = [a.pk for a in resp.context["recent_applications"]]
        self.assertEqual(recent_ids, [a.pk for a in reversed(created)])
        self.assertNotIn(self.old_app.pk, recent_ids)
        html = resp.content.decode()
        self.assertIn("LATEST 5 GATE PASS APPLICATIONS", html)
        for label in [
            "Draft",
            "Pending Approval",
            "Returned for Correction",
            "Approved",
            "Rejected",
        ]:
            self.assertIn(label, html)

    def test_officer_dashboard_lists_all_expired_expiring_cards_with_days_details(self):
        today = timezone.localdate()
        self.assignment.valid_until = today - timedelta(days=12)
        self.assignment.save()
        self.old_pass.valid_until = today - timedelta(days=12)
        self.old_pass.save()
        for index in range(26):
            worker, _ = self._make_worker_with_assignment(
                f"Expired Bulk Worker {index}",
                today - timedelta(days=1 + index),
            )
            self.assertTrue(worker.pk)
        expiring_worker, _ = self._make_worker_with_assignment(
            "Expiring Days Worker", today + timedelta(days=3)
        )

        client = Client()
        client.force_login(self.employee_user)
        resp = client.get(reverse("employee_dashboard"))
        self.assertEqual(resp.status_code, 200)
        expired_rows = resp.context["expired_cards"]
        expiring_rows = resp.context["expiring_cards"]
        self.assertGreaterEqual(len(expired_rows), 27)
        self.assertEqual(resp.context["expired_card_count"], len(expired_rows))
        self.assertEqual(resp.context["expiring_card_count"], len(expiring_rows))
        old_row = next(
            row for row in expired_rows if row["worker"].pk == self.worker.pk
        )
        self.assertEqual(old_row["days_exceeded"], 12)
        self.assertEqual(old_row["valid_until"], today - timedelta(days=12))
        soon_row = next(
            row for row in expiring_rows if row["worker"].pk == expiring_worker.pk
        )
        self.assertEqual(soon_row["days_left"], 3)
        html = resp.content.decode()
        self.assertIn("Expired Bulk Worker 25", html)
        self.assertIn("12 days", html)
        self.assertIn("3 days left", html)
        self.assertIn("officer-due-row", html)
        self.assertIn("Validity Exceeded By:", html)
        self.assertIn("officer-due-detail", html)

    def test_officer_assigned_report_shows_individual_officer_assigned_work(self):
        officer2 = self._make_second_officer()
        worker2, assignment2 = self._make_worker_with_assignment(
            "Officer Two Worker", timezone.localdate() + timedelta(days=10)
        )
        assignment2.officer_in_charge = officer2
        assignment2.save()
        GatePassApplication.objects.create(
            worker=worker2,
            assignment=assignment2,
            assigned_officer=officer2,
            pass_type=GatePassApplication.PassTypes.REGULAR,
            purpose="Officer two assigned pass",
            requested_start_date=timezone.localdate(),
            requested_end_date=timezone.localdate() + timedelta(days=10),
            status=GatePassApplication.Status.PENDING,
            submitted_at=timezone.now(),
        )

        client = Client()
        client.force_login(self.employee_user)
        resp = client.get(
            reverse("operations_reports"),
            {"report": "officer_assigned_report", "generate": "1"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["report_type"], "officer_assigned_report")
        self.assertIn("Days Exceeded / Left", resp.context["columns"])
        officer_rows = resp.context["rows"]
        officer_text = " ".join(" ".join(map(str, row)) for row in officer_rows)
        self.assertIn("Old Worker Name", officer_text)
        self.assertIn("day(s) left", officer_text)
        self.assertNotIn("Officer Two Worker", officer_text)
        self.assertIn("Officer Assigned Report", resp.context["report_title"])

        client.force_login(self.admin_user)
        resp = client.get(
            reverse("operations_reports"),
            {
                "report": "officer_assigned_report",
                "generate": "1",
                "officer": officer2.pk,
            },
        )
        self.assertEqual(resp.status_code, 200)
        admin_text = " ".join(" ".join(map(str, row)) for row in resp.context["rows"])
        self.assertIn("Officer Two Worker", admin_text)
        self.assertNotIn("Old Worker Name", admin_text)
        self.assertIn("Officer Two", resp.context["report_title"])

    def test_vendor_dashboard_recent_applications_shows_all_pass_types_and_order(self):
        for index, pass_type in enumerate(
            [
                GatePassApplication.PassTypes.REGULAR,
                GatePassApplication.PassTypes.VISITOR,
                GatePassApplication.PassTypes.VEHICLE,
            ]
        ):
            GatePassApplication.objects.create(
                worker=self.worker,
                assignment=self.assignment,
                assigned_officer=self.employee,
                pass_type=pass_type,
                purpose=f"Vendor dashboard {pass_type}",
                requested_start_date=timezone.localdate(),
                requested_end_date=timezone.localdate() + timedelta(days=7 + index),
                status=[
                    GatePassApplication.Status.PENDING,
                    GatePassApplication.Status.REJECTED,
                    GatePassApplication.Status.DRAFT,
                ][index],
                submitted_at=timezone.now(),
            )
        client = Client()
        client.force_login(self.vendor_user)
        resp = client.get(reverse("vendor_dashboard"))
        self.assertEqual(resp.status_code, 200)
        recent_types = {
            application.pass_type
            for application in resp.context["recent_applications"]
        }
        self.assertEqual(
            recent_types,
            {
                GatePassApplication.PassTypes.TEMPORARY,
                GatePassApplication.PassTypes.REGULAR,
                GatePassApplication.PassTypes.VISITOR,
                GatePassApplication.PassTypes.VEHICLE,
            },
        )
        html = resp.content.decode()
        self.assertIn("All Pass Types &amp; Statuses", html)
        self.assertIn("Worker Type", html)
        self.assertIn("Tender / Order No", html)
        self.assertIn("ORD-1", html)
        for label in [
            "Temporary Pass",
            "Regular Pass",
            "Visitor Pass",
            "Vehicle-related Pass",
        ]:
            self.assertIn(label, html)
        for status_label in ["Approved", "Pending", "Rejected", "Draft"]:
            self.assertIn(status_label, html)

    def test_officer_dashboard_shows_expired_cards_for_assigned_officer(self):
        self.assignment.valid_until = timezone.localdate() - timedelta(days=1)
        self.assignment.officer_in_charge = self.employee
        self.assignment.save()
        self.old_pass.valid_until = timezone.localdate() - timedelta(days=1)
        self.old_pass.save()
        client = Client()
        client.force_login(self.employee_user)
        resp = client.get(reverse("employee_dashboard"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("EXPIRED / EXPIRING CARD VALIDITY", html)
        self.assertIn("Old Worker Name", html)
        self.assertIn("EXPIRED", html)
        self.assertIn("KEEP-123", html)
        self.assertIn(
            f'href="{reverse("employee_application_detail", args=[self.old_app.pk])}"',
            html,
        )


class MasterFormTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            email="admin@example.com",
            password="pass12345",
            full_name="Admin User",
            role=User.Roles.ADMIN,
        )

    def test_entity_form_has_only_sap_code_and_name(self):
        from accounts.forms import EntityMasterForm

        form = EntityMasterForm()
        self.assertEqual(list(form.fields), ["code", "name"])
        self.assertEqual(form.fields["code"].label, "SAP Code")

        form = EntityMasterForm(data={"code": "SAP-100", "name": "Entity One"})
        self.assertTrue(form.is_valid(), form.errors)
        entity = form.save()
        self.assertEqual(entity.category, EntityMaster.Categories.OTHER)
        self.assertEqual(entity.code, "SAP-100")

    def test_party_form_category_type_uses_entity_master(self):
        from accounts.forms import PartyForm

        entity = EntityMaster.objects.create(
            category=EntityMaster.Categories.OTHER,
            code="SAP-200",
            name="Entity Two",
        )
        form = PartyForm()
        self.assertEqual(form.fields["category_entity"].label, "Category Type")
        self.assertIn(entity, form.fields["category_entity"].queryset)

        form = PartyForm(
            data={
                "category_entity": entity.pk,
                "sap_code": "SAP-300",
                "name": "Party One",
                "email": "",
                "phone": "",
                "party_type": Party.PartyTypes.CONTRACTOR,
                "address": "Party address",
                "is_active": "on",
            }
        )
        self.assertTrue(form.is_valid(), form.errors)
        party = form.save()
        self.assertEqual(party.category_entity_id, entity.pk)
        self.assertEqual(party.category_type, Party.Categories.OTHER)

    def test_entity_and_party_pages_render_new_fields(self):
        EntityMaster.objects.create(
            category=EntityMaster.Categories.OTHER,
            code="SAP-400",
            name="Entity Four",
        )
        client = Client()
        client.force_login(self.admin)

        resp = client.get(reverse("entity_add"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("SAP Code", html)
        self.assertIn('name="code"', html)
        self.assertIn('name="name"', html)
        self.assertNotIn('name="category"', html)

        resp = client.get(reverse("party_add"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Category Type", html)
        self.assertIn("Entity Four", html)
        self.assertIn('name="category_entity"', html)

    def test_entity_list_search_filters_by_sap_code_and_name(self):
        EntityMaster.objects.create(
            category=EntityMaster.Categories.OTHER,
            code="SAP-A1",
            name="Alpha Entity",
        )
        EntityMaster.objects.create(
            category=EntityMaster.Categories.OTHER,
            code="SAP-B2",
            name="Beta Entity",
        )
        client = Client()
        client.force_login(self.admin)

        resp = client.get(reverse("entity_list"), {"q": "SAP-A1"})
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Alpha Entity", html)
        self.assertNotIn("Beta Entity", html)
        self.assertNotIn('name="category"', html)
        self.assertIn("Create Entity", html)
        self.assertIn(reverse("entity_add"), html)

        resp = client.get(reverse("entity_list"), {"q": "Beta"})
        html = resp.content.decode()
        self.assertIn("Beta Entity", html)
        self.assertNotIn("Alpha Entity", html)


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend"
)
class PartyRegistrationFlowTests(TestCase):
    def setUp(self):
        mail.outbox.clear()
        self.admin = User.objects.create_user(
            email="admin@example.com",
            password="pass12345",
            full_name="Admin User",
            role=User.Roles.ADMIN,
        )
        self.category = EntityMaster.objects.create(
            category=EntityMaster.Categories.OTHER,
            code="SAP-E1",
            name="Category One",
            is_active=True,
        )
        self.party = Party.objects.create(
            category_type=Party.Categories.OTHER,
            category_entity=self.category,
            sap_code="SAP-P1",
            name="Party Alpha",
            email="party@example.com",
            phone="9876543210",
            party_type=Party.PartyTypes.CONTRACTOR,
            address="Plant Road, Karnal",
            is_active=True,
        )
        self.inactive_party = Party.objects.create(
            category_type=Party.Categories.OTHER,
            sap_code="SAP-P2",
            name="Inactive Party",
            is_active=False,
        )

    def _register_data(self, email="newvendor@example.com", party=None):
        return {
            "party": (party or self.party).pk,
            "contact_person": "New Contact",
            "email": email,
            "mobile": "9876501234",
            "password1": "Secret@123",
            "password2": "Secret@123",
        }

    def test_register_page_lists_active_parties_and_party_info(self):
        client = Client()
        resp = client.get(reverse("register_vendor"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertNotIn("Select Party", html)
        self.assertIn("SAP Code", html)
        self.assertIn("Party Alpha", html)
        self.assertIn("SAP-P1", html)
        self.assertNotIn("Inactive Party", html)
        self.assertIn("partySapCode", html)
        self.assertIn("partySapCodeList", html)
        self.assertIn("partyCategoryType", html)
        self.assertIn("partyName", html)
        self.assertIn("name=\"designation\"", html)
        self.assertIn("name=\"registration_number\"", html)
        self.assertNotIn("supporting_documents", html)
        self.assertIn("Category One", html)
        self.assertIn("novalidate", html)
        self.assertIn("SafePassValidation", html)
        self.assertNotIn("aadhaar_number", html)
        self.assertNotIn("company_name", html)

    def test_registration_links_existing_party_without_creating_new_party(self):
        client = Client()
        resp = client.post(reverse("register_vendor"), self._register_data())
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("login"))

        user = User.objects.get(email="newvendor@example.com")
        self.assertEqual(user.role, User.Roles.VENDOR)
        profile = user.vendor_profile
        self.assertEqual(profile.status, VendorProfile.Status.PENDING)
        self.assertEqual(profile.company_name, self.party.name)
        self.assertEqual(list(profile.parties.all()), [self.party])
        self.assertEqual(profile.vendor_code, f"IOCL-KBP-V{profile.pk:05d}")
        self.assertIsNone(self.party.__class__.objects.get(pk=self.party.pk).vendor_id)
        self.assertEqual(Party.objects.count(), 2)  # seeded active + inactive only

    def test_registration_saves_designation_and_registration_number(self):
        client = Client()
        data = self._register_data(email="details@example.com")
        data["designation"] = "Site Supervisor"
        data["registration_number"] = "REG-2026-001"
        resp = client.post(reverse("register_vendor"), data)
        self.assertEqual(resp.status_code, 302)

        profile = User.objects.get(email="details@example.com").vendor_profile
        self.assertEqual(profile.designation, "Site Supervisor")
        self.assertEqual(profile.registration_number, "REG-2026-001")

    def test_multiple_user_ids_can_register_under_same_party(self):
        client = Client()
        resp1 = client.post(
            reverse("register_vendor"),
            self._register_data(email="user1@example.com"),
        )
        self.assertEqual(resp1.status_code, 302)
        resp2 = client.post(
            reverse("register_vendor"),
            self._register_data(email="user2@example.com"),
        )
        self.assertEqual(resp2.status_code, 302)

        users = User.objects.filter(email__in=["user1@example.com", "user2@example.com"])
        self.assertEqual(users.count(), 2)
        for user in users:
            self.assertEqual(list(user.vendor_profile.parties.all()), [self.party])
        self.assertEqual(Party.objects.count(), 2)

        # Party list sync must not create duplicate Party rows for linked vendors.
        self.party.vendor = users.first().vendor_profile
        self.party.save(update_fields=["vendor"])
        admin_client = Client()
        admin_client.force_login(self.admin)
        resp = admin_client.get(reverse("party_list"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(Party.objects.count(), 2)

    def test_registration_rejects_duplicate_email_and_inactive_party(self):
        User.objects.create_user(
            email="taken@example.com",
            password="pass12345",
            full_name="Existing",
            role=User.Roles.VENDOR,
        )
        client = Client()
        resp = client.post(
            reverse("register_vendor"),
            self._register_data(email="taken@example.com"),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(User.objects.filter(email="taken@example.com").count(), 1)

        resp = client.post(
            reverse("register_vendor"),
            self._register_data(email="other@example.com", party=self.inactive_party),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(User.objects.filter(email="other@example.com").exists())

    def test_registration_sends_activation_email_and_link_activates_login(self):
        client = Client()
        resp = client.post(
            reverse("register_vendor"),
            self._register_data(email="verify@example.com"),
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)

        message = mail.outbox[0]
        self.assertIn("support@safepass.subhita.com", message.from_email)
        self.assertEqual(message.to, ["verify@example.com"])
        self.assertIn("Verify your SafePass vendor account", message.subject)
        self.assertIn("Party Alpha", message.body)
        self.assertIn("New Contact", message.body)
        self.assertIn("/register/activate/", message.body)
        self.assertIn("Verify Email", message.alternatives[0][0])

        user = User.objects.get(email="verify@example.com")
        self.assertEqual(user.vendor_profile.status, VendorProfile.Status.PENDING)

        activation_url = None
        for line in message.body.splitlines():
            if "/register/activate/" in line:
                activation_url = line.strip()
                break
        self.assertIsNotNone(activation_url)
        activation_path = urlparse(activation_url).path

        activated = client.get(activation_path)
        self.assertEqual(activated.status_code, 302)
        self.assertEqual(activated.url, reverse("vendor_dashboard"))

        user.refresh_from_db()
        user.vendor_profile.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(user.vendor_profile.status, VendorProfile.Status.ACTIVE)
        self.assertEqual(
            user.vendor_profile.review_remarks, "Email address verified by vendor."
        )

        dashboard = client.get(reverse("vendor_dashboard"))
        self.assertEqual(dashboard.status_code, 200)

        # The same link cannot be reused after login (token is single-use).
        reused = Client().get(activation_path)
        self.assertEqual(reused.status_code, 302)
        self.assertEqual(reused.url, reverse("login"))

    def test_invalid_activation_link_keeps_vendor_pending(self):
        client = Client()
        client.post(
            reverse("register_vendor"),
            self._register_data(email="invalidlink@example.com"),
        )
        user = User.objects.get(email="invalidlink@example.com")
        from django.utils.http import urlsafe_base64_encode
        from django.utils.encoding import force_bytes

        uid = urlsafe_base64_encode(force_bytes(user.pk))
        resp = client.get(
            reverse("activate_vendor", args=[uid, "tampered-token"])
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("login"))
        user.vendor_profile.refresh_from_db()
        self.assertEqual(user.vendor_profile.status, VendorProfile.Status.PENDING)

    def test_activation_email_failure_keeps_registered_account(self):
        client = Client()
        with patch(
            "accounts.views.send_vendor_activation_email",
            side_effect=Exception("smtp down"),
        ):
            resp = client.post(
                reverse("register_vendor"),
                self._register_data(email="mailfail@example.com"),
            )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse("login"))
        user = User.objects.get(email="mailfail@example.com")
        self.assertEqual(user.vendor_profile.status, VendorProfile.Status.PENDING)
        self.assertEqual(list(user.vendor_profile.parties.all()), [self.party])

    def test_admin_add_user_ids_under_party(self):
        client = Client()
        client.force_login(self.admin)

        resp = client.get(reverse("party_add_user", args=[self.party.pk]))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Party Alpha", html)
        self.assertIn("SAP-P1", html)
        self.assertIn('name="email"', html)
        self.assertIn('name="password"', html)

        for email, name in [
            ("adminuser1@example.com", "Admin User One"),
            ("adminuser2@example.com", "Admin User Two"),
        ]:
            resp = client.post(
                reverse("party_add_user", args=[self.party.pk]),
                {
                    "full_name": name,
                    "email": email,
                    "mobile": "9876512345",
                    "password": "Secret@123",
                },
            )
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.url, reverse("party_detail", args=[self.party.pk]))

        users = User.objects.filter(
            email__in=["adminuser1@example.com", "adminuser2@example.com"]
        ).select_related("vendor_profile")
        self.assertEqual(users.count(), 2)
        for user in users:
            profile = user.vendor_profile
            self.assertEqual(profile.status, VendorProfile.Status.ACTIVE)
            self.assertEqual(list(profile.parties.all()), [self.party])

        detail = client.get(reverse("party_detail", args=[self.party.pk]))
        self.assertEqual(detail.status_code, 200)
        html = detail.content.decode()
        self.assertIn("adminuser1@example.com", html)
        self.assertIn("adminuser2@example.com", html)
        self.assertIn("Add User ID", html)
        self.assertIn(reverse("party_add_user", args=[self.party.pk]), html)

    def test_admin_vendor_create_uses_existing_party(self):
        client = Client()
        client.force_login(self.admin)
        resp = client.get(reverse("admin_vendor_create"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Party Alpha", html)
        self.assertIn("adminPartySapCode", html)

        resp = client.post(
            reverse("admin_vendor_create"),
            self._register_data(email="createdbyadmin@example.com"),
        )
        self.assertEqual(resp.status_code, 302)
        user = User.objects.get(email="createdbyadmin@example.com")
        profile = user.vendor_profile
        self.assertEqual(profile.status, VendorProfile.Status.ACTIVE)
        self.assertEqual(list(profile.parties.all()), [self.party])
        self.party.refresh_from_db()
        self.assertEqual(self.party.vendor_id, profile.pk)
        self.assertEqual(Party.objects.count(), 2)

    def test_admin_approval_of_party_registration_does_not_duplicate_party(self):
        client = Client()
        client.post(
            reverse("register_vendor"),
            self._register_data(email="approval@example.com"),
        )
        user = User.objects.get(email="approval@example.com")
        admin_client = Client()
        admin_client.force_login(self.admin)
        resp = admin_client.post(
            reverse("admin_review_vendor", args=[user.vendor_profile.pk]),
            {"decision": "APPROVED", "remarks": "Verified"},
        )
        self.assertEqual(resp.status_code, 302)
        user.vendor_profile.refresh_from_db()
        self.assertEqual(user.vendor_profile.status, VendorProfile.Status.ACTIVE)
        self.assertEqual(list(user.vendor_profile.parties.all()), [self.party])
        self.assertEqual(Party.objects.count(), 2)

    def test_vendor_worker_apply_pass_form_auto_shows_linked_party(self):
        vendor_user = User.objects.create_user(
            email="vendorlinked@example.com",
            password="pass12345",
            full_name="Linked Vendor",
            role=User.Roles.VENDOR,
        )
        profile = VendorProfile.objects.create(
            user=vendor_user,
            vendor_code="V-LINKED",
            company_name=self.party.name,
            contact_person="Linked Vendor",
            mobile="9876543210",
            address="Plant Road",
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
        )
        profile.parties.add(self.party)

        client = Client()
        client.force_login(vendor_user)
        resp = client.get(reverse("vendor_worker_apply_pass"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Party Alpha", html)
        self.assertIn("SAP-P1", html)
        self.assertIn(f'data-auto-party-id="{self.party.pk}"', html)

    def test_login_link_text_changed_to_register_vendor_id(self):
        resp = Client().get(reverse("login"))
        html = resp.content.decode()
        self.assertIn("Register your Vendor ID", html)
        self.assertNotIn("Register your company", html)
        self.assertIn(reverse("register_vendor"), html)

    def _make_party_vendor_user(self, email, vendor_code):
        user = User.objects.create_user(
            email=email,
            password="pass12345",
            full_name=vendor_code,
            role=User.Roles.VENDOR,
        )
        profile = VendorProfile.objects.create(
            user=user,
            vendor_code=vendor_code,
            company_name=self.party.name,
            contact_person=vendor_code,
            mobile="9876543210",
            address="Plant Road",
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
        )
        profile.parties.add(self.party)
        return user

    def test_worker_form_card_type_has_only_limited_and_permanent(self):
        self.assertEqual(
            list(WorkerAssignment.CardTypes.choices),
            [
                ("LIMITED", "Limited"),
                ("PERMANENT", "Permanent"),
            ],
        )
        user = self._make_party_vendor_user("cardtypes@example.com", "V-CARD")
        client = Client()
        client.force_login(user)
        resp = client.get(reverse("vendor_worker_apply_pass"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn('<option value="LIMITED">Limited</option>', html)
        self.assertIn('<option value="PERMANENT">Permanent</option>', html)
        self.assertNotIn('<option value="TEMPORARY">Temporary</option>', html)

    def test_worker_form_layout_redesigned_with_hiv_and_no_gate_pass_section(self):
        user = self._make_party_vendor_user("layout@example.com", "V-LAYOUT")
        client = Client()
        client.force_login(user)
        resp = client.get(reverse("vendor_worker_apply_pass"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()

        step1 = html.index('data-step="1"')
        step2 = html.index('data-step="2"')
        step3 = html.index('data-step="3"')

        # Order No moved into Step 1 only.
        self.assertTrue(step1 < html.index('id="orderNumberInput"') < step2)
        self.assertEqual(html.count('name="order_number"'), 1)

        # HIV test select + date in Step 2, date disabled until Yes is selected.
        self.assertTrue(step2 < html.index('id="hivTestSelect"') < step3)
        self.assertTrue(step2 < html.index('id="hivTestDateInput"') < step3)
        self.assertIn('name="hiv_test_status"', html)
        self.assertIn('name="hiv_test_date"', html)
        self.assertIn('hivTestDateInput.disabled = !isYes', html)

        # Card validity and card type remain in Step 2; top Aadhaar bar only has the ID input.
        self.assertTrue(step2 < html.index('id="validFromInput"') < step3)
        self.assertTrue(step2 < html.index('id="validUntilInput"') < step3)
        self.assertTrue(step2 < html.index('id="cardTypeSelect"') < step3)
        self.assertNotIn('topCardType', html)
        self.assertNotIn('topIssueDate', html)

        # Gate Pass Application section removed from Step 3.
        self.assertNotIn('GATE PASS APPLICATION', html)
        self.assertNotIn('id="applyPassToggle"', html)
        self.assertNotIn('id="passFieldsWrap"', html)
        self.assertNotIn('name="apply_pass_now"', html)

    def test_worker_create_saves_hiv_test_and_medical_record(self):
        media_dir = tempfile.TemporaryDirectory()
        self.addCleanup(media_dir.cleanup)
        override = override_settings(MEDIA_ROOT=media_dir.name)
        override.enable()
        self.addCleanup(override.disable)

        user = self._make_party_vendor_user("hivsave@example.com", "V-HIV")
        officer_user = User.objects.create_user(
            email="officerhiv@example.com",
            password="pass12345",
            full_name="HIV Officer",
            role=User.Roles.EMPLOYEE,
        )
        officer = EmployeeProfile.objects.create(
            user=officer_user,
            employee_id="EMP-HIV",
            mobile="9123456799",
            is_active=True,
        )
        today = timezone.localdate()
        client = Client()
        client.force_login(user)
        resp = client.post(
            reverse("vendor_worker_apply_pass"),
            {
                "aadhaar_encrypted": make_token("5678", b"z"),
                "party": self.party.pk,
                "worker_type": Worker.WorkerTypes.CONTRACT,
                "full_name": "HIV Test Worker",
                "father_name": "HIV Father",
                "date_of_birth": (today - timedelta(days=10000)).isoformat(),
                "gender": Worker.Gender.MALE,
                "blood_group": Worker.BloodGroups.O_POSITIVE,
                "mobile": "9876511111",
                "address": "Plant Road",
                "designation": "Helper",
                "joining_date": (today - timedelta(days=20)).isoformat(),
                "photo": make_test_photo(),
                "order_number": "ORD-HIV-1",
                "officer": officer.pk,
                "valid_from": today.isoformat(),
                "valid_until": (today + timedelta(days=30)).isoformat(),
                "card_type": WorkerAssignment.CardTypes.LIMITED,
                "eye_sight": "OK",
                "eye_checkup_date": today.isoformat(),
                "health_checkup_from": today.isoformat(),
                "health_checkup_to": (today + timedelta(days=10)).isoformat(),
                "hiv_test_status": "YES",
                "hiv_test_date": today.isoformat(),
            },
        )
        self.assertEqual(resp.status_code, 302)
        worker = Worker.objects.get(full_name="HIV Test Worker")
        assignment = worker.assignments.first()
        self.assertEqual(assignment.order_number, "ORD-HIV-1")
        medical = worker.medical_records.first()
        self.assertIsNotNone(medical)
        self.assertEqual(
            medical.hiv_test_status, WorkerMedicalRecord.TestStatus.COMPLETED
        )
        self.assertEqual(medical.hiv_test_date, today)
        self.assertEqual(medical.eyesight_result, "OK")

    def test_worker_create_without_hiv_marks_not_required(self):
        media_dir = tempfile.TemporaryDirectory()
        self.addCleanup(media_dir.cleanup)
        override = override_settings(MEDIA_ROOT=media_dir.name)
        override.enable()
        self.addCleanup(override.disable)

        user = self._make_party_vendor_user("hivno@example.com", "V-HIVNO")
        officer_user = User.objects.create_user(
            email="officerhivno@example.com",
            password="pass12345",
            full_name="HIV Officer No",
            role=User.Roles.EMPLOYEE,
        )
        officer = EmployeeProfile.objects.create(
            user=officer_user,
            employee_id="EMP-HIVNO",
            mobile="9123456798",
            is_active=True,
        )
        today = timezone.localdate()
        client = Client()
        client.force_login(user)
        resp = client.post(
            reverse("vendor_worker_apply_pass"),
            {
                "aadhaar_encrypted": make_token("9999", b"y"),
                "party": self.party.pk,
                "worker_type": Worker.WorkerTypes.CONTRACT,
                "full_name": "No HIV Worker",
                "father_name": "No HIV Father",
                "date_of_birth": (today - timedelta(days=10000)).isoformat(),
                "gender": Worker.Gender.FEMALE,
                "blood_group": Worker.BloodGroups.A_POSITIVE,
                "mobile": "9876522222",
                "address": "Plant Road",
                "designation": "Helper",
                "joining_date": (today - timedelta(days=20)).isoformat(),
                "photo": make_test_photo(),
                "order_number": "ORD-HIV-2",
                "officer": officer.pk,
                "valid_from": today.isoformat(),
                "valid_until": (today + timedelta(days=30)).isoformat(),
                "card_type": WorkerAssignment.CardTypes.PERMANENT,
                "hiv_test_status": "NO",
                "hiv_test_date": today.isoformat(),
            },
        )
        self.assertEqual(resp.status_code, 302)
        worker = Worker.objects.get(full_name="No HIV Worker")
        medical = worker.medical_records.first()
        self.assertIsNotNone(medical)
        self.assertEqual(
            medical.hiv_test_status, WorkerMedicalRecord.TestStatus.NOT_REQUIRED
        )
        self.assertIsNone(medical.hiv_test_date)

    def test_party_trucks_visible_to_all_linked_party_users(self):
        user1 = self._make_party_vendor_user("partyuser1@example.com", "V-PARTY1")
        user2 = self._make_party_vendor_user("partyuser2@example.com", "V-PARTY2")
        self.party.vendor = user1.vendor_profile
        self.party.save(update_fields=["vendor"])

        c1 = Client()
        c1.force_login(user1)
        resp = c1.post(
            reverse("tt_add"),
            {
                "party": self.party.pk,
                "tt_number": "TT-9001",
                "capacity": "12 KL",
                "is_active": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        truck = TTMaster.objects.get(tt_number="TT-9001")
        self.assertEqual(truck.party_id, self.party.pk)

        for user in (user1, user2):
            client = Client()
            client.force_login(user)
            listing = client.get(reverse("tt_list"))
            self.assertEqual(listing.status_code, 200)
            html = listing.content.decode()
            self.assertIn("TT-9001", html)
            self.assertIn("Party Alpha", html)
            self.assertIn("SAP-P1", html)

            ajax = client.get(reverse("party_trucks_ajax", args=[self.party.pk]))
            self.assertEqual(ajax.status_code, 200)
            data = ajax.json()
            self.assertTrue(data["success"])
            self.assertEqual(
                [row["tt_number"] for row in data["trucks"]],
                ["TT-9001"],
            )

            form = client.get(reverse("vendor_worker_apply_pass"))
            self.assertEqual(form.status_code, 200)
            form_html = form.content.decode()
            self.assertIn("Party Alpha", form_html)
            self.assertIn("SAP-P1", form_html)
            self.assertIn(f'data-auto-party-id="{self.party.pk}"', form_html)
            self.assertIn("truckSelect", form_html)
            self.assertIn("TT-9001", form_html)
            self.assertIn(reverse("party_trucks_ajax", args=[0]), form_html)

            add_page = client.get(reverse("tt_add"))
            self.assertEqual(add_page.status_code, 200)
            add_html = add_page.content.decode()
            self.assertIn("Party Alpha", add_html)
            self.assertIn("SAP-P1", add_html)

    def test_vendor_with_multiple_parties_can_select_party_and_tt(self):
        user = self._make_party_vendor_user("multiparty@example.com", "V-MULTI")
        second = Party.objects.create(
            category_type=Party.Categories.OTHER,
            category_entity=self.category,
            sap_code="SAP-P3",
            name="Party Beta",
            is_active=True,
        )
        user.vendor_profile.parties.add(second)
        TTMaster.objects.create(party=self.party, tt_number="TT-A1", is_active=True)
        TTMaster.objects.create(party=second, tt_number="TT-B1", is_active=True)

        client = Client()
        client.force_login(user)
        resp = client.get(reverse("vendor_worker_apply_pass"))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        self.assertIn("Party Alpha", html)
        self.assertIn("Party Beta", html)
        self.assertIn("SAP-P3", html)
        for party in (self.party, second):
            ajax = client.get(reverse("party_trucks_ajax", args=[party.pk]))
            self.assertEqual(ajax.status_code, 200)
            self.assertEqual(len(ajax.json()["trucks"]), 1)
        self.assertIn("Limited", html)
        self.assertIn("Permanent", html)
        self.assertNotIn('<option value="TEMPORARY">Temporary</option>', html)
        # The initial truck list comes from the preselected party only.
        self.assertIn("TT-A1", html)
        self.assertNotIn("TT-B1", html)

        # A user not linked to the party cannot read its trucks.
        outsider = User.objects.create_user(
            email="outsider@example.com",
            password="pass12345",
            full_name="Outsider",
            role=User.Roles.VENDOR,
        )
        VendorProfile.objects.create(
            user=outsider,
            vendor_code="V-OUT",
            company_name="Outsider Co",
            contact_person="Outsider",
            mobile="9876543210",
            address="Address",
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
        )
        outsider_client = Client()
        outsider_client.force_login(outsider)
        denied = outsider_client.get(reverse("party_trucks_ajax", args=[self.party.pk]))
        self.assertEqual(denied.status_code, 404)


class MobileNavigationTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            email="mobileadmin@example.com",
            password="pass12345",
            full_name="Mobile Admin",
            role=User.Roles.ADMIN,
        )
        self.employee_user = User.objects.create_user(
            email="mobileofficer@example.com",
            password="pass12345",
            full_name="Mobile Officer",
            role=User.Roles.EMPLOYEE,
        )
        EmployeeProfile.objects.create(
            user=self.employee_user,
            employee_id="EMP-MOB",
            mobile="9123456789",
            is_active=True,
        )
        self.vendor_user = User.objects.create_user(
            email="mobilevendor@example.com",
            password="pass12345",
            full_name="Mobile Vendor",
            role=User.Roles.VENDOR,
        )
        VendorProfile.objects.create(
            user=self.vendor_user,
            vendor_code="V-MOB",
            company_name="Mobile Vendor Co",
            contact_person="Mobile Vendor",
            mobile="9876543210",
            address="Address",
            company_type=VendorProfile.CompanyTypes.PROPRIETORSHIP,
            status=VendorProfile.Status.ACTIVE,
        )

    def test_mobile_sidebar_trigger_is_present_on_all_portals(self):
        for user, url_name in [
            (self.admin, "admin_dashboard"),
            (self.employee_user, "employee_dashboard"),
            (self.vendor_user, "vendor_dashboard"),
        ]:
            client = Client()
            client.force_login(user)
            resp = client.get(reverse(url_name))
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode()
            self.assertIn('id="mobileSidebarTrigger"', html)
            self.assertIn('aria-controls="adminSidebar"', html)
            self.assertIn('id="adminSidebar"', html)
            self.assertIn('id="mobileSidebarClose"', html)
            self.assertIn('id="mobileSidebarBackdrop"', html)
            self.assertIn("mobile-sidebar-close", html)
            # The inline mobile layout fix must not hide the drawer again.
            self.assertNotRegex(
                html,
                r"body\.admin-shell-body\s+\.admin-sidebar\s*\{[^}]*display\s*:\s*none",
            )

    def test_mobile_sidebar_css_contains_drawer_rules(self):
        from django.contrib.staticfiles import finders

        css_path = finders.find("css/admin.css")
        self.assertIsNotNone(css_path)
        with open(css_path, encoding="utf-8") as handle:
            css = handle.read()
        self.assertIn(".mobile-menu-trigger", css)
        self.assertIn(".mobile-sidebar-backdrop", css)
        self.assertIn(".admin-sidebar.is-open", css)
        self.assertIn("translateX(-105%)", css)

        app_css_path = finders.find("css/app.css")
        self.assertIsNotNone(app_css_path)
        with open(app_css_path, encoding="utf-8") as handle:
            app_css = handle.read()
        # No legacy rule may hide the sidebar once it became a mobile drawer.
        self.assertNotRegex(
            app_css,
            r"body\.admin-shell-body\s+\.admin-sidebar\s*\{[^}]*display\s*:\s*none",
        )
        self.assertIn("body:not(.admin-shell-body) input", app_css)
