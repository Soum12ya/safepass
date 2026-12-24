"""Convert legacy Fernet-encrypted Aadhaar fields into browser-encrypted tokens.

Aadhaar encryption now happens in the browser with JavaScript
(``static/js/aadhaar_crypto.js``). Existing database rows that were encrypted
with the old Python/environment-key scheme can be converted with this command
so lookups keep working after removing the environment keys.

The old Fernet key is accepted only as a command-line argument for this
one-time migration and is never stored in the project.
"""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.core.management.base import BaseCommand, CommandError

from accounts.aadhaar_tokens import normalize_token, token_last4, lookup_digest
from accounts.models import VendorProfile, Worker

PASSPHRASE = "safepass-aadhaar-js-v1-2026"


def normalize_aadhaar(value):
    value = (value or "").strip().replace(" ", "").replace("-", "")
    if not value.isascii() or not value.isdigit() or len(value) != 12:
        raise ValueError("A valid 12-digit Aadhaar number is required.")
    return value


def encrypt_for_browser(value):
    """Reproduce static/js/aadhaar_crypto.js encrypt() in Python."""
    aadhaar = normalize_aadhaar(value)
    key = hashlib.sha256(PASSPHRASE.encode("utf-8")).digest()
    iv = hashlib.sha256(aadhaar.encode("utf-8")).digest()[:12]
    ciphertext = AESGCM(key).encrypt(iv, aadhaar.encode("utf-8"), None)
    payload = base64.urlsafe_b64encode(iv + ciphertext).decode("ascii").rstrip("=")
    return f"ja1:{aadhaar[-4:]}:{payload}"


class Command(BaseCommand):
    help = (
        "Convert legacy Aadhaar values to browser-encrypted JavaScript tokens "
        "and recompute lookup digests."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--old-encryption-key",
            dest="old_key",
            default="",
            help="Legacy Fernet key used to decrypt existing aadhaar_encrypted values.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Check records without saving any changes.",
        )

    def handle(self, *args, **options):
        dry_run = options["dry_run"]
        old_key = (options.get("old_key") or "").strip()
        cipher = None
        if old_key:
            try:
                cipher = Fernet(old_key.encode("utf-8"))
            except Exception as exc:
                raise CommandError("Invalid legacy Fernet key.") from exc

        converted = 0
        refreshed = 0
        skipped = 0
        failed = 0

        for model in (Worker, VendorProfile):
            label = model.__name__
            for obj in model.objects.all().order_by("pk"):
                encrypted = (obj.aadhaar_encrypted or "").strip()
                plaintext = (getattr(obj, "aadhaar_number", "") or "").strip()
                new_token = None

                if encrypted.startswith("ja1:"):
                    try:
                        token = normalize_token(encrypted)
                        new_token = token
                        refreshed += 1
                    except ValueError:
                        failed += 1
                        self.stderr.write(
                            f"{label} #{obj.pk}: invalid browser token."
                        )
                        continue
                elif encrypted:
                    if cipher is None:
                        failed += 1
                        self.stderr.write(
                            f"{label} #{obj.pk}: legacy encrypted value needs --old-encryption-key."
                        )
                        continue
                    try:
                        decrypted = cipher.decrypt(encrypted.encode("utf-8")).decode("utf-8")
                        new_token = encrypt_for_browser(decrypted)
                        converted += 1
                    except (InvalidToken, UnicodeDecodeError, ValueError):
                        failed += 1
                        self.stderr.write(
                            f"{label} #{obj.pk}: unable to decrypt legacy Aadhaar value."
                        )
                        continue
                elif plaintext:
                    try:
                        new_token = encrypt_for_browser(plaintext)
                        converted += 1
                    except ValueError:
                        skipped += 1
                        continue
                else:
                    continue

                if dry_run:
                    continue

                obj.aadhaar_encrypted = new_token
                obj.aadhaar_lookup_hash = lookup_digest(new_token)
                obj.aadhaar_last4 = token_last4(new_token)
                update_fields = [
                    "aadhaar_encrypted",
                    "aadhaar_lookup_hash",
                    "aadhaar_last4",
                ]
                if hasattr(obj, "aadhaar_number"):
                    obj.aadhaar_number = ""
                    update_fields.append("aadhaar_number")
                if isinstance(obj, Worker):
                    obj.save(update_fields=update_fields)
                else:
                    obj.save(update_fields=update_fields)

        self.stdout.write("")
        self.stdout.write("Aadhaar JavaScript token migration summary")
        self.stdout.write("------------------------------------------")
        self.stdout.write(f"Converted legacy records: {converted}")
        self.stdout.write(f"Refreshed browser tokens: {refreshed}")
        self.stdout.write(f"Skipped: {skipped}")
        self.stdout.write(f"Failed: {failed}")
        if dry_run:
            self.stdout.write(self.style.WARNING("Dry run: no changes saved."))
        elif failed:
            self.stdout.write(self.style.WARNING("Completed with failures; review messages above."))
        else:
            self.stdout.write(self.style.SUCCESS("Migration completed successfully."))
