"""Recompute browser-token lookup digests for existing Aadhaar records.

Aadhaar is encrypted in the browser with JavaScript and stored as a token.
The server stores a deterministic SHA-256 digest of that token for indexed
lookups. This command repairs/backfills that digest without displaying or
decrypting any Aadhaar number.
"""
from django.core.management.base import BaseCommand

from accounts.aadhaar_tokens import lookup_digest, normalize_token, token_last4
from accounts.models import VendorProfile, Worker


class Command(BaseCommand):
    help = "Backfill SHA-256 lookup digests for browser-encrypted Aadhaar tokens."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Check records without saving any changes.",
        )

    def handle(self, *args, **options):
        dry_run = options["dry_run"]
        total = processed = skipped = failed = 0

        for model in (Worker, VendorProfile):
            for obj in model.objects.exclude(aadhaar_encrypted="").order_by("pk"):
                total += 1
                try:
                    token = normalize_token(obj.aadhaar_encrypted)
                    digest = lookup_digest(token)
                    last4 = token_last4(token)
                except ValueError:
                    failed += 1
                    self.stderr.write(
                        f"{model.__name__} #{obj.pk}: invalid browser token "
                        "(run migrate_aadhaar_to_js for legacy records)."
                    )
                    continue

                if (
                    obj.aadhaar_lookup_hash == digest
                    and obj.aadhaar_last4 == last4
                ):
                    skipped += 1
                    continue

                if not dry_run:
                    obj.aadhaar_lookup_hash = digest
                    obj.aadhaar_last4 = last4
                    obj.save(
                        update_fields=["aadhaar_lookup_hash", "aadhaar_last4"]
                    )
                processed += 1

        self.stdout.write(f"Total token records: {total}")
        self.stdout.write(f"Updated: {processed}")
        self.stdout.write(f"Already current: {skipped}")
        self.stdout.write(f"Failed: {failed}")
        if dry_run:
            self.stdout.write(self.style.WARNING("Dry run: no changes saved."))
        else:
            self.stdout.write(self.style.SUCCESS("Backfill completed."))
