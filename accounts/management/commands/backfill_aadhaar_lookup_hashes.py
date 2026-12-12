
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from accounts.models import Worker


class Command(BaseCommand):
    help = (
        "Backfill keyed Aadhaar lookup hashes for existing workers "
        "without displaying Aadhaar numbers."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Check records without saving any changes.",
        )

    def handle(self, *args, **options):

        dry_run = options["dry_run"]

        encryption_key = getattr(
            settings,
            "AADHAAR_ENCRYPTION_KEY",
            None,
        )

        lookup_key = getattr(
            settings,
            "AADHAAR_LOOKUP_KEY",
            None,
        )

        if not encryption_key:
            raise CommandError(
                "AADHAAR_ENCRYPTION_KEY is not configured."
            )

        if not lookup_key:
            raise CommandError(
                "AADHAAR_LOOKUP_KEY is not configured."
            )

        try:
            cipher = Fernet(encryption_key.encode("utf-8"))
        except Exception:
            raise CommandError(
                "AADHAAR_ENCRYPTION_KEY is invalid."
            )

        lookup_secret = lookup_key.encode("utf-8")

        workers = Worker.objects.exclude(
            aadhaar_encrypted=""
        ).filter(
            aadhaar_lookup_hash=""
        ).order_by("pk")

        total = workers.count()

        processed = 0
        skipped = 0
        failed = 0

        self.stdout.write(
            f"Workers requiring lookup hashes: {total}"
        )

        if dry_run:
            self.stdout.write(
                self.style.WARNING(
                    "DRY RUN: No database records will be changed."
                )
            )

        for worker in workers.iterator(chunk_size=200):

            try:
                # Decrypt only in memory. Never print or log this value.
                aadhaar_number = cipher.decrypt(
                    worker.aadhaar_encrypted.encode("utf-8")
                ).decode("utf-8")

                if (
                    not aadhaar_number.isdigit()
                    or len(aadhaar_number) != 12
                ):
                    skipped += 1
                    self.stderr.write(
                        f"Worker ID {worker.pk}: invalid decrypted data."
                    )
                    continue

                lookup_hash = hmac.new(
                    lookup_secret,
                    aadhaar_number.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()

                if not dry_run:
                    worker.aadhaar_lookup_hash = lookup_hash

                    worker.save(
                        update_fields=["aadhaar_lookup_hash"]
                    )

                processed += 1

            except (InvalidToken, UnicodeDecodeError, ValueError):
                failed += 1

                self.stderr.write(
                    f"Worker ID {worker.pk}: unable to process encrypted data."
                )

        self.stdout.write("")
        self.stdout.write("Backfill summary")
        self.stdout.write("----------------")
        self.stdout.write(f"Total candidates: {total}")
        self.stdout.write(f"Processed: {processed}")
        self.stdout.write(f"Skipped: {skipped}")
        self.stdout.write(f"Failed: {failed}")

        if dry_run:
            self.stdout.write(
                self.style.WARNING(
                    "Dry run completed. No changes were saved."
                )
            )
        elif failed or skipped:
            self.stdout.write(
                self.style.WARNING(
                    "Backfill completed with some records requiring attention."
                )
            )
        else:
            self.stdout.write(
                self.style.SUCCESS(
                    "Aadhaar lookup hash backfill completed successfully."
                )
            )
