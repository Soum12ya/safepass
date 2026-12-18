"""Centralized checks preventing applications for restricted subjects."""
from django.db.models import Q
from ...models import BlacklistRecord, SuspensionRecord


def _subject_query(worker, party):
    query = Q(worker=worker)
    if party is not None:
        query |= Q(party=party)
    return query


def subject_is_blocked(worker, party, start_date, end_date):
    subject = _subject_query(worker, party)
    if BlacklistRecord.objects.filter(is_active=True).filter(subject).exists():
        return True
    return SuspensionRecord.objects.filter(is_active=True).filter(
        subject, start_date__lte=end_date
    ).filter(Q(end_date__isnull=True) | Q(end_date__gte=start_date)).exists()
