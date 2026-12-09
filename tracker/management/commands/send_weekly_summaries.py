"""Email each opted-in user a short summary of their own job search.

Run it once a week from a scheduler, for example:

    python manage.py send_weekly_summaries

It is safe to run more often: a user who received a summary in the last six
days is skipped. Users opt in (and out) in Settings; nobody gets one by default.
"""

from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.mail import send_mail
from django.core.management.base import BaseCommand
from django.utils import timezone

from tracker.models import Application, Reminder

ACTIVE = (Application.Status.APPLIED, Application.Status.OA, Application.Status.INTERVIEW)
MIN_GAP = timedelta(days=6)
WINDOW = timedelta(days=7)
MAX_ITEMS = 10


def _line(app):
    return f"- {app.role_title} at {app.company_name}"


def build_summary(user, now=None):
    """Return the plain-text body for `user`, or None if there is nothing to say."""
    now = now or timezone.now()
    today = timezone.localdate(now)
    apps = Application.objects.filter(user=user)
    total = apps.count()
    if total == 0:
        return None

    week_ago = now - WINDOW
    added = apps.filter(created_at__gte=week_ago).count()
    active = apps.filter(current_status__in=ACTIVE).count()
    stale = [a for a in apps.filter(current_status__in=ACTIVE) if a.is_stale()]
    interviews = apps.filter(interview_at__gte=now, interview_at__lt=now + WINDOW).order_by("interview_at")
    closing = apps.filter(
        apply_by__gte=today, apply_by__lt=today + WINDOW, current_status=Application.Status.APPLIED
    ).order_by("apply_by")
    reminders = (
        Reminder.objects.filter(application__user=user, is_done=False, remind_at__lt=now + WINDOW)
        .select_related("application")
        .order_by("remind_at")
    )

    name = user.first_name or "there"
    lines = [
        f"Hi {name},",
        "",
        "Here is your iApply week.",
        "",
        f"Applications: {total} in total, {active} still active, {added} added in the last 7 days.",
    ]

    def section(title, items, fmt):
        items = list(items[:MAX_ITEMS])
        if items:
            lines.extend(["", title])
            lines.extend(fmt(i) for i in items)

    section(
        "Interviews in the next 7 days:",
        interviews,
        lambda a: f"{_line(a)}, {timezone.localtime(a.interview_at):%a %d %b, %H:%M} (UTC)",
    )
    section("Reminders due:", reminders, lambda r: f"- {r.message} ({r.application.company_name})")
    section("Adverts closing in the next 7 days:", closing, lambda a: f"{_line(a)}, closes {a.apply_by:%a %d %b}")
    section("No movement for 3+ weeks, worth a follow-up:", stale, _line)

    lines.extend([
        "",
        "You are getting this because you turned on the weekly summary in iApply Settings.",
        "Turn it off there at any time.",
    ])
    return "\n".join(lines)


class Command(BaseCommand):
    help = "Send the weekly summary email to users who turned it on."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="Count recipients without sending.")

    def handle(self, *args, dry_run=False, **options):
        now = timezone.now()
        users = get_user_model().objects.filter(is_active=True, weekly_summary=True)
        sent = skipped = failed = 0
        for user in users.iterator():
            if user.last_weekly_summary_at and now - user.last_weekly_summary_at < MIN_GAP:
                skipped += 1
                continue
            body = build_summary(user, now)
            if body is None:
                skipped += 1
                continue
            if not dry_run:
                try:
                    send_mail(
                        subject="Your iApply week",
                        message=body,
                        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", None),
                        recipient_list=[user.email],
                        fail_silently=False,
                    )
                except Exception as exc:  # one bad address must not stop the rest
                    failed += 1
                    self.stderr.write(f"Could not send to user {user.pk}: {exc.__class__.__name__}")
                    continue
                user.last_weekly_summary_at = now
                user.save(update_fields=["last_weekly_summary_at"])
            sent += 1
        verb = "Would send" if dry_run else "Sent"
        self.stdout.write(f"{verb} {sent} summaries; skipped {skipped}; failed {failed}.")
