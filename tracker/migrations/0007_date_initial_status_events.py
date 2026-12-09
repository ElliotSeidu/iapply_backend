"""Date each application's automatic first ("applied") timeline entry at the start
of its date_applied instead of the moment the row was created.

Before this, an application entered today for a job applied to last month had its
first event stamped today, so a status change backdated to last week sorted before
it. Only that first event is moved, and only when it would move earlier and stay
before the next event.
"""

from datetime import datetime, time

from django.db import migrations
from django.utils import timezone


def forwards(apps, schema_editor):
    Application = apps.get_model("tracker", "Application")
    StatusEvent = apps.get_model("tracker", "StatusEvent")
    for app in Application.objects.only("id", "date_applied").iterator():
        events = list(
            StatusEvent.objects.filter(application_id=app.id).order_by("occurred_at")[:2]
        )
        if not events or events[0].status != "applied":
            continue
        target = timezone.make_aware(datetime.combine(app.date_applied, time.min))
        first = events[0]
        if target >= first.occurred_at:
            continue
        if len(events) > 1 and target >= events[1].occurred_at:
            continue
        first.occurred_at = target
        first.save(update_fields=["occurred_at"])


class Migration(migrations.Migration):
    dependencies = [
        ("tracker", "0006_application_apply_by_application_contact_email_and_more"),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
