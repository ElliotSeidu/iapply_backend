from datetime import timedelta
import re

from django.utils import timezone
from rest_framework import serializers

from .models import Application, Reminder, StatusEvent, start_of_day

_DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:")
_MAX_FUTURE = timedelta(days=730)


def _later_events(application):
    """Status events after the automatic first ("applied") entry."""
    return application.status_events.order_by("occurred_at")[1:]


class StatusEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = StatusEvent
        fields = ["id", "status", "occurred_at", "notes"]
        read_only_fields = ["id"]


class ReminderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Reminder
        fields = [
            "id",
            "application",
            "remind_at",
            "message",
            "is_done",
            "is_auto_generated",
        ]
        read_only_fields = ["id", "is_auto_generated"]

    def validate_application(self, value):
        request = self.context.get("request")
        if request and getattr(request, "user", None) and value.user_id != request.user.id:
            raise serializers.ValidationError("Invalid application.")
        return value

    def validate_remind_at(self, value):
        """Reject reminders set more than 2 years in the future."""
        max_future = timezone.localdate() + timedelta(days=730)
        remind_date = value.date() if hasattr(value, 'date') else value
        if remind_date > max_future:
            raise serializers.ValidationError(
                "Reminder date cannot be more than 2 years in the future."
            )
        return value


class ApplicationSerializer(serializers.ModelSerializer):
    status_events = StatusEventSerializer(many=True, read_only=True)
    reminders = ReminderSerializer(many=True, read_only=True)
    days_since_applied = serializers.SerializerMethodField()
    is_stale = serializers.SerializerMethodField()
    notes = serializers.CharField(required=False, allow_blank=True, max_length=4000)

    class Meta:
        model = Application
        fields = [
            "id",
            "company_name",
            "role_title",
            "channel",
            "source_detail",
            "work_model",
            "job_type",
            "monthly_salary",
            "date_applied",
            "current_status",
            "resume_version",
            "notes",
            "job_url",
            "apply_by",
            "interview_at",
            "contact_name",
            "contact_email",
            "created_at",
            "updated_at",
            "status_events",
            "reminders",
            "days_since_applied",
            "is_stale",
        ]
        read_only_fields = [
            "id",
            "current_status",
            "created_at",
            "updated_at",
        ]

    def validate_monthly_salary(self, value):
        if value is not None and value < 0:
            raise serializers.ValidationError("Monthly salary cannot be negative.")
        return value

    def validate_source_detail(self, value):
        cleaned = (value or "").strip()
        collapsed = re.sub(r"[\s\x00-\x1f]+", "", cleaned.lower())
        if any(collapsed.startswith(scheme) for scheme in _DANGEROUS_SCHEMES):
            raise serializers.ValidationError("Invalid URL scheme in source detail.")
        return cleaned

    def validate_date_applied(self, value):
        """
        Reject obviously bogus dates:
        - Future dates (you cannot have applied for a job tomorrow).
        - Dates more than 50 years in the past (data-entry error guard).
        """
        today = timezone.localdate()
        if value > today:
            raise serializers.ValidationError(
                "Date applied cannot be in the future."
            )
        # Subtracting from the date (not .replace(year=...)) cannot raise on 29 Feb.
        earliest_allowed = today - timedelta(days=365 * 50 + 12)
        if value < earliest_allowed:
            raise serializers.ValidationError(
                "Date applied is too far in the past. Please check the date."
            )
        return value

    def validate_job_url(self, value):
        cleaned = (value or "").strip()
        if cleaned and not cleaned.lower().startswith(("http://", "https://")):
            raise serializers.ValidationError("Enter a link that starts with http:// or https://.")
        return cleaned

    def validate_apply_by(self, value):
        if value is not None and value > timezone.localdate() + _MAX_FUTURE:
            raise serializers.ValidationError("Closing date cannot be more than 2 years away.")
        return value

    def validate_interview_at(self, value):
        if value is not None and value > timezone.now() + _MAX_FUTURE:
            raise serializers.ValidationError("Interview date cannot be more than 2 years away.")
        return value

    def validate_contact_name(self, value):
        return (value or "").strip()

    def validate(self, attrs):
        # Changing the application date must keep the timeline in order.
        new_date = attrs.get("date_applied")
        if self.instance is not None and new_date and new_date != self.instance.date_applied:
            later = _later_events(self.instance)
            if later:
                first_change = timezone.localdate(later[0].occurred_at)
                if new_date > first_change:
                    raise serializers.ValidationError({
                        "date_applied": (
                            f"Date applied cannot be after the first status change ({first_change:%d %b %Y})."
                        )
                    })
        return attrs

    def update(self, instance, validated_data):
        old_date = instance.date_applied
        instance = super().update(instance, validated_data)
        if instance.date_applied != old_date:
            first = instance.status_events.order_by("occurred_at").first()
            if first is not None and first.status == Application.Status.APPLIED:
                first.occurred_at = start_of_day(instance.date_applied)
                first.save(update_fields=["occurred_at"])
        return instance

    def get_days_since_applied(self, obj):
        return obj.days_since_applied()

    def get_is_stale(self, obj):
        return obj.is_stale()


class ApplicationStatusChangeSerializer(serializers.Serializer):
    """Used by a dedicated action/endpoint to log a status change —
    this is the only sanctioned way current_status moves, so it always
    goes through StatusEvent and the sync signal."""

    status = serializers.ChoiceField(choices=Application.Status.choices)
    notes = serializers.CharField(required=False, allow_blank=True, max_length=4000)
    # The day it actually happened (defaults to today), so "days to first
    # response" reflects the employer's reply, not when the user updated iApply.
    occurred_on = serializers.DateField(required=False)

    def validate_occurred_on(self, value):
        if value > timezone.localdate():
            raise serializers.ValidationError("This date cannot be in the future.")
        application = self.context["application"]
        if value < application.date_applied:
            raise serializers.ValidationError("This date cannot be before the date you applied.")
        latest = application.status_events.order_by("-occurred_at").first()
        later = _later_events(application)
        if latest is not None and later and value < timezone.localdate(latest.occurred_at):
            raise serializers.ValidationError(
                f"This date cannot be before the last status change ({timezone.localdate(latest.occurred_at):%d %b %Y})."
            )
        return value
