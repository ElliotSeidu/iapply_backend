"""Job link, closing date, interview, contact, dated status changes, fixed
response statistics and the opt-in weekly summary."""

from datetime import date, timedelta
from importlib import import_module
from io import StringIO

from django.apps import apps as django_apps
from django.core import mail
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from accounts.models import User
from .models import Application, StatusEvent


class _Base(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(email='a@example.com', password='StrongPassw0rd!', first_name='Ama')
        self.client.force_authenticate(self.user)

    def _app(self, days_ago=10, channel='linkedin', **kw):
        return Application.objects.create(
            user=self.user, company_name='Acme', role_title='Dev', channel=channel,
            date_applied=timezone.localdate() - timedelta(days=days_ago), **kw,
        )

    def _log(self, app, status, occurred_on=None):
        body = {'status': status}
        if occurred_on is not None:
            body['occurred_on'] = occurred_on.isoformat()
        return self.client.post(reverse('application-log-status', args=[app.pk]), body, format='json')


class NewFieldsTests(_Base):
    def _create(self, **extra):
        body = {'company_name': 'X', 'role_title': 'Y', 'channel': 'email',
                'date_applied': date.today().isoformat(), **extra}
        return self.client.post(reverse('application-list'), body, format='json')

    def test_round_trip(self):
        when = (timezone.now() + timedelta(days=3)).replace(microsecond=0)
        resp = self._create(
            job_url='https://jobs.example.com/123', apply_by=(date.today() + timedelta(days=5)).isoformat(),
            interview_at=when.isoformat(), contact_name='  Kofi Mensah ', contact_email='kofi@example.com',
        )
        self.assertEqual(resp.status_code, 201, resp.data)
        app = Application.objects.get(pk=resp.data['id'])
        self.assertEqual(app.job_url, 'https://jobs.example.com/123')
        self.assertEqual(app.contact_name, 'Kofi Mensah')
        self.assertEqual(app.interview_at, when)
        for key in ('job_url', 'apply_by', 'interview_at', 'contact_name', 'contact_email'):
            self.assertIn(key, resp.data)

    def test_all_optional(self):
        resp = self._create()
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.data['job_url'], '')
        self.assertIsNone(resp.data['interview_at'])

    def test_rejects_unsafe_or_odd_links(self):
        for bad in ('javascript:alert(1)', 'ftp://example.com/x', 'data:text/html,hi', 'not a url'):
            resp = self._create(job_url=bad)
            self.assertEqual(resp.status_code, 400, bad)
            self.assertIn('job_url', resp.data)

    def test_rejects_bad_email_and_far_dates(self):
        self.assertIn('contact_email', self._create(contact_email='nope').data)
        far = (timezone.now() + timedelta(days=800)).isoformat()
        self.assertIn('interview_at', self._create(interview_at=far).data)
        self.assertIn('apply_by', self._create(apply_by=(date.today() + timedelta(days=800)).isoformat()).data)


class DatedStatusChangeTests(_Base):
    def test_first_event_is_dated_on_date_applied(self):
        app = self._app(days_ago=30)
        first = app.status_events.get()
        self.assertEqual(timezone.localdate(first.occurred_at), app.date_applied)

    def test_backdated_change_becomes_current_status(self):
        app = self._app(days_ago=30)
        resp = self._log(app, 'interview', timezone.localdate() - timedelta(days=20))
        self.assertEqual(resp.status_code, 201, resp.data)
        app.refresh_from_db()
        self.assertEqual(app.current_status, 'interview')
        self.assertEqual(timezone.localdate(app.status_events.last().occurred_at),
                         timezone.localdate() - timedelta(days=20))

    def test_two_changes_on_the_same_backdated_day_keep_their_order(self):
        app = self._app(days_ago=30)
        day = timezone.localdate() - timedelta(days=20)
        self._log(app, 'oa', day)
        self._log(app, 'interview', day)
        app.refresh_from_db()
        self.assertEqual(app.current_status, 'interview')

    def test_defaults_to_today(self):
        app = self._app(days_ago=5)
        self._log(app, 'oa')
        self.assertEqual(timezone.localdate(app.status_events.last().occurred_at), timezone.localdate())

    def test_rejects_impossible_dates(self):
        app = self._app(days_ago=10)
        self.assertIn('occurred_on', self._log(app, 'oa', timezone.localdate() + timedelta(days=1)).data)
        self.assertIn('occurred_on', self._log(app, 'oa', timezone.localdate() - timedelta(days=11)).data)
        self._log(app, 'oa', timezone.localdate() - timedelta(days=3))
        resp = self._log(app, 'interview', timezone.localdate() - timedelta(days=5))
        self.assertEqual(resp.status_code, 400)
        self.assertIn('occurred_on', resp.data)

    def test_date_applied_cannot_move_past_first_change(self):
        app = self._app(days_ago=10)
        self._log(app, 'oa', timezone.localdate() - timedelta(days=6))
        url = reverse('application-detail', args=[app.pk])
        late = (timezone.localdate() - timedelta(days=2)).isoformat()
        resp = self.client.patch(url, {'date_applied': late}, format='json')
        self.assertEqual(resp.status_code, 400)
        self.assertIn('date_applied', resp.data)

    def test_editing_date_applied_moves_the_first_event(self):
        app = self._app(days_ago=10)
        new = timezone.localdate() - timedelta(days=12)
        resp = self.client.patch(reverse('application-detail', args=[app.pk]),
                                 {'date_applied': new.isoformat()}, format='json')
        self.assertEqual(resp.status_code, 200, resp.data)
        self.assertEqual(timezone.localdate(app.status_events.first().occurred_at), new)

    def test_migration_redates_old_first_events(self):
        app = self._app(days_ago=30)
        StatusEvent.objects.filter(application=app).update(occurred_at=timezone.now() - timedelta(hours=1))
        later = StatusEvent.objects.create(application=app, status='oa', occurred_at=timezone.now())
        import_module('tracker.migrations.0007_date_initial_status_events').forwards(django_apps, None)
        first = app.status_events.order_by('occurred_at').first()
        self.assertEqual(first.status, 'applied')
        self.assertEqual(timezone.localdate(first.occurred_at), app.date_applied)
        later.refresh_from_db()
        self.assertEqual(app.status_events.order_by('occurred_at').last(), later)


class ResponseStatisticsTests(_Base):
    def test_withdrawn_is_not_a_response(self):
        ghosted = self._app(channel='email')
        self._log(ghosted, 'withdrawn')
        replied = self._app(channel='email')
        self._log(replied, 'interview', timezone.localdate() - timedelta(days=5))
        self._log(replied, 'withdrawn')
        data = self.client.get(reverse('analytics')).data
        email = next(c for c in data['channel_performance'] if c['channel'] == 'email')
        self.assertEqual(email['total_applications'], 2)
        self.assertEqual(email['responded'], 1)
        self.assertEqual(email['response_rate'], 50.0)

    def test_days_to_first_response_uses_the_date_it_happened(self):
        app = self._app(days_ago=10)
        self._log(app, 'oa', timezone.localdate() - timedelta(days=6))
        withdrawn_only = self._app(days_ago=10)
        self._log(withdrawn_only, 'withdrawn')
        data = self.client.get(reverse('analytics')).data
        self.assertEqual(data['avg_days_to_first_response'], 4.0)


class WeeklySummaryTests(_Base):
    def _run(self):
        out = StringIO()
        call_command('send_weekly_summaries', stdout=out, stderr=StringIO())
        return out.getvalue()

    def test_profile_toggle(self):
        self.assertFalse(self.client.get(reverse('profile')).data['weekly_summary'])
        resp = self.client.patch(reverse('update-profile'), {'weekly_summary': True}, format='json')
        self.assertEqual(resp.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.weekly_summary)

    def test_nobody_is_emailed_by_default(self):
        self._app()
        self._run()
        self.assertEqual(len(mail.outbox), 0)

    def test_opted_in_user_gets_one_summary_a_week(self):
        self.user.weekly_summary = True
        self.user.save()
        self._app(days_ago=2, interview_at=timezone.now() + timedelta(days=2))
        self._app(days_ago=40)  # stale
        self._run()
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertEqual(mail.outbox[0].to, ['a@example.com'])
        self.assertIn('Hi Ama', body)
        self.assertIn('Interviews in the next 7 days', body)
        self.assertIn('No movement for 3+ weeks', body)
        self.assertIn('Settings', body)
        self._run()
        self.assertEqual(len(mail.outbox), 1)

    def test_skips_users_without_applications(self):
        self.user.weekly_summary = True
        self.user.save()
        self._run()
        self.assertEqual(len(mail.outbox), 0)
