"""Guards for render.yaml (the Render Blueprint): no secrets committed, every variable is real."""

import re
from pathlib import Path

from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parent.parent
BLUEPRINT = (ROOT / 'render.yaml').read_text(encoding='utf-8')

SECRET_KEYS = {
    'SECRET_KEY', 'ADMIN_URL', 'REDIS_URL', 'EMAIL_HOST', 'EMAIL_HOST_USER', 'EMAIL_HOST_PASSWORD',
    'DEFAULT_FROM_EMAIL', 'ALLOWED_HOSTS', 'CORS_ALLOWED_ORIGINS', 'CSRF_TRUSTED_ORIGINS', 'GOOGLE_CLIENT_ID',
}
# Variables that are read by something other than settings.py
OTHER_CONSUMERS = {'PYTHON_VERSION', 'WEB_CONCURRENCY', 'GUNICORN_THREADS'}


def env_blocks():
    """Return {KEY: block_text} for every `- key:` entry in the Blueprint."""
    parts = re.split(r'\n\s*- key: ', BLUEPRINT)[1:]
    return {p.split('\n', 1)[0].strip(): p for p in parts}


class RenderBlueprintTests(SimpleTestCase):
    def test_secrets_are_never_committed(self):
        blocks = env_blocks()
        for key in SECRET_KEYS:
            self.assertIn(key, blocks, key)
            self.assertIn('sync: false', blocks[key], f'{key} must be entered in the dashboard')
            self.assertNotRegex(blocks[key], r'\n\s+value:', f'{key} must not have a committed value')

    def test_no_secret_looking_literals(self):
        self.assertNotRegex(BLUEPRINT, r'(rediss?://[^\s"\']*:[^\s"\']+@|-----BEGIN|AKIA[0-9A-Z]{16})')
        self.assertNotRegex(BLUEPRINT, r'(?i)(password|secret)[^\n]*value:\s*\S{12,}')

    def test_every_variable_is_known_to_the_app(self):
        settings_text = (ROOT / 'config' / 'settings.py').read_text(encoding='utf-8')
        known = set(re.findall(r"config\(\s*'([A-Z_]+)'", settings_text)) | OTHER_CONSUMERS
        unknown = set(env_blocks()) - known
        self.assertEqual(unknown, set(), f'Typos or dead variables in render.yaml: {sorted(unknown)}')

    def test_production_safety_settings(self):
        blocks = env_blocks()
        self.assertRegex(blocks['DEPLOYMENT_ENV'], r'value: production')
        self.assertRegex(blocks['DEBUG'], r'value: "False"')
        self.assertRegex(blocks['DB_ENGINE'], r'value: postgres')
        self.assertRegex(blocks['DB_SSLMODE'], r'value: require')
        self.assertRegex(blocks['EMAIL_USE_TLS'], r'value: "True"')
        self.assertRegex(blocks['EMAIL_BACKEND'], r'smtp\.EmailBackend')

    def test_mail_port_is_not_one_of_the_ports_blocked_on_the_free_tier(self):
        port = re.search(r'EMAIL_PORT\n\s+value: "(\d+)"', BLUEPRINT).group(1)
        self.assertNotIn(port, {'25', '465', '587'})

    def test_database_is_private_and_wired_from_the_blueprint(self):
        self.assertRegex(BLUEPRINT, r'ipAllowList:\s*\[\]')
        for key in ('DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST', 'DB_PORT'):
            self.assertIn('fromDatabase', env_blocks()[key], key)

    def test_service_command_and_health_check(self):
        self.assertIn('gunicorn -c gunicorn.conf.py config.wsgi:application', BLUEPRINT)
        self.assertIn('python manage.py migrate --noinput', BLUEPRINT)
        self.assertIn('python manage.py collectstatic --noinput', BLUEPRINT)
        self.assertIn('healthCheckPath: /healthz', BLUEPRINT)
        self.assertEqual(BLUEPRINT.count('plan: free'), 2)  # web service + database
