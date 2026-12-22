import importlib.util
import os

import defaults
import settings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _example_values():
    path = os.path.join(ROOT, "config.example.py")
    spec = importlib.util.spec_from_file_location("config_example", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {name for name in dir(module) if name.isupper()}


def test_defaults_cover_everything_the_code_reads():
    for name in ["DASHBOARD_HOST", "DASHBOARD_PORT", "LOG_FILE",
                 "TELEGRAM_BOT_TOKEN", "DISCORD_WEBHOOK_URL",
                 "EMAIL_ENABLED", "GMAIL_ADDRESS", "GMAIL_APP_PASSWORD",
                 "NOTIFY_CATEGORIES", "EMAIL_CATEGORIES", "EXCLUDED_FILES",
                 "SUSPICIOUS_CHILD_PROCESSES", "WATCHED_FOLDERS"]:
        assert hasattr(defaults, name), name


def test_notifications_and_email_off_by_default():
    assert defaults.TELEGRAM_ENABLED is False
    assert defaults.DISCORD_ENABLED is False
    assert defaults.EMAIL_ENABLED is False
    assert defaults.TELEGRAM_BOT_TOKEN == ""
    assert defaults.GMAIL_APP_PASSWORD == ""


def test_dashboard_binds_localhost_by_default():
    assert defaults.DASHBOARD_HOST == "127.0.0.1"


def test_config_example_documents_every_default():
    default_names = {name for name in dir(defaults) if name.isupper()}
    assert _example_values() == default_names


def test_missing_config_file_means_defaults(tmp_path):
    merged = settings.load_settings(str(tmp_path / "config.py"))
    assert merged.DASHBOARD_PORT == defaults.DASHBOARD_PORT
    assert merged.DASHBOARD_HOST == "127.0.0.1"


def test_user_config_overrides_only_what_it_sets(tmp_path):
    config = tmp_path / "config.py"
    config.write_text("DASHBOARD_PORT = 5050\nTELEGRAM_ENABLED = True\n")
    merged = settings.load_settings(str(config))
    assert merged.DASHBOARD_PORT == 5050
    assert merged.TELEGRAM_ENABLED is True
    assert merged.LOG_FILE == defaults.LOG_FILE


def test_broken_user_config_raises_instead_of_silent_defaults(tmp_path):
    config = tmp_path / "config.py"
    config.write_text("this is not python =\n")
    try:
        settings.load_settings(str(config))
    except SyntaxError:
        pass
    else:
        raise AssertionError("broken config.py should raise")
