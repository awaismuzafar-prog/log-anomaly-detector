import logging
import os
from pathlib import Path
logger = logging.getLogger("log-anomaly-detector")
BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
def _clean_value(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].strip()
    return value
if ENV_FILE.exists():
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].strip()
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), _clean_value(value))
def _int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        logger.warning(f"Bad integer value for {name}, using default {default}.")
        return default
def _float(name, default):
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        logger.warning(f"Bad number value for {name}, using default {default}.")
        return default
def _bool(name, default):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")
DB_PATH = Path(os.getenv("LOG_DB_PATH", str(BASE_DIR / "logs.db")))
DATABASE_URL = os.getenv("DATABASE_URL", "")
POSTGRES_USER = os.getenv("POSTGRES_USER", "")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "")
POSTGRES_DB = os.getenv("POSTGRES_DB", "")
POSTGRES_HOST = os.getenv("POSTGRES_HOST", "db")
POSTGRES_PORT = _int("POSTGRES_PORT", 5432)
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
API_KEY = os.getenv("API_KEY", "")
WEBHOOK_URL = os.getenv("LOG_ALERT_WEBHOOK", "")
WEBHOOK_ALLOWED_HOSTS = [h.strip().lower() for h in os.getenv("WEBHOOK_ALLOWED_HOSTS", "").split(",") if h.strip()]
MAX_UPLOAD_MB = _int("MAX_UPLOAD_MB", 50)
CONTAMINATION = _float("CONTAMINATION", 0.05)
RETRAIN_HOUR = _int("RETRAIN_HOUR", 3)
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = _int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "")
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")
SMTP_USE_TLS = _bool("SMTP_USE_TLS", True)
RETENTION_DAYS = _int("RETENTION_DAYS", 30)
