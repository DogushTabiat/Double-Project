"""Local application settings and target allowlist."""

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
ALLOWED_PRIVATE_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)
EXTRA_PERMITTED_HOSTS: set[str] = set()
MAX_REQUESTS_PER_MINUTE = 5
CHECK_TIMEOUT_SECONDS = 3.0
MAX_DESCRIPTION_LENGTH = 1000
LOGGING_ENABLED = True
DIAGNOSTIC_LOG_PATH = BASE_DIR / "instance" / "diagnostics.log"
