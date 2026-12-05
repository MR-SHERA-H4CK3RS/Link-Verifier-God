
# ============================================================
#  SHERU LINK VERIFICATION
#  GOD MODE CONFIGURATION SYSTEM
# ============================================================

from pathlib import Path

# ---------------- APPLICATION ----------------

APP_NAME = "SHERU LINK VERIFICATION"
VERSION = "1.0.0"
CODENAME = "GOD MODE"
AUTHOR = "SHERU SECURITY"

# ---------------- OPENAI API ----------------

OPENAI_API_KEY = "PASTE_YOUR_OPENAI_API_KEY_HERE"
OPENAI_MODEL = "gpt-5"

OPENAI_TIMEOUT = 30
OPENAI_MAX_RETRIES = 2

# ---------------- THREAT INTELLIGENCE ----------------

VIRUSTOTAL_API_KEY = ""
SAFE_BROWSING_API_KEY = ""

ENABLE_AI_ANALYSIS = True
ENABLE_REPUTATION_CHECK = True
ENABLE_DNS_ANALYSIS = True
ENABLE_SSL_ANALYSIS = True
ENABLE_REDIRECT_ANALYSIS = True
ENABLE_PHISHING_DETECTION = True

# ---------------- RISK CLASSIFICATION ----------------

RISK_LEVELS = [
    "SAFE",
    "LOWRISK",
    "MODERATE",
    "HIGHRISK",
    "MALICIOUS"
]

RISK_THRESHOLDS = {
    "SAFE": (0, 19),
    "LOWRISK": (20, 39),
    "MODERATE": (40, 59),
    "HIGHRISK": (60, 79),
    "MALICIOUS": (80, 100)
}

# ---------------- SCANNER LIMITS ----------------

MAX_URL_LENGTH = 4096
REQUEST_TIMEOUT = 15
MAX_REDIRECTS = 5
MAX_BATCH_URLS = 50

# ---------------- SECURITY SETTINGS ----------------

VERIFY_SSL = True
ALLOW_PRIVATE_NETWORKS = False
FOLLOW_REDIRECTS = False
ALLOW_INSECURE_HTTP = True

# Never execute website content.
EXECUTE_REMOTE_CODE = False
DOWNLOAD_REMOTE_FILES = False

# ---------------- TERMINAL SETTINGS ----------------

SHOW_BANNER = True
ENABLE_COLORS = True
ENABLE_ANIMATION = True

TERMINAL_TITLE = "SHERU LINK VERIFICATION"
TERMINAL_THEME = "CYBER_GREEN"

# ---------------- ROOT DIRECTORY ----------------

BASE_DIR = Path(__file__).resolve().parent

HISTORY_FILE = BASE_DIR / "scan_history.json"
CACHE_FILE = BASE_DIR / "scan_cache.json"
REPORT_FILE = BASE_DIR / "latest_report.json"

# ---------------- CACHE SETTINGS ----------------

ENABLE_CACHE = True
CACHE_EXPIRY = 3600

# ---------------- REPORT SETTINGS ----------------

SAVE_REPORTS = True
REPORT_FORMATS = ["TXT", "JSON", "HTML"]

# ---------------- CONFIG VALIDATION ----------------

def validate_config():

    if not OPENAI_API_KEY.startswith("sk-"):
        return False, "Invalid or missing OpenAI API key."

    if not OPENAI_MODEL:
        return False, "OpenAI model is not configured."

    if MAX_URL_LENGTH <= 0:
        return False, "Invalid URL length configuration."

    if REQUEST_TIMEOUT <= 0:
        return False, "Invalid request timeout."

    return True, "SHERU configuration loaded successfully."


def get_config_status():

    return {
        "application": APP_NAME,
        "version": VERSION,
        "ai_enabled": ENABLE_AI_ANALYSIS,
        "reputation_enabled": ENABLE_REPUTATION_CHECK,
        "dns_enabled": ENABLE_DNS_ANALYSIS,
        "ssl_enabled": ENABLE_SSL_ANALYSIS,
        "phishing_enabled": ENABLE_PHISHING_DETECTION,
        "cache_enabled": ENABLE_CACHE,
        "reports_enabled": SAVE_REPORTS
    }


# ============================================================
# END OF CONFIGURATION
# ============================================================
