"""
app.py
GG | String Forensics

Flask web application for:
- User authentication
- Binary evidence upload
- Static string extraction
- IOC detection
- YARA scanning
- Entropy analysis
- Heuristic risk scoring
- Persistent JSON reports
- Dashboard statistics
- Report archive
- Individual report viewing
- JSON report preview
- JSON report download
- YARA rule management
- Application settings
- Health monitoring
- Existing JSON analysis-result import
"""

from __future__ import annotations

import inspect
import json
import math
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_from_directory,
    url_for,
    redirect,
    flash,
    session,
)

from werkzeug.security import check_password_hash

from jinja2 import Undefined

from backend.logger import log_error, log_event
from backend.main import analyze_file
from backend.report import save_analysis_report


# ============================================================================
# PROJECT PATHS
# ============================================================================

PROJECT_ROOT = Path(__file__).resolve().parent

UPLOAD_FOLDER = PROJECT_ROOT / "uploads"
REPORT_FOLDER = PROJECT_ROOT / "reports"
RULES_FOLDER = PROJECT_ROOT / "rules"

SETTINGS_FILE = PROJECT_ROOT / "settings.json"

TEMPLATE_FOLDER = PROJECT_ROOT / "frontend" / "templates"
STATIC_FOLDER = PROJECT_ROOT / "frontend" / "static"


# ============================================================================
# CONFIGURATION
# ============================================================================

MAX_UPLOAD_SIZE = 100 * 1024 * 1024

ALLOWED_EXTENSIONS = set()

DEFAULT_SETTINGS = {
    "string_extraction_enabled": True,
    "yara_enabled": True,
    "risk_analysis_enabled": True,

    "analysis_config": {
        "min_string_length": 4,
        "ascii_strings": True,
        "unicode_strings": True,
        "detect_iocs": True,
        "entropy_analysis": True,
    },

    "auto_generate_reports": True,

    "max_upload_mb": 100,

    "application_name": "String Forensics",
    "brand": "GG",
    "version": "1.0.0",
}


# ============================================================================
# AUTHENTICATION CONFIGURATION
# ============================================================================

# Default local development account.
#
# Username:
#     admin
#
# Password:
#     admin123
#
# IMPORTANT:
# The password itself is NOT stored here.
# Only the PBKDF2-SHA256 password hash is stored.
#
# This hash was generated from:
#     admin123
#
# Do not replace this with the plaintext password.
DEFAULT_USER = {
    "username": "admin",
    "password_hash": (
        "pbkdf2:sha256:600000$"
        "0867e89514823925a2d0bc5f19958fe0$"
        "39b3b54b88e01b586b79ae939fdc67cfd8ae40a7fa992677191c7df77f317702"
    ),
    "display_name": "Administrator",
}


# ============================================================================
# DIRECTORY INITIALIZATION
# ============================================================================

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
REPORT_FOLDER.mkdir(parents=True, exist_ok=True)
RULES_FOLDER.mkdir(parents=True, exist_ok=True)


# ============================================================================
# FLASK
# ============================================================================

app = Flask(
    __name__,
    template_folder=str(TEMPLATE_FOLDER),
    static_folder=str(STATIC_FOLDER),
)

app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

app.secret_key = "string-forensics-local-secret-key"


# ============================================================================
# AUTHENTICATION HELPERS
# ============================================================================

def login_required(view):
    """
    Protect a route from unauthenticated users.

    If the user is not logged in, redirect them to the login page.
    """

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        if "user" not in session:

            flash(
                "Please login to continue.",
                "error",
            )

            return redirect(
                url_for(
                    "login",
                    next=request.path,
                )
            )

        return view(*args, **kwargs)

    return wrapped_view


# ============================================================================
# SETTINGS
# ============================================================================

def normalize_settings(settings: dict | None) -> dict:
    """Normalize application settings."""

    normalized = {}

    for key, value in DEFAULT_SETTINGS.items():

        if isinstance(value, dict):
            normalized[key] = value.copy()

        else:
            normalized[key] = value

    if isinstance(settings, dict):

        for key, value in settings.items():

            if key == "analysis_config":
                continue

            normalized[key] = value

    stored_analysis_config = {}

    if isinstance(settings, dict):

        candidate = settings.get(
            "analysis_config",
            {},
        )

        if isinstance(candidate, dict):
            stored_analysis_config = candidate

    normalized_analysis_config = (
        DEFAULT_SETTINGS["analysis_config"].copy()
    )

    normalized_analysis_config.update(
        stored_analysis_config
    )

    normalized["analysis_config"] = (
        normalized_analysis_config
    )

    boolean_keys = [
        "string_extraction_enabled",
        "yara_enabled",
        "risk_analysis_enabled",
        "auto_generate_reports",
    ]

    for key in boolean_keys:

        value = normalized.get(
            key,
            DEFAULT_SETTINGS[key],
        )

        if isinstance(value, bool):
            continue

        if isinstance(value, str):

            normalized[key] = (
                value.strip().lower()
                in {
                    "1",
                    "true",
                    "yes",
                    "on",
                    "enabled",
                }
            )

        else:

            normalized[key] = bool(value)

    try:

        max_upload_mb = int(
            normalized.get(
                "max_upload_mb",
                100,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        max_upload_mb = 100

    if not 1 <= max_upload_mb <= 2048:
        max_upload_mb = 100

    normalized["max_upload_mb"] = max_upload_mb

    config = normalized["analysis_config"]

    try:

        min_string_length = int(
            config.get(
                "min_string_length",
                4,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        min_string_length = 4

    if not 1 <= min_string_length <= 1024:
        min_string_length = 4

    config["min_string_length"] = min_string_length

    for key in (
        "ascii_strings",
        "unicode_strings",
        "detect_iocs",
        "entropy_analysis",
    ):

        value = config.get(
            key,
            DEFAULT_SETTINGS["analysis_config"][key],
        )

        if isinstance(value, bool):
            continue

        if isinstance(value, str):

            config[key] = (
                value.strip().lower()
                in {
                    "1",
                    "true",
                    "yes",
                    "on",
                    "enabled",
                }
            )

        else:

            config[key] = bool(value)

    for key in (
        "application_name",
        "brand",
        "version",
    ):

        value = str(
            normalized.get(
                key,
                DEFAULT_SETTINGS[key],
            )
        ).strip()

        if not value:
            value = DEFAULT_SETTINGS[key]

        normalized[key] = value

    return normalized


def load_settings() -> dict:
    """Load application settings."""

    settings = DEFAULT_SETTINGS.copy()

    settings["analysis_config"] = (
        DEFAULT_SETTINGS["analysis_config"].copy()
    )

    if not SETTINGS_FILE.is_file():
        return normalize_settings(settings)

    try:

        with SETTINGS_FILE.open(
            "r",
            encoding="utf-8",
        ) as file:

            stored = json.load(file)

        return normalize_settings(stored)

    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:

        log_error(
            f"Unable to load settings: {exc}"
        )

        return normalize_settings(settings)


def save_settings(settings: dict) -> bool:
    """Save application settings."""

    try:

        normalized = normalize_settings(
            settings
        )

        with SETTINGS_FILE.open(
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(
                normalized,
                file,
                indent=4,
            )

        return True

    except OSError as exc:

        log_error(
            f"Unable to save settings: {exc}"
        )

        return False


def apply_upload_limit_from_settings(
    settings: dict | None = None,
) -> int:
    """Apply configured upload limit to Flask."""

    if settings is None:
        settings = load_settings()

    try:

        max_upload_mb = int(
            settings.get(
                "max_upload_mb",
                100,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        max_upload_mb = 100

    if not 1 <= max_upload_mb <= 2048:
        max_upload_mb = 100

    app.config["MAX_CONTENT_LENGTH"] = (
        max_upload_mb
        * 1024
        * 1024
    )

    return max_upload_mb


# ============================================================================
# JSON SAFETY
# ============================================================================

def make_json_safe(value):
    """Recursively convert values into JSON-safe values."""

    if isinstance(value, Undefined):
        return None

    if isinstance(value, dict):

        return {
            str(key): make_json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, list):

        return [
            make_json_safe(item)
            for item in value
        ]

    if isinstance(value, tuple):

        return [
            make_json_safe(item)
            for item in value
        ]

    if isinstance(value, set):

        return [
            make_json_safe(item)
            for item in value
        ]

    if value is None:
        return None

    if isinstance(
        value,
        (str, int, float, bool),
    ):

        if isinstance(value, float):

            if not math.isfinite(value):
                return None

        return value

    return str(value)


# ============================================================================
# YARA
# ============================================================================

def get_rules_file() -> Path:
    """Return the main YARA rules file."""

    return RULES_FOLDER / "rules.yar"


def ensure_rules_file() -> Path:
    """Ensure the main YARA file exists."""

    rules_file = get_rules_file()

    if not rules_file.exists():

        rules_file.write_text(
            """rule String_Forensics_Test_Rule
{
    meta:
        description = "Starter rule for String Forensics"
        author = "GG"
        purpose = "Demonstration"

    strings:
        $forensics = "String Forensics"

    condition:
        $forensics
}
""",
            encoding="utf-8",
        )

    return rules_file


def get_yara_rule_files() -> list[dict]:

    rule_files = []

    try:

        for path in sorted(
            RULES_FOLDER.glob("*.yar")
        ):

            if not path.is_file():
                continue

            try:

                content = path.read_text(
                    encoding="utf-8",
                    errors="replace",
                )

                rule_files.append(
                    {
                        "name": path.name,
                        "size": path.stat().st_size,
                        "rules": content.count("rule "),
                        "modified": path.stat().st_mtime,
                    }
                )

            except OSError as exc:

                log_error(
                    f"Unable to read YARA file "
                    f"{path.name}: {exc}"
                )

    except OSError as exc:

        log_error(
            f"Unable to read YARA directory: {exc}"
        )

    return rule_files


def yara_is_available() -> bool:

    try:

        import yara  # noqa: F401

        return True

    except ImportError:

        return False


# ============================================================================
# ANALYSIS SETTINGS ENFORCEMENT
# ============================================================================

def apply_analysis_settings(
    result: dict,
    settings: dict,
) -> dict:

    if not isinstance(result, dict):
        return result

    settings = normalize_settings(settings)

    analysis_config = settings.get(
        "analysis_config",
        {},
    )

    if not isinstance(
        analysis_config,
        dict,
    ):
        analysis_config = {}

    string_extraction_enabled = bool(
        settings.get(
            "string_extraction_enabled",
            True,
        )
    )

    yara_enabled = bool(
        settings.get(
            "yara_enabled",
            True,
        )
    )

    risk_analysis_enabled = bool(
        settings.get(
            "risk_analysis_enabled",
            True,
        )
    )

    ascii_enabled = bool(
        analysis_config.get(
            "ascii_strings",
            True,
        )
    )

    unicode_enabled = bool(
        analysis_config.get(
            "unicode_strings",
            True,
        )
    )

    ioc_enabled = bool(
        analysis_config.get(
            "detect_iocs",
            True,
        )
    )

    entropy_enabled = bool(
        analysis_config.get(
            "entropy_analysis",
            True,
        )
    )

    try:

        min_string_length = int(
            analysis_config.get(
                "min_string_length",
                4,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        min_string_length = 4

    # ------------------------------------------------------------------------
    # STRINGS
    # ------------------------------------------------------------------------

    strings = result.get("strings")

    if not isinstance(strings, dict):
        strings = {}

    if not string_extraction_enabled:

        strings = {
            "enabled": False,
            "ascii": 0,
            "unicode": 0,
            "utf8": 0,
            "total": 0,
            "items": [],
        }

    else:

        items = strings.get(
            "items",
            [],
        )

        if not isinstance(items, list):
            items = []

        filtered_items = []

        for item in items:

            if not isinstance(item, dict):
                continue

            encoding = str(
                item.get(
                    "encoding",
                    "",
                )
            ).strip().upper()

            value = item.get(
                "value",
                "",
            )

            if not isinstance(value, str):
                value = str(value)

            try:

                item_length = int(
                    item.get(
                        "length",
                        len(value),
                    )
                    or 0
                )

            except (
                TypeError,
                ValueError,
            ):

                item_length = len(value)

            if item_length < min_string_length:
                continue

            is_ascii = (
                encoding == "ASCII"
            )

            if is_ascii and not ascii_enabled:
                continue

            is_unicode = encoding in {
                "UNICODE",
                "UTF-8",
                "UTF8",
                "UTF-16",
                "UTF16",
                "UTF-32",
                "UTF32",
            }

            if is_unicode and not unicode_enabled:
                continue

            filtered_items.append(item)

        ascii_count = 0
        unicode_count = 0
        utf8_count = 0

        for item in filtered_items:

            encoding = str(
                item.get(
                    "encoding",
                    "",
                )
            ).strip().upper()

            if encoding == "ASCII":

                ascii_count += 1

            elif encoding in {
                "UTF-8",
                "UTF8",
            }:

                utf8_count += 1

            elif encoding in {
                "UNICODE",
                "UTF-16",
                "UTF16",
                "UTF-32",
                "UTF32",
            }:

                unicode_count += 1

        strings["enabled"] = True
        strings["items"] = filtered_items
        strings["ascii"] = ascii_count
        strings["unicode"] = unicode_count
        strings["utf8"] = utf8_count
        strings["total"] = len(filtered_items)

        if not ascii_enabled:
            strings["ascii"] = 0

        if not unicode_enabled:

            strings["unicode"] = 0
            strings["utf8"] = 0

    result["strings"] = strings

    # ------------------------------------------------------------------------
    # IOC DETECTION
    # ------------------------------------------------------------------------

    if not ioc_enabled:

        result["indicators"] = {
            "enabled": False,
            "total": 0,
            "urls": [],
            "ip_addresses": [],
            "emails": [],
            "windows_paths": [],
            "unc_paths": [],
            "registry_keys": [],
            "suspicious_commands": [],
            "passwords": [],
        }

    else:

        indicators = result.get(
            "indicators",
            {},
        )

        if not isinstance(
            indicators,
            dict,
        ):
            indicators = {}

        indicator_keys = [
            "urls",
            "ip_addresses",
            "emails",
            "windows_paths",
            "unc_paths",
            "registry_keys",
            "suspicious_commands",
            "passwords",
        ]

        total = 0

        for key in indicator_keys:

            values = indicators.get(
                key,
                [],
            )

            if not isinstance(
                values,
                list,
            ):
                values = []

            indicators[key] = values
            total += len(values)

        indicators["enabled"] = True
        indicators["total"] = total

        result["indicators"] = indicators

    # ------------------------------------------------------------------------
    # YARA
    # ------------------------------------------------------------------------

    if not yara_enabled:

        result["yara"] = {
            "enabled": False,
            "error": None,
            "match_count": 0,
            "matches": [],
        }

    else:

        yara = result.get(
            "yara",
            {},
        )

        if not isinstance(
            yara,
            dict,
        ):
            yara = {}

        matches = yara.get(
            "matches",
            [],
        )

        if not isinstance(
            matches,
            list,
        ):
            matches = []

        yara["enabled"] = True
        yara["matches"] = matches
        yara["match_count"] = len(matches)

        result["yara"] = yara

    # ------------------------------------------------------------------------
    # ENTROPY
    # ------------------------------------------------------------------------

    if not entropy_enabled:

        if isinstance(
            result.get("file"),
            dict,
        ):

            result["file"]["entropy"] = None

        result["entropy"] = None

        if isinstance(
            result.get("binary_characteristics"),
            dict,
        ):

            result["binary_characteristics"][
                "entropy"
            ] = None

    # ------------------------------------------------------------------------
    # RISK
    # ------------------------------------------------------------------------

    if not risk_analysis_enabled:

        result["risk"] = {
            "enabled": False,
            "score": 0,
            "level": "minimal",
            "reasons": [],
            "methodology": (
                "Risk analysis disabled in application settings."
            ),
        }

    else:

        risk = result.get(
            "risk",
            {},
        )

        if not isinstance(
            risk,
            dict,
        ):
            risk = {}

        risk["enabled"] = True

        result["risk"] = risk

    # ------------------------------------------------------------------------
    # EFFECTIVE CONFIGURATION
    # ------------------------------------------------------------------------

    result["configuration"] = {
        "string_extraction_enabled":
            string_extraction_enabled,

        "yara_enabled":
            yara_enabled,

        "risk_analysis_enabled":
            risk_analysis_enabled,

        "analysis_config":
            analysis_config.copy(),
    }

    return result


# ============================================================================
# ANALYSIS ENGINE INTEGRATION
# ============================================================================

def run_configured_analysis(
    file_path: Path,
    settings: dict,
    rules_file: Path | None,
) -> dict:

    analysis_config = settings.get(
        "analysis_config",
        {},
    )

    if not isinstance(
        analysis_config,
        dict,
    ):
        analysis_config = {}

    string_extraction_enabled = bool(
        settings.get(
            "string_extraction_enabled",
            True,
        )
    )

    yara_enabled = bool(
        settings.get(
            "yara_enabled",
            True,
        )
    )

    risk_analysis_enabled = bool(
        settings.get(
            "risk_analysis_enabled",
            True,
        )
    )

    min_string_length = int(
        analysis_config.get(
            "min_string_length",
            4,
        )
    )

    ascii_strings = bool(
        analysis_config.get(
            "ascii_strings",
            True,
        )
    )

    unicode_strings = bool(
        analysis_config.get(
            "unicode_strings",
            True,
        )
    )

    detect_iocs = bool(
        analysis_config.get(
            "detect_iocs",
            True,
        )
    )

    entropy_analysis = bool(
        analysis_config.get(
            "entropy_analysis",
            True,
        )
    )

    try:

        signature = inspect.signature(
            analyze_file
        )

        parameters = signature.parameters

    except (
        TypeError,
        ValueError,
    ):

        parameters = {}

    kwargs = {}

    if (
        "file_path" in parameters
        or not parameters
    ):

        kwargs["file_path"] = file_path

    elif "path" in parameters:

        kwargs["path"] = file_path

    elif "filepath" in parameters:

        kwargs["filepath"] = file_path

    if (
        "run_yara" in parameters
        or not parameters
    ):

        kwargs["run_yara"] = yara_enabled

    if (
        "rules_file" in parameters
        or not parameters
    ):

        kwargs["rules_file"] = rules_file

    optional_parameter_map = {

        "extract_strings":
            string_extraction_enabled,

        "string_extraction_enabled":
            string_extraction_enabled,

        "strings_enabled":
            string_extraction_enabled,

        "run_strings":
            string_extraction_enabled,

        "min_string_length":
            min_string_length,

        "ascii_strings":
            ascii_strings,

        "extract_ascii":
            ascii_strings,

        "unicode_strings":
            unicode_strings,

        "extract_unicode":
            unicode_strings,

        "detect_iocs":
            detect_iocs,

        "ioc_detection_enabled":
            detect_iocs,

        "entropy_analysis":
            entropy_analysis,

        "calculate_entropy":
            entropy_analysis,

        "run_risk":
            risk_analysis_enabled,

        "risk_analysis_enabled":
            risk_analysis_enabled,

        "calculate_risk":
            risk_analysis_enabled,
    }

    for parameter_name, value in (
        optional_parameter_map.items()
    ):

        if parameter_name in parameters:

            kwargs[parameter_name] = value

    result = analyze_file(**kwargs)

    if not isinstance(
        result,
        dict,
    ):

        raise ValueError(
            "Analysis engine returned invalid data."
        )

    result = make_json_safe(result)

    result = apply_analysis_settings(
        result,
        settings,
    )

    return result


# ============================================================================
# GENERAL HELPERS
# ============================================================================

def get_safe_filename(
    filename: str,
) -> str:

    original_name = Path(filename).name

    if not original_name:
        original_name = "uploaded_file"

    unique_id = uuid.uuid4().hex[:12]

    return (
        f"{unique_id}_{original_name}"
    )


def is_allowed_file(
    filename: str,
) -> bool:

    return bool(
        Path(filename).name
    )


def load_json_report(
    report_path: Path,
) -> dict:

    with report_path.open(
        "r",
        encoding="utf-8",
    ) as file:

        data = json.load(file)

    if not isinstance(
        data,
        dict,
    ):

        raise ValueError(
            "Report does not contain a JSON object."
        )

    return data


def find_report_path(
    identifier: str,
) -> Path | None:

    safe_identifier = Path(
        identifier
    ).name

    if not safe_identifier:
        return None

    direct_path = (
        REPORT_FOLDER /
        f"{safe_identifier}.json"
    )

    if direct_path.is_file():
        return direct_path

    if safe_identifier.lower().endswith(
        ".json"
    ):

        filename_path = (
            REPORT_FOLDER /
            safe_identifier
        )

        if filename_path.is_file():
            return filename_path

    try:

        for report_path in REPORT_FOLDER.glob(
            "*.json"
        ):

            if not report_path.is_file():
                continue

            try:

                data = load_json_report(
                    report_path
                )

            except (
                OSError,
                ValueError,
                json.JSONDecodeError,
            ):

                continue

            analysis = data.get(
                "analysis",
                {},
            )

            if not isinstance(
                analysis,
                dict,
            ):
                continue

            report_id = str(
                analysis.get(
                    "id",
                    "",
                )
            ).strip()

            if report_id == safe_identifier:

                return report_path

    except OSError as exc:

        log_error(
            f"Unable to resolve report "
            f"{safe_identifier}: {exc}"
        )

    return None


# ============================================================================
# ENTROPY
# ============================================================================

def _coerce_entropy(value):

    if isinstance(value, bool):
        return None

    if isinstance(
        value,
        (int, float),
    ):

        try:

            numeric_value = float(value)

        except (
            TypeError,
            ValueError,
            OverflowError,
        ):

            return None

        if not math.isfinite(
            numeric_value
        ):

            return None

        if numeric_value < 0:
            return None

        return numeric_value

    if isinstance(value, str):

        stripped = value.strip()

        if not stripped:
            return None

        try:

            numeric_value = float(
                stripped
            )

        except (
            TypeError,
            ValueError,
            OverflowError,
        ):

            return None

        if not math.isfinite(
            numeric_value
        ):

            return None

        if numeric_value < 0:
            return None

        return numeric_value

    return None


def get_persisted_entropy(
    data: dict,
):

    if not isinstance(
        data,
        dict,
    ):
        return None

    file_section = data.get("file")

    if isinstance(
        file_section,
        dict,
    ):

        value = file_section.get(
            "entropy"
        )

        numeric_value = _coerce_entropy(
            value
        )

        if numeric_value is not None:
            return numeric_value

        if isinstance(
            value,
            dict,
        ):

            for key in (
                "shannon",
                "shannon_entropy",
                "value",
                "entropy",
                "file_entropy",
            ):

                numeric_value = _coerce_entropy(
                    value.get(key)
                )

                if numeric_value is not None:
                    return numeric_value

    entropy_paths = [
        ("entropy",),
        ("analysis", "entropy"),
        ("binary_characteristics", "entropy"),
        ("file", "binary_characteristics", "entropy"),
        ("binary", "entropy"),
        ("characteristics", "entropy"),
        ("file", "characteristics", "entropy"),
    ]

    for path in entropy_paths:

        current = data
        valid_path = True

        for key in path:

            if not isinstance(
                current,
                dict,
            ):

                valid_path = False
                break

            if key not in current:

                valid_path = False
                break

            current = current[key]

        if not valid_path:
            continue

        numeric_value = _coerce_entropy(
            current
        )

        if numeric_value is not None:
            return numeric_value

        if isinstance(
            current,
            dict,
        ):

            for key in (
                "shannon",
                "shannon_entropy",
                "value",
                "entropy",
                "file_entropy",
            ):

                numeric_value = _coerce_entropy(
                    current.get(key)
                )

                if numeric_value is not None:
                    return numeric_value

    binary_characteristics = data.get(
        "binary_characteristics"
    )

    if isinstance(
        binary_characteristics,
        dict,
    ):

        for key in (
            "shannon_entropy",
            "shannon",
            "file_entropy",
            "entropy",
        ):

            if key not in binary_characteristics:
                continue

            value = binary_characteristics.get(
                key
            )

            numeric_value = _coerce_entropy(
                value
            )

            if numeric_value is not None:
                return numeric_value

            if isinstance(
                value,
                dict,
            ):

                for nested_key in (
                    "shannon",
                    "shannon_entropy",
                    "value",
                    "entropy",
                    "file_entropy",
                ):

                    if nested_key not in value:
                        continue

                    numeric_value = _coerce_entropy(
                        value.get(
                            nested_key
                        )
                    )

                    if numeric_value is not None:
                        return numeric_value

    entropy_keys = {
        "entropy",
        "shannon_entropy",
        "shannon",
        "file_entropy",
    }

    def search_entropy(value):

        if isinstance(
            value,
            dict,
        ):

            for key, item in value.items():

                normalized_key = str(
                    key
                ).strip().lower()

                if normalized_key in entropy_keys:

                    numeric_value = _coerce_entropy(
                        item
                    )

                    if numeric_value is not None:
                        return numeric_value

                    if isinstance(
                        item,
                        dict,
                    ):

                        for nested_key in (
                            "value",
                            "shannon",
                            "shannon_entropy",
                            "entropy",
                            "file_entropy",
                        ):

                            if nested_key not in item:
                                continue

                            numeric_value = _coerce_entropy(
                                item.get(
                                    nested_key
                                )
                            )

                            if numeric_value is not None:
                                return numeric_value

            for item in value.values():

                found = search_entropy(item)

                if found is not None:
                    return found

        elif isinstance(
            value,
            list,
        ):

            for item in value:

                found = search_entropy(item)

                if found is not None:
                    return found

        return None

    found_entropy = search_entropy(data)

    if found_entropy is not None:
        return float(found_entropy)

    return None


def persist_entropy_in_file_section(
    result: dict,
) -> dict:

    if not isinstance(
        result,
        dict,
    ):
        return result

    file_data = result.get("file")

    if not isinstance(
        file_data,
        dict,
    ):

        file_data = {}
        result["file"] = file_data

    existing_entropy = _coerce_entropy(
        file_data.get("entropy")
    )

    if existing_entropy is not None:

        file_data["entropy"] = round(
            float(existing_entropy),
            6,
        )

        return result

    detected_entropy = get_persisted_entropy(
        result
    )

    if detected_entropy is not None:

        file_data["entropy"] = round(
            float(detected_entropy),
            6,
        )

    else:

        file_data["entropy"] = None

    return result


# ============================================================================
# REPORT ARCHIVE
# ============================================================================

def get_report_files() -> list[dict]:

    reports = []

    try:

        for report_path in REPORT_FOLDER.glob(
            "*.json"
        ):

            if not report_path.is_file():
                continue

            try:

                data = load_json_report(
                    report_path
                )

            except (
                OSError,
                ValueError,
                json.JSONDecodeError,
            ) as exc:

                log_error(
                    f"Invalid report "
                    f"{report_path.name}: {exc}"
                )

                continue

            # ================================================================
            # TASK 3 — REPORT OWNERSHIP
            # Only show reports belonging to the logged-in user.
            # ================================================================

            current_user = session.get(
                "user",
                DEFAULT_USER["username"],
            )

            report_owner = data.get(
                "owner",
                DEFAULT_USER["username"],
            )

            if report_owner != current_user:
                continue

            data = make_json_safe(data)

            data = persist_entropy_in_file_section(
                data
            )

            analysis = data.get(
                "analysis",
                {},
            )

            file_data = data.get(
                "file",
                {},
            )

            strings = data.get(
                "strings",
                {},
            )

            indicators = data.get(
                "indicators",
                {},
            )

            yara = data.get(
                "yara",
                {},
            )

            risk = data.get(
                "risk",
                {},
            )

            if not isinstance(
                analysis,
                dict,
            ):
                analysis = {}

            if not isinstance(
                file_data,
                dict,
            ):
                file_data = {}

            if not isinstance(
                strings,
                dict,
            ):
                strings = {}

            if not isinstance(
                indicators,
                dict,
            ):
                indicators = {}

            if not isinstance(
                yara,
                dict,
            ):
                yara = {}

            if not isinstance(
                risk,
                dict,
            ):
                risk = {}

            analysis_id = str(
                analysis.get(
                    "id",
                    report_path.stem,
                )
            ).strip()

            if not analysis_id:
                analysis_id = report_path.stem

            filename = (
                file_data.get(
                    "original_filename"
                )
                or file_data.get(
                    "filename"
                )
                or analysis.get(
                    "filename"
                )
                or analysis.get(
                    "original_filename"
                )
                or "Unknown"
            )

            filename = str(
                filename
            ).strip()

            if not filename:
                filename = "Unknown"

            try:

                file_size = int(
                    file_data.get(
                        "size",
                        0,
                    ) or 0
                )

            except (
                TypeError,
                ValueError,
            ):

                file_size = 0

            try:

                string_total = int(
                    strings.get(
                        "total",
                        0,
                    ) or 0
                )

            except (
                TypeError,
                ValueError,
            ):

                string_total = 0

            indicator_total = indicators.get(
                "total",
                None,
            )

            try:

                if indicator_total is not None:

                    indicator_total = int(
                        indicator_total or 0
                    )

            except (
                TypeError,
                ValueError,
            ):

                indicator_total = None

            if indicator_total is None:

                indicator_total = 0

                for key, value in indicators.items():

                    if key == "total":
                        continue

                    if isinstance(
                        value,
                        list,
                    ):

                        indicator_total += len(
                            value
                        )

            yara_matches = yara.get(
                "matches",
                [],
            )

            yara_count = yara.get(
                "match_count",
                None,
            )

            if yara_count is None:

                if isinstance(
                    yara_matches,
                    list,
                ):

                    yara_count = len(
                        yara_matches
                    )

                else:

                    yara_count = 0

            try:

                yara_count = int(
                    yara_count or 0
                )

            except (
                TypeError,
                ValueError,
            ):

                yara_count = 0

            try:

                risk_score = float(
                    risk.get(
                        "score",
                        0,
                    ) or 0
                )

            except (
                TypeError,
                ValueError,
            ):

                risk_score = 0.0

            risk_level = normalize_risk_level(
                risk
            )

            entropy = get_persisted_entropy(
                data
            )

            if entropy is not None:

                entropy = round(
                    float(entropy),
                    6,
                )

            entropy_available = (
                entropy is not None
            )

            reports.append(
                {
                    "analysis_id": analysis_id,
                    "filename": filename,
                    "original_filename": filename,
                    "size": file_size,
                    "strings": string_total,
                    "indicators": indicator_total,
                    "yara": yara_count,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "entropy": entropy,
                    "entropy_available": entropy_available,
                    "entropy_value": entropy,
                    "modified": report_path.stat().st_mtime,
                    "report_name": report_path.name,
                    "view_url": url_for(
                        "view_report",
                        analysis_id=analysis_id,
                    ),
                    "json_view_url": url_for(
                        "view_json_report",
                        filename=report_path.name,
                    ),
                    "download_url": url_for(
                        "download_report",
                        filename=report_path.name,
                    ),
                }
            )

    except OSError as exc:

        log_error(
            f"Unable to read reports directory: {exc}"
        )

    reports.sort(
        key=lambda item: item["modified"],
        reverse=True,
    )

    return reports


# ============================================================================
# RISK
# ============================================================================

def normalize_risk_level(
    risk_data: dict,
) -> str:

    if not isinstance(
        risk_data,
        dict,
    ):
        risk_data = {}

    level = str(
        risk_data.get(
            "level",
            "",
        )
    ).strip().lower()

    aliases = {
        "info": "minimal",
        "informational": "minimal",
        "none": "minimal",
        "minimal": "minimal",
        "low": "low",
        "moderate": "medium",
        "medium": "medium",
        "elevated": "high",
        "high": "high",
        "severe": "critical",
        "critical": "critical",
    }

    if level in aliases:
        return aliases[level]

    try:

        score = float(
            risk_data.get(
                "score",
                0,
            ) or 0
        )

    except (
        TypeError,
        ValueError,
    ):

        score = 0.0

    if score >= 80:
        return "critical"

    if score >= 60:
        return "high"

    if score >= 40:
        return "medium"

    if score >= 20:
        return "low"

    return "minimal"


def get_risk_distribution(
    reports: list[dict],
) -> dict:

    distribution = {
        "minimal": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }

    for report in reports:

        if not isinstance(
            report,
            dict,
        ):
            continue

        level = normalize_risk_level(
            {
                "level": report.get(
                    "risk_level",
                    "",
                ),
                "score": report.get(
                    "risk_score",
                    0,
                ),
            }
        )

        if level not in distribution:
            level = "minimal"

        distribution[level] += 1

    return distribution


# ============================================================================
# RESULT PAGE
# ============================================================================

def render_results_page(
    result: dict,
    title: str = "Analysis Results",
):

    reports = result.get(
        "reports",
        {},
    )

    if not isinstance(
        reports,
        dict,
    ):
        reports = {}

    return render_template(
        "results.html",
        result=result,
        title=title,
        json_view_url=reports.get(
            "json_view_url"
        ),
        download_url=reports.get(
            "download_url"
        ),
        view_url=reports.get(
            "view_url"
        ),
        report_filename=reports.get(
            "json"
        ),
        settings=load_settings(),
    )


# ============================================================================
# AUTHENTICATION ROUTES
# ============================================================================

@app.route(
    "/login",
    methods=["GET", "POST"],
)
def login():

    if "user" in session:

        return redirect(
            url_for("dashboard")
        )

    if request.method == "POST":

        username = request.form.get(
            "username",
            "",
        ).strip()

        password = request.form.get(
            "password",
            "",
        )

        if not username or not password:

            flash(
                "Username and password are required.",
                "error",
            )

            return render_template(
                "login.html",
                title="Login",
                settings=load_settings(),
            )

        if (
            username == DEFAULT_USER["username"]
            and check_password_hash(
                DEFAULT_USER["password_hash"],
                password,
            )
        ):

            session.clear()

            session["user"] = username

            session["display_name"] = (
                DEFAULT_USER["display_name"]
            )

            log_event(
                f"User logged in: {username}"
            )

            next_page = request.args.get(
                "next"
            )

            if (
                next_page
                and next_page.startswith("/")
                and not next_page.startswith("//")
            ):

                return redirect(next_page)

            return redirect(
                url_for("dashboard")
            )

        log_error(
            f"Failed login attempt: {username}"
        )

        flash(
            "Invalid username or password.",
            "error",
        )

    return render_template(
        "login.html",
        title="Login",
        settings=load_settings(),
    )


@app.route(
    "/logout",
    methods=["GET"],
)
def logout():

    username = session.get(
        "user",
        "unknown",
    )

    session.clear()

    log_event(
        f"User logged out: {username}"
    )

    flash(
        "You have been logged out.",
        "success",
    )

    return redirect(
        url_for("login")
    )


# ============================================================================
# USER PROFILE
# ============================================================================

@app.route(
    "/profile",
    methods=["GET"],
)
@login_required
def profile():
    """
    Render the authenticated user's profile page.
    """

    return render_template(
        "profile.html",
        title="User Profile",
        username=session.get(
            "user",
            DEFAULT_USER["username"],
        ),
        display_name=session.get(
            "display_name",
            DEFAULT_USER["display_name"],
        ),
        role=DEFAULT_USER.get(
            "role",
            "Analyst",
        ),
        account_status="Active",
        settings=load_settings(),
    )


# ============================================================================
# HOME
# ============================================================================

@app.route("/")
def index():

    # Task 2:
    # The application root must never expose the application
    # to an unauthenticated user.
    if "user" not in session:

        return redirect(
            url_for("login")
        )

    settings = load_settings()

    return render_template(
        "index.html",
        title=settings[
            "application_name"
        ],
        settings=settings,
    )


# ============================================================================
# ANALYSIS
# ============================================================================

@app.route(
    "/analyze",
    methods=["POST"],
)
@login_required
def analyze():

    if "file" not in request.files:

        log_error(
            "Upload failed: file field missing."
        )

        return jsonify(
            {
                "success": False,
                "error": "No file uploaded.",
            }
        ), 400

    uploaded_file = request.files["file"]

    if not uploaded_file.filename:

        return jsonify(
            {
                "success": False,
                "error": "No filename provided.",
            }
        ), 400

    original_filename = Path(
        uploaded_file.filename
    ).name

    if not is_allowed_file(
        original_filename
    ):

        return jsonify(
            {
                "success": False,
                "error": "No valid filename provided.",
            }
        ), 400

    extension = ""

    if "." in original_filename:

        extension = original_filename.rsplit(
            ".",
            1,
        )[1].lower()

    # ========================================================================
    # JSON ANALYSIS RESULT IMPORT
    # ========================================================================

    if extension == "json":

        try:

            uploaded_file.stream.seek(0)

            raw_json = uploaded_file.stream.read()

            if not raw_json:

                raise ValueError(
                    "The uploaded JSON file is empty."
                )

            result = json.loads(
                raw_json.decode(
                    "utf-8",
                    errors="replace",
                )
            )

            if not isinstance(
                result,
                dict,
            ):

                raise ValueError(
                    "JSON analysis result must contain "
                    "a JSON object."
                )

            if not isinstance(
                result.get("analysis"),
                dict,
            ):

                raise ValueError(
                    "The uploaded JSON is not a valid "
                    "String Forensics analysis result."
                )

            result = make_json_safe(result)

            result = persist_entropy_in_file_section(
                result
            )

            analysis = result.get(
                "analysis",
                {},
            )

            if not isinstance(
                analysis,
                dict,
            ):

                raise ValueError(
                    "Invalid analysis section."
                )

            analysis_id = str(
                analysis.get(
                    "id",
                    "",
                )
            ).strip()

            if not analysis_id:

                analysis_id = (
                    f"SF-{uuid.uuid4().hex[:12].upper()}"
                )

                analysis["id"] = analysis_id

            analysis.setdefault(
                "status",
                "completed",
            )

            file_data = result.setdefault(
                "file",
                {},
            )

            if not isinstance(
                file_data,
                dict,
            ):

                file_data = {}
                result["file"] = file_data

            file_data.setdefault(
                "original_filename",
                original_filename,
            )

            file_data.setdefault(
                "filename",
                original_filename,
            )

            result = persist_entropy_in_file_section(
                result
            )

            generated_at = (
                datetime.now(
                    timezone.utc
                ).isoformat()
            )

            report_filename = (
                f"{analysis_id}.json"
            )

            report_path = (
                REPORT_FOLDER /
                report_filename
            )

            result["report"] = {
                "filename": report_filename,
                "generated_at": generated_at,
            }

            result["owner"] = session.get(
                "user",
                DEFAULT_USER["username"],
            )

            saved_report = save_analysis_report(
                data=result,
                output_path=report_path,
                format="json",
            )

            result["reports"] = {

                "json": report_filename,

                "view_url": url_for(
                    "view_report",
                    analysis_id=analysis_id,
                ),

                "json_view_url": url_for(
                    "view_json_report",
                    filename=report_filename,
                ),

                "download_url": url_for(
                    "download_report",
                    filename=report_filename,
                ),

                "json_path": str(
                    saved_report
                ),
            }

            log_event(
                f"Existing JSON analysis imported: "
                f"{analysis_id}"
            )

            return render_results_page(
                result=result,
                title="Analysis Results",
            )

        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            OSError,
        ) as exc:

            log_error(
                f"Invalid JSON analysis upload: {exc}"
            )

            return jsonify(
                {
                    "success": False,
                    "error": (
                        "Invalid String Forensics "
                        f"analysis JSON: {exc}"
                    ),
                }
            ), 400

    # ========================================================================
    # LOAD SETTINGS
    # ========================================================================

    settings = load_settings()

    # ========================================================================
    # SAVE UPLOAD
    # ========================================================================

    safe_filename = get_safe_filename(
        original_filename
    )

    upload_path = (
        UPLOAD_FOLDER /
        safe_filename
    )

    try:

        uploaded_file.save(
            upload_path
        )

        log_event(
            f"File uploaded: "
            f"{uploaded_file.filename} "
            f"by {session.get('user', DEFAULT_USER['username'])}"
        )

        log_event(
            f"File uploaded: "
            f"{original_filename} -> "
            f"{safe_filename}"
        )

        # --------------------------------------------------------------------
        # YARA
        # --------------------------------------------------------------------

        yara_enabled = bool(
            settings.get(
                "yara_enabled",
                True,
            )
        )

        rules_file = None

        if yara_enabled:
            rules_file = ensure_rules_file()

        # --------------------------------------------------------------------
        # RUN ANALYSIS
        # --------------------------------------------------------------------

        result = run_configured_analysis(
            file_path=upload_path,
            settings=settings,
            rules_file=rules_file,
        )

        result = make_json_safe(result)

        # --------------------------------------------------------------------
        # APPLY SETTINGS AGAIN BEFORE PERSISTENCE
        # --------------------------------------------------------------------

        result = apply_analysis_settings(
            result,
            settings,
        )

        # --------------------------------------------------------------------
        # ENTROPY
        # --------------------------------------------------------------------

        result = persist_entropy_in_file_section(
            result
        )

        analysis = result.setdefault(
            "analysis",
            {},
        )

        file_data = result.setdefault(
            "file",
            {},
        )

        if not isinstance(
            analysis,
            dict,
        ):

            analysis = {}
            result["analysis"] = analysis

        if not isinstance(
            file_data,
            dict,
        ):

            file_data = {}
            result["file"] = file_data

        analysis_id = analysis.get(
            "id"
        )

        if not analysis_id:

            analysis_id = uuid.uuid4().hex

            analysis["id"] = analysis_id

        analysis_id = str(
            analysis_id
        )

        file_data["original_filename"] = (
            original_filename
        )

        file_data.setdefault(
            "filename",
            safe_filename,
        )

        result = persist_entropy_in_file_section(
            result
        )

        # --------------------------------------------------------------------
        # REPORT GENERATION
        # --------------------------------------------------------------------

        auto_generate_reports = bool(
            settings.get(
                "auto_generate_reports",
                True,
            )
        )

        generated_at = (
            datetime.now(
                timezone.utc
            ).isoformat()
        )

        if auto_generate_reports:

            report_filename = (
                f"{analysis_id}.json"
            )

            report_path = (
                REPORT_FOLDER /
                report_filename
            )

            result["report"] = {
                "filename": report_filename,
                "generated_at": generated_at,
            }

            result["owner"] = session.get(
                "user",
                DEFAULT_USER["username"],
            )


            saved_report = save_analysis_report(
                data=result,
                output_path=report_path,
                format="json",
            )

            result["reports"] = {

                "generated": True,

                "json": report_filename,

                "view_url": url_for(
                    "view_report",
                    analysis_id=analysis_id,
                ),

                "json_view_url": url_for(
                    "view_json_report",
                    filename=report_filename,
                ),

                "download_url": url_for(
                    "download_report",
                    filename=report_filename,
                ),

                "json_path": str(
                    saved_report
                ),
            }

        else:

            result["reports"] = {
                "generated": False,
                "json": None,
                "view_url": None,
                "json_view_url": None,
                "download_url": None,
                "json_path": None,
            }

        log_event(
            f"Web analysis completed: "
            f"{analysis_id}"
        )

        return render_results_page(
            result=result,
            title="Analysis Results",
        )

    except FileNotFoundError as exc:

        log_error(
            f"Analysis file error: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": str(exc),
            }
        ), 404

    except ValueError as exc:

        log_error(
            f"Analysis validation error: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": str(exc),
            }
        ), 400

    except Exception as exc:

        log_error(
            f"Unexpected analysis error: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": (
                    "An unexpected error occurred "
                    "during analysis."
                ),
                "details": str(exc),
            }
        ), 500


# ============================================================================
# REPORT ARCHIVE
# ============================================================================

@app.route(
    "/reports",
    methods=["GET"],
)
@login_required
def reports():

    report_files = get_report_files()

    settings = load_settings()

    return render_template(
        "reports.html",
        title="Forensic Reports",
        reports=report_files,
        settings=settings,
    )
# ============================================================================
# INDIVIDUAL REPORT
# ============================================================================

@app.route(
    "/report/<path:analysis_id>",
    methods=["GET"],
)
@login_required
def view_report(analysis_id):

    report_path = find_report_path(
        analysis_id
    )

    if report_path is None:

        log_error(
            f"Analysis report not found for "
            f"identifier: {analysis_id}"
        )

        return jsonify(
            {
                "success": False,
                "error": "Analysis report not found.",
                "analysis_id": Path(
                    analysis_id
                ).name,
            }
        ), 404

    try:

        result = load_json_report(
            report_path
        )

        current_user = session.get(
           "user",
           DEFAULT_USER["username"],
        )

        report_owner = result.get(
            "owner",
            DEFAULT_USER["username"],
        )

        if report_owner != current_user:

            log_error(
                f"Unauthorized report access attempt: "
                f"{analysis_id} by {current_user}"
            )

            return jsonify(
                {
                   "success": False,
                   "error": "You do not have permission to access this report.",
                }
            ), 403

        result = make_json_safe(
            result
        )

        result = persist_entropy_in_file_section(
            result
        )

    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:

        log_error(
            f"Unable to open report "
            f"{report_path.name}: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": "Unable to read report.",
            }
        ), 500

    analysis = result.get(
        "analysis",
        {},
    )

    if not isinstance(
        analysis,
        dict,
    ):
        analysis = {}

    resolved_analysis_id = str(
        analysis.get(
            "id",
            Path(report_path).stem,
        )
    )

    result.setdefault(
        "reports",
        {},
    )

    result["reports"]["json"] = (
        report_path.name
    )

    result["reports"]["view_url"] = url_for(
        "view_report",
        analysis_id=resolved_analysis_id,
    )

    result["reports"]["json_view_url"] = (
        url_for(
            "view_json_report",
            filename=report_path.name,
        )
    )

    result["reports"]["download_url"] = (
        url_for(
            "download_report",
            filename=report_path.name,
        )
    )

    return render_results_page(
        result=result,
        title="Analysis Results",
    )


# ============================================================================
# VIEW JSON REPORT
# ============================================================================

@app.route(
    "/reports/view/<path:filename>",
    methods=["GET"],
)
@login_required
def view_json_report(filename):

    safe_filename = Path(filename).name

    if not safe_filename.lower().endswith(
        ".json"
    ):

        return jsonify(
            {
                "success": False,
                "error": (
                    "Only JSON reports are "
                    "available here."
                ),
            }
        ), 400

    report_path = (
        REPORT_FOLDER /
        safe_filename
    )

    if not report_path.is_file():

        return jsonify(
            {
                "success": False,
                "error": "Report not found.",
            }
        ), 404

    try:

        data = load_json_report(
            report_path
        )

        # ================================================================
        # TASK 3 — REPORT OWNERSHIP
        # ================================================================

        current_user = session.get(
            "user",
            DEFAULT_USER["username"],
        )

        report_owner = data.get(
            "owner",
            DEFAULT_USER["username"],
        )

        if report_owner != current_user:

            log_error(
                f"Unauthorized JSON report access attempt: "
                f"{safe_filename} by {current_user}"
            )

            return jsonify(
                {
                    "success": False,
                    "error": (
                        "You do not have permission "
                        "to access this report."
                    ),
                }
            ), 403

        data = make_json_safe(
            data
        )

        data = persist_entropy_in_file_section(
            data
        )

    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:

        log_error(
            f"Unable to view JSON report "
            f"{safe_filename}: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": (
                    "Unable to read JSON report."
                ),
            }
        ), 500

    log_event(
        f"JSON report viewed: "
        f"{safe_filename} by {current_user}"
    )

    return jsonify(
        data
    )


# ============================================================================
# DOWNLOAD JSON REPORT
# ============================================================================

@app.route(
    "/reports/<path:filename>",
    methods=["GET"],
)
@login_required
def download_report(filename):

    safe_filename = Path(filename).name

    if not safe_filename.lower().endswith(
        ".json"
    ):

        return jsonify(
            {
                "success": False,
                "error": (
                    "Only JSON reports are "
                    "available here."
                ),
            }
        ), 400

    report_path = (
        REPORT_FOLDER /
        safe_filename
    )

    if not report_path.is_file():

        return jsonify(
            {
                "success": False,
                "error": "Report not found.",
            }
        ), 404

    # ================================================================
    # TASK 3 — REPORT OWNERSHIP
    # ================================================================

    try:

        data = load_json_report(
            report_path
        )

        current_user = session.get(
            "user",
            DEFAULT_USER["username"],
        )

        report_owner = data.get(
            "owner",
            DEFAULT_USER["username"],
        )

        if report_owner != current_user:

            log_error(
                f"Unauthorized report download attempt: "
                f"{safe_filename} by {current_user}"
            )

            return jsonify(
                {
                    "success": False,
                    "error": (
                        "You do not have permission "
                        "to download this report."
                    ),
                }
            ), 403

    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:

        log_error(
            f"Unable to read report before download "
            f"{safe_filename}: {exc}"
        )

        return jsonify(
            {
                "success": False,
                "error": (
                    "Unable to read JSON report."
                ),
            }
        ), 500

    # ================================================================
    # TASK 4 — AUDIT LOG
    # ================================================================

    log_event(
        f"Report downloaded: "
        f"{safe_filename} by {current_user}"
    )

    return send_from_directory(
        REPORT_FOLDER,
        safe_filename,
        as_attachment=True,
        download_name=safe_filename,
        mimetype="application/json",
    )

# ============================================================================
# YARA RULES
# ============================================================================

@app.route(
    "/yara",
    methods=["GET"],
)
@login_required
def yara_rules():

    rules_file = ensure_rules_file()

    rule_files = get_yara_rule_files()

    return render_template(
        "yara_rules.html",
        title="YARA Rules",
        rules=rule_files,
        rules_file=rules_file.name,
        yara_available=yara_is_available(),
        settings=load_settings(),
    )


@app.route(
    "/yara/create",
    methods=["POST"],
)
@login_required
def create_yara_rule():

    rule_name = request.form.get(
        "rule_name",
        "",
    ).strip()

    rule_body = request.form.get(
        "rule_body",
        "",
    )

    if not rule_name:

        flash(
            "Rule name is required.",
            "error",
        )

        return redirect(
            url_for("yara_rules")
        )

    if not rule_body.strip():

        flash(
            "Rule content is required.",
            "error",
        )

        return redirect(
            url_for("yara_rules")
        )

    safe_rule_name = "".join(
        character
        if (
            character.isalnum()
            or character in "_-"
        )
        else "_"
        for character in rule_name
    ).strip("_")

    if not safe_rule_name:
        safe_rule_name = "custom_rule"

    if not safe_rule_name.lower().endswith(
        ".yar"
    ):

        safe_rule_name += ".yar"

    rule_path = (
        RULES_FOLDER /
        safe_rule_name
    )

    try:

        rule_path.write_text(
            rule_body,
            encoding="utf-8",
        )

        if yara_is_available():

            try:

                import yara

                yara.compile(
                    filepath=str(
                        rule_path
                    )
                )

            except Exception as exc:

                rule_path.unlink(
                    missing_ok=True
                )

                flash(
                    f"Invalid YARA rule: {exc}",
                    "error",
                )

                return redirect(
                    url_for("yara_rules")
                )

        log_event(
            f"YARA rule created: "
            f"{session.get('user', DEFAULT_USER['username'])}: "
            f"{safe_rule_name}"
        )

        flash(
            f"YARA rule "
            f"'{safe_rule_name}' "
            f"created successfully.",
            "success",
        )

    except OSError as exc:

        log_error(
            f"Unable to create YARA rule: {exc}"
        )

        flash(
            f"Unable to create rule: {exc}",
            "error",
        )

    return redirect(
        url_for("yara_rules")
    )


@app.route(
    "/yara/delete/<path:filename>",
    methods=["POST"],
)
@login_required
def delete_yara_rule(filename):

    safe_filename = Path(filename).name

    if safe_filename == "rules.yar":

        flash(
            "The primary rules.yar file cannot "
            "be deleted from the web interface.",
            "error",
        )

        return redirect(
            url_for("yara_rules")
        )

    if not safe_filename.lower().endswith(
        ".yar"
    ):

        flash(
            "Only .yar rule files can be deleted.",
            "error",
        )

        return redirect(
            url_for("yara_rules")
        )

    rule_path = (
        RULES_FOLDER /
        safe_filename
    )

    if not rule_path.is_file():

        flash(
            "YARA rule file not found.",
            "error",
        )

        return redirect(
            url_for("yara_rules")
        )

    try:

        rule_path.unlink()

        log_event(
            f"YARA rule deleted: "
            f"{safe_filename}"
        )

        flash(
            f"YARA rule "
            f"'{safe_filename}' deleted.",
            "success",
        )

    except OSError as exc:

        log_error(
            f"Unable to delete YARA rule: {exc}"
        )

        flash(
            f"Unable to delete rule: {exc}",
            "error",
        )

    return redirect(
        url_for("yara_rules")
    )


@app.route(
    "/yara/<path:filename>",
    methods=["GET"],
)
@login_required
def view_yara_rule(filename):

    safe_filename = Path(filename).name

    if not safe_filename.lower().endswith(
        ".yar"
    ):

        return jsonify(
            {
                "success": False,
                "error": (
                    "Only .yar rule files "
                    "are available."
                ),
            }
        ), 400

    rule_path = (
        RULES_FOLDER /
        safe_filename
    )

    if not rule_path.is_file():

        return jsonify(
            {
                "success": False,
                "error": "YARA rule not found.",
            }
        ), 404

    try:

        content = rule_path.read_text(
            encoding="utf-8",
            errors="replace",
        )

        log_event(
            f"YARA rule viewed by "
            f"{session.get('user', DEFAULT_USER['username'])}: "
            f"{safe_filename}"
        )

        return jsonify(
            {
                "success": True,
                "filename": safe_filename,
                "content": content,
            }
        )

    except OSError as exc:

        return jsonify(
            {
                "success": False,
                "error": str(exc),
            }
        ), 500


# ============================================================================
# SETTINGS
# ============================================================================

@app.route(
    "/settings",
    methods=["GET"],
)
@login_required
def settings():

    current_settings = load_settings()

    return render_template(
        "settings.html",
        title="Settings",
        settings=current_settings,
    )


@app.route(
    "/settings/save",
    methods=["POST"],
)
@login_required
def save_app_settings():

    current_settings = load_settings()

    # ========================================================================
    # FEATURE TOGGLES
    # ========================================================================

    current_settings[
        "string_extraction_enabled"
    ] = (
        request.form.get(
            "string_extraction_enabled"
        ) == "on"
    )

    current_settings[
        "yara_enabled"
    ] = (
        request.form.get(
            "yara_enabled"
        ) == "on"
    )

    current_settings[
        "risk_analysis_enabled"
    ] = (
        request.form.get(
            "risk_analysis_enabled"
        ) == "on"
    )

    current_settings[
        "auto_generate_reports"
    ] = (
        request.form.get(
            "auto_generate_reports"
        ) == "on"
    )

    # ========================================================================
    # MAXIMUM UPLOAD SIZE
    # ========================================================================

    max_upload = request.form.get(
        "max_upload_mb",
        "100",
    ).strip()

    try:

        max_upload_mb = int(
            max_upload
        )

        if (
            max_upload_mb < 1
            or max_upload_mb > 2048
        ):

            raise ValueError

    except ValueError:

        flash(
            "Maximum upload size must be "
            "between 1 MB and 2048 MB.",
            "error",
        )

        return redirect(
            url_for("settings")
        )

    current_settings[
        "max_upload_mb"
    ] = max_upload_mb

    # ========================================================================
    # ANALYSIS CONFIGURATION
    # ========================================================================

    min_string_length = request.form.get(
        "min_string_length",
        "4",
    ).strip()

    try:

        min_string_length = int(
            min_string_length
        )

        if (
            min_string_length < 1
            or min_string_length > 1024
        ):

            raise ValueError

    except ValueError:

        flash(
            "Minimum string length must be "
            "between 1 and 1024.",
            "error",
        )

        return redirect(
            url_for("settings")
        )

    analysis_config = (
        current_settings.get(
            "analysis_config",
            {},
        )
    )

    if not isinstance(
        analysis_config,
        dict,
    ):

        analysis_config = {}

    analysis_config.update(
        {
            "min_string_length":
                min_string_length,

            "ascii_strings":
                request.form.get(
                    "ascii_strings"
                ) == "on",

            "unicode_strings":
                request.form.get(
                    "unicode_strings"
                ) == "on",

            "detect_iocs":
                request.form.get(
                    "detect_iocs"
                ) == "on",

            "entropy_analysis":
                request.form.get(
                    "entropy_analysis"
                ) == "on",
        }
    )

    current_settings[
        "analysis_config"
    ] = analysis_config

    # ========================================================================
    # APPLICATION INFORMATION
    # ========================================================================

    application_name = request.form.get(
        "application_name",
        DEFAULT_SETTINGS["application_name"],
    ).strip()

    brand = request.form.get(
        "brand",
        DEFAULT_SETTINGS["brand"],
    ).strip()

    version = request.form.get(
        "version",
        DEFAULT_SETTINGS["version"],
    ).strip()

    if not application_name:

        flash(
            "Application name cannot be empty.",
            "error",
        )

        return redirect(
            url_for("settings")
        )

    if not brand:

        flash(
            "Brand cannot be empty.",
            "error",
        )

        return redirect(
            url_for("settings")
        )

    if not version:

        flash(
            "Version cannot be empty.",
            "error",
        )

        return redirect(
            url_for("settings")
        )

    current_settings[
        "application_name"
    ] = application_name

    current_settings[
        "brand"
    ] = brand

    current_settings[
        "version"
    ] = version

    # ========================================================================
    # NORMALIZE + SAVE
    # ========================================================================

    current_settings = normalize_settings(
        current_settings
    )

    apply_upload_limit_from_settings(
        current_settings
    )

    if save_settings(
        current_settings
    ):

        log_event(
            f"Application settings updated."
            f"{session.get('user', DEFAULT_USER['username'])}."

        )

        flash(
            "Settings saved successfully.",
            "success",
        )

    else:

        flash(
            "Unable to save settings.",
            "error",
        )

    return redirect(
        url_for("settings")
    )


# ============================================================================
# DASHBOARD
# ============================================================================

@app.route(
    "/dashboard",
    methods=["GET"],
)
@login_required
def dashboard():

    reports = get_report_files()

    if not isinstance(
        reports,
        list,
    ):

        reports = []

    total_reports = len(reports)
    total_analyses = total_reports

    total_strings = 0

    for item in reports:

        try:

            total_strings += int(
                item.get(
                    "strings",
                    0,
                ) or 0
            )

        except (
            TypeError,
            ValueError,
        ):

            continue

    total_indicators = 0

    for item in reports:

        try:

            total_indicators += int(
                item.get(
                    "indicators",
                    0,
                ) or 0
            )

        except (
            TypeError,
            ValueError,
        ):

            continue

    total_yara_matches = 0

    for item in reports:

        try:

            total_yara_matches += int(
                item.get(
                    "yara",
                    0,
                ) or 0
            )

        except (
            TypeError,
            ValueError,
        ):

            continue

    risk_scores = []

    for item in reports:

        try:

            risk_scores.append(
                float(
                    item.get(
                        "risk_score",
                        0,
                    ) or 0
                )
            )

        except (
            TypeError,
            ValueError,
        ):

            continue

    average_risk = (
        round(
            sum(risk_scores) /
            len(risk_scores),
            1,
        )
        if risk_scores
        else 0
    )

    risk_distribution = get_risk_distribution(
        reports
    )

    analysis_history = reports

    recent_analyses = reports

    filenames = [
        item.get(
            "filename",
            "Unknown",
        )
        for item in reports
    ]

    entropies = []
    entropy_available = []
    entropy_data = []

    for item in reports:

        numeric_entropy = _coerce_entropy(
            item.get("entropy")
        )

        if numeric_entropy is None:

            entropy_value = None
            available = False

        else:

            entropy_value = round(
                float(numeric_entropy),
                6,
            )

            available = True

        entropies.append(
            entropy_value
        )

        entropy_available.append(
            available
        )

        entropy_data.append(
            {
                "analysis_id": item.get(
                    "analysis_id"
                ),
                "filename": item.get(
                    "filename",
                    "Unknown",
                ),
                "entropy": entropy_value,
                "available": available,
            }
        )

    categories = [
        "URLs",
        "IP Addresses",
        "Emails",
        "Windows Paths",
        "UNC Paths",
        "Registry Keys",
        "Suspicious Commands",
        "Passwords",
    ]

    category_keys = [
        "urls",
        "ip_addresses",
        "emails",
        "windows_paths",
        "unc_paths",
        "registry_keys",
        "suspicious_commands",
        "passwords",
    ]

    counts = [
        0
        for _ in category_keys
    ]

    for report in reports:

        report_name = report.get(
            "report_name"
        )

        if not report_name:
            continue

        report_path = (
            REPORT_FOLDER /
            Path(report_name).name
        )

        if not report_path.is_file():
            continue

        try:

            data = load_json_report(
                report_path
            )

            indicators = data.get(
                "indicators",
                {},
            )

            if not isinstance(
                indicators,
                dict,
            ):

                continue

            for index, key in enumerate(
                category_keys
            ):

                values = indicators.get(
                    key,
                    [],
                )

                if isinstance(
                    values,
                    list,
                ):

                    counts[index] += len(
                        values
                    )

                elif isinstance(
                    values,
                    (int, float),
                ):

                    counts[index] += int(
                        values
                    )

        except (
            OSError,
            ValueError,
            json.JSONDecodeError,
        ):

            continue

    dashboard_stats = {

        "total_reports": total_reports,

        "total_analyses": total_analyses,

        "total_strings": total_strings,

        "total_indicators": total_indicators,

        "total_yara_matches": total_yara_matches,

        "average_risk": average_risk,

        "risk_distribution": risk_distribution,

        "analysis_history": analysis_history,

        "recent_analyses": recent_analyses,

        "entropies": entropies,

        "entropy": entropies,

        "entropy_values": entropies,

        "entropy_available": entropy_available,

        "entropy_data": entropy_data,
    }

    return render_template(
        "dashboard.html",

        title="Forensic Dashboard",

        stats=dashboard_stats,

        total_reports=total_reports,

        total_analyses=total_analyses,

        total_strings=total_strings,

        total_indicators=total_indicators,

        total_yara_matches=total_yara_matches,

        average_risk=average_risk,

        filenames=filenames,

        entropies=entropies,

        entropy=entropies,

        entropy_values=entropies,

        entropy_available=entropy_available,

        entropy_data=entropy_data,

        categories=categories,

        counts=counts,

        reports=reports,

        analysis_history=analysis_history,

        recent_analyses=recent_analyses,

        risk_distribution=risk_distribution,

        minimal_risk=risk_distribution[
            "minimal"
        ],

        low_risk=risk_distribution[
            "low"
        ],

        medium_risk=risk_distribution[
            "medium"
        ],

        high_risk=risk_distribution[
            "high"
        ],

        critical_risk=risk_distribution[
            "critical"
        ],

        settings=load_settings(),

        user=session.get(
            "user"
        ),

        display_name=session.get(
            "display_name"
        ),
    )


# ============================================================================
# API
# ============================================================================

@app.route(
    "/api",
    methods=["GET"],
)
@login_required
def api_info():

    settings = load_settings()

    return jsonify(
        {
            "service": settings[
                "application_name"
            ],

            "brand": settings[
                "brand"
            ],

            "version": settings[
                "version"
            ],

            "status": "online",

            "authenticated_user": session.get(
                "user"
            ),

            "settings": {

                "string_extraction_enabled": (
                    settings[
                        "string_extraction_enabled"
                    ]
                ),

                "yara_enabled": (
                    settings[
                        "yara_enabled"
                    ]
                ),

                "risk_analysis_enabled": (
                    settings[
                        "risk_analysis_enabled"
                    ]
                ),

                "auto_generate_reports": (
                    settings[
                        "auto_generate_reports"
                    ]
                ),

                "max_upload_mb": (
                    settings[
                        "max_upload_mb"
                    ]
                ),

                "analysis_config": (
                    settings[
                        "analysis_config"
                    ]
                ),
            },

            "endpoints": {

                "login":
                    "GET/POST /login",

                "logout":
                    "GET /logout",

                "home":
                    "GET /",

                "analysis":
                    "POST /analyze",

                "dashboard":
                    "GET /dashboard",

                "reports":
                    "GET /reports",

                "report_view":
                    "GET /report/<analysis_id>",

                "report_json_view":
                    "GET /reports/view/<filename>",

                "report_json_download":
                    "GET /reports/<filename>",

                "yara":
                    "GET /yara",

                "yara_create":
                    "POST /yara/create",

                "yara_delete":
                    "POST /yara/delete/<filename>",

                "yara_view":
                    "GET /yara/<filename>",

                "settings":
                    "GET /settings",

                "settings_save":
                    "POST /settings/save",

                "health":
                    "GET /health",

                "api":
                    "GET /api",
            },
        }
    )


# ============================================================================
# HEALTH
# ============================================================================

@app.route(
    "/health",
    methods=["GET"],
)
@login_required
def health():

    settings = load_settings()

    return jsonify(
        {
            "status": "healthy",

            "service": settings[
                "application_name"
            ],

            "brand": settings[
                "brand"
            ],

            "version": settings[
                "version"
            ],

            "yara_available": (
                yara_is_available()
            ),

            "authenticated": (
                "user" in session
            ),

            "settings": {

                "string_extraction_enabled": (
                    settings[
                        "string_extraction_enabled"
                    ]
                ),

                "yara_enabled": (
                    settings[
                        "yara_enabled"
                    ]
                ),

                "risk_analysis_enabled": (
                    settings[
                        "risk_analysis_enabled"
                    ]
                ),

                "auto_generate_reports": (
                    settings[
                        "auto_generate_reports"
                    ]
                ),

                "max_upload_mb": (
                    settings[
                        "max_upload_mb"
                    ]
                ),

                "analysis_config": (
                    settings[
                        "analysis_config"
                    ]
                ),
            },

            "rules_directory": str(
                RULES_FOLDER
            ),

            "reports_directory": str(
                REPORT_FOLDER
            ),
        }
    )


# ============================================================================
# ERRORS
# ============================================================================

@app.errorhandler(413)
def file_too_large(error):

    log_error(
        "Upload rejected: "
        "file exceeds maximum size."
    )

    max_mb = (
        app.config.get(
            "MAX_CONTENT_LENGTH",
            MAX_UPLOAD_SIZE,
        )
        // (1024 * 1024)
    )

    return jsonify(
        {
            "success": False,
            "error": (
                "File is too large. "
                f"Maximum upload size is "
                f"{max_mb} MB."
            ),
        }
    ), 413


@app.errorhandler(500)
def internal_server_error(error):

    log_error(
        f"Internal server error: {error}"
    )

    return jsonify(
        {
            "success": False,
            "error": (
                "Internal server error."
            ),
        }
    ), 500


# ============================================================================
# START APPLICATION
# ============================================================================

if __name__ == "__main__":

    ensure_rules_file()

    startup_settings = load_settings()

    apply_upload_limit_from_settings(
        startup_settings
    )

    log_event(
        "Starting "
        f"{startup_settings['application_name']} "
        f"{startup_settings['version']} "
        "web application."
    )

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
    )