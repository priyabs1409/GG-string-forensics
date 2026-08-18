"""
main.py
Author: Giruthiga

Description:
    Core analysis engine and CLI entry point for the
    String Forensics Tool.

    Supports:
    - File validation
    - Metadata extraction
    - Entropy calculation
    - ASCII string extraction
    - UTF-16 / Unicode string extraction
    - UTF-8 string extraction
    - IOC detection
    - YARA scanning
    - Risk scoring
    - JSON / CSV / TXT report generation

    Task 1.4:
    - Analysis configuration controls ASCII extraction
    - Analysis configuration controls Unicode extraction
    - Analysis configuration controls UTF-8 extraction
    - Analysis configuration controls IOC detection
    - Analysis configuration controls entropy analysis
    - Analysis configuration controls minimum string length

    Task 1.9:
    - Analysis settings supplied by the application are applied
      to every future analysis.
    - All configuration values are persisted in the analysis result.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path
from typing import Any

from .extractors import (
    detect_indicators,
    extract_ascii_strings,
    extract_unicode_strings,
    extract_utf8_strings,
)
from .logger import log_error, log_event
from .report import save_analysis_report
from .utils import get_file_metadata
from .yara_integration import run_yara_scan


DEFAULT_MIN_STRING_LENGTH = 4
MAX_ANALYSIS_FILE_SIZE = 100 * 1024 * 1024  # 100 MB


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_input_file(file_path: str | Path) -> Path:
    """Validate a file before analysis."""

    path = Path(file_path).expanduser().resolve()

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if not path.is_file():
        raise ValueError(f"Path is not a regular file: {path}")

    file_size = path.stat().st_size

    if file_size == 0:
        raise ValueError("The selected file is empty.")

    if file_size > MAX_ANALYSIS_FILE_SIZE:
        raise ValueError(
            "File exceeds the maximum analysis size "
            f"of {MAX_ANALYSIS_FILE_SIZE // (1024 * 1024)} MB."
        )

    return path


# ---------------------------------------------------------------------------
# Risk engine
# ---------------------------------------------------------------------------

def calculate_risk(
    indicators: dict[str, list],
    yara_matches: list[dict],
    entropy: float,
) -> dict[str, Any]:
    """
    Calculate a transparent heuristic risk score.

    This is NOT a malware classifier.
    """

    score = 0
    reasons: list[str] = []

    yara_count = len(yara_matches)

    if yara_count:
        score += min(yara_count * 30, 60)
        reasons.append(
            f"{yara_count} YARA rule(s) matched."
        )

    suspicious_commands = indicators.get(
        "suspicious_commands",
        [],
    )

    if suspicious_commands:
        score += min(
            len(suspicious_commands) * 10,
            30,
        )
        reasons.append(
            f"{len(suspicious_commands)} suspicious "
            "command indicator(s) detected."
        )

    ip_addresses = indicators.get(
        "ip_addresses",
        [],
    )

    if ip_addresses:
        score += min(
            len(ip_addresses) * 5,
            20,
        )
        reasons.append(
            f"{len(ip_addresses)} IPv4 indicator(s) detected."
        )

    urls = indicators.get(
        "urls",
        [],
    )

    if urls:
        score += min(
            len(urls) * 5,
            20,
        )
        reasons.append(
            f"{len(urls)} URL indicator(s) detected."
        )

    password_indicators = indicators.get(
        "passwords",
        [],
    )

    if password_indicators:
        score += min(
            len(password_indicators) * 10,
            20,
        )
        reasons.append(
            f"{len(password_indicators)} password-related "
            "indicator(s) detected."
        )

    # Entropy contribution
    if entropy >= 7.5:
        score += 15
        reasons.append(
            f"High entropy detected ({entropy:.4f})."
        )

    elif entropy >= 7.0:
        score += 8
        reasons.append(
            f"Elevated entropy detected ({entropy:.4f})."
        )

    score = min(score, 100)

    if score >= 70:
        level = "high"
    elif score >= 40:
        level = "medium"
    elif score >= 15:
        level = "low"
    else:
        level = "minimal"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "methodology": (
            "Heuristic investigative score based on observed "
            "YARA matches, indicators, and entropy. "
            "It is not a definitive malware verdict."
        ),
    }


# ---------------------------------------------------------------------------
# String helpers
# ---------------------------------------------------------------------------

def _flatten_strings(
    ascii_strings: list[dict],
    unicode_strings: list[dict],
    utf8_strings: list[dict],
) -> list[dict]:
    """Combine all extracted strings and sort by file offset."""

    strings = (
        list(ascii_strings)
        + list(unicode_strings)
        + list(utf8_strings)
    )

    strings.sort(
        key=lambda item: (
            item.get("offset") is None,
            item.get("offset", 0),
        )
    )

    return strings


def _add_password_indicators(
    indicators: dict[str, list],
    strings: list[dict],
) -> None:
    """Detect password-related strings."""

    import re

    pattern = re.compile(
        r"(?i)\b(?:password|passwd|pwd|pass)=([^\s&]+)"
    )

    password_results = []

    for item in strings:
        value = str(
            item.get("value", "")
        )

        if pattern.search(value):
            password_results.append(
                {
                    **item,
                    "category": "Password Indicator",
                    "severity": "high",
                }
            )

    indicators["passwords"] = password_results


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------

def analyze_file(
    file_path: str | Path,
    run_yara: bool = True,
    rules_file: str | Path = "rules/rules.yar",
    min_string_length: int = DEFAULT_MIN_STRING_LENGTH,

    # -----------------------------------------------------------------------
    # Task 1.4 / Task 1.9 - Analysis configuration
    # -----------------------------------------------------------------------
    ascii_strings_enabled: bool = True,
    unicode_strings_enabled: bool = True,
    utf8_strings_enabled: bool = True,
    detect_iocs_enabled: bool = True,
    entropy_analysis_enabled: bool = True,

    # -----------------------------------------------------------------------
    # Existing independent toggle
    # -----------------------------------------------------------------------
    risk_analysis_enabled: bool = True,
) -> dict[str, Any]:
    """
    Run the forensic analysis pipeline.

    The caller supplies the effective configuration for the analysis.

    Task 1.9:
        These values are intentionally parameters of analyze_file().
        app.py can load the user's persisted settings and pass them here
        before every future analysis.
    """

    if min_string_length < 1:
        raise ValueError(
            "Minimum string length must be at least 1."
        )

    analysis_id = (
        f"SF-{uuid.uuid4().hex[:12].upper()}"
    )

    path = validate_input_file(file_path)

    log_event(
        f"Analysis started: {analysis_id} | {path.name}"
    )

    # -----------------------------------------------------------------------
    # Read file
    # -----------------------------------------------------------------------

    try:
        with path.open("rb") as file:
            data = file.read()

    except OSError as exc:
        log_error(
            f"Failed to read {path}: {exc}"
        )
        raise

    # -----------------------------------------------------------------------
    # Metadata
    # -----------------------------------------------------------------------

    metadata = get_file_metadata(
        str(path)
    )

    # -----------------------------------------------------------------------
    # Entropy analysis
    # -----------------------------------------------------------------------

    entropy = 0.0

    if entropy_analysis_enabled:

        entropy = float(
            metadata.get("entropy", 0.0)
        )

        metadata["entropy"] = round(
            entropy,
            4,
        )

        log_event(
            f"Entropy calculated: {entropy:.4f}"
        )

    else:

        # Never expose stale entropy when disabled.
        metadata["entropy"] = None

        log_event(
            "Entropy analysis disabled by configuration"
        )

    log_event(
        f"Metadata extracted for {path}"
    )

    # -----------------------------------------------------------------------
    # String extraction
    # -----------------------------------------------------------------------

    ascii_results: list[dict] = []
    unicode_results: list[dict] = []
    utf8_results: list[dict] = []

    if ascii_strings_enabled:

        ascii_results = extract_ascii_strings(
            data,
            min_len=min_string_length,
        )

        log_event(
            f"ASCII extraction completed: "
            f"{len(ascii_results)} strings"
        )

    else:

        log_event(
            "ASCII string extraction disabled by configuration"
        )

    if unicode_strings_enabled:

        unicode_results = extract_unicode_strings(
            data,
            min_len=min_string_length,
        )

        log_event(
            f"UTF-16 extraction completed: "
            f"{len(unicode_results)} strings"
        )

    else:

        log_event(
            "Unicode string extraction disabled by configuration"
        )

    if utf8_strings_enabled:

        utf8_results = extract_utf8_strings(
            data,
            min_len=min_string_length,
        )

        log_event(
            f"UTF-8 extraction completed: "
            f"{len(utf8_results)} strings"
        )

    else:

        log_event(
            "UTF-8 string extraction disabled by configuration"
        )

    all_strings = _flatten_strings(
        ascii_results,
        unicode_results,
        utf8_results,
    )

    # -----------------------------------------------------------------------
    # IOC detection
    # -----------------------------------------------------------------------

    indicators: dict[str, list] = {}

    if detect_iocs_enabled:

        indicators = detect_indicators(
            all_strings
        )

        _add_password_indicators(
            indicators,
            all_strings,
        )

        log_event(
            "Forensic indicator detection completed"
        )

    else:

        # Keep report structure predictable.
        indicators = {
            "emails": [],
            "ip_addresses": [],
            "passwords": [],
            "registry_keys": [],
            "suspicious_commands": [],
            "unc_paths": [],
            "urls": [],
            "windows_paths": [],
        }

        log_event(
            "IOC detection disabled by configuration"
        )

    total_indicators = sum(
        len(values)
        for values in indicators.values()
        if isinstance(values, list)
    )

    # -----------------------------------------------------------------------
    # YARA
    # -----------------------------------------------------------------------

    yara_matches: list[dict] = []
    yara_error = None

    if run_yara:

        try:

            yara_matches = run_yara_scan(
                path,
                rules_file,
            )

            log_event(
                f"YARA scan complete: "
                f"{len(yara_matches)} matched rules "
                f"on {path}"
            )

        except FileNotFoundError as exc:

            yara_error = str(exc)

            log_event(
                f"YARA skipped: {exc}"
            )

        except (
            ValueError,
            RuntimeError,
        ) as exc:

            yara_error = str(exc)

            log_error(
                f"YARA analysis error: {exc}"
            )

    else:

        log_event(
            "YARA scanning disabled"
        )

    # -----------------------------------------------------------------------
    # Risk analysis
    # -----------------------------------------------------------------------

    if risk_analysis_enabled:

        risk = calculate_risk(
            indicators=indicators,
            yara_matches=yara_matches,
            entropy=entropy,
        )

        risk["enabled"] = True

    else:

        risk = {
            "enabled": False,
            "score": None,
            "level": None,
            "reasons": [],
            "methodology": None,
        }

        log_event(
            "Risk analysis disabled"
        )

    # -----------------------------------------------------------------------
    # Unified result
    # -----------------------------------------------------------------------

    result = {
        "analysis": {
            "id": analysis_id,
            "status": "completed",
        },

        # -------------------------------------------------------------------
        # Task 1.4 / Task 1.9
        #
        # Persist the EXACT configuration used for this analysis.
        # -------------------------------------------------------------------
        "configuration": {

            "analysis_config": {
                "ascii_strings": bool(
                    ascii_strings_enabled
                ),
                "unicode_strings": bool(
                    unicode_strings_enabled
                ),
                "utf8_strings": bool(
                    utf8_strings_enabled
                ),
                "detect_iocs": bool(
                    detect_iocs_enabled
                ),
                "entropy_analysis": bool(
                    entropy_analysis_enabled
                ),
                "min_string_length": int(
                    min_string_length
                ),
            },

            "string_extraction_enabled": bool(
                ascii_strings_enabled
                or unicode_strings_enabled
                or utf8_strings_enabled
            ),

            "yara_enabled": bool(
                run_yara
            ),

            "risk_analysis_enabled": bool(
                risk_analysis_enabled
            ),
        },

        "file": {
            **metadata,
            "filename": path.name,
        },

        "strings": {
            "enabled": bool(
                ascii_strings_enabled
                or unicode_strings_enabled
                or utf8_strings_enabled
            ),
            "total": len(all_strings),
            "ascii": len(ascii_results),
            "unicode": len(unicode_results),
            "utf8": len(utf8_results),
            "items": all_strings,
        },

        "indicators": {
            **indicators,
            "total": total_indicators,
        },

        "yara": {
            "enabled": bool(run_yara),
            "matches": yara_matches,
            "match_count": len(yara_matches),
            "error": yara_error,
        },

        "risk": risk,
    }

    log_event(
        f"Analysis completed: {analysis_id} | "
        f"strings={len(all_strings)} | "
        f"ascii={len(ascii_results)} | "
        f"unicode={len(unicode_results)} | "
        f"utf8={len(utf8_results)} | "
        f"indicators={total_indicators} | "
        f"yara={len(yara_matches)} | "
        f"entropy={entropy if entropy_analysis_enabled else 'disabled'} | "
        f"risk={risk['score'] if risk_analysis_enabled else 'disabled'}"
    )

    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        description=(
            "String Forensics Tool - "
            "Analyze binaries for strings, IOCs, "
            "entropy and YARA matches."
        )
    )

    parser.add_argument(
        "input",
        help="Input file to analyze.",
    )

    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help=(
            "Output report path. "
            "Defaults to reports/<filename>_analysis.json."
        ),
    )

    parser.add_argument(
        "-f",
        "--format",
        choices=[
            "json",
            "csv",
            "txt",
        ],
        default="json",
        help="Report format.",
    )

    parser.add_argument(
        "--no-yara",
        action="store_true",
        help="Disable YARA scanning.",
    )

    parser.add_argument(
        "--no-risk",
        action="store_true",
        help="Disable risk analysis.",
    )

    parser.add_argument(
        "--no-ascii",
        action="store_true",
        help="Disable ASCII string extraction.",
    )

    parser.add_argument(
        "--no-unicode",
        action="store_true",
        help="Disable UTF-16 / Unicode string extraction.",
    )

    parser.add_argument(
        "--no-utf8",
        action="store_true",
        help="Disable UTF-8 string extraction.",
    )

    parser.add_argument(
        "--no-iocs",
        action="store_true",
        help="Disable IOC detection.",
    )

    parser.add_argument(
        "--no-entropy",
        action="store_true",
        help="Disable entropy analysis.",
    )

    parser.add_argument(
        "--rules",
        default="rules/rules.yar",
        help="Path to YARA rules file.",
    )

    parser.add_argument(
        "--min-length",
        type=int,
        default=DEFAULT_MIN_STRING_LENGTH,
        help="Minimum extracted string length.",
    )

    return parser


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """CLI entry point."""

    parser = build_parser()
    args = parser.parse_args()

    try:

        result = analyze_file(
            file_path=args.input,

            run_yara=not args.no_yara,

            rules_file=args.rules,

            min_string_length=args.min_length,

            # ---------------------------------------------------------------
            # Task 1.4 / Task 1.9 configuration
            # ---------------------------------------------------------------
            ascii_strings_enabled=not args.no_ascii,
            unicode_strings_enabled=not args.no_unicode,
            utf8_strings_enabled=not args.no_utf8,
            detect_iocs_enabled=not args.no_iocs,
            entropy_analysis_enabled=not args.no_entropy,

            # ---------------------------------------------------------------
            # Existing Risk toggle
            # ---------------------------------------------------------------
            risk_analysis_enabled=not args.no_risk,
        )

        reports_directory = Path(
            "reports"
        )

        reports_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        if args.output:

            output_path = Path(
                args.output
            )

            if not output_path.is_absolute():
                output_path = (
                    reports_directory
                    / output_path
                )

        else:

            filename = Path(
                args.input
            ).stem

            output_path = (
                reports_directory
                / f"{filename}_analysis.{args.format}"
            )

        report_path = save_analysis_report(
            data=result,
            output_path=output_path,
            format=args.format,
        )

        # -------------------------------------------------------------------
        # Console summary
        # -------------------------------------------------------------------

        print()
        print("=" * 60)
        print(
            "STRING FORENSICS ANALYSIS COMPLETE"
        )
        print("=" * 60)

        print(
            f"Analysis ID : "
            f"{result['analysis']['id']}"
        )

        print(
            f"File        : "
            f"{result['file']['filename']}"
        )

        print(
            f"Size        : "
            f"{result['file'].get('size', 'N/A')} bytes"
        )

        print(
            f"Entropy     : "
            f"{result['file'].get('entropy', 'N/A')}"
        )

        print(
            f"Strings     : "
            f"{result['strings']['total']}"
        )

        print(
            f"  ASCII     : "
            f"{result['strings']['ascii']}"
        )

        print(
            f"  Unicode   : "
            f"{result['strings']['unicode']}"
        )

        print(
            f"  UTF-8     : "
            f"{result['strings']['utf8']}"
        )

        print(
            f"Indicators  : "
            f"{result['indicators']['total']}"
        )

        print(
            f"YARA Rules  : "
            f"{result['yara']['match_count']}"
        )

        if result["risk"]["enabled"]:

            print(
                f"Risk Score  : "
                f"{result['risk']['score']}/100"
            )

            print(
                f"Risk Level  : "
                f"{result['risk']['level'].upper()}"
            )

        else:

            print(
                "Risk Score  : DISABLED"
            )

            print(
                "Risk Level  : DISABLED"
            )

        print(
            f"Report      : "
            f"{report_path}"
        )

        print("=" * 60)

    except Exception as exc:

        log_error(
            f"Analysis failed: {exc}"
        )

        print(
            f"\nERROR: {exc}",
            file=sys.stderr,
        )

        sys.exit(1)


if __name__ == "__main__":
    main()