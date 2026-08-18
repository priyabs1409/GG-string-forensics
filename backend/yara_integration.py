"""
yara_integration.py
Author: Giruthiga

Description:
    YARA integration for forensic file analysis.

    Features:
    - Compile one or more YARA rules
    - Scan files safely
    - Return structured rule matches
    - Preserve rule metadata
    - Preserve matched strings when available
    - Handle missing/invalid rules cleanly
    - Avoid treating a YARA match as an automatic malware verdict
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    import yara
except ImportError:
    yara = None

from .logger import log_event


DEFAULT_RULES_FILE = Path("rules") / "rules.yar"


def _resolve_rules_path(rules_file: str | Path) -> Path:
    """
    Resolve a YARA rules path.

    First tries the path supplied by the caller relative to the
    current working directory.

    If that does not exist, tries the project root.
    """

    path = Path(rules_file).expanduser()

    if path.exists():
        return path.resolve()

    project_root = Path(__file__).resolve().parent.parent
    project_path = project_root / path

    if project_path.exists():
        return project_path.resolve()

    return path.resolve()


def _extract_match_strings(match: Any) -> list[dict]:
    """
    Extract matched YARA strings in a version-tolerant way.

    Different yara-python versions expose string matches slightly
    differently, so this function handles common representations.
    """

    results = []

    try:
        string_matches = match.strings
    except AttributeError:
        return results

    for string_match in string_matches:

        # Modern yara-python:
        # StringMatch(identifier, instances)
        identifier = getattr(
            string_match,
            "identifier",
            None,
        )

        instances = getattr(
            string_match,
            "instances",
            None,
        )

        if identifier is not None and instances is not None:

            for instance in instances:

                results.append(
                    {
                        "identifier": identifier,
                        "offset": getattr(
                            instance,
                            "offset",
                            None,
                        ),
                        "length": getattr(
                            instance,
                            "matched_length",
                            None,
                        ),
                        "data": _safe_decode(
                            getattr(
                                instance,
                                "matched_data",
                                b"",
                            )
                        ),
                    }
                )

            continue

        # Older yara-python versions may expose tuples:
        # (offset, identifier, data)
        if isinstance(string_match, tuple):

            if len(string_match) >= 3:

                offset, identifier, data = string_match[:3]

                results.append(
                    {
                        "identifier": identifier,
                        "offset": offset,
                        "length": (
                            len(data)
                            if isinstance(data, bytes)
                            else None
                        ),
                        "data": _safe_decode(data),
                    }
                )

    return results


def _safe_decode(value: Any) -> str:
    """
    Convert matched binary data into safe displayable text.
    """

    if isinstance(value, bytes):
        return value.decode(
            "utf-8",
            errors="replace",
        )

    return str(value)


def run_yara_scan(
    file_path: str | Path,
    rules_file: str | Path = DEFAULT_RULES_FILE,
) -> list[dict]:
    """
    Run a YARA scan against a file.

    Args:
        file_path:
            File to analyse.

        rules_file:
            Path to a .yar or .yara rules file.

    Returns:
        A list of structured YARA match dictionaries.

    Raises:
        RuntimeError:
            If yara-python is not installed.

        FileNotFoundError:
            If the rules file or target file does not exist.

        ValueError:
            If the rules file is invalid.

        RuntimeError:
            If YARA itself encounters an error.
    """

    if yara is None:
        raise RuntimeError(
            "yara-python is not installed. "
            "Install it with: pip install yara-python"
        )

    target_path = Path(file_path).expanduser().resolve()
    rules_path = _resolve_rules_path(rules_file)

    if not target_path.exists():
        raise FileNotFoundError(
            f"Target file not found: {target_path}"
        )

    if not target_path.is_file():
        raise ValueError(
            f"Target path is not a file: {target_path}"
        )

    if not rules_path.exists():
        log_event(
            f"YARA rules file not found: {rules_path}"
        )

        raise FileNotFoundError(
            f"YARA rules file not found: {rules_path}"
        )

    if rules_path.suffix.lower() not in {
        ".yar",
        ".yara",
    }:
        raise ValueError(
            "YARA rules file must have a .yar or .yara extension."
        )

    try:

        compiled_rules = yara.compile(
            filepath=str(rules_path)
        )

    except yara.Error as exc:

        log_event(
            f"YARA compilation error: {exc}"
        )

        raise ValueError(
            f"Invalid YARA rules: {exc}"
        ) from exc

    try:

        matches = compiled_rules.match(
            filepath=str(target_path)
        )

    except yara.Error as exc:

        log_event(
            f"YARA scan error: {exc}"
        )

        raise RuntimeError(
            f"YARA scan failed: {exc}"
        ) from exc

    results = []

    for match in matches:

        metadata = {}

        try:
            metadata = dict(match.meta)
        except (AttributeError, TypeError, ValueError):
            metadata = {}

        results.append(
            {
                "rule": match.rule,
                "namespace": getattr(
                    match,
                    "namespace",
                    None,
                ),
                "tags": list(
                    getattr(
                        match,
                        "tags",
                        [],
                    )
                ),
                "metadata": metadata,
                "strings": _extract_match_strings(match),
            }
        )

    log_event(
        f"YARA scan complete: "
        f"{len(results)} matched rules on {target_path}"
    )

    return results