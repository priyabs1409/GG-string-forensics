
"""
report.py
Author: Giruthiga

Description:
    Report generation and persistence for forensic analysis results.

    Supported formats:
    - JSON
    - CSV
    - TXT
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .logger import log_event


SUPPORTED_FORMATS = {
    "json",
    "csv",
    "txt",
}


def _ensure_parent_directory(path: Path) -> None:
    """Create the report directory if it does not exist."""

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )


def save_report(
    path: str | Path,
    content: str,
) -> str:
    """Save a plain-text report."""

    output_path = Path(
        path
    ).expanduser().resolve()

    _ensure_parent_directory(
        output_path
    )

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:
        file.write(content)

    log_event(
        f"Report saved to {output_path}"
    )

    return str(output_path)


def save_json_report(
    path: str | Path,
    data: dict[str, Any],
) -> str:
    """Save structured analysis results as JSON."""

    output_path = Path(
        path
    ).expanduser().resolve()

    _ensure_parent_directory(
        output_path
    )

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            data,
            file,
            indent=2,
            ensure_ascii=False,
            default=str,
        )

    log_event(
        f"JSON report saved to {output_path}"
    )

    return str(output_path)


def save_csv_report(
    path: str | Path,
    findings: list[dict[str, Any]],
) -> str:
    """
    Save flattened forensic findings as CSV.

    Dictionary and list values are converted to JSON strings.
    """

    output_path = Path(
        path
    ).expanduser().resolve()

    _ensure_parent_directory(
        output_path
    )

    if not findings:

        with output_path.open(
            "w",
            encoding="utf-8",
            newline="",
        ) as file:
            file.write("")

        log_event(
            f"Empty CSV report saved to {output_path}"
        )

        return str(output_path)

    fieldnames = sorted(
        {
            key
            for finding in findings
            for key in finding.keys()
        }
    )

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            extrasaction="ignore",
        )

        writer.writeheader()

        for finding in findings:

            row = {}

            for key in fieldnames:

                value = finding.get(
                    key,
                    "",
                )

                if isinstance(
                    value,
                    (dict, list),
                ):
                    value = json.dumps(
                        value,
                        ensure_ascii=False,
                    )

                row[key] = value

            writer.writerow(row)

    log_event(
        f"CSV report saved to {output_path}"
    )

    return str(output_path)


def save_analysis_report(
    data: dict[str, Any],
    output_path: str | Path,
    format: str = "json",
) -> str:
    """
    Save a complete forensic analysis report.

    Supported formats:
        json
        csv
        txt
    """

    report_format = (
        format.lower().strip()
    )

    if report_format not in SUPPORTED_FORMATS:

        raise ValueError(
            f"Unsupported report format: {report_format}. "
            f"Supported formats: "
            f"{', '.join(sorted(SUPPORTED_FORMATS))}"
        )

    output = Path(
        output_path
    ).expanduser().resolve()

    _ensure_parent_directory(
        output
    )

    if report_format == "json":

        return save_json_report(
            output,
            data,
        )

    if report_format == "csv":

        findings = _flatten_findings(
            data
        )

        return save_csv_report(
            output,
            findings,
        )

    text = format_text_report(
        data
    )

    return save_report(
        output,
        text,
    )


def _flatten_findings(
    data: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Flatten forensic findings into CSV rows.

    Includes:
    - extracted strings
    - IOC indicators
    - YARA matches
    """

    rows: list[dict[str, Any]] = []

    # ---------------------------------------------------------------
    # Extracted strings
    # ---------------------------------------------------------------

    strings_data = data.get(
        "strings",
        {},
    )

    if isinstance(
        strings_data,
        dict,
    ):

        strings = strings_data.get(
            "items",
            [],
        )

        if isinstance(
            strings,
            list,
        ):

            for item in strings:

                if isinstance(
                    item,
                    dict,
                ):

                    rows.append(
                        {
                            "source": "string",
                            "category": "Extracted String",
                            **item,
                        }
                    )

    # ---------------------------------------------------------------
    # IOC indicators
    # ---------------------------------------------------------------

    indicators = data.get(
        "indicators",
        {},
    )

    if isinstance(
        indicators,
        dict,
    ):

        for category, values in indicators.items():

            if category == "total":
                continue

            if not isinstance(
                values,
                list,
            ):
                continue

            for finding in values:

                if isinstance(
                    finding,
                    dict,
                ):

                    rows.append(
                        {
                            "source": "indicator",
                            "category": category,
                            **finding,
                        }
                    )

    # ---------------------------------------------------------------
    # YARA matches
    # ---------------------------------------------------------------

    yara_data = data.get(
        "yara",
        {},
    )

    if isinstance(
        yara_data,
        dict,
    ):

        matches = yara_data.get(
            "matches",
            [],
        )

        if isinstance(
            matches,
            list,
        ):

            for match in matches:

                if not isinstance(
                    match,
                    dict,
                ):
                    continue

                metadata = match.get(
                    "metadata",
                    {},
                )

                rows.append(
                    {
                        "source": "yara",
                        "category": "YARA",
                        "rule": match.get(
                            "rule",
                            "",
                        ),
                        "namespace": match.get(
                            "namespace",
                            "",
                        ),
                        "tags": match.get(
                            "tags",
                            [],
                        ),
                        "metadata": metadata,
                        "strings": match.get(
                            "strings",
                            [],
                        ),
                    }
                )

    return rows


def format_text_report(
    data: dict[str, Any],
) -> str:
    """
    Generate a human-readable forensic TXT report.

    Includes:
    - analysis information
    - file metadata
    - extracted strings
    - IOC indicators
    - YARA matches
    - risk assessment
    """

    lines: list[str] = []

    def add_separator() -> None:
        lines.append(
            "=" * 72
        )

    def add_section(
        title: str,
    ) -> None:
        lines.append(title)
        lines.append(
            "-" * 72
        )

    # ---------------------------------------------------------------
    # Header
    # ---------------------------------------------------------------

    add_separator()

    lines.append(
        "STRING FORENSICS ANALYSIS REPORT"
    )

    add_separator()
    lines.append("")

    # ---------------------------------------------------------------
    # Analysis
    # ---------------------------------------------------------------

    analysis = data.get(
        "analysis",
        {},
    )

    add_section(
        "ANALYSIS"
    )

    lines.append(
        f"Analysis ID : "
        f"{analysis.get('id', 'N/A')}"
    )

    lines.append(
        f"Status      : "
        f"{analysis.get('status', 'N/A')}"
    )

    lines.append("")

    # ---------------------------------------------------------------
    # File metadata
    # ---------------------------------------------------------------

    file_info = data.get(
        "file",
        {},
    )

    add_section(
        "FILE"
    )

    lines.append(
        f"Filename            : "
        f"{file_info.get('filename', 'N/A')}"
    )

    lines.append(
        f"Original Filename   : "
        f"{file_info.get('original_filename', 'N/A')}"
    )

    lines.append(
        f"Size                : "
        f"{file_info.get('size', 'N/A')} bytes"
    )

    lines.append(
        f"MD5                 : "
        f"{file_info.get('md5', 'N/A')}"
    )

    lines.append(
        f"SHA-256             : "
        f"{file_info.get('sha256', 'N/A')}"
    )

    lines.append(
        f"Entropy             : "
        f"{file_info.get('entropy', 'N/A')}"
    )

    lines.append(
        f"Modified Timestamp  : "
        f"{file_info.get('modified_timestamp', 'N/A')}"
    )

    lines.append("")

    # ---------------------------------------------------------------
    # Strings
    # ---------------------------------------------------------------

    strings_data = data.get(
        "strings",
        {},
    )

    add_section(
        "STRING EXTRACTION"
    )

    lines.append(
        f"Total Strings : "
        f"{strings_data.get('total', 0)}"
    )

    lines.append(
        f"ASCII         : "
        f"{strings_data.get('ascii', 0)}"
    )

    lines.append(
        f"Unicode       : "
        f"{strings_data.get('unicode', 0)}"
    )

    lines.append(
        f"UTF-8         : "
        f"{strings_data.get('utf8', 0)}"
    )

    lines.append("")

    string_items = strings_data.get(
        "items",
        [],
    )

    if string_items:

        lines.append(
            "Extracted Strings:"
        )

        for index, item in enumerate(
            string_items,
            start=1,
        ):

            lines.append(
                f"[{index}] "
                f"Offset={item.get('offset', 'N/A')} | "
                f"Encoding={item.get('encoding', 'N/A')} | "
                f"Length={item.get('length', 'N/A')} | "
                f"Value={item.get('value', '')}"
            )

    else:

        lines.append(
            "No strings extracted."
        )

    lines.append("")

    # ---------------------------------------------------------------
    # Indicators
    # ---------------------------------------------------------------

    indicators = data.get(
        "indicators",
        {},
    )

    add_section(
        "INDICATORS / IOCS"
    )

    lines.append(
        f"Total Indicators : "
        f"{indicators.get('total', 0)}"
    )

    lines.append("")

    indicator_categories = [
        "emails",
        "ip_addresses",
        "passwords",
        "registry_keys",
        "suspicious_commands",
        "unc_paths",
        "urls",
        "windows_paths",
    ]

    for category in indicator_categories:

        values = indicators.get(
            category,
            [],
        )

        if not values:
            continue

        lines.append(
            f"{category.upper()} "
            f"({len(values)}):"
        )

        for finding in values:

            lines.append(
                f"  - "
                f"Offset={finding.get('offset', 'N/A')} | "
                f"Severity={finding.get('severity', 'N/A')} | "
                f"Value={finding.get('value', '')}"
            )

        lines.append("")

    # ---------------------------------------------------------------
    # YARA
    # ---------------------------------------------------------------

    yara_data = data.get(
        "yara",
        {},
    )

    matches = yara_data.get(
        "matches",
        [],
    )

    add_section(
        "YARA ANALYSIS"
    )

    lines.append(
        f"YARA Enabled : "
        f"{yara_data.get('enabled', False)}"
    )

    lines.append(
        f"Matched Rules: "
        f"{yara_data.get('match_count', len(matches))}"
    )

    yara_error = yara_data.get(
        "error"
    )

    if yara_error:

        lines.append(
            f"YARA Error   : {yara_error}"
        )

    lines.append("")

    if matches:

        for index, match in enumerate(
            matches,
            start=1,
        ):

            lines.append(
                f"[YARA {index}] "
                f"{match.get('rule', 'Unknown Rule')}"
            )

            lines.append(
                f"  Namespace : "
                f"{match.get('namespace', 'N/A')}"
            )

            metadata = match.get(
                "metadata",
                {},
            )

            if isinstance(
                metadata,
                dict,
            ):

                lines.append(
                    f"  Description : "
                    f"{metadata.get('description', 'N/A')}"
                )

                lines.append(
                    f"  Severity    : "
                    f"{metadata.get('severity', 'N/A')}"
                )

            matched_strings = match.get(
                "strings",
                [],
            )

            if matched_strings:

                lines.append(
                    "  Matched Strings:"
                )

                for string_match in matched_strings:

                    lines.append(
                        f"    - "
                        f"{string_match.get('identifier', 'N/A')} | "
                        f"Offset={string_match.get('offset', 'N/A')} | "
                        f"Data={string_match.get('data', '')}"
                    )

            lines.append("")

    else:

        lines.append(
            "No YARA rules matched."
        )

        lines.append("")

    # ---------------------------------------------------------------
    # Risk
    # ---------------------------------------------------------------

    risk = data.get(
        "risk",
        {},
    )

    add_section(
        "RISK ASSESSMENT"
    )

    lines.append(
        f"Risk Score : "
        f"{risk.get('score', 'N/A')}/100"
    )

    lines.append(
        f"Risk Level : "
        f"{str(risk.get('level', 'N/A')).upper()}"
    )

    lines.append("")

    reasons = risk.get(
        "reasons",
        [],
    )

    if reasons:

        lines.append(
            "Risk Reasons:"
        )

        for reason in reasons:

            lines.append(
                f"  - {reason}"
            )

    else:

        lines.append(
            "Risk Reasons: None"
        )

    lines.append("")

    lines.append(
        "Methodology:"
    )

    lines.append(
        f"  {risk.get('methodology', 'N/A')}"
    )

    lines.append("")

    # ---------------------------------------------------------------
    # Footer
    # ---------------------------------------------------------------

    add_separator()

    lines.append(
        "END OF REPORT"
    )

    add_separator()

    return "\n".join(lines)
