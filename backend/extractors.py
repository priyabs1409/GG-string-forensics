"""
extractors.py
Author: Giruthiga

String Forensics / Analyzer
Version: 1.7

Purpose:
    Conservative forensic string extraction.

IMPORTANT:
    UTF-16 extraction logic is intentionally preserved.

UTF-16 behavior:
    - Supports odd-byte UTF-16 starts.
    - Does NOT blindly accept both endian interpretations.
    - Validates the raw byte pattern before decoding.
    - Detects shifted-endian false positives.
    - Prefers the physically correct UTF-16 byte orientation.
    - Rejects CJK-looking garbage produced by byte-swapping ASCII UTF-16.
    - Keeps genuine Unicode characters after an ASCII anchor.
    - Preserves byte offsets.

UTF-8 behavior:
    - Validates UTF-8 at the raw-byte level.
    - Supports ASCII anchors followed by genuine UTF-8 characters.
    - Supports 2-byte, 3-byte and 4-byte UTF-8.
    - Rejects malformed UTF-8.
    - Rejects UTF-16-like zero-byte data.
    - Preserves original byte offsets.
    - Avoids returning ASCII-only text as UTF-8.
    - Deduplicates overlapping UTF-8 candidates.
    - Keeps genuine CJK, Cyrillic and accented Latin characters.
    - Treats line/control boundaries as candidate boundaries.
    - Does not merge multiple independent UTF-8 strings.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable


# ============================================================================
# VERSION
# ============================================================================

EXTRACTOR_VERSION = "1.7"


# ============================================================================
# LOGGER
# ============================================================================

try:
    from .logger import log_event
except ImportError:
    try:
        from logger import log_event
    except ImportError:

        def log_event(message: str) -> None:
            print(f"[LOG] {message}")


# ============================================================================
# CONFIGURATION
# ============================================================================

DEFAULT_MIN_LENGTH = 4

PRINTABLE_MIN = 32
PRINTABLE_MAX = 126


# ============================================================================
# UTF-16 CONFIGURATION
# ============================================================================

UTF16_MIN_ASCII_ANCHOR = 4
UTF16_MIN_ASCII_RATIO = 0.70
UTF16_MAX_CONTROL_RATIO = 0.05
UTF16_MIN_UNITS = 4
UTF16_ALIGNMENT_ADVANTAGE = 8.0


# ============================================================================
# UTF-8 CONFIGURATION
# ============================================================================

UTF8_MIN_ANCHOR = 4
UTF8_MIN_UNICODE_CHARS = 1
UTF8_MAX_CONTROL_RATIO = 0.05
UTF8_REQUIRE_NON_ASCII = True
UTF8_READABILITY_BONUS = 15.0


# ============================================================================
# REGEX
# ============================================================================

URL_PATTERN = re.compile(
    r"https?://[^\s<>'\"`]+",
    re.IGNORECASE,
)

IP_PATTERN = re.compile(
    r"\b(?:"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\."
    r"){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@"
    r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

WINDOWS_PATH_PATTERN = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*"
    r"[^\\/:*?\"<>|\r\n]*"
)

UNC_PATH_PATTERN = re.compile(
    r"\\\\[A-Za-z0-9._$-]+\\[^\r\n]+"
)

REGISTRY_PATTERN = re.compile(
    r"\b(?:"
    r"HKEY_LOCAL_MACHINE|"
    r"HKLM|"
    r"HKEY_CURRENT_USER|"
    r"HKCU|"
    r"HKEY_CLASSES_ROOT|"
    r"HKCR|"
    r"HKEY_USERS|"
    r"HKU|"
    r"HKEY_CURRENT_CONFIG|"
    r"HKCC"
    r")\\[^\s\"']+",
    re.IGNORECASE,
)

SUSPICIOUS_COMMANDS = (
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "schtasks",
    "wmic",
    "psexec",
)


# ============================================================================
# BASIC HELPERS
# ============================================================================

def _create_string_finding(
    value: str,
    offset: int,
    encoding: str,
    byte_length: int | None = None,
) -> dict:
    """
    Create normalized string result.

    length:
        Number of decoded characters.

    byte_length:
        Internal metadata used for deduplication.
    """

    result = {
        "value": value,
        "offset": offset,
        "length": len(value),
        "encoding": encoding,
    }

    if byte_length is not None:
        result["_byte_length"] = byte_length

    return result


def _is_printable_unicode_character(
    character: str,
) -> bool:
    """
    Return True for useful printable Unicode characters.

    Newline, carriage return and tab are accepted.
    Unicode control and surrogate characters are rejected.
    """

    if not character:
        return False

    if character in ("\t", "\r", "\n"):
        return True

    category = unicodedata.category(character)

    if category.startswith("C"):
        return False

    return character.isprintable()


# ============================================================================
# UTF-16 HELPERS
# ============================================================================

def _is_reasonable_utf16_unit(
    unit: int,
) -> bool:

    if 0xD800 <= unit <= 0xDFFF:
        return False

    try:
        character = chr(unit)
    except ValueError:
        return False

    return _is_printable_unicode_character(character)


def _decode_utf16_unit(
    data: bytes,
    position: int,
    byteorder: str,
) -> int:

    first = data[position]
    second = data[position + 1]

    if byteorder == "little":
        return first | (second << 8)

    return (first << 8) | second


# ============================================================================
# UTF-16 BYTE-PATTERN ANALYSIS
# ============================================================================

def _is_ascii_utf16_unit(
    data: bytes,
    position: int,
    byteorder: str,
) -> bool:

    if position + 1 >= len(data):
        return False

    first = data[position]
    second = data[position + 1]

    if byteorder == "little":

        return (
            PRINTABLE_MIN <= first <= PRINTABLE_MAX
            and second == 0
        )

    return (
        first == 0
        and PRINTABLE_MIN <= second <= PRINTABLE_MAX
    )


def _ascii_anchor_length(
    data: bytes,
    start: int,
    byteorder: str,
) -> int:

    count = 0
    position = start

    while position + 1 < len(data):

        if not _is_ascii_utf16_unit(
            data,
            position,
            byteorder,
        ):
            break

        count += 1
        position += 2

    return count


def _ascii_ratio(
    data: bytes,
    start: int,
    byteorder: str,
    sample_units: int = 24,
) -> float:

    total = 0
    good = 0

    position = start

    while (
        position + 1 < len(data)
        and total < sample_units
    ):

        total += 1

        if _is_ascii_utf16_unit(
            data,
            position,
            byteorder,
        ):
            good += 1

        position += 2

    if total == 0:
        return 0.0

    return good / total


def _zero_position_score(
    data: bytes,
    start: int,
    byteorder: str,
    sample_units: int = 24,
) -> float:

    total = 0
    correct = 0

    position = start

    while (
        position + 1 < len(data)
        and total < sample_units
    ):

        first = data[position]
        second = data[position + 1]

        if byteorder == "little":

            if PRINTABLE_MIN <= first <= PRINTABLE_MAX:
                total += 1

                if second == 0:
                    correct += 1

        else:

            if PRINTABLE_MIN <= second <= PRINTABLE_MAX:
                total += 1

                if first == 0:
                    correct += 1

        position += 2

    if total == 0:
        return 0.0

    return correct / total


def _is_boundary_plausible(
    data: bytes,
    start: int,
    byteorder: str,
) -> bool:

    if start >= len(data):
        return False

    first = data[start]

    if byteorder == "little":

        return (
            PRINTABLE_MIN
            <= first
            <= PRINTABLE_MAX
        )

    return first == 0


# ============================================================================
# UTF-16 CANDIDATE DECODING
# ============================================================================

def _decode_utf16_candidate(
    data: bytes,
    start: int,
    byteorder: str,
    min_len: int,
) -> dict | None:

    if start < 0 or start + 1 >= len(data):
        return None

    anchor_length = _ascii_anchor_length(
        data,
        start,
        byteorder,
    )

    if anchor_length < max(
        UTF16_MIN_ASCII_ANCHOR,
        min_len,
    ):
        return None

    anchor_ratio = _ascii_ratio(
        data,
        start,
        byteorder,
    )

    if anchor_ratio < UTF16_MIN_ASCII_RATIO:
        return None

    zero_score = _zero_position_score(
        data,
        start,
        byteorder,
    )

    if zero_score < UTF16_MIN_ASCII_RATIO:
        return None

    characters: list[str] = []

    position = start

    control_count = 0

    while position + 1 < len(data):

        unit = _decode_utf16_unit(
            data,
            position,
            byteorder,
        )

        if not _is_reasonable_utf16_unit(unit):
            break

        character = chr(unit)

        characters.append(character)

        if unicodedata.category(character).startswith("C"):
            control_count += 1

        position += 2

    if len(characters) < min_len:
        return None

    value = "".join(characters)

    if not value:
        return None

    control_ratio = control_count / len(value)

    if control_ratio > UTF16_MAX_CONTROL_RATIO:
        return None

    letters = sum(
        1
        for character in value
        if character.isalpha()
    )

    digits = sum(
        1
        for character in value
        if character.isdigit()
    )

    spaces = sum(
        1
        for character in value
        if character.isspace()
    )

    punctuation = sum(
        1
        for character in value
        if unicodedata.category(character).startswith("P")
    )

    readable = (
        letters
        + digits
        + spaces
        + punctuation
    )

    readability_ratio = readable / len(value)

    score = 0.0

    score += anchor_length * 2.0
    score += anchor_ratio * 30.0
    score += zero_score * 25.0
    score += min(len(value), 64) * 0.50
    score += readability_ratio * 15.0

    if anchor_length >= 8:
        score += 10.0

    if anchor_length >= 16:
        score += 10.0

    if _is_boundary_plausible(
        data,
        start,
        byteorder,
    ):
        score += 2.0

    return {
        "finding": _create_string_finding(
            value=value,
            offset=start,
            encoding=(
                "utf-16-le"
                if byteorder == "little"
                else "utf-16-be"
            ),
            byte_length=len(value) * 2,
        ),
        "score": score,
        "anchor_length": anchor_length,
        "anchor_ratio": anchor_ratio,
        "zero_score": zero_score,
        "byteorder": byteorder,
    }


# ============================================================================
# UTF-16 SHIFTED-ENDIAN RESOLUTION
# ============================================================================

def _same_shifted_ascii_stream(
    first: dict,
    second: dict,
) -> bool:

    first_finding = first["finding"]
    second_finding = second["finding"]

    first_offset = first_finding["offset"]
    second_offset = second_finding["offset"]

    if abs(first_offset - second_offset) != 1:
        return False

    if first["byteorder"] == second["byteorder"]:
        return False

    return (
        first["anchor_length"] >= UTF16_MIN_ASCII_ANCHOR
        and second["anchor_length"] >= UTF16_MIN_ASCII_ANCHOR
    )


def _choose_shifted_candidate(
    first: dict,
    second: dict,
) -> dict:

    score_difference = (
        first["score"]
        - second["score"]
    )

    if abs(score_difference) >= UTF16_ALIGNMENT_ADVANTAGE:

        return (
            first
            if score_difference > 0
            else second
        )

    first_value = first["finding"]["value"]
    second_value = second["finding"]["value"]

    first_printable = (
        bool(first_value)
        and PRINTABLE_MIN
        <= ord(first_value[0])
        <= PRINTABLE_MAX
    )

    second_printable = (
        bool(second_value)
        and PRINTABLE_MIN
        <= ord(second_value[0])
        <= PRINTABLE_MAX
    )

    if first_printable != second_printable:

        return (
            first
            if first_printable
            else second
        )

    first_length = first["finding"]["length"]
    second_length = second["finding"]["length"]

    if first_length != second_length:

        return (
            first
            if first_length > second_length
            else second
        )

    first_offset = first["finding"]["offset"]
    second_offset = second["finding"]["offset"]

    return (
        first
        if first_offset < second_offset
        else second
    )


def _resolve_shifted_candidates(
    candidates: list[dict],
) -> list[dict]:

    if not candidates:
        return []

    active = list(candidates)

    changed = True

    while changed:

        changed = False

        for i in range(len(active)):

            if i >= len(active):
                break

            first = active[i]

            for j in range(
                i + 1,
                len(active),
            ):

                if j >= len(active):
                    break

                second = active[j]

                if not _same_shifted_ascii_stream(
                    first,
                    second,
                ):
                    continue

                winner = _choose_shifted_candidate(
                    first,
                    second,
                )

                loser = (
                    second
                    if winner is first
                    else first
                )

                active.remove(loser)

                changed = True
                break

            if changed:
                break

    return active


# ============================================================================
# UTF-16 DEDUPLICATION
# ============================================================================

def _deduplicate_utf16_candidates(
    candidates: list[dict],
) -> list[dict]:

    if not candidates:
        return []

    ordered = sorted(
        candidates,
        key=lambda item: (
            item["score"],
            item["finding"]["length"],
            item["anchor_length"],
        ),
        reverse=True,
    )

    selected: list[dict] = []

    for candidate in ordered:

        finding = candidate["finding"]

        start = finding["offset"]

        end = (
            start
            + finding.get(
                "_byte_length",
                finding["length"] * 2,
            )
        )

        duplicate = False

        for existing in selected:

            existing_finding = existing["finding"]

            existing_start = (
                existing_finding["offset"]
            )

            existing_end = (
                existing_start
                + existing_finding.get(
                    "_byte_length",
                    existing_finding["length"] * 2,
                )
            )

            overlap_start = max(
                start,
                existing_start,
            )

            overlap_end = min(
                end,
                existing_end,
            )

            if overlap_end <= overlap_start:
                continue

            overlap_length = (
                overlap_end
                - overlap_start
            )

            smaller_length = min(
                end - start,
                existing_end - existing_start,
            )

            if smaller_length <= 0:
                continue

            overlap_ratio = (
                overlap_length
                / smaller_length
            )

            if overlap_ratio >= 0.50:

                duplicate = True
                break

        if not duplicate:
            selected.append(candidate)

    selected.sort(
        key=lambda item: item["finding"]["offset"]
    )

    findings = []

    for candidate in selected:

        finding = dict(
            candidate["finding"]
        )

        finding.pop(
            "_byte_length",
            None,
        )

        findings.append(finding)

    return findings


# ============================================================================
# ASCII EXTRACTION
# ============================================================================

def _extract_printable_sequences(
    data: bytes,
    min_len: int,
) -> list[dict]:

    findings = []

    start = None
    buffer = bytearray()

    for index, byte in enumerate(data):

        if PRINTABLE_MIN <= byte <= PRINTABLE_MAX:

            if start is None:
                start = index

            buffer.append(byte)

        else:

            if (
                start is not None
                and len(buffer) >= min_len
            ):

                value = buffer.decode(
                    "ascii",
                    errors="ignore",
                )

                findings.append(
                    _create_string_finding(
                        value=value,
                        offset=start,
                        encoding="ASCII",
                    )
                )

            start = None
            buffer.clear()

    if (
        start is not None
        and len(buffer) >= min_len
    ):

        value = buffer.decode(
            "ascii",
            errors="ignore",
        )

        findings.append(
            _create_string_finding(
                value=value,
                offset=start,
                encoding="ASCII",
            )
        )

    return findings


def extract_ascii_strings(
    data: bytes,
    min_len: int = DEFAULT_MIN_LENGTH,
) -> list[dict]:

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    if min_len < 1:
        raise ValueError(
            "min_len must be at least 1"
        )

    findings = _extract_printable_sequences(
        data,
        min_len,
    )

    log_event(
        f"ASCII extraction completed: {len(findings)} strings"
    )

    return findings


# ============================================================================
# UTF-16 EXTRACTION
# ============================================================================
#
# THIS SECTION IS UNTOUCHED.
# ============================================================================

def extract_unicode_strings(
    data: bytes,
    min_len: int = DEFAULT_MIN_LENGTH,
) -> list[dict]:
    """
    Extract validated UTF-16LE / UTF-16BE strings.

    Every byte offset is examined.

    Candidate acceptance requires:

        1. Strong raw UTF-16 byte pattern.
        2. Strong ASCII-compatible anchor.
        3. Correct zero-byte orientation.
        4. Printable Unicode validation.
        5. Shifted-endian comparison.
        6. Final overlap deduplication.
    """

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    if min_len < 1:
        raise ValueError(
            "min_len must be at least 1"
        )

    candidates: list[dict] = []

    bom_endian = None

    if data.startswith(b"\xff\xfe"):
        bom_endian = "little"

    elif data.startswith(b"\xfe\xff"):
        bom_endian = "big"

    for start in range(
        0,
        max(len(data) - 1, 0),
    ):

        if bom_endian is not None:
            byteorders = (bom_endian,)
        else:
            byteorders = (
                "little",
                "big",
            )

        for byteorder in byteorders:

            candidate = _decode_utf16_candidate(
                data=data,
                start=start,
                byteorder=byteorder,
                min_len=min_len,
            )

            if candidate is None:
                continue

            candidates.append(candidate)

    candidates = _resolve_shifted_candidates(
        candidates
    )

    findings = _deduplicate_utf16_candidates(
        candidates
    )

    log_event(
        f"UTF-16 extraction completed: {len(findings)} strings"
    )

    return findings


# ============================================================================
# UTF-8 RAW BYTE VALIDATION
# ============================================================================

def _utf8_sequence_length(
    data: bytes,
    position: int,
) -> int:
    """
    Determine the length of one valid UTF-8 sequence.

    Returns:
        1 = ASCII
        2 = valid 2-byte UTF-8
        3 = valid 3-byte UTF-8
        4 = valid 4-byte UTF-8
        0 = invalid
    """

    if position >= len(data):
        return 0

    first = data[position]

    # ASCII
    if first <= 0x7F:
        return 1

    # 2-byte UTF-8
    if 0xC2 <= first <= 0xDF:

        if position + 1 >= len(data):
            return 0

        second = data[position + 1]

        if 0x80 <= second <= 0xBF:
            return 2

        return 0

    # 3-byte UTF-8
    if 0xE0 <= first <= 0xEF:

        if position + 2 >= len(data):
            return 0

        second = data[position + 1]
        third = data[position + 2]

        if first == 0xE0:

            if not (
                0xA0 <= second <= 0xBF
            ):
                return 0

        elif first == 0xED:

            if not (
                0x80 <= second <= 0x9F
            ):
                return 0

        else:

            if not (
                0x80 <= second <= 0xBF
            ):
                return 0

        if not (
            0x80 <= third <= 0xBF
        ):
            return 0

        return 3

    # 4-byte UTF-8
    if 0xF0 <= first <= 0xF4:

        if position + 3 >= len(data):
            return 0

        second = data[position + 1]
        third = data[position + 2]
        fourth = data[position + 3]

        if first == 0xF0:

            if not (
                0x90 <= second <= 0xBF
            ):
                return 0

        elif first == 0xF4:

            if not (
                0x80 <= second <= 0x8F
            ):
                return 0

        else:

            if not (
                0x80 <= second <= 0xBF
            ):
                return 0

        if not (
            0x80 <= third <= 0xBF
        ):
            return 0

        if not (
            0x80 <= fourth <= 0xBF
        ):
            return 0

        return 4

    return 0


def _is_utf8_continuation_byte(
    byte: int,
) -> bool:

    return 0x80 <= byte <= 0xBF


def _looks_like_utf16_zero_pattern(
    data: bytes,
    start: int,
) -> bool:
    """
    Reject obvious UTF-16 ASCII byte patterns.

    Example:
        55 00 54 00 46 00

    is UTF-16-like, not UTF-8.
    """

    if start + 5 >= len(data):
        return False

    pairs = 0
    position = start

    while (
        position + 1 < len(data)
        and pairs < 4
    ):

        first = data[position]
        second = data[position + 1]

        if (
            PRINTABLE_MIN <= first <= PRINTABLE_MAX
            and second == 0
        ):
            pairs += 1
            position += 2
            continue

        break

    return pairs >= 3


def _decode_one_utf8_character(
    data: bytes,
    position: int,
) -> tuple[str, int] | None:
    """
    Validate and decode exactly one UTF-8 character.
    """

    length = _utf8_sequence_length(
        data,
        position,
    )

    if length == 0:
        return None

    raw = data[
        position:
        position + length
    ]

    try:
        character = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not character:
        return None

    if not all(
        _is_printable_unicode_character(c)
        for c in character
    ):
        return None

    return character, length


# ============================================================================
# UTF-8 STRING BOUNDARY HELPERS
# ============================================================================

def _is_utf8_text_boundary(byte: int) -> bool:
    """
    Bytes which terminate one forensic UTF-8 string.
    """

    return byte in (
        0x00,
        0x0A,
        0x0D,
    )


def _is_utf8_ascii_text_byte(byte: int) -> bool:
    """
    Printable ASCII accepted inside UTF-8 text.
    """

    return (
        PRINTABLE_MIN
        <= byte
        <= PRINTABLE_MAX
    )


# ============================================================================
# UTF-8 CANDIDATE DECODING
# ============================================================================

def _decode_utf8_candidate(
    data: bytes,
    start: int,
    min_len: int,
) -> dict | None:
    """
    Build one conservative UTF-8 candidate.

    UTF-8 candidates must contain at least one genuine
    non-ASCII Unicode character.
    """

    if start < 0 or start >= len(data):
        return None

    if _looks_like_utf16_zero_pattern(
        data,
        start,
    ):
        return None

    position = start

    characters: list[str] = []

    byte_length = 0
    unicode_count = 0
    ascii_count = 0
    valid_sequences = 0

    while position < len(data):

        current = data[position]

        if _is_utf8_text_boundary(current):
            break

        decoded = _decode_one_utf8_character(
            data,
            position,
        )

        if decoded is None:
            break

        character, consumed = decoded

        characters.append(character)

        byte_length += consumed
        position += consumed
        valid_sequences += 1

        if ord(character) <= 127:
            ascii_count += 1
        else:
            unicode_count += 1

    if not characters:
        return None

    value = "".join(characters)

    if len(value) < min_len:
        return None

    if UTF8_REQUIRE_NON_ASCII and unicode_count == 0:
        return None

    if unicode_count < UTF8_MIN_UNICODE_CHARS:
        return None

    has_multibyte = any(
        ord(character) > 0x7F
        for character in value
    )

    if not has_multibyte:
        return None

    letters = sum(
        1
        for character in value
        if character.isalpha()
    )

    digits = sum(
        1
        for character in value
        if character.isdigit()
    )

    spaces = sum(
        1
        for character in value
        if character.isspace()
    )

    punctuation = sum(
        1
        for character in value
        if unicodedata.category(character).startswith("P")
    )

    symbols = sum(
        1
        for character in value
        if unicodedata.category(character).startswith("S")
    )

    readable = (
        letters
        + digits
        + spaces
        + punctuation
        + symbols
    )

    readability_ratio = (
        readable / len(value)
    )

    score = 0.0

    score += len(value) * 1.5
    score += unicode_count * 5.0
    score += valid_sequences * 1.5
    score += readability_ratio * 20.0

    if ascii_count >= UTF8_MIN_ANCHOR:
        score += 10.0

    if unicode_count >= 2:
        score += 8.0

    if unicode_count >= 4:
        score += 8.0

    score += UTF8_READABILITY_BONUS

    return {
        "finding": _create_string_finding(
            value=value,
            offset=start,
            encoding="UTF-8",
            byte_length=byte_length,
        ),
        "score": score,
        "unicode_count": unicode_count,
        "ascii_count": ascii_count,
        "valid_sequences": valid_sequences,
        "readability_ratio": readability_ratio,
    }


# ============================================================================
# UTF-8 CANDIDATE START DETECTION
# ============================================================================

def _is_valid_utf8_start(
    data: bytes,
    position: int,
) -> bool:

    if position >= len(data):
        return False

    first = data[position]

    if PRINTABLE_MIN <= first <= PRINTABLE_MAX:
        return True

    return (
        0xC2 <= first <= 0xF4
    )


def _utf8_candidate_starts(
    data: bytes,
) -> list[int]:
    """
    Find plausible UTF-8 string starts.

    UTF-8 does not require even-byte alignment.

    A start is rejected if it is inside a UTF-8 continuation
    sequence.
    """

    starts = []

    for position in range(len(data)):

        if not _is_valid_utf8_start(
            data,
            position,
        ):
            continue

        if position > 0:

            previous = data[position - 1]

            if _is_utf8_continuation_byte(
                previous
            ):
                continue

        starts.append(position)

    return starts


# ============================================================================
# UTF-8 DEDUPLICATION
# ============================================================================

def _deduplicate_utf8_candidates(
    candidates: list[dict],
) -> list[dict]:

    if not candidates:
        return []

    ordered = sorted(
        candidates,
        key=lambda item: (
            item["score"],
            item["finding"]["length"],
            item["unicode_count"],
            item["valid_sequences"],
        ),
        reverse=True,
    )

    selected: list[dict] = []

    for candidate in ordered:

        finding = candidate["finding"]

        start = finding["offset"]

        end = (
            start
            + finding.get(
                "_byte_length",
                finding["length"],
            )
        )

        duplicate = False

        for existing in selected:

            existing_finding = (
                existing["finding"]
            )

            existing_start = (
                existing_finding["offset"]
            )

            existing_end = (
                existing_start
                + existing_finding.get(
                    "_byte_length",
                    existing_finding["length"],
                )
            )

            overlap_start = max(
                start,
                existing_start,
            )

            overlap_end = min(
                end,
                existing_end,
            )

            if overlap_end <= overlap_start:
                continue

            overlap_length = (
                overlap_end
                - overlap_start
            )

            candidate_length = (
                end - start
            )

            existing_length = (
                existing_end
                - existing_start
            )

            smaller_length = min(
                candidate_length,
                existing_length,
            )

            if smaller_length <= 0:
                continue

            overlap_ratio = (
                overlap_length
                / smaller_length
            )

            if overlap_ratio >= 0.50:

                duplicate = True
                break

        if not duplicate:
            selected.append(candidate)

    selected.sort(
        key=lambda item: item["finding"]["offset"]
    )

    findings = []

    for candidate in selected:

        finding = dict(
            candidate["finding"]
        )

        finding.pop(
            "_byte_length",
            None,
        )

        findings.append(finding)

    return findings


# ============================================================================
# UTF-8 EXTRACTION
# ============================================================================

def extract_utf8_strings(
    data: bytes,
    min_len: int = DEFAULT_MIN_LENGTH,
) -> list[dict]:
    """
    Extract genuine UTF-8 strings conservatively.

    Accepted:

        ASCII anchor + UTF-8
        UTF-8 accented Latin
        Cyrillic
        Greek
        CJK
        Emoji / supplementary-plane UTF-8

    Rejected:

        ASCII-only strings
        malformed UTF-8
        UTF-16 zero-byte patterns
        UTF-8 continuation-byte starts
        invalid Unicode sequences
    """

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    if min_len < 1:
        raise ValueError(
            "min_len must be at least 1"
        )

    candidates: list[dict] = []

    starts = _utf8_candidate_starts(
        data
    )

    for start in starts:

        candidate = _decode_utf8_candidate(
            data=data,
            start=start,
            min_len=min_len,
        )

        if candidate is None:
            continue

        candidates.append(candidate)

    findings = _deduplicate_utf8_candidates(
        candidates
    )

    log_event(
        f"UTF-8 extraction completed: {len(findings)} strings"
    )

    return findings


# ============================================================================
# INDICATOR DETECTION
# ============================================================================

def detect_indicators(
    strings: Iterable[dict | str],
) -> dict:

    results = {
        "urls": [],
        "ip_addresses": [],
        "emails": [],
        "windows_paths": [],
        "unc_paths": [],
        "registry_keys": [],
        "suspicious_commands": [],
    }

    string_list = list(strings)

    for item in string_list:

        if isinstance(item, dict):

            value = str(
                item.get(
                    "value",
                    "",
                )
            )

            base = dict(item)

        else:

            value = str(item)

            base = {
                "value": value,
                "offset": None,
                "length": len(value),
                "encoding": "unknown",
            }

        if not value:
            continue

        # URLs
        for match in URL_PATTERN.findall(value):

            results["urls"].append(
                {
                    **base,
                    "value": match,
                    "category": "URL",
                    "severity": "medium",
                }
            )

        # IPv4
        for match in IP_PATTERN.findall(value):

            results["ip_addresses"].append(
                {
                    **base,
                    "value": match,
                    "category": "IPv4",
                    "severity": "medium",
                }
            )

        # Email
        for match in EMAIL_PATTERN.findall(value):

            results["emails"].append(
                {
                    **base,
                    "value": match,
                    "category": "Email",
                    "severity": "low",
                }
            )

        # Windows paths
        for match in WINDOWS_PATH_PATTERN.findall(value):

            results["windows_paths"].append(
                {
                    **base,
                    "value": match,
                    "category": "Windows Path",
                    "severity": "low",
                }
            )

        # UNC paths
        for match in UNC_PATH_PATTERN.findall(value):

            results["unc_paths"].append(
                {
                    **base,
                    "value": match,
                    "category": "UNC Path",
                    "severity": "medium",
                }
            )

        # Registry
        for match in REGISTRY_PATTERN.findall(value):

            results["registry_keys"].append(
                {
                    **base,
                    "value": match,
                    "category": "Registry",
                    "severity": "medium",
                }
            )

        # Suspicious commands
        lower_value = value.lower()

        for command in SUSPICIOUS_COMMANDS:

            if command in lower_value:

                severity = "high"

                if command in {
                    "cmd.exe",
                    "wscript",
                    "cscript",
                    "mshta",
                }:
                    severity = "medium"

                results[
                    "suspicious_commands"
                ].append(
                    {
                        **base,
                        "value": value,
                        "indicator": command,
                        "category": "Suspicious Command",
                        "severity": severity,
                    }
                )

    log_event(
        "Forensic indicator detection completed"
    )

    return results


# ============================================================================
# PASSWORD INDICATORS
# ============================================================================

def _detect_password_indicators(
    strings: Iterable[dict | str],
) -> list[dict]:

    password_pattern = re.compile(
        r"(?i)\b(?:password|passwd|pwd|pass)=([^\s&]+)"
    )

    results = []

    for item in strings:

        if isinstance(item, dict):

            value = str(
                item.get(
                    "value",
                    "",
                )
            )

            base = dict(item)

        else:

            value = str(item)

            base = {
                "value": value,
                "offset": None,
                "length": len(value),
                "encoding": "unknown",
            }

        match = password_pattern.search(value)

        if match:

            results.append(
                {
                    **base,
                    "category": "Password Indicator",
                    "severity": "high",
                }
            )

    return results


# ============================================================================
# BACKWARD COMPATIBILITY
# ============================================================================

def regex_filter(
    strings: Iterable[dict | str],
) -> dict:

    string_list = list(strings)

    indicators = detect_indicators(
        string_list
    )

    return {
        "URLs": indicators["urls"],
        "Passwords": _detect_password_indicators(
            string_list
        ),
        "IP Addresses": indicators[
            "ip_addresses"
        ],
        "Emails": indicators[
            "emails"
        ],
        "Windows Paths": indicators[
            "windows_paths"
        ],
        "UNC Paths": indicators[
            "unc_paths"
        ],
        "Registry Keys": indicators[
            "registry_keys"
        ],
        "Suspicious Commands": indicators[
            "suspicious_commands"
        ],
    }


# ============================================================================
# DIRECT EXECUTION
# ============================================================================

if __name__ == "__main__":

    import sys
    from pathlib import Path

    if len(sys.argv) < 2:

        print(
            f"String Forensics Extractor {EXTRACTOR_VERSION}"
        )

        print(
            "Usage:"
        )

        print(
            "  python backend/extractors.py <binary_file>"
        )

        raise SystemExit(1)

    input_path = Path(
        sys.argv[1]
    )

    if not input_path.is_file():

        print(
            f"ERROR: File not found: {input_path}"
        )

        raise SystemExit(1)

    binary_data = input_path.read_bytes()

    print()
    print("=" * 76)

    print(
        f"STRING FORENSICS - EXTRACTOR {EXTRACTOR_VERSION}"
    )

    print("=" * 76)
    print()

    print(
        f"File   : {input_path}"
    )

    print(
        f"Size   : {len(binary_data)} bytes"
    )

    print()

    ascii_strings = extract_ascii_strings(
        binary_data
    )

    unicode_strings = extract_unicode_strings(
        binary_data
    )

    utf8_strings = extract_utf8_strings(
        binary_data
    )

    all_strings = (
        ascii_strings
        + unicode_strings
        + utf8_strings
    )

    all_strings.sort(
        key=lambda item: (
            item["offset"],
            item["encoding"],
        )
    )

    print(
        f"ASCII strings  : {len(ascii_strings)}"
    )

    print(
        f"UTF-16 strings : {len(unicode_strings)}"
    )

    print(
        f"UTF-8 strings  : {len(utf8_strings)}"
    )

    print(
        f"Total strings  : {len(all_strings)}"
    )

    print()

    print("-" * 76)

    for item in all_strings:

        print(
            f"[{item['offset']:04d}] "
            f"{item['encoding']:10s} "
            f"len={item['length']:3d} "
            f"{item['value']!r}"
        )

    print()
    print("=" * 76)