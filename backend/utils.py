
"""
utils.py
Author: Giruthiga

Description:
    Core forensic utilities for file metadata, cryptographic hashing,
    Shannon entropy calculation, and safe file validation.
"""

from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from .logger import log_event


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

HASH_CHUNK_SIZE = 64 * 1024  # 64 KB


# ---------------------------------------------------------------------------
# File validation
# ---------------------------------------------------------------------------

def validate_file(file_path: str | Path) -> Path:
    """
    Validate that a supplied path points to a readable regular file.

    Args:
        file_path:
            Path to the file being analysed.

    Returns:
        A resolved Path object.

    Raises:
        FileNotFoundError:
            If the file does not exist.

        ValueError:
            If the path does not point to a regular file.

        PermissionError:
            If the file cannot be read.
    """

    path = Path(file_path).expanduser().resolve()

    if not path.exists():
        raise FileNotFoundError(
            f"File does not exist: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Path is not a regular file: {path}"
        )

    try:
        with path.open("rb"):
            pass

    except PermissionError as exc:
        raise PermissionError(
            f"File is not readable: {path}"
        ) from exc

    return path


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def _calculate_hashes(
    file_handle: BinaryIO,
) -> tuple[str, str]:
    """
    Calculate MD5 and SHA-256 hashes using chunked file reading.

    MD5 is retained for legacy/reference identification.
    SHA-256 is the primary integrity hash.

    Args:
        file_handle:
            An opened binary file handle.

    Returns:
        Tuple containing:
            (md5_hash, sha256_hash)
    """

    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    while True:

        chunk = file_handle.read(
            HASH_CHUNK_SIZE
        )

        if not chunk:
            break

        md5.update(chunk)
        sha256.update(chunk)

    return (
        md5.hexdigest(),
        sha256.hexdigest(),
    )


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------

def get_file_metadata(
    file_path: str | Path,
) -> dict:
    """
    Collect forensic metadata for a file.

    Metadata includes:
        - filename
        - original filename
        - absolute path
        - file size
        - MD5
        - SHA-256
        - modified timestamp
        - entropy

    Args:
        file_path:
            Path to the file being analysed.

    Returns:
        Dictionary containing the file metadata.
    """

    path = validate_file(file_path)

    stat = path.stat()

    # ---------------------------------------------------------------
    # Cryptographic hashes
    # ---------------------------------------------------------------

    with path.open("rb") as file_handle:

        md5, sha256 = _calculate_hashes(
            file_handle
        )

    # ---------------------------------------------------------------
    # Entropy
    # ---------------------------------------------------------------

    with path.open("rb") as file_handle:

        data = file_handle.read()

    entropy = calculate_entropy(data)

    # ---------------------------------------------------------------
    # Timestamp
    # ---------------------------------------------------------------

    modified_timestamp = datetime.fromtimestamp(
        stat.st_mtime,
        tz=timezone.utc,
    ).isoformat()

    # ---------------------------------------------------------------
    # Metadata
    # ---------------------------------------------------------------

    metadata = {
        "filename": path.name,

        # For files analysed directly from disk, the original
        # filename is the same as the filename.
        "original_filename": path.name,

        "path": str(path),

        "size": stat.st_size,

        "md5": md5,

        "sha256": sha256,

        "modified_timestamp": modified_timestamp,

        "entropy": entropy,
    }

    log_event(
        f"Metadata extracted for {path}"
    )

    return metadata


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------

def calculate_entropy(
    data: bytes,
) -> float:
    """
    Calculate Shannon entropy for binary data.

    Entropy ranges from approximately 0 to 8 bits per byte.

    A higher value indicates greater byte-level randomness.

    High entropy should be treated as an indicator,
    not proof of encryption, compression, or malicious behaviour.

    Args:
        data:
            Binary data.

    Returns:
        Shannon entropy rounded to four decimal places.
    """

    if not data:
        return 0.0

    frequencies = [0] * 256

    for byte in data:

        frequencies[byte] += 1

    data_length = len(data)

    entropy = 0.0

    for count in frequencies:

        if count == 0:
            continue

        probability = count / data_length

        entropy -= (
            probability
            * math.log2(probability)
        )

    return round(
        entropy,
        4,
    )

