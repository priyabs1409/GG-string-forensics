"""
tests/test_utils.py
Author: Giruthiga
Description: Unit tests for entropy and metadata functions.
"""

import os
import pytest
from backend import utils

def test_get_file_metadata(tmp_path):
    # Create a dummy file
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"hello world")

    metadata = utils.get_file_metadata(str(file_path))
    assert metadata["size"] == 11
    assert "md5" in metadata
    assert "sha256" in metadata
    assert "timestamp" in metadata

def test_calculate_entropy_low():
    data = b"A" * 100
    entropy = utils.calculate_entropy(data)
    assert entropy < 1.0

def test_calculate_entropy_high():
    data = os.urandom(100)
    entropy = utils.calculate_entropy(data)
    assert entropy > 4.0
