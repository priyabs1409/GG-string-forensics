"""
tests/test_extractors.py
Author: Giruthiga
Description: Unit tests for string extraction and regex filtering.
"""

import pytest
from backend import extractors

def test_ascii_string_extraction():
    data = b"Hello\x00World123"
    strings = extractors.extract_ascii_strings(data)
    assert "Hello" in strings
    assert "World123" in strings

def test_unicode_string_extraction():
    data = "Test✓".encode("utf-16")
    strings = extractors.extract_unicode_strings(data)
    assert any("Test" in s for s in strings)

def test_regex_filter():
    strings = ["http://example.com", "password=123", "randomtext"]
    results = extractors.regex_filter(strings)
    assert "URLs" in results
    assert "Passwords" in results
