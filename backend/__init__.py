"""
__init__.py
Author: Giruthiga
Description: Initializes the backend package for the String Extractor Tool.
"""

# Expose key backend functions when importing the backend package
from .utils import get_file_metadata, calculate_entropy
from .extractors import extract_ascii_strings, extract_unicode_strings, regex_filter
from .yara_integration import run_yara_scan
from .report import save_report
from .logger import log_event

__all__ = [
    "get_file_metadata",
    "calculate_entropy",
    "extract_ascii_strings",
    "extract_unicode_strings",
    "regex_filter",
    "run_yara_scan",
    "save_report",
    "log_event",
]