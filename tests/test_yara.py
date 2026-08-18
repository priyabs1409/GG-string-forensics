import pytest
from backend import yara_integration

def test_run_yara_scan_no_rules(tmp_path):
    # Empty YARA rules directory
    rules_dir = tmp_path
    data = b"sample data"
    hits = yara_integration.run_yara_scan(data, str(rules_dir))
    assert hits == []
