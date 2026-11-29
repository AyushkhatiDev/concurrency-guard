from concurrency_guard.cache.manager import dict_to_finding
from concurrency_guard.lsp import _uri_to_filepath


def test_legacy_cache_record_defaults_evidence() -> None:
    finding = dict_to_finding({"rule_id": "CG-031", "lineno": 3, "filename": "app.py"})
    assert finding.evidence == []
    assert finding.rule_id == "CG-031"
    assert finding.lineno == 3
