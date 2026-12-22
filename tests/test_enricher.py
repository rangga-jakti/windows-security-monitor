import pytest

from enricher import ENRICHMENT_DB, SEVERITY_LABEL, enrich


def test_failed_login_enrichment_maps_to_brute_force():
    result = enrich("Login", "Multiple Failed Login Attempts")
    assert result is not None
    assert result["severity"] == "High"
    assert "T1110" in result["mitre"]
    assert result["investigation"]


def test_unknown_event_returns_none():
    assert enrich("Unknown", "Nothing happened") is None


def test_single_failed_login_is_medium_not_high():
    result = enrich("Login", "Failed Login Attempt")
    assert result["severity"] == "Medium"


def test_matching_is_case_insensitive():
    result = enrich("login", "multiple failed login attempts")
    assert result is not None
    assert result["severity"] == "High"


def test_wrong_category_does_not_match():
    assert enrich("Process", "Multiple Failed Login Attempts") is None


@pytest.mark.parametrize("entry", ENRICHMENT_DB,
                         ids=[e["match_category"] + ":" + e["match_title"]
                              for e in ENRICHMENT_DB])
def test_every_rule_is_reachable_and_complete(entry):
    result = enrich(entry["match_category"], entry["match_title"])
    assert result is not None
    assert result["severity"] in SEVERITY_LABEL
    assert result["mitre"].startswith("T")
    assert result["reason"]
    assert result["investigation"]


def test_all_eight_categories_have_rules():
    categories = {entry["match_category"] for entry in ENRICHMENT_DB}
    assert categories == {"Login", "Process", "Service", "File",
                          "Network", "Registry", "USB", "Startup"}
