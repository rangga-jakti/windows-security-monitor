from enricher import enrich


def test_failed_login_enrichment_maps_to_brute_force():
    result = enrich("Login", "Multiple Failed Login Attempts")
    assert result is not None
    assert result["severity"] == "High"
    assert "T1110" in result["mitre"]
    assert result["investigation"]


def test_unknown_event_returns_none():
    assert enrich("Unknown", "Nothing happened") is None
