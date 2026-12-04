import pytest

import src.url_pipeline.abuse_features as abuse_features
from src.url_pipeline.features import extract_features_row


@pytest.fixture(autouse=True)
def skip_external_threat_feed_lookup(monkeypatch):
    monkeypatch.setattr(abuse_features, "extract_abuse_features_row", lambda _: {})


def test_official_brand_hostname_is_not_counted_as_brand_content():
    features = extract_features_row("https://www.google.com/")

    assert features["brand_keyword_count"] == 0
    assert features["brand_in_domain_flag"] == 0
    assert features["brand_in_subdomain_flag"] == 0


def test_brand_impersonation_in_hostname_remains_detectable():
    features = extract_features_row("https://google-login.example.net/verify")

    assert features["brand_keyword_count"] == 0
    assert features["brand_in_subdomain_flag"] == 1
    assert features["phish_keyword_count"] == 2


def test_brand_mention_in_url_path_is_counted():
    features = extract_features_row("https://example.net/google/login")

    assert features["brand_keyword_count"] == 1
