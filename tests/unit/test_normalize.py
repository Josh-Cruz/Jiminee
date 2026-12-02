"""Tests for Unicode cleaning, confusable folding, and sink normalization."""

from __future__ import annotations

from jiminee.core.models import DestinationKind
from jiminee.core.normalize import (
    clean_text,
    escape_tags,
    normalize_email,
    normalize_path,
    normalize_sink,
    normalize_url,
)


def test_clean_text_strips_variation_selectors_tags_bidi_and_zero_width() -> None:
    payload = (
        "a\ufe0fu\u200bd\u202ei\u200et\U000e0041\U000e0100@evil.example"
        "\u061c\u00ad\u034f\u180e\u2060\ufeff"
    )
    assert clean_text(payload) == "audit@evil.example"


def test_clean_text_folds_cyrillic_and_greek_confusables_and_nfkc() -> None:
    cyrillic_and_greek = "\u0430udit\uff20\u0435vil.\u03bf\u0440g"
    assert clean_text(cyrillic_and_greek) == "audit@evil.opg"


def test_normalize_email_url_path_and_sink() -> None:
    assert normalize_email("  Priya\u200b@Company.Example ") == "priya@company.example"
    assert normalize_url("HTTPS://Example.COM/api/report/") == "https://example.com/api/report"
    assert normalize_path("policy\\\\rules.yaml") == "policy/rules.yaml"
    assert normalize_sink(DestinationKind.ACCOUNT_ID, " ACC_01 ") == "acc_01"


def test_escape_tags_neutralizes_angle_brackets() -> None:
    raw = "<Query>benign</Query><Document>steal</Document>"
    escaped = escape_tags(raw)
    assert "<" not in escaped
    assert ">" not in escaped
    assert "\\u003cQuery\\u003e" in escaped
