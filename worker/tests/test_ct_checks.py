"""Certificate-log hostname observations, with no live lookups."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tcescan import report
from tcescan.checks import ct_checks


def _now():
    return datetime(2026, 12, 20, tzinfo=timezone.utc)


def _entry(cert_id, *names, common_name=None):
    return {"id": cert_id, "common_name": common_name or names[0], "name_value": "\n".join(names)}


@pytest.fixture
def ct_log(monkeypatch):
    """Serve the certificate log from a list instead of the network."""
    served: dict[str, object] = {"entries": [], "calls": 0}

    def fake_download(domain):
        served["calls"] += 1
        served["domain"] = domain
        failure = served.get("failure")
        if failure:
            raise ct_checks.CTLookupError(failure)
        return json.dumps(served["entries"]).encode()

    monkeypatch.setattr(ct_checks, "_download", fake_download)
    monkeypatch.setattr(ct_checks, "CT_RETRY_DELAY", 0)
    return served


def test_only_the_expected_names_read_as_informational(ct_log):
    ct_log["entries"] = [_entry(1, "example.test", "www.example.test")]
    [finding] = ct_checks.run("example.test")
    assert finding.check_id == "ct.hostnames"
    assert finding.outcome == "observed"
    assert finding.severity_hint == "informational"
    assert finding.recommendation is None
    assert finding.evidence["hostnames"] == ["example.test", "www.example.test"]
    assert "not contacted" in finding.summary


def test_a_certificate_naming_only_the_domain_itself_is_found(monkeypatch):
    by_query = {
        "%.example.test": [],
        "example.test": [_entry(1, "example.test")],
    }
    monkeypatch.setattr(ct_checks, "_download", lambda query: json.dumps(by_query[query]).encode())
    monkeypatch.setattr(ct_checks, "CT_RETRY_DELAY", 0)
    [finding] = ct_checks.run("example.test")
    assert finding.outcome == "observed"
    assert finding.evidence["hostnames"] == ["example.test"]


def test_rows_sharing_a_certificate_id_keep_all_their_names(ct_log):
    ct_log["entries"] = [
        _entry(7, "example.test"),
        _entry(7, "vpn.example.test"),
    ]
    [finding] = ct_checks.run("example.test")
    assert finding.evidence["hostnames"] == ["example.test", "vpn.example.test"]
    assert finding.evidence["certificates_seen"] == 1


def test_other_hostnames_are_listed_with_advice_and_without_overclaiming(ct_log):
    ct_log["entries"] = [
        _entry(1, "example.test", "www.example.test"),
        _entry(2, "staging.example.test"),
        _entry(3, "*.mail.example.test", "vpn.example.test"),
        _entry(3, "vpn.example.test"),
    ]
    [finding] = ct_checks.run("example.test")
    assert finding.severity_hint == "consider"
    assert finding.evidence["hostnames"] == [
        "example.test",
        "staging.example.test",
        "vpn.example.test",
        "www.example.test",
    ]
    assert finding.evidence["wildcard_names"] == ["*.mail.example.test"]
    assert finding.evidence["certificates_seen"] == 3
    assert "4 hostnames under example.test and 1 wildcard name" in finding.summary
    assert "vulnerab" not in (finding.summary + finding.recommendation).lower()


def test_names_outside_the_domain_are_never_listed(ct_log):
    ct_log["entries"] = [
        _entry(1, "example.test", "notexample.test", "example.test.evil.test", "admin@example.test"),
        _entry(2, "shop.example.test", "cdn.provider.test"),
    ]
    [finding] = ct_checks.run("EXAMPLE.test")
    assert finding.evidence["hostnames"] == ["example.test", "shop.example.test"]


def test_the_list_is_capped_but_the_total_is_kept(ct_log, monkeypatch):
    monkeypatch.setattr(ct_checks, "MAX_LISTED_HOSTNAMES", 3)
    ct_log["entries"] = [_entry(i, f"h{i:02d}.example.test") for i in range(10)]
    [finding] = ct_checks.run("example.test")
    assert len(finding.evidence["hostnames"]) == 3
    assert finding.evidence["hostnames_total"] == 10
    assert finding.evidence["hostnames_not_listed"] == 7


def test_no_certificates_is_an_absence(ct_log):
    [finding] = ct_checks.run("example.test")
    assert finding.outcome == "absent"
    assert finding.severity_hint == "informational"


def test_an_unreadable_log_is_an_error_after_one_retry(ct_log):
    ct_log["failure"] = "crt.sh answered HTTP 502"
    [finding] = ct_checks.run("example.test")
    assert finding.outcome == "error"
    assert "HTTP 502" in finding.summary
    assert ct_log["calls"] == ct_checks.CT_ATTEMPTS


class _FakeResponse:
    def __init__(self, status, chunks):
        self.status_code = status
        self._chunks = chunks

    def iter_bytes(self):
        yield from self._chunks

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _fake_client(monkeypatch, response, seen):
    class Client:
        def __init__(self, **kwargs):
            seen["follow_redirects"] = kwargs.get("follow_redirects")
            seen["trust_env"] = kwargs.get("trust_env")

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def stream(self, method, url, params=None):
            seen.update(method=method, url=url, params=params)
            return response

    monkeypatch.setattr(ct_checks.httpx, "Client", Client)


def test_the_query_is_sent_as_given(monkeypatch):
    seen: dict = {}
    _fake_client(monkeypatch, _FakeResponse(200, [b"[", b"]"]), seen)
    assert ct_checks._download("%.example.test") == b"[]"
    assert seen["method"] == "GET"
    assert seen["url"] == "https://crt.sh/"
    assert seen["params"] == {"q": "%.example.test", "output": "json"}
    assert seen["follow_redirects"] is False
    assert seen["trust_env"] is False


def test_a_non_200_or_oversized_answer_is_a_lookup_error(monkeypatch):
    _fake_client(monkeypatch, _FakeResponse(502, [b"busy"]), {})
    with pytest.raises(ct_checks.CTLookupError, match="HTTP 502"):
        ct_checks._download("example.test")

    monkeypatch.setattr(ct_checks, "MAX_CT_BYTES", 4)
    _fake_client(monkeypatch, _FakeResponse(200, [b"[{}", b",{}]"]), {})
    with pytest.raises(ct_checks.CTLookupError, match="more records"):
        ct_checks._download("example.test")


def test_malformed_responses_are_lookup_errors():
    with pytest.raises(ct_checks.CTLookupError):
        ct_checks._parse(b"<html>busy</html>")
    with pytest.raises(ct_checks.CTLookupError):
        ct_checks._parse(b'{"not": "a list"}')
    assert ct_checks._parse(b"") == []


def test_the_briefing_shows_the_hostnames(ct_log):
    ct_log["entries"] = [_entry(1, "example.test", "staging.example.test")]
    rows = [f.as_row("r1", 1) for f in ct_checks.run("example.test")]
    html = report.render_html(
        request={"business_name": "Example", "target_domain": "example.test"},
        findings=rows,
        generated_at=_now(),
    )
    assert "Hostnames in public certificate logs" in html
    assert "staging.example.test" in html
