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
    """Serve both certificate log indexes from lists instead of the network."""
    served: dict = {"entries": [], "calls": 0, "spotter_pages": [], "spotter_calls": [], "failure": None}

    def fake_fetch(source, url, params, timeout):
        if source == ct_checks.SPOTTER_SOURCE:
            served["spotter_calls"].append(dict(params))
            if served.get("spotter_failure"):
                raise ct_checks.CTLookupError(served["spotter_failure"])
            pages = served["spotter_pages"]
            index = len(served["spotter_calls"]) - 1
            page = pages[index] if index < len(pages) else []
            last = index >= len(pages) - 1
            return json.dumps(page).encode(), '<...>; rel="next"; results="false"' if last else ""
        served["calls"] += 1
        served["query"] = params["q"]
        if served["failure"]:
            raise ct_checks.CTLookupError(served["failure"])
        by_query = served.get("by_query")
        entries = by_query[params["q"]] if by_query else served["entries"]
        return json.dumps(entries).encode(), ""

    monkeypatch.setattr(ct_checks, "_fetch", fake_fetch)
    monkeypatch.setattr(ct_checks, "CT_RETRY_DELAY", 0)
    return served


def _issuance(issuance_id, *names):
    return {"id": issuance_id, "dns_names": list(names), "not_after": "2027-01-01T00:00:00Z"}


def test_only_the_expected_names_read_as_informational(ct_log):
    ct_log["entries"] = [_entry(1, "example.test", "www.example.test")]
    [finding] = ct_checks.run("example.test")
    assert finding.check_id == "ct.hostnames"
    assert finding.outcome == "observed"
    assert finding.severity_hint == "informational"
    assert finding.recommendation is None
    assert finding.evidence["hostnames"] == ["example.test", "www.example.test"]
    assert "not contacted" in finding.summary


def test_a_certificate_naming_only_the_domain_itself_is_found(ct_log):
    ct_log["by_query"] = {
        "%.example.test": [],
        "example.test": [_entry(1, "example.test")],
    }
    [finding] = ct_checks.run("example.test")
    assert finding.outcome == "observed"
    assert finding.evidence["hostnames"] == ["example.test"]
    assert finding.evidence["source"] == "crt.sh"
    assert ct_log["spotter_calls"] == []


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


def test_cert_spotter_is_read_when_crt_sh_fails(ct_log):
    ct_log["failure"] = "crt.sh answered HTTP 502"
    ct_log["spotter_pages"] = [
        [_issuance("10", "example.test", "www.example.test"), _issuance("11", "*.example.test")],
        [_issuance("12", "vpn.example.test", "cdn.provider.test")],
    ]
    [finding] = ct_checks.run("example.test")
    assert ct_log["calls"] == ct_checks.CT_ATTEMPTS
    assert finding.outcome == "observed"
    assert finding.severity_hint == "consider"
    assert finding.evidence["source"] == "Cert Spotter"
    assert finding.evidence["coverage"] == "unexpired certificates only"
    assert finding.evidence["crt.sh_error"] == "crt.sh answered HTTP 502"
    assert finding.evidence["hostnames"] == ["example.test", "vpn.example.test", "www.example.test"]
    assert finding.evidence["wildcard_names"] == ["*.example.test"]
    assert finding.evidence["certificates_seen"] == 3
    assert "not yet expired" in finding.summary
    assert "more_certificates_not_read" not in finding.evidence
    first, second = ct_log["spotter_calls"]
    assert first == {"domain": "example.test", "include_subdomains": "true", "expand": "dns_names"}
    assert second["after"] == "11"


def test_cert_spotter_paging_stops_at_the_page_limit(ct_log, monkeypatch):
    monkeypatch.setattr(ct_checks, "SPOTTER_MAX_PAGES", 2)
    ct_log["failure"] = "crt.sh answered HTTP 502"
    ct_log["spotter_pages"] = [[_issuance(str(i), f"h{i}.example.test")] for i in range(4)]
    [finding] = ct_checks.run("example.test")
    assert len(ct_log["spotter_calls"]) == 2
    assert finding.evidence["more_certificates_not_read"] is True
    assert "more certificates than this review reads" in finding.summary


def test_both_logs_unreadable_is_an_error_naming_both(ct_log):
    ct_log["failure"] = "crt.sh answered HTTP 502"
    ct_log["spotter_failure"] = "Cert Spotter answered HTTP 429"
    [finding] = ct_checks.run("example.test")
    assert finding.outcome == "error"
    assert finding.severity_hint == "informational"
    assert "HTTP 502" in finding.summary and "HTTP 429" in finding.summary
    assert finding.evidence["errors"] == {
        "crt.sh": "crt.sh answered HTTP 502",
        "Cert Spotter": "Cert Spotter answered HTTP 429",
    }
    assert len(ct_log["spotter_calls"]) == 1


def test_crt_sh_stops_retrying_when_its_time_is_spent(ct_log, monkeypatch):
    monkeypatch.setattr(ct_checks, "CRTSH_BUDGET", 0)
    ct_log["spotter_pages"] = [[_issuance("1", "example.test")]]
    [finding] = ct_checks.run("example.test")
    assert ct_log["calls"] == 0
    assert "ran out of time" in finding.evidence["crt.sh_error"]
    assert finding.evidence["source"] == "Cert Spotter"


class _FakeResponse:
    def __init__(self, status, chunks, headers=None):
        self.status_code = status
        self._chunks = chunks
        self.headers = headers or {}

    def iter_bytes(self):
        yield from self._chunks

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _fake_client(monkeypatch, response, seen):
    class Client:
        def __init__(self, **kwargs):
            seen["timeout"] = kwargs.get("timeout")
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


def test_the_request_is_sent_as_given(monkeypatch):
    seen: dict = {}
    _fake_client(monkeypatch, _FakeResponse(200, [b"[", b"]"], {"link": "<x>; results=\"false\""}), seen)
    body, link = ct_checks._fetch("crt.sh", "https://crt.sh/", {"q": "%.example.test", "output": "json"}, 5.0)
    assert body == b"[]"
    assert link == '<x>; results="false"'
    assert seen["method"] == "GET"
    assert seen["url"] == "https://crt.sh/"
    assert seen["params"] == {"q": "%.example.test", "output": "json"}
    assert seen["timeout"].read == 5.0
    assert seen["follow_redirects"] is False
    assert seen["trust_env"] is False


def test_a_non_200_or_oversized_answer_is_a_lookup_error(monkeypatch):
    _fake_client(monkeypatch, _FakeResponse(429, [b"slow down"]), {})
    with pytest.raises(ct_checks.CTLookupError, match="Cert Spotter answered HTTP 429"):
        ct_checks._fetch("Cert Spotter", ct_checks.SPOTTER_URL, {"domain": "example.test"}, 5.0)

    monkeypatch.setattr(ct_checks, "MAX_CT_BYTES", 4)
    _fake_client(monkeypatch, _FakeResponse(200, [b"[{}", b",{}]"]), {})
    with pytest.raises(ct_checks.CTLookupError, match="more records"):
        ct_checks._fetch("crt.sh", ct_checks.CT_URL, {"q": "example.test"}, 5.0)


def test_malformed_responses_are_lookup_errors():
    with pytest.raises(ct_checks.CTLookupError):
        ct_checks._parse(b"<html>busy</html>")
    with pytest.raises(ct_checks.CTLookupError, match="Cert Spotter"):
        ct_checks._parse(b'{"not": "a list"}', "Cert Spotter")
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
