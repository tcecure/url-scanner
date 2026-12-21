"""Hostnames under the domain that appear in public Certificate Transparency logs.

The log index crt.sh is read first: one query for the domain itself and one for
names under it. When crt.sh cannot be read, SSLMate's Cert Spotter API is read
instead; it lists only certificates that have not yet expired. The hostnames
either source returns are listed for the reviewer and never contacted, resolved
or probed: certificate logs are already public, and this check only reads them.
"""

from __future__ import annotations

import json
import ssl
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from ..http_client import USER_AGENT
from ..models import Finding

CT_SOURCE = "crt.sh"
CT_URL = "https://crt.sh/"
SPOTTER_SOURCE = "Cert Spotter"
SPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CT_TIMEOUT = 20.0
CT_ATTEMPTS = 2
CT_RETRY_DELAY = 3.0
# Wall-clock limits for the whole check, counted from its start: crt.sh must be
# finished by the first, the Cert Spotter fallback by the second.
CRTSH_BUDGET = 35.0
CT_BUDGET = 60.0
# Unauthenticated Cert Spotter clients get a small hourly allowance, so the
# fallback reads a few pages at most and is never retried.
SPOTTER_MAX_PAGES = 5
MAX_CT_BYTES = 8 * 1024 * 1024
MAX_LISTED_HOSTNAMES = 100

# Names that every domain with a website is expected to have certificates for.
EXPECTED_LABELS = ("", "www")


class CTLookupError(RuntimeError):
    """The certificate log could not be read."""


def run(domain: str) -> list[Finding]:
    now = datetime.now(timezone.utc)
    started = time.monotonic()
    try:
        return [hostnames_finding(domain, _lookup(domain, started + CRTSH_BUDGET), now)]
    except CTLookupError as crtsh_exc:
        crtsh_error = str(crtsh_exc)
    try:
        entries, complete = _spotter_lookup(domain, started + CT_BUDGET)
    except CTLookupError as spotter_exc:
        errors = {CT_SOURCE: crtsh_error, SPOTTER_SOURCE: str(spotter_exc)}
        return [
            Finding(
                check_id="ct.hostnames",
                category="DNS",
                title="Hostnames in public certificate logs",
                outcome="error",
                severity_hint="informational",
                summary="The public certificate log indexes could not be read: "
                + "; ".join(errors.values()),
                recommendation=None,
                evidence={"sources": list(errors), "errors": errors},
                observed_at=now,
            )
        ]
    return [
        hostnames_finding(
            domain,
            entries,
            now,
            source=SPOTTER_SOURCE,
            source_note="crt.sh could not be read, so these come from Cert Spotter, "
            "which lists only certificates that have not yet expired."
            + (
                ""
                if complete
                else " This review stopped at the number of pages it reads, so Cert "
                "Spotter may hold further certificates."
            ),
            extra_evidence={
                "coverage": "unexpired certificates only",
                "crt.sh_error": crtsh_error,
                **({} if complete else {"page_limit_reached": True}),
            },
        )
    ]


def hostnames_finding(
    domain: str,
    entries: list[dict[str, Any]],
    now: datetime,
    *,
    source: str = CT_SOURCE,
    source_note: str | None = None,
    extra_evidence: dict[str, Any] | None = None,
) -> Finding:
    hostnames, wildcards = collect_names(domain, entries)
    unexpected = [h for h in hostnames if h not in _expected(domain)]
    listed = hostnames[:MAX_LISTED_HOSTNAMES]
    evidence: dict[str, Any] = {
        "source": source,
        "certificates_seen": len({e.get("id") for e in entries if e.get("id") is not None}) or len(entries),
        "hostnames_total": len(hostnames),
        "hostnames": listed,
        "wildcard_names": wildcards,
    }
    if len(hostnames) > len(listed):
        evidence["hostnames_not_listed"] = len(hostnames) - len(listed)
    evidence.update(extra_evidence or {})
    note = f" {source_note}" if source_note else ""

    if not hostnames and not wildcards:
        return Finding(
            check_id="ct.hostnames",
            category="DNS",
            title="Hostnames in public certificate logs",
            outcome="absent",
            severity_hint="informational",
            summary=f"No certificates naming {domain} or its subdomains were found in the public "
            f"certificate logs.{note}",
            recommendation=None,
            evidence=evidence,
            observed_at=now,
        )

    summary = (
        f"Public certificate logs list {len(hostnames)} hostname{'s' if len(hostnames) != 1 else ''} "
        f"under {domain}"
        + (f" and {len(wildcards)} wildcard name{'s' if len(wildcards) != 1 else ''}" if wildcards else "")
        + ". Anyone can read these logs; the hostnames were listed only, not contacted."
        + note
    )
    if not unexpected:
        return Finding(
            check_id="ct.hostnames",
            category="DNS",
            title="Hostnames in public certificate logs",
            outcome="observed",
            severity_hint="informational",
            summary=summary,
            recommendation=None,
            evidence=evidence,
            observed_at=now,
        )
    return Finding(
        check_id="ct.hostnames",
        category="DNS",
        title="Hostnames in public certificate logs",
        outcome="observed",
        severity_hint="consider",
        summary=summary,
        recommendation="Confirm that each listed hostname is still in use and maintained. Hostnames left "
        "over from old projects, test systems or former suppliers are easy to forget, and a forgotten "
        "system is rarely kept up to date.",
        evidence=evidence,
        observed_at=now,
    )


def collect_names(domain: str, entries: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Distinct hostnames and wildcard names at or under `domain`, sorted."""
    domain = domain.lower().rstrip(".")
    hostnames: set[str] = set()
    wildcards: set[str] = set()
    for entry in entries:
        raw = f"{entry.get('common_name') or ''}\n{entry.get('name_value') or ''}"
        for name in raw.split("\n"):
            name = name.strip().lower().rstrip(".")
            if not name or " " in name or "@" in name:
                continue
            target = wildcards if name.startswith("*.") else hostnames
            bare = name[2:] if name.startswith("*.") else name
            if bare == domain or bare.endswith("." + domain):
                target.add(name)
    return sorted(hostnames), sorted(wildcards)


def _expected(domain: str) -> set[str]:
    return {f"{label}.{domain}" if label else domain for label in EXPECTED_LABELS}


def _lookup(domain: str, deadline: float) -> list[dict[str, Any]]:
    """crt.sh entries naming the domain itself and entries naming anything under it.

    The index matches the query literally, so `%.domain` misses a certificate
    that names only `domain`; both queries are read and merged.
    """
    merged: list[dict[str, Any]] = []
    seen: set[Any] = set()
    for query in (f"%.{domain}", domain):
        for entry in _query(query, deadline):
            key = (entry.get("id"), entry.get("common_name"), entry.get("name_value"))
            if key in seen:
                continue
            seen.add(key)
            merged.append(entry)
    return merged


def _query(query: str, deadline: float) -> list[dict[str, Any]]:
    last: CTLookupError | None = None
    for attempt in range(CT_ATTEMPTS):
        if attempt:
            if deadline - time.monotonic() < CT_RETRY_DELAY + 1:
                break
            time.sleep(CT_RETRY_DELAY)
        try:
            body, _ = _fetch(CT_SOURCE, CT_URL, {"q": query, "output": "json"}, _timeout(deadline))
            return _parse(body, CT_SOURCE)
        except CTLookupError as exc:
            last = exc
    raise last or CTLookupError(f"{CT_SOURCE} ran out of time")


def _spotter_lookup(domain: str, deadline: float) -> tuple[list[dict[str, Any]], bool]:
    """Unexpired issuances for the domain and its subdomains, and whether every page was read.

    Each issuance is reshaped like a crt.sh entry so the same name filter applies.
    """
    entries: list[dict[str, Any]] = []
    after: str | None = None
    for _ in range(SPOTTER_MAX_PAGES):
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        body, link = _fetch(SPOTTER_SOURCE, SPOTTER_URL, params, _timeout(deadline))
        page = [
            {"id": item.get("id"), "common_name": None, "name_value": "\n".join(_names(item))}
            for item in _parse(body, SPOTTER_SOURCE)
        ]
        entries.extend(page)
        if not page or 'results="false"' in link or not page[-1]["id"]:
            return entries, True
        after = str(page[-1]["id"])
    return entries, False


def _names(issuance: dict[str, Any]) -> list[str]:
    names = issuance.get("dns_names")
    return [n for n in names if isinstance(n, str)] if isinstance(names, list) else []


def _timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining < 1:
        raise CTLookupError("the certificate log lookup ran out of time")
    return min(CT_TIMEOUT, remaining)


def _fetch(source: str, url: str, params: dict[str, str], timeout: float) -> tuple[bytes, str]:
    """The response body and its Link header, from a fixed public log index."""
    try:
        with httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(10.0, timeout)),
            follow_redirects=False,
            trust_env=False,
            verify=ssl.create_default_context(),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        ) as client:
            with client.stream("GET", url, params=params) as response:
                if response.status_code != 200:
                    raise CTLookupError(f"{source} answered HTTP {response.status_code}")
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_CT_BYTES:
                        raise CTLookupError(f"{source} returned more records than this review lists")
                return body, response.headers.get("link", "")
    except httpx.HTTPError as exc:
        raise CTLookupError(f"{type(exc).__name__} contacting {source}") from exc


def _parse(body: bytes, source: str = CT_SOURCE) -> list[dict[str, Any]]:
    if not body.strip():
        return []
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise CTLookupError(f"{source} returned a response that is not JSON") from exc
    if not isinstance(data, list):
        raise CTLookupError(f"{source} returned an unexpected response")
    return [entry for entry in data if isinstance(entry, dict)]
