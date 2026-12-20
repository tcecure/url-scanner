"""Hostnames under the domain that appear in public Certificate Transparency logs.

Two queries to a public log index (crt.sh), one for the domain itself and one
for names under it. The hostnames they return are listed for the reviewer and
never contacted, resolved or probed: certificate logs are already public, and
this check only reads them.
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
CT_TIMEOUT = 25.0
CT_ATTEMPTS = 2
CT_RETRY_DELAY = 3.0
MAX_CT_BYTES = 8 * 1024 * 1024
MAX_LISTED_HOSTNAMES = 100

# Names that every domain with a website is expected to have certificates for.
EXPECTED_LABELS = ("", "www")


class CTLookupError(RuntimeError):
    """The certificate log could not be read."""


def run(domain: str) -> list[Finding]:
    now = datetime.now(timezone.utc)
    try:
        entries = _lookup(domain)
    except CTLookupError as exc:
        return [
            Finding(
                check_id="ct.hostnames",
                category="DNS",
                title="Hostnames in public certificate logs",
                outcome="error",
                severity_hint="informational",
                summary=f"The public certificate log index could not be read: {exc}",
                recommendation=None,
                evidence={"source": CT_SOURCE, "error": str(exc)},
                observed_at=now,
            )
        ]
    return [hostnames_finding(domain, entries, now)]


def hostnames_finding(domain: str, entries: list[dict[str, Any]], now: datetime) -> Finding:
    hostnames, wildcards = collect_names(domain, entries)
    unexpected = [h for h in hostnames if h not in _expected(domain)]
    listed = hostnames[:MAX_LISTED_HOSTNAMES]
    evidence: dict[str, Any] = {
        "source": CT_SOURCE,
        "certificates_seen": len({e.get("id") for e in entries if e.get("id") is not None}) or len(entries),
        "hostnames_total": len(hostnames),
        "hostnames": listed,
        "wildcard_names": wildcards,
    }
    if len(hostnames) > len(listed):
        evidence["hostnames_not_listed"] = len(hostnames) - len(listed)

    if not hostnames and not wildcards:
        return Finding(
            check_id="ct.hostnames",
            category="DNS",
            title="Hostnames in public certificate logs",
            outcome="absent",
            severity_hint="informational",
            summary=f"No certificates naming {domain} or its subdomains were found in the public "
            "certificate logs.",
            recommendation=None,
            evidence=evidence,
            observed_at=now,
        )

    summary = (
        f"Public certificate logs list {len(hostnames)} hostname{'s' if len(hostnames) != 1 else ''} "
        f"under {domain}"
        + (f" and {len(wildcards)} wildcard name{'s' if len(wildcards) != 1 else ''}" if wildcards else "")
        + ". Anyone can read these logs; the hostnames were listed only, not contacted."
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


def _lookup(domain: str) -> list[dict[str, Any]]:
    """Entries naming the domain itself and entries naming anything under it.

    The index matches the query literally, so `%.domain` misses a certificate
    that names only `domain`; both queries are read and merged.
    """
    merged: list[dict[str, Any]] = []
    seen: set[Any] = set()
    for query in (f"%.{domain}", domain):
        for entry in _query(query):
            key = entry.get("id")
            if key is None:
                key = (entry.get("common_name"), entry.get("name_value"))
            if key in seen:
                continue
            seen.add(key)
            merged.append(entry)
    return merged


def _query(query: str) -> list[dict[str, Any]]:
    last: CTLookupError | None = None
    for attempt in range(CT_ATTEMPTS):
        if attempt:
            time.sleep(CT_RETRY_DELAY)
        try:
            return _parse(_download(query))
        except CTLookupError as exc:
            last = exc
    raise last or CTLookupError("no attempt was made")


def _download(query: str) -> bytes:
    params = {"q": query, "output": "json"}
    try:
        with httpx.Client(
            timeout=httpx.Timeout(CT_TIMEOUT, connect=10.0),
            follow_redirects=False,
            trust_env=False,
            verify=ssl.create_default_context(),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        ) as client:
            with client.stream("GET", CT_URL, params=params) as response:
                if response.status_code != 200:
                    raise CTLookupError(f"{CT_SOURCE} answered HTTP {response.status_code}")
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_CT_BYTES:
                        raise CTLookupError(f"{CT_SOURCE} returned more records than this review lists")
                return body
    except httpx.HTTPError as exc:
        raise CTLookupError(f"{type(exc).__name__} contacting {CT_SOURCE}") from exc


def _parse(body: bytes) -> list[dict[str, Any]]:
    if not body.strip():
        return []
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise CTLookupError(f"{CT_SOURCE} returned a response that is not JSON") from exc
    if not isinstance(data, list):
        raise CTLookupError(f"{CT_SOURCE} returned an unexpected response")
    return [entry for entry in data if isinstance(entry, dict)]
