"""Public DNS posture checks: resolution, mail routing, SPF and DMARC."""

from __future__ import annotations

from datetime import datetime, timezone

import dns.exception
import dns.resolver

from ..models import Finding

TIMEOUT = 3.0

#: Shown wherever a lookup could not be completed. A failed lookup is not
#: evidence that a record is missing, so it must never read like one.
INCONCLUSIVE = "could not be determined"


def _resolver(nameservers: list[str] | None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=not nameservers)
    if nameservers:
        resolver.nameservers = nameservers
    resolver.timeout = TIMEOUT
    # The lifetime has to outlast the per-server timeout, or the first
    # unreachable resolver burns the whole budget and the fallbacks are
    # never tried -- which reads back as "no record published".
    resolver.lifetime = TIMEOUT * max(len(resolver.nameservers), 1) + 2.0
    resolver.rotate = False
    return resolver


class Lookup:
    """One DNS answer, keeping "nothing is published" apart from "we could not ask"."""

    def __init__(self, records: list[str], *, failure: str | None = None, note: str | None = None):
        self.records = records
        self.failure = failure
        self.note = note

    @property
    def failed(self) -> bool:
        return self.failure is not None

    def __bool__(self) -> bool:
        return bool(self.records)


def _query(resolver: dns.resolver.Resolver, name: str, rdtype: str) -> Lookup:
    try:
        answer = resolver.resolve(name, rdtype)
        return Lookup([r.to_text() for r in answer])
    except dns.resolver.NXDOMAIN:
        return Lookup([], note="NXDOMAIN")
    except dns.resolver.NoAnswer:
        return Lookup([], note="no record")
    except dns.resolver.NoNameservers:
        return Lookup([], failure="no resolver answered")
    except dns.exception.Timeout:
        return Lookup([], failure="the lookup timed out")
    except dns.exception.DNSException as exc:  # pragma: no cover - defensive
        return Lookup([], failure=type(exc).__name__)


def _unresolved(
    *, check_id: str, category: str, title: str, what: str, lookup: Lookup, resolver, now
) -> Finding:
    """A finding for a lookup that never completed: no claim, no recommendation."""
    return Finding(
        check_id=check_id,
        category=category,
        title=title,
        outcome="error",
        severity_hint="informational",
        summary=f"{what} {INCONCLUSIVE}: {lookup.failure}. This is not a finding about the "
        "domain -- the check did not complete, so nothing is concluded either way.",
        recommendation=None,
        evidence={"resolver": list(resolver.nameservers), "lookup_error": lookup.failure},
        observed_at=now,
    )


def run(domain: str, *, nameservers: list[str] | None = None) -> list[Finding]:
    """Observe the domain's public DNS records. Read-only, a handful of queries."""
    resolver = _resolver(nameservers)
    now = datetime.now(timezone.utc)
    findings: list[Finding] = []

    ns = _query(resolver, domain, "NS")
    a = _query(resolver, domain, "A")
    aaaa = _query(resolver, domain, "AAAA")
    if a.failed and aaaa.failed:
        findings.append(
            _unresolved(
                check_id="dns.resolution",
                category="DNS",
                title="Domain resolution and delegation",
                what=f"Whether {domain} publishes an address record",
                lookup=a,
                resolver=resolver,
                now=now,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="dns.resolution",
                category="DNS",
                title="Domain resolution and delegation",
                outcome="observed" if (a or aaaa) else "absent",
                severity_hint="informational",
                summary=(
                    f"{domain} resolves to {len(a.records)} IPv4 and {len(aaaa.records)} IPv6 address(es), "
                    f"delegated to {len(ns.records)} nameserver(s)."
                    if (a or aaaa)
                    else f"{domain} published no address record at the time of the review."
                ),
                recommendation=None,
                evidence={
                    "nameservers": sorted(ns.records),
                    "a": sorted(a.records),
                    "aaaa": sorted(aaaa.records),
                    "resolver": list(resolver.nameservers),
                },
                observed_at=now,
            )
        )

    mx = _query(resolver, domain, "MX")
    if mx.failed:
        findings.append(
            _unresolved(
                check_id="dns.mx",
                category="Email",
                title="Mail routing",
                what=f"How mail for {domain} is routed",
                lookup=mx,
                resolver=resolver,
                now=now,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="dns.mx",
                category="Email",
                title="Mail routing",
                outcome="observed" if mx else "absent",
                severity_hint="informational",
                summary=(
                    f"Mail for {domain} is routed to {len(mx.records)} host(s)."
                    if mx
                    else f"No MX record is published for {domain}."
                ),
                recommendation=(
                    None
                    if mx
                    else "If the domain is not used for email, publishing a null MX record and a reject-all SPF "
                    "policy makes that explicit to receiving systems."
                ),
                evidence={"mx": sorted(mx.records)},
                observed_at=now,
            )
        )

    txt = _query(resolver, domain, "TXT")
    if txt.failed:
        findings.append(
            _unresolved(
                check_id="dns.spf",
                category="Email",
                title="SPF policy",
                what=f"Whether {domain} publishes an SPF policy",
                lookup=txt,
                resolver=resolver,
                now=now,
            )
        )
    else:
        spf = [r for r in txt.records if r.strip('"').lower().startswith("v=spf1")]
        findings.append(_spf_finding(domain, spf, txt.records, now))

    dmarc_lookup = _query(resolver, f"_dmarc.{domain}", "TXT")
    if dmarc_lookup.failed:
        findings.append(
            _unresolved(
                check_id="dns.dmarc",
                category="Email",
                title="DMARC policy",
                what=f"Whether {domain} publishes a DMARC policy",
                lookup=dmarc_lookup,
                resolver=resolver,
                now=now,
            )
        )
    else:
        dmarc = [r for r in dmarc_lookup.records if r.strip('"').lower().startswith("v=dmarc1")]
        findings.append(_dmarc_finding(domain, dmarc, now))

    return findings


def _spf_finding(domain, spf, txt_records, now) -> Finding:
    if not spf:
        return Finding(
            check_id="dns.spf",
            category="Email",
            title="SPF policy",
            outcome="absent",
            severity_hint="attention",
            summary=f"No SPF record was published for {domain} at the time of the review.",
            recommendation="Publish an SPF record naming the services allowed to send as this domain, ending in "
            "a hard or soft fail, so receiving systems can distinguish your mail from forgeries.",
            evidence={"txt_records": sorted(txt_records)},
            observed_at=now,
        )
    record = spf[0].strip('"')
    qualifier = next((t for t in record.split() if t in ("-all", "~all", "?all", "+all")), None)
    weak = qualifier in ("?all", "+all", None)
    return Finding(
        check_id="dns.spf",
        category="Email",
        title="SPF policy",
        outcome="observed",
        severity_hint="consider" if weak else "informational",
        summary=(
            f"SPF is published and ends in {qualifier}."
            if qualifier
            else "SPF is published but names no default policy for unlisted senders."
        ),
        recommendation=(
            "An SPF record that ends in ?all or +all tells receiving systems to accept mail from any source, "
            "which removes most of the benefit. ~all or -all is the usual choice."
            if weak
            else None
        ),
        evidence={"spf": record, "qualifier": qualifier, "records_found": len(spf)},
        observed_at=now,
    )


def _dmarc_finding(domain, dmarc, now) -> Finding:
    if not dmarc:
        return Finding(
            check_id="dns.dmarc",
            category="Email",
            title="DMARC policy",
            outcome="absent",
            severity_hint="attention",
            summary=f"No DMARC record was published at _dmarc.{domain}.",
            recommendation="Publish a DMARC record, starting at p=none with an aggregate report address, to see "
            "who is sending as your domain before moving to quarantine or reject.",
            evidence={},
            observed_at=now,
        )
    record = dmarc[0].strip('"')
    tags = dict(
        part.strip().split("=", 1)
        for part in record.split(";")
        if "=" in part
    )
    policy = tags.get("p", "none").strip().lower()
    return Finding(
        check_id="dns.dmarc",
        category="Email",
        title="DMARC policy",
        outcome="observed",
        severity_hint="consider" if policy == "none" else "informational",
        summary=f"DMARC is published with p={policy}"
        + (f" and reports to {tags['rua']}." if tags.get("rua") else " and no aggregate report address."),
        recommendation=(
            "p=none monitors but does not ask receiving systems to act on failures; once your legitimate "
            "senders are aligned, quarantine or reject is what stops look-alike mail."
            if policy == "none"
            else None
        ),
        evidence={"dmarc": record, "tags": tags},
        observed_at=now,
    )
