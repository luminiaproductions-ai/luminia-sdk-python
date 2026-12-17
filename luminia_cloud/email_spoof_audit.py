#!/usr/bin/env python3
"""
email_spoof_audit.py — Read-only Email Authentication Posture Auditor
======================================================================
Takes one or more domain names and produces a clear PASS/FAIL/WARN report
on SPF, DKIM, DMARC, MX, and overall spoofability.

Usage:
    python3 email_spoof_audit.py <domain> [domain2 ...]

No mail is ever sent. Pure DNS lookups only.
"""
import subprocess
import sys
from dataclasses import dataclass, field
from typing import List, Optional

# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class DomainReport:
    domain: str
    spf_raw: str = ""
    spf_mechanisms: List[str] = field(default_factory=list)
    spf_qualifier: str = ""          # -all / ~all / +all / ?all
    dkim_selectors_found: List[str] = field(default_factory=list)
    dmarc_raw: str = ""
    dmarc_policy: str = ""           # none / quarantine / reject
    mx_records: List[str] = field(default_factory=list)
    verdicts: dict = field(default_factory=dict)
    overall_risk: str = "UNKNOWN"

    def to_markdown(self) -> str:
        lines = []
        lines.append(f"## {self.domain}")
        lines.append("")
        lines.append("| Check | Status | Detail |")
        lines.append("|-------|--------|--------|")
        for key in ["spf", "dkim", "dmarc", "mx"]:
            v = self.verdicts.get(key, {})
            status = v.get("status", "N/A")
            detail = v.get("detail", "")
            icon = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️", "INFO": "ℹ️"}.get(status, "•")
            lines.append(f"| {key.upper()} | {icon} {status} | {detail} |")
        lines.append("")
        risk_icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}.get(self.overall_risk, "⚪")
        lines.append(f"**Overall Spoofing Risk: {risk_icon} {self.overall_risk}**")
        lines.append("")
        return "\n".join(lines)

# ── DNS helpers (read-only) ───────────────────────────────────────────────────

def dig_txt(name: str) -> List[str]:
    """Return TXT records for a name via dig."""
    try:
        r = subprocess.run(
            ["dig", "+short", name, "TXT"],
            capture_output=True, text=True, timeout=8
        )
        out = r.stdout.strip()
        if not out:
            return []
        # dig returns quoted strings; strip outer quotes
        recs = []
        for line in out.splitlines():
            line = line.strip().strip('"')
            if line:
                recs.append(line)
        return recs
    except Exception:
        return []

def dig_mx(domain: str) -> List[str]:
    try:
        r = subprocess.run(
            ["dig", "+short", domain, "MX"],
            capture_output=True, text=True, timeout=8
        )
        return [l.strip() for l in r.stdout.strip().splitlines() if l.strip()]
    except Exception:
        return []

# ── SPF parser ────────────────────────────────────────────────────────────────

def parse_spf(raw: str) -> dict:
    """Extract mechanisms and the final all-qualifier from an SPF string."""
    result = {"mechanisms": [], "all_qualifier": ""}
    if not raw or not raw.startswith("v=spf1"):
        return result
    tokens = raw.split()
    for tok in tokens[1:]:  # skip v=spf1
        if tok == "all" or tok.endswith("all"):
            # e.g. -all, ~all, +all, ?all
            qual = tok[0] if tok[0] in "-~+?" else "+"
            result["all_qualifier"] = f"{qual}all"
        elif tok.startswith(("include:", "ip4:", "ip6:", "a", "mx", "ptr", "redirect=")):
            result["mechanisms"].append(tok)
    return result

# ── DMARC parser ──────────────────────────────────────────────────────────────

def parse_dmarc(raw: str) -> str:
    """Extract p= policy from a DMARC record."""
    if not raw:
        return "none"
    for part in raw.split(";"):
        part = part.strip().lower()
        if part.startswith("p="):
            return part[2:].strip()
    return "none"

# ── DKIM selector probing (read-only) ─────────────────────────────────────────

COMMON_SELECTORS = [
    "default", "google", "mail", "dkim", "s1", "s2",
    "k1", "selector1", "selector2", "protonmail", "mandrill",
    "amazonses", "sendgrid", "mailgun", "postmark", "zoho",
]

def probe_dkim_selectors(domain: str) -> List[str]:
    found = []
    for sel in COMMON_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        recs = dig_txt(name)
        if recs and any(r.startswith("v=DKIM1") for r in recs):
            found.append(sel)
    return found

# ── Main audit logic ──────────────────────────────────────────────────────────

def audit_domain(domain: str) -> DomainReport:
    domain = domain.strip().lower().rstrip(".")
    rep = DomainReport(domain=domain)

    # SPF
    spf_recs = dig_txt(domain)
    spf_raw = next((r for r in spf_recs if r.startswith("v=spf1")), "")
    rep.spf_raw = spf_raw
    parsed_spf = parse_spf(spf_raw)
    rep.spf_mechanisms = parsed_spf["mechanisms"]
    rep.spf_qualifier = parsed_spf["all_qualifier"]

    if not spf_raw:
        rep.verdicts["spf"] = {"status": "FAIL", "detail": "No SPF record found — any host can claim this domain."}
    elif rep.spf_qualifier == "-all":
        rep.verdicts["spf"] = {"status": "PASS", "detail": f"Hard fail (-all). Mechanisms: {', '.join(rep.spf_mechanisms)}"}
    elif rep.spf_qualifier == "~all":
        rep.verdicts["spf"] = {"status": "WARN", "detail": f"Soft fail (~all) — receivers MAY accept spoofed mail. Mechanisms: {', '.join(rep.spf_mechanisms)}"}
    else:
        rep.verdicts["spf"] = {"status": "WARN", "detail": f"Unusual qualifier '{rep.spf_qualifier}'. Mechanisms: {', '.join(rep.spf_mechanisms)}"}

    # DKIM
    dkim_found = probe_dkim_selectors(domain)
    rep.dkim_selectors_found = dkim_found
    if dkim_found:
        rep.verdicts["dkim"] = {"status": "PASS", "detail": f"DKIM keys published for selectors: {', '.join(dkim_found)}"}
    else:
        rep.verdicts["dkim"] = {"status": "FAIL", "detail": "No DKIM records found for common selectors — signatures can be forged."}

    # DMARC
    dmarc_recs = dig_txt(f"_dmarc.{domain}")
    dmarc_raw = next((r for r in dmarc_recs if r.startswith("v=DMARC1")), "")
    rep.dmarc_raw = dmarc_raw
    rep.dmarc_policy = parse_dmarc(dmarc_raw)

    if not dmarc_raw:
        rep.verdicts["dmarc"] = {"status": "FAIL", "detail": "No DMARC record — no aggregate reporting or enforcement policy."}
    elif rep.dmarc_policy == "reject":
        rep.verdicts["dmarc"] = {"status": "PASS", "detail": "Policy: reject. Spoofed mail will be hard-rejected by compliant receivers."}
    elif rep.dmarc_policy == "quarantine":
        rep.verdicts["dmarc"] = {"status": "WARN", "detail": "Policy: quarantine. Spoofed mail goes to spam/junk but is not rejected."}
    else:
        rep.verdicts["dmarc"] = {"status": "WARN", "detail": f"Policy: {rep.dmarc_policy} (monitoring only, no enforcement)."}

    # MX
    mx_recs = dig_mx(domain)
    rep.mx_records = mx_recs
    if mx_recs:
        rep.verdicts["mx"] = {"status": "INFO", "detail": f"MX targets: {', '.join(mx_recs)}"}
    else:
        rep.verdicts["mx"] = {"status": "WARN", "detail": "No MX records — domain may not accept inbound mail directly."}

    # Overall risk scoring
    fail_count = sum(1 for v in rep.verdicts.values() if v["status"] == "FAIL")
    warn_count = sum(1 for v in rep.verdicts.values() if v["status"] == "WARN")
    if fail_count >= 2:
        rep.overall_risk = "HIGH"
    elif fail_count == 1 or warn_count >= 2:
        rep.overall_risk = "MEDIUM"
    elif warn_count == 1:
        rep.overall_risk = "LOW"
    else:
        rep.overall_risk = "LOW"

    return rep

# ── CLI entry point ───────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 email_spoof_audit.py <domain> [domain2 ...]")
        sys.exit(1)

    domains = sys.argv[1:]
    reports = []
    for d in domains:
        print(f"[*] Auditing {d} ...", file=sys.stderr)
        try:
            reports.append(audit_domain(d))
        except Exception as e:
            print(f"[!] Error auditing {d}: {e}", file=sys.stderr)

    # Output
    print("\n" + "=" * 60)
    print(" EMAIL SPOOFING POSTURE AUDIT REPORT")
    print("=" * 60 + "\n")
    for r in reports:
        print(r.to_markdown())

if __name__ == "__main__":
    main()
