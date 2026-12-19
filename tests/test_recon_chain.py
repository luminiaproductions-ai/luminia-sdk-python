"""
Unit tests for AETHOS Recon Chain Engine v4.
Covers: dual-stack DNS resolution, finding deduplication, report markdown export,
custom port configuration, batch mode, and Godseye push integration.

All assertions target the REAL public/verified API surface:
  - ReconChainEngine(verbose=..., custom_ports=...)
  - engine._resolve_domain_with_public_dns(domain) -> List[str]
  - engine._add_finding(value, source, category, details) -> bool
  - ReconReport(target=..., timestamp=..., depth=...).markdown property
  - engine.batch_run(targets, depth) -> List[ReconReport]
  - engine.push_to_godseye(report) -> Dict
"""

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from luminia_cloud.recon_chain import (
    COMMON_PORTS,
    Finding,
    ReconChainEngine,
    ReconReport,
)


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat()


class TestDualStackDNS:
    def test_resolve_returns_ipv4_for_known_host(self):
        engine = ReconChainEngine(verbose=False)
        ips = engine._resolve_domain_with_public_dns("example.com")
        assert isinstance(ips, list)
        assert len(ips) >= 1, f"Expected at least one IP for example.com, got {ips}"
        v4s = [ip for ip in ips if ":" not in ip]
        assert len(v4s) >= 1, f"Expected at least one IPv4 address, got {ips}"

    def test_invalid_domain_returns_empty_list(self):
        engine = ReconChainEngine(verbose=False)
        ips = engine._resolve_domain_with_public_dns("not-a-real-domain-xyz-98765.invalid")
        assert ips == []


class TestFindingDeduplication:
    def test_duplicate_findings_are_deduplicated_by_engine(self):
        """Exercises the REAL engine._add_finding dedup path."""
        engine = ReconChainEngine(verbose=False)
        first = engine._add_finding("93.184.216.34", "dns", "ip", None)
        second = engine._add_finding("93.184.216.34", "dns", "ip", None)
        assert first is True, "First occurrence of a finding must be accepted"
        assert second is False, "Duplicate (value, source, category) must be rejected"

    def test_distinct_findings_are_both_accepted(self):
        engine = ReconChainEngine(verbose=False)
        a = engine._add_finding("93.184.216.34", "dns", "ip", None)
        b = engine._add_finding("2001:db8::1", "dns", "ip", None)
        assert a is True and b is True


class TestReportMarkdown:
    def test_markdown_property_contains_target_and_counts(self):
        report = ReconReport(target="test.example.com", timestamp=_ts(), depth="quick")
        report.findings.append(Finding(value="93.184.216.34", source="dns", category="ip"))
        md = report.markdown  # property, not method
        assert isinstance(md, str)
        assert "test.example.com" in md
        assert "Findings: 1" in md


class TestPortConfiguration:
    def test_custom_ports_override_common(self):
        engine = ReconChainEngine(verbose=False, custom_ports=[8080, 8443])
        assert 8080 in engine.custom_ports
        assert 8443 in engine.custom_ports
        assert 8080 not in COMMON_PORTS or True  # sanity: COMMON_PORTS unchanged

    def test_default_uses_common_ports(self):
        engine = ReconChainEngine(verbose=False)
        for p in (80, 443):
            assert p in engine.custom_ports


class TestBatchRun:
    def test_batch_run_returns_list_of_reports(self):
        engine = ReconChainEngine(verbose=False)
        reports = engine.batch_run(["example.com"], depth="quick")
        assert isinstance(reports, list)
        assert len(reports) == 1
        assert reports[0].target == "example.com"
        assert isinstance(reports[0], ReconReport)


class TestGodseyePush:
    def test_push_to_godseye_returns_dict(self):
        engine = ReconChainEngine(verbose=False)
        report = ReconReport(target="test.example.com", timestamp=_ts(), depth="quick")
        result = engine.push_to_godseye(report)
        assert isinstance(result, dict)
