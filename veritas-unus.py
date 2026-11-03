#!/usr/bin/env python3
"""
VERITAS UNUS
Independent technical investigation and evidence validation agent.

Version: 0.1.0
Python: 3.10+
Dependencies: Python standard library only

This first version is deliberately conservative:
- It does not browse the internet or claim to have verified external sources.
- It evaluates evidence supplied in an investigation JSON document.
- It performs heuristic, read-only static checks on source files.
- It never modifies audited source code.
- Its confidence labels are heuristic assessments, not statistical probabilities.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import unittest
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


AGENT_NAME = "veritas"
VERSION = "0.1.0"
SCHEMA_VERSION = "1.0"

EVIDENCE_WEIGHTS = {
    "source_code": 1.00,
    "reproducible_test": 1.00,
    "official_documentation": 0.95,
    "formal_specification": 0.95,
    "peer_reviewed": 0.90,
    "vendor_documentation": 0.85,
    "technical_publication": 0.75,
    "reputable_secondary_source": 0.70,
    "community_discussion": 0.50,
    "opinion": 0.25,
    "unknown": 0.25,
}

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}

STATUS_LABELS = {
    "supported": "SUPPORTED",
    "contradicted": "CONTRADICTED",
    "contested": "CONTESTED",
    "unverified": "UNVERIFIED",
    "context_only": "CONTEXT_ONLY",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


def slugify(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip())
    return value.strip("-._") or "investigation"


def load_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not read input file '{path}': {exc}") from exc

    if len(raw.encode("utf-8")) > 5_000_000:
        raise ValueError("Input JSON exceeds the 5 MB safety limit.")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(data, dict):
        raise ValueError("The investigation document must be a JSON object.")
    return data


@dataclass
class Evidence:
    id: str
    source: str
    kind: str = "unknown"
    excerpt: str = ""
    url: str = ""
    observed_at: str = ""
    supports_claims: list[str] = field(default_factory=list)
    contradicts_claims: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, item: dict[str, Any], index: int) -> "Evidence":
        return cls(
            id=safe_text(item.get("id"), f"E{index:03d}"),
            source=safe_text(item.get("source")),
            kind=safe_text(item.get("kind"), "unknown").lower(),
            excerpt=safe_text(item.get("excerpt")),
            url=safe_text(item.get("url")),
            observed_at=safe_text(item.get("observed_at")),
            supports_claims=[
                safe_text(x) for x in item.get("supports_claims", [])
                if safe_text(x)
            ],
            contradicts_claims=[
                safe_text(x) for x in item.get("contradicts_claims", [])
                if safe_text(x)
            ],
            limitations=[
                safe_text(x) for x in item.get("limitations", [])
                if safe_text(x)
            ],
        )

    @property
    def weight(self) -> float:
        return EVIDENCE_WEIGHTS.get(self.kind, EVIDENCE_WEIGHTS["unknown"])

    @property
    def usable(self) -> bool:
        return bool(self.source and self.excerpt)


@dataclass
class Claim:
    id: str
    text: str
    evidence_refs: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, item: dict[str, Any], index: int) -> "Claim":
        return cls(
            id=safe_text(item.get("id"), f"C{index:03d}"),
            text=safe_text(item.get("text")),
            evidence_refs=[
                safe_text(x) for x in item.get("evidence_refs", [])
                if safe_text(x)
            ],
        )


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    description: str
    location: str = ""
    recommendation: str = ""
    requires_human_validation: bool = True


class InvestigationEngine:
    """Deterministic evidence review for supplied investigation records."""

    def audit(self, document: dict[str, Any]) -> dict[str, Any]:
        investigation_id = safe_text(
            document.get("investigation_id"),
            f"VER-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        )
        title = safe_text(document.get("title"), "Untitled investigation")
        objective = safe_text(document.get("objective"))
        raw_claims = document.get("claims", [])
        raw_evidence = document.get("evidence", [])

        if not isinstance(raw_claims, list) or not isinstance(raw_evidence, list):
            raise ValueError("'claims' and 'evidence' must be JSON arrays.")

        claims = [
            Claim.from_dict(item, i)
            for i, item in enumerate(raw_claims, start=1)
            if isinstance(item, dict)
        ]
        evidence = [
            Evidence.from_dict(item, i)
            for i, item in enumerate(raw_evidence, start=1)
            if isinstance(item, dict)
        ]

        findings: list[Finding] = []
        claim_ids = [claim.id for claim in claims]
        evidence_ids = [item.id for item in evidence]

        for duplicate in self._duplicates(claim_ids):
            findings.append(Finding(
                id=f"F-{len(findings)+1:03d}",
                severity="high",
                category="input_integrity",
                title=f"Duplicate claim identifier: {duplicate}",
                description="Claim identifiers must be unique to preserve traceability.",
                recommendation="Assign a unique identifier to each claim.",
            ))

        for duplicate in self._duplicates(evidence_ids):
            findings.append(Finding(
                id=f"F-{len(findings)+1:03d}",
                severity="high",
                category="input_integrity",
                title=f"Duplicate evidence identifier: {duplicate}",
                description="Evidence identifiers must be unique to preserve traceability.",
                recommendation="Assign a unique identifier to each evidence item.",
            ))

        evidence_by_id = {item.id: item for item in evidence}
        claim_results: list[dict[str, Any]] = []

        for claim in claims:
            if not claim.text:
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="medium",
                    category="input_integrity",
                    title=f"Claim {claim.id} has no text",
                    description="A claim without a description cannot be meaningfully investigated.",
                    recommendation="Provide a concise, testable claim.",
                ))

            missing_refs = [
                ref for ref in claim.evidence_refs if ref not in evidence_by_id
            ]
            for ref in missing_refs:
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="medium",
                    category="traceability",
                    title=f"Missing evidence reference: {ref}",
                    description=f"Claim {claim.id} references evidence that is not present.",
                    recommendation="Add the missing evidence item or correct the reference.",
                ))

            linked: dict[str, Evidence] = {}
            for ref in claim.evidence_refs:
                if ref in evidence_by_id:
                    linked[ref] = evidence_by_id[ref]
            for item in evidence:
                if claim.id in item.supports_claims or claim.id in item.contradicts_claims:
                    linked[item.id] = item

            usable = [item for item in linked.values() if item.usable]
            supporting = [
                item for item in usable if claim.id in item.supports_claims
            ]
            contradicting = [
                item for item in usable if claim.id in item.contradicts_claims
            ]

            if supporting and contradicting:
                status = "contested"
            elif supporting:
                status = "supported"
            elif contradicting:
                status = "contradicted"
            elif usable:
                status = "context_only"
            else:
                status = "unverified"

            if status == "unverified":
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="medium",
                    category="evidence_gap",
                    title=f"Unverified claim: {claim.id}",
                    description="No usable evidence was linked to this claim.",
                    recommendation="Collect primary sources, reproducible tests, or other relevant evidence.",
                ))
            elif status == "contested":
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="high",
                    category="contradiction",
                    title=f"Conflicting evidence for claim: {claim.id}",
                    description="The supplied evidence both supports and contradicts this claim.",
                    recommendation="Investigate the conflict, source context, dates, and test conditions before concluding.",
                ))
            elif status == "contradicted":
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="high",
                    category="contradiction",
                    title=f"Claim contradicted by supplied evidence: {claim.id}",
                    description="The linked evidence is marked as contradicting this claim.",
                    recommendation="Reassess or revise the claim and document the contrary evidence.",
                ))
            elif status == "context_only":
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="low",
                    category="evidence_gap",
                    title=f"Evidence has no declared relationship: {claim.id}",
                    description="Evidence is linked, but it is not marked as supporting or contradicting the claim.",
                    recommendation="Classify each evidence item as supporting, contradicting, or contextual.",
                ))

            confidence, confidence_score, source_count = self._confidence(
                supporting, contradicting
            )

            claim_results.append({
                "id": claim.id,
                "text": claim.text,
                "status": STATUS_LABELS[status],
                "confidence": confidence,
                "confidence_score": round(confidence_score, 3),
                "confidence_is_probability": False,
                "independent_source_count_heuristic": source_count,
                "supporting_evidence": [item.id for item in supporting],
                "contradicting_evidence": [item.id for item in contradicting],
                "context_evidence": [
                    item.id for item in usable
                    if item not in supporting and item not in contradicting
                ],
                "missing_evidence_refs": missing_refs,
            })

        for item in evidence:
            if not item.usable:
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="medium",
                    category="evidence_quality",
                    title=f"Incomplete evidence record: {item.id}",
                    description="Evidence must include both a source and an excerpt or test observation.",
                    recommendation="Add source provenance and the relevant excerpt or reproducible observation.",
                ))

        for item in evidence:
            unknown_claims = [
                claim_id
                for claim_id in item.supports_claims + item.contradicts_claims
                if claim_id not in set(claim_ids)
            ]
            if unknown_claims:
                findings.append(Finding(
                    id=f"F-{len(findings)+1:03d}",
                    severity="medium",
                    category="traceability",
                    title=f"Evidence {item.id} references unknown claims",
                    description=f"Unknown claim identifiers: {', '.join(unknown_claims)}.",
                    recommendation="Correct the claim identifiers or add the missing claims.",
                ))

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
        overall = self._overall_assessment(claim_results, findings)

        return {
            "agent": AGENT_NAME,
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            "investigation_id": investigation_id,
            "title": title,
            "objective": objective,
            "created_at": utc_now(),
            "mode": "read_only_evidence_review",
            "overall_assessment": overall,
            "summary": {
                "claims_total": len(claim_results),
                "supported": sum(x["status"] == "SUPPORTED" for x in claim_results),
                "contradicted": sum(x["status"] == "CONTRADICTED" for x in claim_results),
                "contested": sum(x["status"] == "CONTESTED" for x in claim_results),
                "unverified": sum(x["status"] == "UNVERIFIED" for x in claim_results),
                "context_only": sum(x["status"] == "CONTEXT_ONLY" for x in claim_results),
                "evidence_total": len(evidence),
                "findings_total": len(findings),
            },
            "claims": claim_results,
            "evidence": [asdict(item) for item in evidence],
            "findings": [asdict(item) for item in findings],
            "limitations": [
                "This version evaluates only evidence supplied in the input document.",
                "No external web research or source authenticity verification is performed.",
                "Evidence categories and confidence scores are heuristic and do not prove truth.",
                "A claim marked SUPPORTED is supported by supplied evidence, not universally proven.",
                "No source code or infrastructure is modified by this engine.",
            ],
        }

    @staticmethod
    def _duplicates(values: Iterable[str]) -> list[str]:
        seen: set[str] = set()
        duplicates: list[str] = []
        for value in values:
            if value in seen and value not in duplicates:
                duplicates.append(value)
            seen.add(value)
        return duplicates

    @staticmethod
    def _confidence(
        supporting: list[Evidence],
        contradicting: list[Evidence],
    ) -> tuple[str, float, int]:
        if not supporting:
            return "low", 0.0, 0

        unique_sources = {
            item.source.casefold().strip()
            for item in supporting
            if item.source.strip()
        }
        source_count = len(unique_sources)
        average_weight = sum(item.weight for item in supporting) / len(supporting)
        score = average_weight

        if source_count >= 2:
            score = min(1.0, score + 0.10)
        if contradicting:
            score *= 0.50

        if not contradicting and source_count >= 2 and score >= 0.85:
            return "high", score, source_count
        if score >= 0.60 and not contradicting:
            return "medium", score, source_count
        return "low", score, source_count

    @staticmethod
    def _overall_assessment(
        claims: list[dict[str, Any]],
        findings: list[Finding],
    ) -> str:
        if any(item.severity == "critical" for item in findings):
            return "critical_issues_found"
        if any(item["status"] in {"CONTESTED", "CONTRADICTED"} for item in claims):
            return "requires_correction_or_investigation"
        if any(item["status"] in {"UNVERIFIED", "CONTEXT_ONLY"} for item in claims):
            return "insufficient_evidence"
        if any(item.severity in {"high", "medium"} for item in findings):
            return "requires_review"
        if claims:
            return "supported_within_supplied_evidence"
        return "no_claims_to_assess"


class StaticCodeAuditor:
    """Read-only heuristic checks. Findings require human validation."""

    PATTERNS = [
        (
            "high", "dynamic_execution", re.compile(r"\b(eval|exec)\s*\("),
            "Dynamic code execution detected.",
            "Avoid evaluating untrusted input; use explicit parsing and allow-listed operations.",
        ),
        (
            "high", "unsafe_deserialization", re.compile(r"\bpickle\.loads?\s*\("),
            "Pickle deserialization detected.",
            "Do not deserialize untrusted pickle data. Prefer a safe, validated data format.",
        ),
        (
            "high", "tls_verification_disabled", re.compile(r"\bverify\s*=\s*False\b"),
            "TLS certificate verification appears to be disabled.",
            "Keep certificate verification enabled and configure trusted certificates correctly.",
        ),
        (
            "high", "shell_execution", re.compile(r"\bshell\s*=\s*True\b"),
            "A subprocess call appears to enable shell execution.",
            "Prefer argument arrays with shell=False and validate all external inputs.",
        ),
        (
            "high", "os_system", re.compile(r"\bos\.system\s*\("),
            "os.system usage detected.",
            "Prefer subprocess.run with an argument list and explicit timeout.",
        ),
        (
            "medium", "broad_exception", re.compile(r"^\s*except\s*:\s*(#.*)?$"),
            "Bare except clause detected.",
            "Catch specific exception types and preserve useful error context.",
        ),
        (
            "medium", "possible_secret", re.compile(
                r"""(?i)\b(api[_-]?key|client[_-]?secret|password|access[_-]?token)\b\s*[:=]\s*["'][^"']{8,}["']"""
            ),
            "Possible hard-coded credential detected. The matching line is intentionally omitted.",
            "Move secrets to a secret manager or protected environment configuration; rotate exposed credentials.",
        ),
        (
            "low", "unfinished_marker", re.compile(r"\b(TODO|FIXME)\b"),
            "Unfinished-work marker detected.",
            "Confirm whether the marked work is required before release.",
        ),
    ]

    def audit_file(self, path: Path) -> dict[str, Any]:
        if not path.exists() or not path.is_file():
            raise ValueError(f"Source file does not exist: {path}")
        if path.stat().st_size > 2_000_000:
            raise ValueError("Source file exceeds the 2 MB safety limit.")

        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Source file is not valid UTF-8 text.") from exc
        except OSError as exc:
            raise ValueError(f"Could not read source file: {exc}") from exc

        findings: list[Finding] = []
        lines = source.splitlines()

        for line_number, line in enumerate(lines, start=1):
            for severity, category, pattern, title, recommendation in self.PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        id=f"CODE-{len(findings)+1:03d}",
                        severity=severity,
                        category=category,
                        title=title,
                        description=(
                            "Heuristic pattern match; inspect surrounding code and execution context."
                        ),
                        location=f"{path.name}:{line_number}",
                        recommendation=recommendation,
                    ))

        suffix = path.suffix.lower()
        if suffix == ".py":
            try:
                ast.parse(source, filename=str(path))
            except SyntaxError as exc:
                findings.append(Finding(
                    id=f"CODE-{len(findings)+1:03d}",
                    severity="high",
                    category="syntax_error",
                    title="Python syntax error",
                    description=f"{exc.msg}.",
                    location=f"{path.name}:{exc.lineno or '?'}",
                    recommendation="Correct the syntax error and run the project's test suite.",
                ))

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
        return {
            "agent": AGENT_NAME,
            "version": VERSION,
            "created_at": utc_now(),
            "audit_type": "heuristic_static_code_review",
            "target": str(path),
            "read_only": True,
            "overall_assessment": (
                "issues_found" if findings else "no_known_pattern_matched"
            ),
            "summary": {
                "lines": len(lines),
                "findings_total": len(findings),
                "critical": sum(x.severity == "critical" for x in findings),
                "high": sum(x.severity == "high" for x in findings),
                "medium": sum(x.severity == "medium" for x in findings),
                "low": sum(x.severity == "low" for x in findings),
            },
            "findings": [asdict(item) for item in findings],
            "limitations": [
                "This is a lightweight heuristic scanner, not a complete security audit.",
                "Pattern matches may be false positives or false negatives.",
                "No dependencies, runtime behavior, infrastructure, or business logic are fully analyzed.",
                "No source files are modified.",
                "A clean result does not prove that the code is secure.",
            ],
        }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Veritas Report — {report.get('title', report.get('audit_type', 'Code audit'))}",
        "",
        f"- **Agent:** {report.get('agent', AGENT_NAME)}",
        f"- **Version:** {report.get('version', VERSION)}",
        f"- **Investigation:** {report.get('investigation_id', 'N/A')}",
        f"- **Created:** {report.get('created_at', 'N/A')}",
        f"- **Assessment:** `{report.get('overall_assessment', 'N/A')}`",
        "",
    ]

    if report.get("objective"):
        lines += ["## Objective", "", report["objective"], ""]

    summary = report.get("summary", {})
    if summary:
        lines += ["## Summary", ""]
        for key, value in summary.items():
            lines.append(f"- **{key.replace('_', ' ').capitalize()}:** {value}")
        lines.append("")

    if report.get("claims"):
        lines += ["## Claims", ""]
        for claim in report["claims"]:
            lines += [
                f"### {claim['id']} — {claim['status']}",
                "",
                claim["text"],
                "",
                f"- **Confidence:** {claim['confidence']} (heuristic score: {claim['confidence_score']})",
                f"- **Supporting evidence:** {', '.join(claim['supporting_evidence']) or 'None'}",
                f"- **Contradicting evidence:** {', '.join(claim['contradicting_evidence']) or 'None'}",
                "",
            ]

    if report.get("findings"):
        lines += ["## Findings", ""]
        for finding in report["findings"]:
            location = f" — `{finding['location']}`" if finding.get("location") else ""
            lines += [
                f"### [{finding['severity'].upper()}] {finding['title']}{location}",
                "",
                finding["description"],
                "",
                f"**Recommendation:** {finding.get('recommendation', 'Review manually.')}",
                "",
            ]

    if report.get("evidence"):
        lines += ["## Evidence register", ""]
        for item in report["evidence"]:
            lines += [
                f"### {item['id']} — {item['kind']}",
                "",
                f"- **Source:** {item['source'] or 'Not supplied'}",
                f"- **URL:** {item['url'] or 'Not supplied'}",
                f"- **Observed at:** {item['observed_at'] or 'Not supplied'}",
                f"- **Excerpt:** {item['excerpt'] or 'Not supplied'}",
                "",
            ]

    if report.get("limitations"):
        lines += ["## Limitations", ""]
        lines.extend(f"- {item}" for item in report["limitations"])
        lines.append("")

    lines += [
        "---",
        "",
        "*Generated by Veritas Unus. Findings are analytical aids and may require human validation.*",
        "",
    ]
    return "\n".join(lines)


def write_report(report: dict[str, Any], output: Path | None, fmt: str) -> None:
    if fmt == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    else:
        rendered = render_markdown(report)

    if output is None:
        print(rendered, end="")
        return

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    print(f"Report written to: {output}")


def initialize_workspace(workspace: Path) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "reports").mkdir(exist_ok=True)
    (workspace / "evidence").mkdir(exist_ok=True)
    (workspace / "investigations").mkdir(exist_ok=True)

    config = {
        "agent": AGENT_NAME,
        "version": VERSION,
        "default_mode": "read_only",
        "external_research_enabled": False,
        "source_modification_enabled": False,
        "human_approval_required_for_actions": True,
    }

    example = {
        "investigation_id": "VER-EXAMPLE-001",
        "title": "Example API readiness investigation",
        "objective": "Evaluate whether the supplied evidence supports the readiness claims.",
        "claims": [
            {
                "id": "C001",
                "text": "The API passes the supplied automated tests.",
                "evidence_refs": ["E001"],
            },
            {
                "id": "C002",
                "text": "The API is ready for production.",
                "evidence_refs": ["E002"],
            },
        ],
        "evidence": [
            {
                "id": "E001",
                "source": "CI test report supplied by the development agent",
                "kind": "reproducible_test",
                "excerpt": "All 42 tests in the supplied test suite passed.",
                "observed_at": "2026-11-03",
                "supports_claims": ["C001"],
                "limitations": [
                    "Only the supplied test suite was evaluated.",
                    "Passing tests do not establish production readiness.",
                ],
            },
            {
                "id": "E002",
                "source": "Deployment checklist supplied by the development agent",
                "kind": "unknown",
                "excerpt": "Checklist says deployment is ready; no security or load-test evidence attached.",
                "observed_at": "2026-11-03",
                "supports_claims": [],
                "contradicts_claims": [],
                "limitations": ["Context only; not independent production-readiness evidence."],
            },
        ],
    }

    (workspace / "config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (workspace / "investigations" / "example.json").write_text(
        json.dumps(example, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Veritas workspace initialized at: {workspace.resolve()}")
    print("Next: veritas-unus.py audit --input <workspace>/investigations/example.json")


class VeritasSelfTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = InvestigationEngine()

    def test_unverified_claim_is_flagged(self) -> None:
        report = self.engine.audit({
            "claims": [{"id": "C1", "text": "Unverified assertion"}],
            "evidence": [],
        })
        self.assertEqual(report["claims"][0]["status"], "UNVERIFIED")
        self.assertEqual(report["overall_assessment"], "insufficient_evidence")

    def test_conflicting_evidence_is_contested(self) -> None:
        report = self.engine.audit({
            "claims": [{"id": "C1", "text": "The system is secure", "evidence_refs": ["E1", "E2"]}],
            "evidence": [
                {
                    "id": "E1", "source": "Source A", "kind": "official_documentation",
                    "excerpt": "Security controls are enabled.", "supports_claims": ["C1"]
                },
                {
                    "id": "E2", "source": "Source B", "kind": "reproducible_test",
                    "excerpt": "A security test failed.", "contradicts_claims": ["C1"]
                },
            ],
        })
        self.assertEqual(report["claims"][0]["status"], "CONTESTED")

    def test_supporting_evidence_is_not_claimed_as_proof(self) -> None:
        report = self.engine.audit({
            "claims": [{"id": "C1", "text": "Feature works", "evidence_refs": ["E1"]}],
            "evidence": [{
                "id": "E1", "source": "Test report", "kind": "reproducible_test",
                "excerpt": "Test passed.", "supports_claims": ["C1"]
            }],
        })
        self.assertEqual(report["claims"][0]["status"], "SUPPORTED")
        self.assertFalse(report["claims"][0]["confidence_is_probability"])

    def test_duplicate_ids_are_reported(self) -> None:
        report = self.engine.audit({
            "claims": [
                {"id": "C1", "text": "First"},
                {"id": "C1", "text": "Second"},
            ],
            "evidence": [],
        })
        self.assertTrue(any("Duplicate claim identifier" in x["title"] for x in report["findings"]))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veritas-unus.py",
        description="Veritas Unus — independent technical investigation agent.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create a Veritas workspace.")
    init_parser.add_argument("--workspace", type=Path, default=Path("veritas-workspace"))

    audit_parser = subparsers.add_parser(
        "audit", help="Review claims and supplied evidence from an investigation JSON."
    )
    audit_parser.add_argument("--input", type=Path, required=True)
    audit_parser.add_argument("--output", type=Path)
    audit_parser.add_argument("--format", choices=("md", "json"), default="md")

    code_parser = subparsers.add_parser(
        "audit-code", help="Run read-only heuristic checks on a source file."
    )
    code_parser.add_argument("--path", type=Path, required=True)
    code_parser.add_argument("--output", type=Path)
    code_parser.add_argument("--format", choices=("md", "json"), default="md")

    subparsers.add_parser("self-test", help="Run built-in unit tests.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            initialize_workspace(args.workspace)
            return 0

        if args.command == "audit":
            document = load_json(args.input)
            report = InvestigationEngine().audit(document)
            write_report(report, args.output, args.format)
            return 0

        if args.command == "audit-code":
            report = StaticCodeAuditor().audit_file(args.path)
            write_report(report, args.output, args.format)
            return 0

        if args.command == "self-test":
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(VeritasSelfTests)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            return 0 if result.wasSuccessful() else 1

        parser.error("Unknown command.")
    except (ValueError, OSError) as exc:
        print(f"VERITAS ERROR: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
