from __future__ import annotations
import hashlib, json
from dataclasses import dataclass, asdict

@dataclass(frozen=True)
class Hypothesis:
    name: str; method: str; path: str
    expect_status: int | None = None
    expect_header: tuple | None = None  # (name, substring)
    expect_body_contains: str | None = None
    body: bytes | None = None

@dataclass
class Finding:
    hypothesis: str; passed: bool; confidence: str; evidence: dict; note: str
    def to_json(self): return json.dumps(asdict(self), indent=2, sort_keys=True)

class Verifier:
    """Deterministic assertions only. A pass means assertion matched, NOT that a vulnerability exists."""
    def __init__(self, transport, base_url): self.transport, self.base_url = transport, base_url.rstrip("/")
    def run(self, h: Hypothesis) -> Finding:
        r = self.transport.request(h.method, self.base_url + h.path, body=h.body)
        checks = {}
        if h.expect_status is not None: checks["status"] = r.status == h.expect_status
        if h.expect_header: checks["header"] = h.expect_header[1] in r.headers.get(h.expect_header[0].lower(), "")
        if h.expect_body_contains: checks["body"] = h.expect_body_contains.encode() in r.body
        passed = bool(checks) and all(checks.values())
        evidence = {"url": r.url, "status": r.status, "checks": checks,
                    "body_sha256": hashlib.sha256(r.body).hexdigest(), "body_len": len(r.body),
                    "history": r.history}
        return Finding(h.name, passed, "deterministic-assertion", evidence,
                       "Assertion result only; no vulnerability claim without human validation and proof.")
    def regression_case(self, h: Hypothesis, finding: Finding) -> dict:
        return {"hypothesis": asdict(h) | {"body": h.body.decode("utf-8", "replace") if h.body else None},
                "expected_passed": finding.passed, "evidence_sha256": finding.evidence["body_sha256"]}
