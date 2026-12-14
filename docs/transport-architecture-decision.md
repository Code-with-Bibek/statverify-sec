# StatVerify-Sec — Transport Architecture Decision Review

Date: 2026-12-13
Decision: **COMBINE SELECTED COMPONENTS** — Design B as foundation, plus selected Design A controls (IP/network-safety policy, DNS validation/pinning intent, TLS strictness, timeout validation) added only behind observable integration tests. No new transport implementation in this phase.

Evidence labels: VERIFIED = inspected source or executed locally; REPRODUCED = defect demonstrated by local execution; INFERRED = reasoned from source; UNVERIFIED = claimed, not demonstrated; UNKNOWN = insufficient evidence.

## 1. Independent source audit

### Repository state (VERIFIED, 2026-12-13)
- Path: `~/workspace/statverify-sec/`
- Git: initialized, branch `master`, **no commits yet**, all files untracked. No commit hash exists to cite.
- Environment executed here: Python 3.12.3, Linux, requests 2.31.0, urllib3 2.0.7. `pytest` not installed; unittest used.
- Claimed V4.5.3 environment (Python 3.11.7 / requests 2.32.3 / urllib3 2.2.1 / pytest 7.4.4): UNVERIFIED, not present here.
- Design B source: `statverify/core/transport.py` (115 lines), stdlib only, `pyproject.toml` declares zero runtime dependencies, requires-python >=3.12.
- Engine: `statverify/engine/verifier.py` — Hypothesis/Finding/Verifier, deterministic assertions, SHA-256 evidence, regression export, explicit no-vulnerability-claim note.
- Tests: `tests/test_statverify.py`, 13 tests. Executed 2026-12-13: `python3 -m unittest discover -s tests -v` → 13 ran, 13 passed, 0 failed/skipped. Local 127.0.0.1 test server only.
- Design A source: pasted text only, test suite truncated at imports. No file, commit, lockfile, or execution log in repo. All Design A runtime claims UNVERIFIED.

### Corrections to prior audit (REPRODUCED)
1. **Audit finding was wrong:** `response.is_redirect` does not include 300/304/305/306. Executed locally on requests 2.31.0: `REDIRECT_STATI = (301, 302, 303, 307, 308)`; `is_redirect` True only for those five with Location, False for 300/304/305/306. Design A redirect-status selection is therefore correct on this point. Audit corrected in `docs/v453-pasted-code-audit.md`.
2. **urllib3 pool finding is version-specific:** on urllib3 2.0.7, pools lack `source_address`/`socket_options`/`ssl_context` attributes (they live in `conn_kw`); HTTPS pool does expose `cert_file`/`key_file`/`key_password`. Whether Design A fails identically on claimed urllib3 2.2.1 is UNVERIFIED. Classification: high-priority compatibility defect requiring reproduction on pinned 2.2.1, not a demonstrated failure on target environment. Relying on undocumented pool internals remains fragile either way (INFERRED).

### Design B defects reproduced/inspected
- **Host-header confusion REPRODUCED:** caller-supplied `Host: evil.example` was sent verbatim to an in-scope 127.0.0.1 origin. Design B validates URL origin but not Host header. Must fix before any external use: reject or overwrite mismatched Host.
- No DNS/IP validation: `localhost` in default local-lab policy resolves via system resolver at connect time; no rebinding/private/metadata check (VERIFIED by source absence). Acceptable only for literal-IP local lab; not for named external targets.
- Response body fully buffered, no size cap; timeout is per-connection, not total deadline across hops (VERIFIED source).
- Cookie extraction errors swallowed (`except Exception: pass`); duplicate response headers flattened with comma-join, so multiple `Location`/`Set-Cookie` handling is lossy (VERIFIED source). Basic roundtrip test passes; path/secure/expiry/deletion untested.
- No request budget/rate limit, no audit log, no proxy support (fails closed on proxies by not supporting them; environment proxies ignored because stdlib `http.client` does not use them — VERIFIED by design).

### Design A defects standing (source-inspected, not executed)
Cookies extracted but never reprepared for next hop; stream body `seek(0)` not original position; `stream=True` intermediate responses leak; exception cleanup not `finally`-based; CIDR-only scope without hostname binding; broad CIDR not rejected; HTTPS→HTTP downgrade possible; pool cache unbounded/stale; error taxonomy conflates policy denial with network failure. These remain INFERRED from pasted source, consistent with prior audit minus corrections above.

## 2. Threat model — four separate boundaries

| Boundary | Question it answers | Control owner |
|---|---|---|
| Program authorization | Does the bug-bounty program permit testing this asset, method, and rate? | Human-reviewed program policy record; never inferred from DNS/IP |
| Origin authorization | Is this exact scheme + canonical hostname + port in scope, every hop? | Deterministic allowlist in transport, checked before connect and before following redirect |
| IP/network safety | Does the resolved destination avoid loopback/private/metadata/special ranges unless explicitly lab-authorized? | IP policy + DNS validation + pinning, as SSRF defence in depth |
| Transport correctness | Are redirects, cookies, body replay, TLS, cleanup, timeouts semantically correct? | Implementation + integration tests |

Threats: unauthorized target access; redirect scope escape; DNS rebinding/unsafe resolution; loopback/private/metadata access; Host/authority confusion; credential leakage cross-origin or on downgrade; unsafe body replay; connection/resource exhaustion; TLS bypass; environment-proxy hijack; shared-hosting virtual-host confusion (IP authorized ≠ hostname authorized).

Key principle: **an IP allowlist is not a bug-bounty authorization policy.** Authorization binds scheme + canonical hostname + port + validated destination IP. IP policy is an additional safety boundary.

## 3. Architecture comparison

| Criterion | A: V4.5.3 custom adapter | B: experimental exact-origin |
|---|---|---|
| Scope enforcement | CIDR+scheme+port, no hostname (weak for programs) | Exact origin every hop (strong), no IP policy |
| DNS/socket | Validate-all + pin-first intent, custom pools unproven, stale cache | System resolver, no pinning, new connection per hop |
| Redirects | Method semantics mostly correct; status set correct (corrected) | Explicit 301/302/303/307/308, tested table + live 303/307 |
| Cookies | Extracted, never reprepared (broken) | cookiejar matching, basic roundtrip tested, extraction fragile |
| Body | Bytes/str + seek(0) streams (incorrect position) | Bytes only, streams rejected (safe, narrow) |
| TLS | Verify enforced, custom context/cert plumbing, pool-dependent | Default context, hostname verification, no options |
| Lifecycle | Pooling intent, stream/exception leaks | Fully buffered, finally-close, no streaming, no size cap |
| Host header | Validated vs URL (mostly) | **Not validated — reproduced confusion** |
| Dependencies | requests/urllib3 internals, version-fragile | Stdlib only |
| Testability/evidence | No supplied tests/logs | 13 local tests passing, modest but real |
| Hackathon MVP fit | Heavy, unverifiable in remaining time | Small, explainable, demonstrable |

## 4. Minimum viable architecture (chosen direction)

Foundation = Design B. Add, in order, each behind tests in §5:
1. Host-header enforcement: reject mismatched/duplicate Host; derive from validated origin. (Fixes reproduced defect.)
2. Canonical hostname normalization: IDNA/punycode, trailing dot, case, default port — one canonical origin form everywhere.
3. IP/network-safety policy from Design A (metadata/private/special-range blocks, lab exceptions explicit) applied to every resolved address; reject over-broad CIDRs; hostname allowlist remains primary.
4. DNS pinning with minimal custom code: resolve once, validate all, connect to validated IP, preserve Host/SNI hostname; no pool cache without TTL. Only if peer-observation tests pass; otherwise restrict to literal-IP/local-lab targets and say so.
5. Bytes-only bodies; explicit rejection of streams/generators; response size cap; total deadline across DNS/connect/TLS/read/redirects; request budget.
6. Cookies via tested cookiejar path with path/domain/Secure/expiry/deletion tests; no silent extraction failure.
7. Downgrade policy: HTTPS→HTTP redirect denied by default; sensitive headers stripped cross-origin (already in B).
8. Deterministic cleanup: every intermediate response/connection closed in `finally`; no streaming API until cleanup proven.
9. Structured audit log: origin, resolved IPs, hop chain, policy decision, bytes, timing — secrets redacted.

Explicitly not adding: multi-agent orchestration, stream replay, custom pool subclasses, proxy support, client-cert plumbing — until a demonstrated requirement exists.

## 5. Proof requirements (observable, not claimed)

| Requirement | Adversarial test | Observable result |
|---|---|---|
| Origin scope | Redirect to out-of-scope host/port/scheme | Test server at destination records zero requests; ScopeError raised |
| Host confusion | Caller Host ≠ URL authority | Rejected before connect, or server sees canonical Host only |
| DNS pinning | Resolver returns IP1 then IP2 (rebinding stub) | Server observes connection from validated peer IP only; second answer never connected |
| IP safety | Hostname resolving to 169.254.169.254 / private / loopback outside lab policy | Blocked pre-connect; no packet to destination listener |
| TLS SNI + verify | Local TLS server with SNI callback, wrong-host cert | Server observes expected SNI hostname; wrong-host/self-signed rejected |
| Redirect semantics | 301/302/303/307/308 × GET/POST/PUT/HEAD with body | Destination server records exact method/body/headers per RFC table |
| Credential stripping | Cross-origin + downgrade redirects with Authorization/Cookie | Destination records absence; downgrade denied |
| Cookies | Set-Cookie path/Secure/expiry/deletion across redirect hops | Next-hop server records exactly the cookies rules permit |
| Body replay | Bytes body multi-hop 307/308; stream body attempt | Byte-identical replay; stream rejected before any request |
| Cleanup/budget | Redirect loop, slow-drip, oversized body, exception mid-hop | Connections closed (server sees disconnect), deadline/size/budget enforced |
| Proxy isolation | HTTP_PROXY env set to local listener | Listener records zero requests |

No claim without its row passing. DNS pinning claim requires observed peer; SNI claim requires observed SNI; cookie claim requires observed headers.

## 6. Decision

**COMBINE SELECTED COMPONENTS.**

- Reject ADOPT A: unverified, cookie/cleanup/body defects, CIDR-only scope, fragile internals; fixing it is another version-churn cycle.
- Reject pure ADOPT B unchanged: reproduced Host confusion, no IP/DNS safety — insufficient beyond literal-IP local lab.
- Reject REPLACE BOTH: B's exact-origin core, bytes-only bodies, and finally-cleanup are proven by tests; replacing discards real evidence for novelty.
- Combine: B foundation + A's IP policy/DNS intent/TLS strictness, gated by §5 tests. Freeze public API (§7), implementation stays experimental.

## 7. Stable API for verification engine

```python
ScopePolicy(allowed_origins: frozenset[tuple[scheme, host, port]],
            max_redirects: int = 5, timeout: float = 10.0)
ScopePolicy.local_lab(port, scheme="http")
Transport(policy).request(method, url, headers=None, body: bytes|None=None) -> Response
Response(status: int, headers: dict, body: bytes, url: str, history: list)
ScopeError  # policy denial, pre-connect
TransportError  # transport failure / unsupported body / redirect overflow
```
Contract: scope validated every hop before connect; bytes-only bodies; sensitive headers stripped cross-origin; cookies managed internally; body fully read, connection closed before return. Engine depends only on this surface.

## 8. First verification-engine milestone (local lab)

Target: OWASP Juice Shop or crAPI on 127.0.0.1, explicit local-lab policy, no external network.
1. Hypothesis: typed, human/LLM-proposed, labelled untrusted.
2. Bounded request via frozen API (budget + deadline).
3. Evidence: status, headers, body SHA-256, hop history, policy decisions.
4. Deterministic assertions only; pass = assertion matched, never “vulnerability confirmed”.
5. Structured finding JSON with confidence = deterministic-assertion; human validation required for any vuln claim.
6. Regression case export; rerun reproduces same assertion outcome.
Done when: one hypothesis runs end-to-end against local lab, out-of-scope redirect is blocked observably, and regression rerun matches. Then demo that, not transport versions.

## Phase 1 closure — 2026-12-13
Host-header confusion fixed in Design B: duplicate/malformed/mismatched caller Host rejected pre-connect; authoritative Host regenerated every hop; malformed URL authority raises ScopeError. Local-server raw-header regression tests added; complete suite 19/19 passed (TEST_BASELINE.txt). Remaining gaps unchanged: canonical IDNA/trailing-dot normalization, IP/DNS safety and pinning, TLS SNI proof. Experimental only.
