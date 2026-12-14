# Audit: Pasted StatVerify-Sec V4.5.3 Transport

Date: 2026-12-13  
Scope: static audit of the pasted `statverify/core/transport.py` text and truncated test-suite opening in conversation context, compared with `~/workspace/statverify-sec/statverify/core/transport.py`. The pasted code was **not executed**. No external network was used. Small local API introspection was performed against installed Python 3.12.3 / requests 2.31.0 / urllib3 2.0.7, which differ from the pasted claim of Python 3.11.7 / requests 2.32.3 / urllib3 2.2.1; version-specific findings are labelled accordingly.


> **Correction 2026-12-13:** Two findings below are corrected. (1) The claim that `response.is_redirect` includes 300/304/305/306 is **wrong**: requests `REDIRECT_STATI = (301, 302, 303, 307, 308)`, reproduced locally on requests 2.31.0; Design A redirect-status selection is correct. (2) The urllib3 pool-attribute failure was observed on urllib3 2.0.7 only; behaviour on claimed 2.2.1 is UNVERIFIED and requires reproduction on the pinned version. See `docs/transport-architecture-decision.md`.

## Executive verdict

This is an ambitious custom `requests` `HTTPAdapter` with:

- CIDR/IP policy (`CanonicalIPValidator`)
- DNS resolution and attempted IP pinning through custom urllib3 connection pools
- manual redirect handling
- sensitive-header stripping on cross-origin redirects
- TLS verification enforcement and client-certificate plumbing
- timeout validation
- a session factory with `trust_env=False`

It is **not demonstrated to be production-grade, hardened, final, or mathematically complete**. The transport source is substantial and contains several good ideas, but it also contains concrete correctness, cookie, cleanup, pool-compatibility, scope-semantics, and evidence defects. The adversarial test suite is truncated at imports, so there is no usable test or execution evidence in the paste.

Do not freeze this as a hardened transport. At most, treat it as an experimental design draft whose public API could be frozen while implementation defects are fixed under tests.

## Claimed vs verified

| Claim in paste | Audit status | Reason |
|---|---|---|
| “COMPLETE SOURCE DISCLOSURE” | Partially supported for transport only | A long transport module is present, but the test suite truncates during imports and no execution log is present in the supplied text. |
| “production-grade source code” | Unsupported | Multiple defects below; no reproducible tests supplied. |
| “mathematically complete boundary” / IANA-aligned | Disproven as stated | Policy table and code diverge; hostname scope is absent; several special ranges/translations are missing or dead code; broad allowed CIDRs can authorize large public space. |
| “hardened requests HTTPAdapter” | Unsupported | Good controls exist, but cookie handling, stream cleanup, pool internals, downgrade handling, and error cleanup undermine the claim. |
| Adversarial suite / pytest evidence | Absent | Paste ends inside imports: `from cryptography.hazmat.`. No test names, assertions, counts, failures, or logs can be verified. |
| Exact environment | Unverified | Claimed versions differ from this workspace environment; no lockfile, hash, commit, or log supplied. |

## Architecture

1. `CanonicalIPValidator.canonicalize()` parses literal IPs and numeric variants via `getaddrinfo(..., AI_NUMERICHOST)`, converts IPv4-mapped IPv6 to IPv4, rejects `%` zone identifiers.
2. `is_ip_authorized()` hard-blocks metadata/prohibited ranges, then requires explicit CIDR membership, with additional flags for loopback/private ranges.
3. `StatVerifyTransport.send()` validates scheme, port, embedded credentials, Host header, `verify=False`, and proxies.
4. `_send_single()` resolves hostname, validates every returned IP, pins the first IP, obtains/creates a custom urllib3 pool, and calls `pool.urlopen(..., redirect=False, retries=False)`.
5. `_send_with_redirect_loop()` manually follows redirects, revalidates destination, strips sensitive headers cross-origin, rewrites method/body, extracts cookies into a jar, and builds `response.history`.
6. `get_hardened_session()` mounts one adapter instance for HTTP and HTTPS and disables environment trust.

That separation is directionally sensible. The problem is implementation detail and proof, not merely ambition.

## Concrete defects and risks

Severity is qualitative: High = security boundary or likely runtime failure; Medium = correctness/reliability; Low = maintainability or edge case.

### 1. Cookies are extracted but never correctly sent on redirects — High

In `_send_with_redirect_loop()`:

- A fresh `RequestsCookieJar()` is created per `send()`.
- `extract_cookies_to_jar(cookie_jar, current_request, response.raw)` runs each hop.
- But the jar is never merged into `next_request`, and `prepare_cookies()` / `get_cookie_header()` is never called.
- `new_headers = current_request.headers.copy()` simply copies the old `Cookie` header on same-origin redirects, regardless of cookie path, expiry, Secure attribute, deletion, or newly set cookies.
- Cross-origin redirects strip `Cookie`, which is safe, but then cookies legitimately set for the new origin are still not sent on later hops.
- `build_response()` already extracts cookies into `response.cookies`; the loop then overwrites it with the cumulative jar. Every history response ends up sharing the same mutable jar object, so earlier responses appear to gain later cookies.
- Session cookies are not properly merged across hops because this adapter bypasses `Session.resolve_redirects()`, where requests normally extracts, merges, and reprepares cookies.

Result: authenticated redirect flows can fail, stale/deleted cookies can be resent same-origin, path-scoped cookies can leak to other paths on the same origin, and response cookie state is misleading.

### 2. Body replay seeks to zero, not original position — High

`_prepare_redirect_body()` does `body.seek(0)` for seekable bodies.

- It ignores `PreparedRequest._body_position`, the original stream position requests records.
- If the caller intentionally supplied a stream positioned part-way through, redirect replay sends different bytes from the first request.
- Across multiple redirects it repeatedly resets to zero rather than the original position.
- A seekable object whose `seek()` succeeds but whose subsequent read is short, mutating, or non-deterministic is not detected.
- `new_method == "GET"` drops the body even for an original GET redirected with 307/308, where method and body should be preserved.
- For 303 HEAD, method stays HEAD and body is retained; body headers are stripped only when `new_method == "GET"`, so HEAD can retain stale `Content-Length`/`Content-Type`/`Transfer-Encoding` semantics.
- Existing `Transfer-Encoding: chunked` can survive into `requests.Request(...).prepare()` alongside a computed `Content-Length`; local requests behaviour showed both headers can coexist. The transport then derives `chunked` from the header, creating ambiguous framing risk depending on server interpretation.

Bytes/str replay is fine. Stream replay is not proven safe.

### 3. Streaming intermediate responses leak — High

Cleanup is conditional:

```python
if not stream:
    response.content
    response.close()
```

With `stream=True`, intermediate redirect responses are neither consumed nor closed before the next hop. Their connections are not released back to the pool. Because pools use urllib3 defaults (`maxsize=1`, `block=False` unless changed by superclass defaults), new connections can be created while old ones remain open until garbage collection or process cleanup. History responses also retain open raw streams.

Exception cleanup is incomplete:

- Redirect scheme/credential/port failures close the response.
- But `_resolve_and_validate_all()`, `_prepare_redirect_body()`, `requests.Request(...).prepare()`, cookie extraction, and later `_send_single()` failures do not consistently close the current response in a `finally` block.
- `response.content` itself can raise decoding/chunked errors before `response.close()` runs.
- Adapter `close()` closes pools, not outstanding history/final streaming responses.

This is a resource-exhaustion and connection-reuse defect, especially for a security tool making many requests.

### 4. Custom pool code likely breaks against urllib3 internals — High, version-sensitive

`PinnedHTTPConnectionPool._new_conn()` and `PinnedHTTPSConnectionPool._new_conn()` access:

- `self.source_address`
- `self.socket_options`
- `self.ssl_context` (HTTPS)
- `self.cert_file`, `self.key_file`, `self.key_password`

Local introspection of urllib3 2.0.7 shows `source_address` and `socket_options` are not pool attributes; they live in `conn_kw` when supplied. `ssl_context` likewise lives in `conn_kw`, not as `pool.ssl_context`. The pasted code does not pass `source_address`/`socket_options` to pool constructors at all, yet reads them in `_new_conn()`.

Therefore, on the locally installed urllib3, creating a connection through these pools is expected to raise `AttributeError`. The paste claims urllib3 2.2.1; that exact version was not available here, so this must be retested in the claimed environment. But relying on undocumented pool attributes is fragile either way. A production claim requires a pinned-version integration test proving a real local HTTP and HTTPS request succeeds.

Additional pool issues:

- `_new_conn()` manually increments `num_connections`, duplicating urllib3 accounting conventions.
- Pool timeout is never set from the request timeout; connection objects receive `self.timeout.connect_timeout`, which is urllib3's default token unless pool construction changes it. `urlopen(timeout=...)` may override parts later, but connect behaviour needs integration proof.
- Pools are cached forever in `_pinned_pools` with no TTL, eviction, maximum size, or DNS-change invalidation. Pinned IPs can go stale indefinitely.
- Cache key uses `str(verify)` and `str(cert)`: certificate/key file rotation at the same path is ignored; a CA path literally named `True` can collide conceptually with boolean verify; key passwords are not represented.
- Locking protects cache insertion only. `close()` can race in-flight requests; after close, later requests can recreate pools silently.
- The same adapter instance is mounted for both schemes; session close may call adapter close more than once. The code mostly tolerates that, but lifecycle semantics are not tested.

### 5. Scope is IP/CIDR scope, not target/program scope — High

The policy authorizes an IP if it falls in `allowed_cidrs`, plus scheme/port checks. There is no hostname/origin allowlist.

Consequences:

- Any hostname resolving to an allowed IP is authorized, including unrelated virtual hosts on shared infrastructure.
- A broad CIDR such as `0.0.0.0/0` would authorize almost all public IPv4 space except hard-blocked/private/loopback gates. Constructor validation does not reject over-broad CIDRs.
- Allowed ports are global, not bound to a specific host/IP/program.
- Redirects to a different hostname are allowed if its IP is in CIDR scope, even if that hostname was never in the bug-bounty program scope.
- HTTPS-to-HTTP downgrade is allowed if both schemes/ports are configured. Sensitive headers are stripped because origin changes, but a 307/308 body can be resent in plaintext to the downgraded origin.

For bug bounty work, deterministic scope should normally bind scheme + hostname + port, with IP checks as an additional SSRF/private-network boundary, not as the sole target identity.

### 6. IP policy table/code mismatch and gaps — Medium/High

Examples:

- Code blocks `192.88.99.0/24`, `100::/64`, and `2001::/23`, which are not explained in the table.
- Table says `::ffff:0:0/96` is canonicalized, code lists it as always prohibited, but `canonicalize()` converts IPv4-mapped addresses before the prohibited check, making that entry effectively dead for mapped addresses.
- IPv4-compatible forms such as `::127.0.0.1` are not IPv4-mapped, not loopback-listed, and not obviously prohibited; authorization then depends only on CIDR membership.
- Local-use NAT64 `64:ff9b:1::/48` is not listed, while well-known NAT64 is.
- `2001::/23` is broad special-purpose space with exceptions; blanket blocking may be safe but is not “mathematically complete” reasoning.
- The code does not use `ipaddress` properties such as `is_global` as a cross-check, nor does it document exceptions for special-purpose ranges that are globally reachable by design.
- Invalid CIDRs raise raw `ValueError` from `ip_network()` during request handling rather than failing fast in the constructor.
- CIDRs are reparsed for every IP on every resolution; correctness aside, this is avoidable overhead and error surface.

Hard-blocking metadata and link-local ranges is good. The completeness claim is not.

### 7. Canonicalization is platform-dependent and incomplete — Medium

- `host_or_ip.strip("[]")` strips any leading/trailing bracket characters, not one matched pair.
- Rejecting any `%` also rejects percent-encoded hostnames before IDNA handling; that may be safe, but it is broader than “scoped IPv6”.
- `AI_NUMERICHOST` behaviour for octal/hex/dword forms is OS/libc dependent. Windows vs Linux results need tests on both claimed platforms.
- Only `infos[0]` is used for numeric canonicalization; if the resolver returns multiple forms/families, the rest are ignored.
- Whitespace/control characters, trailing-dot hostnames, IDN/punycode equivalence, and case normalization are not consistently canonicalized before scope/Host/TLS comparisons.
- `_resolve_and_validate_all()` IDNA-encodes for DNS, but pool host, Host header, and TLS `server_hostname` still use the original hostname. Unicode/punycode mismatch can cause connection, virtual-host, or certificate-name inconsistencies.

### 8. DNS validation/pinning has TOCTOU and availability flaws — Medium/High

Good: every returned IP is validated, and the TCP connection is pinned to a validated IP, which is the right anti-rebinding direction.

Problems:

- Redirect handling resolves/validates the redirect host, then `_send_single()` resolves again. The second answer is also validated and pinned, so this is not a simple bypass, but it is inconsistent: prevalidation does not guarantee the same IP is used.
- Only the first validated IP is used. No fallback to other A/AAAA records, no Happy Eyeballs, and resolver ordering can make IPv6-first or dead-address failures deterministic.
- DNS resolution itself has no explicit timeout in this code; system resolver delays are outside the request timeout budget.
- Long-lived pool caching defeats fresh DNS validation for repeat requests to the same host/IP key, while a changed DNS answer creates a new pool and leaves the old one cached.
- Pinning by IP while preserving hostname for Host/SNI is correct in intent, but pool attribute defects above mean the mechanism is unproven.

### 9. Redirect semantics are mostly right, with edge defects — Medium

Correct parts:

- 303 converts non-HEAD to GET and preserves HEAD.
- 301/302 convert POST to GET, preserving other methods.
- 307/308 preserve method.
- Sensitive headers are stripped cross-origin.
- Destination scheme/port/credentials/DNS are checked before following.

Defects:

- ~~`response.is_redirect` includes 300/304/305/306~~ — CORRECTED: requests `REDIRECT_STATI=(301,302,303,307,308)`; `is_redirect` is False for 300/304/305/306 (reproduced, requests 2.31.0). No defect here.
- A redirect status without Location is returned as-is; acceptable, but should be documented/tested.
- Fragment inheritance from the original URL is not implemented.
- Location whitespace/control/backslash handling is left to `urljoin`/`urlparse`; no explicit rejection tests are shown.
- `max_redirects` is not validated; negative values, booleans, or non-integers have unclear behaviour.
- History is assigned before knowing whether the response is final; final history is broadly correct, but intermediate responses share the cumulative cookie jar and may be unclosed streams.

### 10. Host-header validation is weaker than claimed — Medium

- `PreparedRequest.headers` is a case-insensitive dict, so duplicate Host headers cannot normally be represented; the duplicate check is largely dead code for requests-prepared input.
- Validation compares lowercased hostname and effective port, but does not normalize trailing dots, IDN/punycode, IPv6 zone/bracket forms, or default-port spelling consistently.
- Redirects forcibly set `Host` to `r_parsed.netloc`. After credential rejection this is usually authority only, but it can include non-IDNA hostname and explicit default port. That may be valid HTTP, yet it changes virtual-host routing compared with requests/urllib3 defaults.
- If the initial request has no Host header, urllib3/http.client derives it from pool host. That pool host is the original hostname, while TCP is pinned to IP: intended, but untested here.

### 11. TLS handling is strict in intent, incomplete in detail — Medium

Good: `verify=False` is rejected; default context should verify certificates and hostname; SNI is intended to remain the hostname.

Issues:

- `verify` as a directory path is passed as `cafile`, whereas requests/urllib3 support CA bundle/directory semantics differently; directory verify likely fails.
- Client certificate passwords are not supported through the session factory, despite pool code referencing `key_password`.
- Certificate/key/CA file contents are not part of pool cache identity; rotation is ignored.
- TLS minimum version, cipher policy, revocation, pinning, and ALPN are not specified. That may be acceptable, but then “hardened” needs qualification.
- SSL/context construction errors in `get_pinned_pool()` occur outside the `_send_single()` transport-error wrapper, so error taxonomy is inconsistent.
- Because pool `_new_conn()` references `self.ssl_context`, HTTPS may fail before TLS validation on some urllib3 versions.

### 12. Timeout is not a total budget — Medium

Timeout validation correctly rejects booleans, NaN, infinity, non-positive, and malformed tuples.

But:

- Scalar timeout sets connect and read separately; it is not a total deadline.
- Each redirect hop gets a fresh timeout, so total time scales with redirect count.
- DNS resolution, pool creation, TLS handshake details, request-body upload, and slow-drip reads are not bounded by one deadline.
- Requests allows `None` elements in timeout tuples to mean no timeout for that phase; this code rejects them. Safer, but API-incompatible and should be documented.
- Timeout is parsed after DNS resolution and pool creation in `_send_single()`, so invalid timeout still triggers network-adjacent work.

### 13. Error taxonomy hides causes — Low/Medium

Almost every transport failure is re-raised as `ScopeSecurityViolation`, including socket connection failure, TLS errors, protocol errors, and DNS errors. That conflates “policy denied” with “network failed”, complicates retry/alerting decisions, and can mislead evidence reports. Implicit exception chaining preserves context in tracebacks, but callers catching the custom exception cannot distinguish security denial from ordinary failure without string parsing.

Constructor inputs are also not validated: empty CIDRs, invalid ports, duplicate/unknown schemes, negative redirects, and non-list types fail late or behave unexpectedly.

## Comparison with experimental implementation

Local file: `~/workspace/statverify-sec/statverify/core/transport.py` (115 lines).

| Area | Pasted V4.5.3 | Experimental local transport | Assessment |
|---|---|---|---|
| Scope identity | CIDR + scheme + port; no hostname allowlist | Exact `(scheme, host, port)` origin allowlist | Experimental is safer for program scope; pasted is stronger on IP/private ranges. Neither binds both hostname and IP policy fully. |
| DNS/SSRF | Resolves, validates all IPs, attempts pinning | No IP validation or pinning; hostname connects directly | Pasted design is superior in intent, but pool defects make it unproven. Experimental has known DNS-rebinding weakness. |
| Redirect method | Mostly correct; follows some non-redirect statuses via `is_redirect` | Explicit 301/302/303/307/308 handling | Experimental narrower/cleaner; both have GET/HEAD body edge issues. |
| Body replay | Bytes/str plus seekable streams seek(0) | Bytes only; streams rejected | Experimental avoids false replay guarantees. Pasted is more flexible but incorrect for positioned streams. |
| Cookies | Extracts, never reprepares; copies old Cookie header | Uses `http.cookiejar` matching for sending; extraction is fragile/swallowed | Experimental direction is better for domain/path/secure matching; neither is proven complete. |
| Cleanup | Stream intermediates leak; exception cleanup partial | Fully reads body, closes raw/connection in `finally` | Experimental is safer, at cost of no streaming/large-body support. |
| TLS | Custom context, verify enforcement, client cert plumbing | Default context only | Pasted more capable if pool bug fixed; experimental simpler and less custom. |
| Pooling | Custom pinned pools, unbounded cache | New connection per hop, no pool | Pasted better performance intent, worse lifecycle risk. Experimental wasteful but predictable. |
| API | requests Session/adapter compatible in shape | Small frozen `Transport(policy).request(...)` API | Pasted integrates with requests; experimental is easier to reason about and test. |
| Evidence | Test suite truncated; no logs | Local unittest baseline recorded separately | Experimental has modest evidence; pasted has claims without supplied evidence. |

Neither implementation should be called production-ready. The experimental version is honest about limitations and fails closed on streams/scope. The pasted version attempts harder problems—DNS pinning, IP policy, pooling, TLS—but complexity has introduced defects that the supplied evidence does not catch.

## What would be required to trust V4.5.3

Minimum gates before any “hardened” or “freeze implementation” language:

1. Supply complete repository at a commit hash, lockfile, and untruncated tests.
2. Run tests in claimed environment and current environment; publish full output, counts, skips/xfails.
3. Integration-test local HTTP and HTTPS servers proving pool creation, SNI, Host header, certificate verification failure, and pinned-IP behaviour.
4. Cookie tests: Set-Cookie on redirect, path/domain/Secure/expiry/deletion, same-origin and cross-origin, session-cookie merge.
5. Body tests: positioned stream, multi-hop 307/308, 303 HEAD, original GET with body, chunked framing.
6. Cleanup tests: `stream=True` redirects, exception during redirect validation/body replay, pool connection release counts.
7. Scope tests: hostname not in program scope but IP in CIDR, broad CIDR rejection, downgrade policy, redirect to metadata/private/loopback under each flag combination.
8. DNS tests: mixed public/private answers, rebinding between validation and connect, IPv4/IPv6 ordering, IDN/trailing-dot equivalence.
9. Timeout tests: total deadline across DNS/connect/TLS/read/redirects, slow-drip response.
10. Fuzz/property tests for URL, Host header, Location header, IP canonicalization on Windows and Linux.

## Recommendation

Keep the strategic decision: stop transport version churn, freeze a public API, and build the verification engine. Do **not** copy V4.5.3 into the experimental transport as a hardened replacement.

Best path:

- Preserve exact-origin scope from the experimental design.
- Add IP/private/metadata validation and DNS pinning only behind integration tests.
- Keep bytes-only bodies until positioned-stream replay is proven.
- Implement cookies through requests' own merge/prepare machinery or a tested cookiejar path.
- Make cleanup `finally`-based for every intermediate response.
- Label transport experimental until the gates above pass.

The pasted code is a useful design sketch with several serious controls attempted. It is not evidence of a rock-solid transport.
