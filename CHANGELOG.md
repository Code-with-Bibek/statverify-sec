# Changelog
## Unreleased - 2026-12-13
- Phase 1 Host-header fix: duplicate, malformed, or URL-mismatched caller Host rejected before connecting; authoritative Host regenerated on every hop including redirects; malformed URL authority raises ScopeError. Regression tests observe raw headers at local server. Suite 19/19 passed. Transport remains experimental, not production-ready.
## 0.1.0 - 2026-12-13
Experimental transport API freeze, deterministic verifier MVP, redirect/cookie/scope tests. Not production-ready.
- Transport architecture decision review: COMBINE SELECTED COMPONENTS (Design B foundation + Design A IP/DNS/TLS controls behind observable tests). Corrected audit: requests is_redirect finding was wrong; urllib3 pool issue version-specific/unverified on 2.2.1. Reproduced Design B Host-header confusion. No new transport implementation.
