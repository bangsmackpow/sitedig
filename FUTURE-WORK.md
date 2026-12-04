# Future work

Items identified during the production-readiness review and follow-up fixes that
remain open. Work through these in priority order.

## Security hardening

- [x] Raise scrypt cost (`scrypt$2$`, N=32768) and add hash versioning with
      transparent rehash-on-login while keeping legacy `scrypt$1$` verification.
- [x] Add HMAC-SHA256 peppering for low-entropy hashes (`mfa_challenges.code_hash`,
      `recovery_codes.code_hash`), AES-256-GCM encryption for TOTP secrets at
      rest (`MFA_ENCRYPTION_KEY`), and `totp_last_step` replay protection.
- [ ] Pin GitHub Actions to commit SHAs; verify scanner release-asset SHA256
      checksums; pin the Docker base image by digest.
- [ ] Triage scanner-tool CVEs (Go binaries, Ruby gems) reported by Trivy and
      re-enable blocking CI once the actionable set is clear. Trivy currently
      reports them without failing the build so deploys are not blocked.
- [ ] Add a worker egress firewall/policy that denies RFC1918, link-local, and
      metadata ranges (in-process HTTP/TLS checks now pin validated IPs on the
      socket via `src/worker/pinned-fetch.ts` and `tlsCheck`, while external
      subprocess tools still rely on pre-tool DNS validation).
- [x] Segment networks in `docker-compose.yml` so the proxy (`backend`) cannot
      reach `worker:8081` (`sitedig-internal` bridge network); still configure
      proxy-level `/api/internal/*` blocks where desired.

## Data and operations

- [ ] SQLite backup automation (`VACUUM INTO`) plus a tested restore drill.
- [ ] Metrics and alerts: queue depth, scan failure rate, worker restarts,
      artifact disk usage, DB/WAL size, auth-failure spikes.
- [ ] Shared rate-limit store (SQLite/Redis) for multi-instance web.
- [ ] Audit-log retention/export policy and optional SIEM forwarding.

## Detection coverage

- [x] PHP2Shell detection (CVE-2026-109618 / CVE-2026-109619): free
      version-based check in `src/shared/advisories.ts` +
      `src/worker/php-runtime.ts`, surfaced by `buildFindings`, with a
      dedicated free `php` profile.
- [x] DMARC discovery reliability: accept standard `v=DMARC1;` records,
      join split TXT chunks, fall back from `www.<domain>` to the apex,
      distinguish `p=none` from missing `rua=`, and cover the regressions in
      `tests/email-posture.test.ts` and `tests/findings.test.ts`.
- [x] SSL/TLS 2026 certificate & upgrade-readiness checks: SC-081v3 short-lived
      compliance (200d/100d/47d) with adaptive expiry thresholds, eMudhra/Entrust
      distrusted CA detection, `clientAuth` EKU & OCSP Must-Staple checks, key/sig
      hygiene, TLS 1.3/PQC readiness, OpenSSL Dec 2026 advisories, and the free
      `tls` profile (`src/shared/tls-advisories.ts`, `src/worker/http.ts`).
- [ ] Extend the curated advisory framework to more runtimes (IIS, Tomcat/Java,
      nginx, Apache) using the same version-range model.
- [ ] Expand `mapTechnologyToOsv` to cover PHP, IIS, Tomcat/Java, and other
      commonly fingerprinted runtimes (OSV currently has no PHP core records).
- [ ] Establish a cadence for reviewing the nuclei allowlist against new
      high-severity, unauthenticated RCE advisories.

## Review cadence

- [ ] Quarterly review of blocked address ranges, nuclei templates, and
      dependency advisories.
