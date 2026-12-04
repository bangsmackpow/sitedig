<div align="center">

# SiteDig

**Run authorized reconnaissance scans against targets you own or are permitted to test — and get polished PDF & Markdown reports.**

Built with Next.js + a dedicated TypeScript scanner worker. Ships as a single public GHCR image and deploys to Portainer behind Nginx Proxy Manager.

</div>

---

## What it does

SiteDig executes a bounded, TCP-only reconnaissance scan of a domain, hostname, IPv4, IPv6, or full URL using safe, detection-oriented Linux tools — `nmap` (TCP connect), `whatweb`, `curl`/HTTP header inspection, in-process TLS certificate inspection, and conditional local-only `wpscan`. Optional premium add-on modules add passive subdomain discovery, curated nuclei/retire.js/httpx checks, testssl.sh hardening, content discovery with Wayback Machine URL history, email/DNS security posture (SPF/DMARC/MTA-STS/MX STARTTLS), OSV CVE enrichment, web trust/crawl analysis, DNS/email hardening, infrastructure intel, and a client-ready Remediation Playbook. Each scan produces a **dual-format report** (client-facing executive summary + technical appendix) that you can view in the browser and download as a **PDF** or **Markdown** file.

Findings are attributed to the tools that observed them and cross-validated: where two or more independent tools agree, the finding is marked **confirmed**; where tools disagree, the report says so explicitly so nothing is acted on blindly. Each finding is also tagged with the tools that produced its evidence in a **Cross-Tool Validation Matrix**.

It is **not** a vulnerability scanner. It never runs exploitation, brute force, UDP, all-port, or CIDR scans, and the free core performs no external vulnerability-database lookups (the `cve-context` module and the optional WPScan API token are opt-in).

## Features

- **Accounts & access control** — email/password accounts with email verification and password reset, DB-backed sessions, an admin console, and **multi-factor authentication** (email one-time codes via Resend, plus TOTP authenticator apps with single-use recovery codes). Two deployment modes: `hosted` (public multi-tenant SaaS with Stripe billing) and `self-hosted` (single-org install with an env-bootstrapped first admin).
- **Email delivery** — provider-selectable outbound email via **Resend** (REST, no SDK) or SMTP, used for verification, password reset, MFA codes, and the daily admin digest.
- **Security-console UI** — responsive light and dark themes, accessible contrast, and a static network backdrop. The interface is intentionally calm and fast: no decorative animation, clear scan status, and plain-language scope before every scan.
- **Clear commercial terms** — a public Acceptable Use Policy at `/acceptable-use`, transparent Free/Premium pricing at `/pricing`, and a Premium-only support contact at `/support` when `SUPPORT_EMAIL` is configured.
- **Six scan profiles** — Quick, SSL/TLS Readiness (free), PHP2Shell Check (free), Standard, Deep, and a bounded Custom profile, each with plain-language scope, tool, noise, and duration descriptions shown before you scan.
- **2026 SSL/TLS certificate & upgrade readiness** — every TLS inspection (and the dedicated free `tls` profile) checks chain trust, hostname SANs, CA/B Forum SC-081v3 short-lived certificate compliance (200d / 100d / 47d) with adaptive expiry thresholds, distrusted CAs (eMudhra/emSign, Entrust, Chunghwa/NetLock), deprecated public `clientAuth` EKU and OCSP Must-Staple extensions, key/signature strength, TLS 1.3 & PQC hybrid readiness, and exposed OpenSSL December 2026 / EOL advisories.
- **Free emergency checks** - curated offline runtime advisories (PHP2Shell CVE-2026-109618 / CVE-2026-109619 and OpenSSL December 2026 advisories) run on every scan and power dedicated free `php` and `tls` profiles. Detection is version-based from existing fingerprints; no exploit payloads are sent.
- **Strict target safety** — RFC1918, loopback, link-local, multicast, reserved, documentation, IPv6 ULA, and cloud-metadata addresses are rejected. DNS is re-validated before *every* tool, DNS rebinding is detected, and every HTTP redirect destination is safety-checked.
- **Authorization gate** — a consent modal with a required checkbox must be acknowledged for **every** scan.
- **Lifecycle transparency** — simple `queued → running → completed / failed / cancelled` status, with the option to cancel a queued or running scan.
- **Separate downloads** — one-click PDF and Markdown, generated from the same normalized report model (no content drift).
- **Hard limits** — configurable concurrency, queue depth, per-tool output caps, and a scan duration cap (default 10 min, max 15 min) enforced with process-group cleanup.
- **Entitlement-gated Premium** — paid add-on modules require an active Premium entitlement, granted by Stripe subscriptions (hosted) or by admins (self-hosted), and are gated again server-side before jobs reach the worker.
- **Server-side logging** — verbose, structured logs to Docker/Portainer; logs are never exposed in the UI or reports.
- **Scan history & analytics** — the worker reports a compact, report-free summary (target, resolved IPs, profile, duration, finding counts, per-tool timings) back to the web, which persists it. Users get a personal scan history with one-click re-run; admins get an analytics dashboard (volume, success rate, avg/p95 duration, top targets, module usage, per-tool timing) with CSV export. Reports themselves are never stored.
- **Daily admin digest** — an in-process scheduler emails admins a daily summary of new signups and scan activity (with a "Send digest now" button in the console). A retention window (`SCAN_HISTORY_RETENTION_DAYS`) sweeps old history automatically.
- **Recurring scans & change detection** - Premium users can schedule daily or weekly authorized scans, compare each run with the previous result, track new/resolved/not-assessed findings and a derived risk score, and receive email alerts for new high-impact findings or failures. Finding fingerprints/titles are stored as metadata; full reports and evidence are never persisted.
- **SQLite persistence** — identities, sessions, entitlements, billing state, MFA state, and scan-history metadata. Report artifacts are never persisted.
- **One image, two roles** — Compose runs the same GHCR image as `web` and `worker` services.

## Architecture

```
Browser ── HTTPS ──> Nginx Proxy Manager ──> web (Next.js, port 3000)
                                              │  internal HTTP + bearer token
                                              ▼
                                         worker (scanner, port 8081)
                                              │  execa(argv[]) — no shell
                                              ▼
      core:  nmap · whatweb · HTTP/TLS · wpscan*
      modules: subfinder | dnsx | email-posture | nuclei | retire.js | httpx
               | testssl.sh | feroxbuster | waybackurls | OSV | RDAP
               | crawl-rules | security-txt | page-recon | dns-hardening
               | dnssec | ip-intel
                                              │
                                              ▼
                                   PDF + Markdown artifacts (temp, TTL-swept)
```

- **web** — renders the UI, validates input with Zod, enforces consent, proxies jobs/status/downloads. Never executes scanner commands.
- **worker** — owns the in-memory queue, re-validates targets, executes approved commands as argv arrays, enforces timeouts, and renders reports. On completion it posts a compact, report-free summary (resolved IPs, durations, finding counts, per-tool timings) to the web so scan history can be recorded.

The worker API is only reachable on the internal Docker network and is protected by a shared bearer token. The scan-history callback (`POST /api/internal/scan-events`) is authenticated with the same token.

## Quick start (local development)

```bash
npm install

# Terminal 1 — scanner worker (stub tools are used in tests only; local dev
# expects real tools on PATH, or set SCANNER_BIN_DIR to a stub dir)
npm run dev:worker

# Terminal 2 — Next.js UI at http://localhost:3000
npm run dev
```

Set `WORKER_URL=http://localhost:8081`, `SCAN_SERVICE_TOKEN` (a random value of at least 32 characters), and `APP_BASE_URL=http://localhost:3000` in your environment; both services refuse to start without the token. On first web startup, set `INITIAL_ADMIN_EMAIL`/`INITIAL_ADMIN_PASSWORD` to bootstrap the first admin account (self-hosted mode). Running scans requires signing in. The web service uses a SQLite database (default `./data/sitedig.sqlite` via `DATABASE_PATH`) — the directory is created automatically. See `.env.example` for the complete variable list.

> In `self-hosted` mode without email delivery configured (Resend or SMTP), public registration is disabled; accounts are created by an admin (or via the first-admin bootstrap). Registration becomes available once email delivery is configured.

> Local Windows/macOS dev without `nmap`/`whatweb`/`wpscan` will still boot; scanner steps fail gracefully and are recorded as tool errors in the report. The Docker image includes all tools.

## Deploying with Docker / Portainer

### 1. Pre-requisites

- A host running Docker + Portainer.
- An existing **external Docker network** that Nginx Proxy Manager is attached to (default network name: `backend` — change it in the stack if yours differs).
- The GHCR image is **public**: `ghcr.io/bangsmackpow/sitedig`.

### 2. Portainer stack

In Portainer: **Stacks → Add stack**, point the stack at this repository (or paste [`docker-compose.yml`](./docker-compose.yml)) and add environment variables (see [Configuration](#configuration)). The repository file is the canonical stack: it also applies `no-new-privileges`, drops all capabilities, caps PIDs, limits container logging, enables graceful shutdown, and uses `${SITEDIG_IMAGE}` / `${SITEDIG_TAG}`. The abbreviated listing below shows the service shape and environment wiring.

```yaml
name: sitedig

services:
  web:
    image: ghcr.io/bangsmackpow/sitedig:latest
    command: ["node", "node_modules/next/dist/bin/next", "start", "-p", "3000"]
    environment:
      WORKER_URL: http://worker:8081
      SCAN_SERVICE_TOKEN: ${SCAN_SERVICE_TOKEN}
      DEPLOYMENT_MODE: ${DEPLOYMENT_MODE:-self-hosted}
      DATABASE_PATH: ${DATABASE_PATH:-/data/sitedig.sqlite}
      APP_BASE_URL: ${APP_BASE_URL:-https://your-public-domain}
      INITIAL_ADMIN_EMAIL: ${INITIAL_ADMIN_EMAIL}
      INITIAL_ADMIN_PASSWORD: ${INITIAL_ADMIN_PASSWORD}
      SMTP_HOST: ${SMTP_HOST:-}
      SMTP_PORT: ${SMTP_PORT:-587}
      SMTP_SECURE: ${SMTP_SECURE:-false}
      SMTP_USERNAME: ${SMTP_USERNAME:-}
      SMTP_PASSWORD: ${SMTP_PASSWORD:-}
      SMTP_FROM: ${SMTP_FROM:-}
      EMAIL_PROVIDER: ${EMAIL_PROVIDER:-}
      RESEND_API_KEY: ${RESEND_API_KEY:-}
      EMAIL_FROM: ${EMAIL_FROM:-}
      STRIPE_SECRET_KEY: ${STRIPE_SECRET_KEY:-}
      STRIPE_WEBHOOK_SECRET: ${STRIPE_WEBHOOK_SECRET:-}
      STRIPE_PRICE_ID: ${STRIPE_PRICE_ID:-}
      STRIPE_ANNUAL_PRICE_ID: ${STRIPE_ANNUAL_PRICE_ID:-}
      STRIPE_PORTAL_RETURN_URL: ${STRIPE_PORTAL_RETURN_URL:-}
      SUPPORT_EMAIL: ${SUPPORT_EMAIL:-}
      ENABLED_MODULES: ${ENABLED_MODULES:-}
      SCAN_HISTORY_RETENTION_DAYS: ${SCAN_HISTORY_RETENTION_DAYS:-365}
      MAX_SCHEDULES_PER_USER: ${MAX_SCHEDULES_PER_USER:-10}
      MFA_ENCRYPTION_KEY: ${MFA_ENCRYPTION_KEY:-}
      ADMIN_DIGEST_ENABLED: ${ADMIN_DIGEST_ENABLED:-false}
      ADMIN_DIGEST_HOUR: ${ADMIN_DIGEST_HOUR:-8}
      ADMIN_DIGEST_RECIPIENTS: ${ADMIN_DIGEST_RECIPIENTS:-}
      LOG_LEVEL: ${LOG_LEVEL:-info}
    volumes:
      - sitedig-data:/data
    networks: [backend, sitedig-internal]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://localhost:3000/api/health"]
      interval: 30s
      timeout: 10s
      retries: 5
      start_period: 20s
    deploy:
      resources:
        limits: { cpus: "0.5", memory: 512M }

  worker:
    image: ghcr.io/bangsmackpow/sitedig:latest
    command: ["node", "dist-worker/worker/index.js"]
    environment:
      SCAN_SERVICE_TOKEN: ${SCAN_SERVICE_TOKEN}
      WEB_BASE_URL: ${WEB_BASE_URL:-http://web:3000}
      MAX_CONCURRENT_SCANS: ${MAX_CONCURRENT_SCANS:-1}
      MAX_QUEUE: ${MAX_QUEUE:-3}
      SCAN_TIMEOUT_MS: ${SCAN_TIMEOUT_MS:-600000}
      MAX_TOOL_OUTPUT_BYTES: ${MAX_TOOL_OUTPUT_BYTES:-20971520}
      ALLOW_INTERNAL_TARGETS: "false"
      ARTIFACT_TTL_MINUTES: ${ARTIFACT_TTL_MINUTES:-30}
      ENABLED_MODULES: ${ENABLED_MODULES:-}
      DOH_ENDPOINT: ${DOH_ENDPOINT:-https://cloudflare-dns.com/dns-query}
      IP_INTEL_ENDPOINT: ${IP_INTEL_ENDPOINT:-https://ipwho.is}
      WPSCAN_API_TOKEN: ${WPSCAN_API_TOKEN:-}
      NUCLEI_TEMPLATES: ${NUCLEI_TEMPLATES:-http/technologies/tech-detect.yaml,http/exposures/configs/git-config.yaml,ssl/tls-version.yaml,ssl/deprecated-tls.yaml,ssl/self-signed-ssl.yaml,ssl/expired-ssl.yaml,ssl/weak-cipher-suites.yaml}
      NUCLEI_TEMPLATES_DIR: ${NUCLEI_TEMPLATES_DIR:-/opt/nuclei-templates}
      CONTENT_WORDLIST: ${CONTENT_WORDLIST:-/opt/sitedig/wordlists/common.txt}
      LOG_LEVEL: ${LOG_LEVEL:-info}
    networks: [sitedig-internal]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://localhost:8081/health"]
      interval: 30s
      timeout: 10s
      retries: 5
      start_period: 20s
    deploy:
      resources:
        limits: { cpus: "1.0", memory: 1G }

networks:
  backend:
    external: true
  sitedig-internal:
    driver: bridge

volumes:
  sitedig-data:
```

No host ports are published — the stack is only reachable through Nginx Proxy Manager on the `backend` network. The `sitedig-data` volume persists the SQLite database (accounts, sessions, entitlements, billing) at `/data/sitedig.sqlite`; it must exist so the non-root container user can write the DB.

> **First deploy:** set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` before the first start to bootstrap the admin (used only when no admin exists yet). If you ever had a failed start that created the volume as root-owned, delete the `sitedig-data` volume once and redeploy so the `scanner` user can write to it.

### 3. Nginx Proxy Manager

Create a **Proxy Host**:

| Field | Value |
| --- | --- |
| Domain Names | your public domain |
| Scheme | `http` |
| Forward Hostname/IP | `web` |
| Forward Port | `3000` |
| WebSockets | off |
| SSL | Force SSL (or as desired) |

### 4. Upgrade

```bash
# Pull the latest tag and redeploy the stack (Portainer: Recreate)
docker compose pull && docker compose up -d
```

## Pricing

- **Free** — core profiles, PHP2Shell Check, PDF/Markdown reports, scan history. No card required.
- **Premium** — $20/month or $200/year (two months free): all nine add-on modules, daily/weekly recurring scans, change detection and alerts, the remediation playbook, and email support.

The prices shown in the app are display values (`src/shared/pricing.ts`). Create matching monthly and annual recurring Prices in Stripe and set `STRIPE_PRICE_ID` and `STRIPE_ANNUAL_PRICE_ID`; Stripe remains the billing source of truth. Premium can also be granted manually by an admin in self-hosted mode. Premium support is email-only through `SUPPORT_EMAIL`; no uptime or response-time SLA is offered.

## Configuration

| Variable | Service | Default | Description |
| --- | --- | --- | --- |
| `SITEDIG_IMAGE` | both | `ghcr.io/bangsmackpow/sitedig` | GHCR image name |
| `SITEDIG_TAG` | both | `latest` | Image tag |
| `SCAN_SERVICE_TOKEN` | both | — | **Required.** Shared secret between web and worker; at least 32 random characters. Internal endpoints fail closed when unset. |
| `MFA_ENCRYPTION_KEY` | web | *(empty)* | Optional secret used to AES-256-GCM encrypt TOTP secrets at rest and HMAC-pepper MFA/recovery hashes (falls back to a key derived from `SCAN_SERVICE_TOKEN`). |
| `WORKER_URL` | web | `http://worker:8081` | Worker HTTP base URL |
| `WEB_PORT` | web | `3000` | Internal web port |
| `WORKER_PORT` | worker | `8081` | Internal worker port |
| `MAX_CONCURRENT_SCANS` | worker | `1` | Concurrently executing scans |
| `MAX_QUEUE` | worker | `3` | Additional queued scans |
| `SCAN_TIMEOUT_MS` | worker | `600000` | Per-scan cap (max 900000) |
| `MAX_TOOL_OUTPUT_BYTES` | worker | `20971520` | Max captured output per tool |
| `ALLOW_INTERNAL_TARGETS` | worker | `false` | **Keep false on public deployments.** Allows RFC1918/private targets. |
| `ARTIFACT_DIR` | worker | `/tmp/sitedig-artifacts` | Temp report storage |
| `ARTIFACT_TTL_MINUTES` | worker | `30` | Minutes before finished artifacts are swept |
| `LOG_LEVEL` | both | `info` | `debug`, `info`, `warn`, `error`, `silent` |
| `APP_VERSION` | both | `0.1.0` | Version string reported in logs |
| `DEPLOYMENT_MODE` | web | `self-hosted` | `hosted` (public SaaS) or `self-hosted` (single org) |
| `DATABASE_PATH` | web | `/data/sitedig.sqlite` | SQLite file for accounts, sessions, entitlements, billing |
| `APP_BASE_URL` | web | `http://localhost:3000` | Public origin used in emails, billing redirects, and the CSRF origin check. **Set this to your public domain** (e.g. `https://sitedig.example.com`) — behind a reverse proxy the request `Host` header is also accepted for login |
| `INITIAL_ADMIN_EMAIL` / `INITIAL_ADMIN_PASSWORD` | web | *(empty)* | Bootstrap the first admin (self-hosted). Used only when no admin exists |
| `EMAIL_PROVIDER`, `RESEND_API_KEY`, `EMAIL_FROM` | web | *(empty)* | Outbound email. `resend` (default when `RESEND_API_KEY` is set) or `smtp`. Used for verification, password reset, MFA codes, and the digest. Required in `hosted` mode |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | web | *(empty)* | SMTP fallback when `EMAIL_PROVIDER=smtp` |
| `WEB_BASE_URL` | worker | *(empty)* | Web base URL the worker posts scan-history events to (e.g. `http://web:3000`). Empty disables history callbacks |
| `SCAN_HISTORY_RETENTION_DAYS` | web | `365` | Days of scan-history metadata to keep (`0` disables sweeping) |
| `MAX_SCHEDULES_PER_USER` | web | `10` | Maximum recurring scans per Premium user |
| `ADMIN_DIGEST_ENABLED` / `ADMIN_DIGEST_HOUR` / `ADMIN_DIGEST_RECIPIENTS` | web | `false` / `8` / *(empty)* | Daily admin digest of signups + scan activity (UTC hour; empty recipients = all admins) |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID`, `STRIPE_ANNUAL_PRICE_ID`, `STRIPE_PORTAL_RETURN_URL` | web | *(empty)* | Stripe billing (hosted mode). Monthly and annual Prices are both required in hosted mode. `portal_return_url` optional, defaults to `/account` |
| `SUPPORT_EMAIL` | web | *(empty)* | Paid-subscriber support address shown on `/support`; set it to enable the Premium support contact |
| `ENABLED_MODULES` | both | *(empty)* | Comma-separated paid module ids to unlock (deployment ceiling) |
| `DOH_ENDPOINT` | worker | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS JSON endpoint used for DNSSEC checks |
| `IP_INTEL_ENDPOINT` | worker | `https://ipwho.is` | No-key IP geolocation endpoint used by `infra-intel` |
| `WPSCAN_API_TOKEN` | worker | *(empty)* | WPScan API token for plugin/theme vulnerability data |
| `NUCLEI_TEMPLATES` | worker | `http/technologies/tech-detect.yaml,http/exposures/configs/git-config.yaml,ssl/tls-version.yaml,ssl/deprecated-tls.yaml,ssl/self-signed-ssl.yaml,ssl/expired-ssl.yaml,ssl/weak-cipher-suites.yaml` | Nuclei template allowlist |
| `NUCLEI_TEMPLATES_DIR` | worker | `/opt/nuclei-templates` | Nuclei template directory |
| `CONTENT_WORDLIST` | worker | `/opt/sitedig/wordlists/common.txt` | Wordlist for content discovery |

## Target safety model

Rejected at queue time and re-validated before **every** tool run:

- IPv4: RFC1918, loopback, link-local (incl. `169.254.169.254` metadata), CGNAT, multicast, TEST-NET documentation ranges, reserved/broadcast.
- IPv6: loopback, unspecified, ULA (`fc00::/7`), link-local, multicast, NAT64, Teredo, 6to4, documentation, IPv4-compatible (`::/96`), and IPv4-mapped private/reserved addresses in any notation.
- Outbound in-process HTTP/TLS checks pin the validated IP directly on the socket (`src/worker/pinned-fetch.ts` and `tlsCheck`) so the OS never performs a second DNS lookup after validation.
- HTTP redirect destinations are resolved and validated before being followed.
- DNS rebinding (a hostname resolving differently between checks) aborts the scan.

These checks live in `src/shared/net.ts` and are heavily unit-tested.

## Scanning profiles

| Profile | Port scope | Typical duration | Notes |
| --- | --- | --- | --- |
| **Quick** | Common ports (curated) | ~30–60s | Low noise; fast first look |
| **SSL/TLS Readiness** | No port sweep (TLS 443 + HTTP/HTTPS) | ~5–15s | Free: cert chain, SC-081v3 (200d/100d/47d), distrusted CAs, `clientAuth` EKU, TLS 1.3/PQC, OpenSSL |
| **PHP2Shell Check** | No port sweep (HTTP/HTTPS) | ~10-30s | Free: fingerprints PHP and checks CVE-2026-109618 / CVE-2026-109619 |
| **Standard** | Top 100 TCP | ~1–3 min | Expanded service/version detection |
| **Deep** | Top 1,000 TCP | up to the scan cap | Detailed enumeration, still hard-capped |
| **Custom** | common / top100 / top1000 | user-selected | Bounded controls only — no raw args |

All profiles share one command pipeline, so safety rules cannot be bypassed by profile choice. Enabling premium add-on modules extends a scan beyond the profile duration up to the configured job cap (default 10 min, max 15 min).

> **PHP2Shell Check troubleshooting:** this profile and the free advisory check require a current image. If the profile is missing or a known-vulnerable PHP version is not flagged, pull and recreate the stack (`docker compose pull && docker compose up -d`, or Portainer -> Recreate). Version detection needs PHP to expose a fingerprint; if the version is hidden, the scan reports a medium "version could not be determined" finding instead.

## Paid add-on modules

SiteDig ships a set of **Premium add-on modules**. A user must hold an active Premium entitlement to run them, and an admin must enable the module on the deployment (`ENABLED_MODULES` acts as the ceiling). In `hosted` mode, Premium is granted by an active Stripe subscription (the billing webhook is the source of truth); in `self-hosted` mode, admins grant Premium from the admin console. The web route rejects requests for modules a user cannot access with `403 module_locked` before any job reaches the worker; the worker independently rejects with `403 module_not_enabled`.

| Module | Env id | Tools | What it adds |
| --- | --- | --- | --- |
| Asset & DNS Discovery | `asset-discovery` | subfinder, dnsx, WHOIS (RDAP), email posture | Passive subdomain enumeration, DNS records, registration intel, and email/DNS security posture (SPF, DMARC, MTA-STS, TLS-RPT, MX, STARTTLS) |
| Vulnerability Scan | `vuln-scan` | nuclei (curated allowlist), retire.js, httpx | Template-driven detection, vulnerable-JS checks, and an independent HTTP surface re-check (status, headers, cookies, TLS, tech) for cross-validation |
| TLS Hardening Audit | `tls-hardening` | testssl.sh | Protocols, ciphers, known TLS weaknesses |
| Content Discovery | `content-discovery` | feroxbuster, waybackurls | Rate-limited directory/path discovery plus Wayback Machine URL history with live re-verification of sensitive paths |
| CVE Context | `cve-context` | OSV API | Enrich detected technologies with known-CVE counts |
| Remediation Playbook | `remediation-playbook` | *(report-only)* | Appends per-finding fix plans with exact nginx/Apache commands, verification checks, owner/effort, references, and a prioritized 30-day roadmap |
| Web Trust & Crawl | `web-trust` | crawl-rules, security-txt, page-recon, header-posture | robots.txt (including AI-crawler rules), sitemap, security.txt, page metadata/social tags, linked pages, mixed content/SRI, third-party and tracker inventory, plus HSTS/CSP/cookie/ALPN grading |
| Domain & Email Hardening | `domain-hardening` | dns-hardening, dnssec | CAA, SOA, SRV, resolver addresses, DNSSEC (Cloudflare DoH), DKIM selector discovery, BIMI, and detailed DMARC grading |
| Infrastructure Intel | `infra-intel` | ip-intel | IP geolocation, ASN/network ownership, reverse DNS, and WAF/CDN fingerprinting from response headers and cookies |

DMARC discovery accepts the standard `v=DMARC1; p=...` syntax (the semicolon after the version), joins split TXT chunks, and checks `_dmarc.<scanned host>`. When the scanned host is `www.<domain>` and no host-specific record exists, it falls back to `_dmarc.<domain>`. It reports `p=none` and missing `rua=` separately instead of treating both as “monitoring-only.”

Each module's tools are guarded by argument allowlists (`assertApprovedArgs`), per-tool timeouts, and non-destructive template/wordlist policies. The vulnerability-scan module runs **only** the curated `NUCLEI_TEMPLATES` allowlist, and `waybackurls` runs with `--no-subs` so live re-verification never leaves the exact target host.

### Diagnosing module enablement

A module is usable only when it is **both** deployment-enabled (`ENABLED_MODULES`) **and** the user holds Premium. If a module appears greyed out, check which gate is failing:

```bash
curl -s https://your-domain/api/health | jq
```

`/api/health` returns `version`, the web's effective `enabledModules` and `rawEnabledModules`, and the worker's own `enabledModules` (in `hosted` mode, unauthenticated callers receive only `{ ok, service, version, workerOk }` — sign in as an admin for full diagnostics). Read it as follows:

- **No `enabledModules` field** → the running image predates the change; force a re-pull (pin `SITEDIG_TAG` to a `sha-…`/version tag or set `imagePullPolicy: Always`).
- **`enabledModules` present but missing the module** → `ENABLED_MODULES` was not applied to that service (both `web` and `worker` must have it).
- **Module listed by both web and worker but still greyed out** → the Premium gate: the user is not an admin, has no active Stripe subscription, and has no per-module entitlement.

The worker also logs `enabledModules` (and the raw `ENABLED_MODULES` value) at startup, which is visible in Docker/Portainer logs.

## Multi-factor authentication

Users can enable MFA from **Account**:

- **Email codes** — a 6-digit one-time code emailed after the password step (requires a verified email and configured email delivery).
- **Authenticator app (TOTP)** — scan the QR (or enter the key) in any TOTP app, confirm a code, and save the generated single-use **recovery codes**.

When MFA is enabled, a correct password does **not** create a session — the login flow returns a short-lived challenge and only issues a session after a valid code (or recovery code). Challenges expire in 10 minutes and lock out after 5 failed attempts; email codes can be re-sent (rate-limited). Enabling, disabling, or regenerating any MFA setting requires the current password.

## Scan history & analytics

Every scan records a compact, report-free summary (target, resolved IPs, profile, duration, finding counts, per-tool timings). The worker posts it to the web on completion; the web persists it in SQLite. For change detection, it also persists finding fingerprint/title/severity/category/affected/source-tool metadata — never evidence, descriptions, remediation, or full reports.

- **Users** see their own history at `/history` with one-click re-run (reports are regenerated on demand — nothing is archived).
- **Admins** see an analytics dashboard at `/admin/scans`: scans/day, success rate, avg + p95 duration, top targets, module usage, per-tool timing, and CSV export. Filters cover date range, host, user, profile, and status.
- History is swept automatically past `SCAN_HISTORY_RETENTION_DAYS` and removed when an account is deleted.

## Recurring scans & change detection

Premium users can create daily or weekly scheduled scans for authorized targets. The web scheduler claims due schedules atomically, re-checks the owner account, Premium entitlement, and requested modules, then dispatches through the same worker API as a manual scan.

Each completed scheduled scan is compared with the previous run for that schedule:

- **New** findings are present now but not previously.
- **Resolved** findings are absent now and every source tool ran successfully.
- **Not assessed** findings are absent because a source tool failed or did not run; they are not falsely marked resolved.
- **Severity changes** are shown for the same finding fingerprint.
- A derived **risk score/grade** and delta are shown in history, the report viewer, and alerts.

Alerts default to new high/critical findings; each schedule can choose off, high, medium, or all, and can alert on scan failure. Finding fingerprints, titles, severity, category, affected asset, and source tools are stored as metadata. Full reports, evidence, descriptions, and remediation text are never persisted.

Scheduled scans are Premium-only. A schedule is paused automatically if the owner loses Premium or a requested module.

## Admin digest

With `ADMIN_DIGEST_ENABLED=true`, the web sends a daily email (after `ADMIN_DIGEST_HOUR` UTC) summarizing new signups, scans run, failures, durations, findings, top targets, and module usage. Recipients default to all active admins, or set `ADMIN_DIGEST_RECIPIENTS`. An admin can also trigger it immediately from `/admin/scans` (**Send digest now**). The scheduler is a single in-process timer guarded by a last-run date; it is designed for a single web instance.

## Report contents

Each report is organized as **Executive Summary → Findings → Cross-Tool Validation Matrix → How to Resolve → Technical Appendix → Tool Execution/Limitations**:

- **Cover page** with target, report ID, profile, scope, timestamp, and overall risk score/grade
- **Executive dashboard** with risk gauge, severity distribution, KPI cards, key takeaways, and top priorities
- Scan metadata (target, host, path, profile, port scope, active modules, timestamps, tool versions)
- Executive summary with severity roll-up, independent confirmations, and key observations
- Findings with category (`Exposure`, `Misconfiguration`, `Outdated Technology`, `WordPress Finding`, `Vulnerability`, `Informational`), severity, evidence grouped as "what the tools saw", confidence, and a cross-tool validation line
- **Cross-Tool Validation Matrix** — a finding × tool grid showing which tools independently observed (✓), disagreed (✗), or did not apply; multi-source agreement raises confidence and disagreement is flagged for verification
- **How to Resolve (Remediation Playbook)** — with the Premium `remediation-playbook` module: per-finding steps with exact nginx/Apache commands, verification commands, owner/effort, references, and a prioritized 30-day roadmap. Without the module, a one-line remediation plus a Premium teaser is shown
- **Security posture** - HTTP/TLS/DNS/email scorecards, certificate expiry, CVE context, exposure charts, and tool execution reliability
- **Interactive report viewer** - authenticated owners (and admins) can view the report at `/scan/<id>` and download PDF/Markdown artifacts while the in-memory `ARTIFACT_TTL_MINUTES` retention window is active. Reports are never persisted.
- **Technical Appendix** — one subsection per tool: Nmap ports/services, HTTP header inspection, httpx surface validation, TLS certificate inspection, testssl.sh, WhatWeb technologies, WordPress/WPScan, Subfinder subdomains, DNS records, email/DNS posture, RDAP/WHOIS, Nuclei/Retire vulnerabilities, Feroxbuster paths, Wayback URL history, OSV CVE context, crawl rules/sitemap, security.txt, page metadata/assets, HTTP security posture, DNS/email hardening, DNSSEC, and IP/ASN/edge infrastructure
- Sanitized tool execution summary and explicit limitations

The PDF uses a print-friendly executive layout with vendored IBM Plex fonts, vector charts, page headers/footers, and a consistent visual system. The Markdown report retains the same underlying report model.

Severity ratings are **inferred** from observed evidence and clearly flagged as such; the report states that this is a detection-oriented reconnaissance report, not a vulnerability assessment. Archived credential-bearing URLs are stored with their secret values masked — the value is never written into a report.

## CI/CD

`.github/workflows/ci.yml`:

1. Installs dependencies, lints, typechecks (web + worker), runs all tests.
2. Validates `docker-compose.yml` (via a Node script and `docker compose config`).
3. On pushes to `main` or version tags, builds `linux/amd64`, pushes to **public GHCR** (`latest` + `sha-…` or `vX.Y.Z`), and runs a Trivy vulnerability scan.
4. If the `PORTAINER_WEBHOOK_URL` repository secret is set, fires the Portainer stack webhook so the deployed stack redeploys with the freshly pushed image.

### Auto-redeploy via Portainer stack webhook

1. In Portainer, open your stack and click **Add webhook** (under the stack's details). Copy the generated webhook URL. Stack webhooks are unauthenticated — treat the URL as a secret.
2. Add it as a repository secret on GitHub: **Settings → Secrets and variables → Actions → New repository secret**, name `PORTAINER_WEBHOOK_URL`, value = the webhook URL.
3. Push to `main`. After the image is built, pushed, and scanned, CI POSTs the webhook and Portainer pulls the new image and recreates the stack.

Notes:

- The step only runs when the secret is set; the build never fails if the webhook request fails (it logs a warning instead).
- Your stack must reference the same tag CI pushes (`latest` by default). If Portainer is not re-pulling the updated `latest` image, set `imagePullPolicy: Always` on the web service (Portainer stack options) or bump `SITEDIG_TAG` to a version tag.

## Development

```bash
npm run lint           # next lint (web + shared)
npm run typecheck      # tsc (web) + tsc (worker)
npm test               # vitest — 236 tests, including stub-tool integration tests
npm run build          # worker compile + Next.js production build
npm run validate:compose
```

Test scanners are Node stubs under `tests/fixtures/stub-bin/` — the test suite never scans real targets. Auth/billing tests use an isolated temporary SQLite file with mocked SMTP and Stripe clients.

## Security notes

- Commands are built as argv arrays and executed with `execa` — **no shell interpolation**, and arguments are asserted against an allowlist (`assertApprovedArgs`).
- The worker runs as a **non-root** user; `nmap -sT` (TCP connect) requires no raw sockets or `privileged: true`.
- Web and worker are process-isolated and network-segmented (`web` bridges `backend` and `sitedig-internal`; `worker` attaches only to `sitedig-internal`); the worker is only reachable internally behind a bearer token. The token is required at startup, and internal endpoints fail closed when it is unset.
- Reports never include raw tool output; troubleshooting logs stay in Docker/Portainer.
- Web mutations require same-origin/CSRF validation, logged-in routes are guarded server-side, login/registration/reset/MFA endpoints are rate-limited, and MFA changes require the current password.

## Known limitations

- Detection-oriented only — no exploit validation or vulnerability confirmation.
- External data sources are limited to the OSV vulnerability database and, with the relevant modules, the Wayback Machine, WHOIS/RDAP, Cloudflare DNS-over-HTTPS (DNSSEC), a no-key IP geolocation service, and the optional WPScan API token. Shodan/Censys and other external vulnerability APIs are not integrated.
- The `asset-discovery` module opens one `EHLO` connection to the domain's primary MX (after validating it resolves to a public address) to test STARTTLS; no mail is ever sent. The `content-discovery` module queries the Wayback Machine for the target host. The `web-trust` module fetches only the target origin (robots.txt, sitemap, security.txt and the page itself); it never crawls third-party links. The `domain-hardening` module sends DNS queries to the configured DoH endpoint, and `infra-intel` sends resolved IPs to the configured geolocation endpoint.
- DMARC discovery checks the scanned host and falls back to the apex for `www.` hosts. It does not perform full public-suffix organizational-domain discovery for arbitrary subdomains; a DMARC record on an organizational domain may be reported missing when scanning an unrelated subdomain.
- `npm audit` reports transitive `postcss`/`sharp` advisories from the Next.js 15 toolchain; these are build/runtime-image-optimization dependencies this app does not exercise. Upgrading to Next 16 (a breaking change) resolves them and is a recommended follow-up.

## Roadmap (explicitly deferred)

Redis-backed queues, CIDR scanning, custom branding and scheduled client report delivery, UDP/all-port scanning, LLM-personalized remediation text, and additional external vulnerability APIs.

## License

MIT
