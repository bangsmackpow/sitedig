# AGENTS.md

Guidance for AI agents working in this repository.

## Project

SiteDig — an authorized, detection-oriented reconnaissance scanner. Next.js 15 (App Router) **web** service + a separate TypeScript **worker** that executes scanner tools. One Docker image, two Compose services (`web`, `worker`). SQLite (`better-sqlite3`) for accounts, sessions, entitlements, billing, MFA state, and scan-history metadata. See `README.md` for the full feature set and `DEEPSEEK-V4-FLASH-IMPLEMENTATION.md` for the original handoff.

## Commands

```bash
npm install
npm run dev            # Next.js web at http://localhost:3000
npm run dev:worker     # scanner worker (needs tools on PATH, or SCANNER_BIN_DIR)
npm run lint           # next lint (src)
npm run typecheck      # tsc web + worker
npm test               # vitest (stub tools; never scans real targets)
npm run build          # worker compile + Next.js production build
npm run validate:compose
npm run pdf:preview    # render a sample PDF from the report model
node scripts/generate-icons.mjs   # regenerate apple-icon.png + favicon.ico from icon.svg
```

Run `npm run lint`, `npm run typecheck`, and `npm test` before declaring work complete. CI (`.github/workflows/ci.yml`) runs all three plus a Docker build/Trivy scan on `main`. The suite currently has 236 tests, including stub-tool integration tests, TLS/SSL upgrade-readiness tests, and DMARC regression coverage.

## Architecture boundaries (do not violate)

- The **web** service never executes scanner commands; it only talks to the worker over HTTP with a shared bearer token (`SCAN_SERVICE_TOKEN`).
- The **worker** owns the queue, re-validates targets before every tool, and runs commands as **argv arrays** via `execa` — never shell strings. Generated args are asserted with `assertApprovedArgs` (`src/shared/profiles.ts`).
- Target safety rules live in `src/shared/net.ts` and `src/worker/dns.ts` and are security-critical. Never weaken blocked-range or DNS-rebinding checks.
- Shared code (types, schemas, config, profiles, report model) lives in `src/shared/` and is imported by both services.

## Conventions

- Validate all external input with **Zod** (`src/shared/schemas.ts`, route handlers).
- Web routes: guard with `guardUser`/`guardAdmin` (`src/server/http.ts`); mutating requests call `verifyCsrfOrOrigin` (`src/server/auth/csrf.ts`).
- **DB changes** are **additive migrations** appended to the `MIGRATIONS` array in `src/server/db.ts` (bump `version`, currently `6`). Never edit a shipped migration.
- Reports are never stored. Scan history persists metadata + finding counts, plus finding fingerprint/title/severity/category/affected/source-tool metadata for change detection. Never store evidence, descriptions, remediation text, or full reports.
- Do not add code comments unless they explain non-obvious intent.

## Key subsystems

- **Email** (`src/server/email/`): provider-selectable `Mailer` — Resend (REST via `fetch`, no SDK) or SMTP. Chosen by `EMAIL_PROVIDER`; defaults to Resend when `RESEND_API_KEY` is set. Templates in `templates.ts`.
- **MFA** (`src/server/auth/mfa.ts`): email OTP + TOTP (RFC 6238, `node:crypto`, AES-256-GCM encrypted secrets at rest, `totp_last_step` replay guard) + HMAC-peppered recovery codes. Login issues a challenge and only creates a session after verification (`/api/auth/mfa/verify`). Enrollment via `/api/account/mfa`. Passwords use versioned `scrypt$2$` (`N=32768`) with transparent rehash-on-login from `scrypt$1$`.
- **Scan history** (`src/server/scans.ts`): the worker POSTs a report-free summary to `POST /api/internal/scan-events` (bearer token); the web upserts `scans`/`scan_tools`. UIs: `/history` (user) and `/admin/scans` (admin analytics + CSV).
- **Digest** (`src/server/digest.ts`, `src/instrumentation.ts`): hourly in-process tick sends the daily admin digest and sweeps scan history.
- **Report viewer** (`src/app/scan/[id]/page.tsx`, `GET /api/scan/[id]/report`): renders the worker's in-memory `ReportModel` and retains PDF/Markdown artifacts while the `ARTIFACT_TTL_MINUTES` retention window is active. Ownership is checked against the `scans` table; reports are still never persisted.
- **Trust modules** (`web-trust`, `domain-hardening`, `infra-intel`): in-process checks in `src/worker/` wired through `expandModules` in `src/shared/profiles.ts`. New outbound HTTP must use `src/worker/safe-fetch.ts` (per-hop DNS validation, pinned-IP socket connections via `src/worker/pinned-fetch.ts`, redirect caps, body caps).
- **Recurring scans** (`src/server/schedules.ts`, `src/server/scheduler.ts`, `src/server/scan-diffs.ts`): Premium-only daily/weekly schedules dispatched on a 5-minute web tick. `scan_findings` stores fingerprint/title/severity/category/affected/source-tools metadata only; never evidence or full reports. Alerts default to new high/critical findings.
- **PDF reports** (`src/worker/pdf/`, `src/shared/report-presentation.ts`): PDFKit design system with vendored IBM Plex fonts, vector charts, executive dashboard, posture scorecards, and a technical appendix. Keep the web viewer and PDF metrics derived from the shared presentation model.
- **PHP2Shell & TLS/OpenSSL advisories** (`src/shared/advisories.ts`, `src/shared/tls-advisories.ts`, `src/worker/php-runtime.ts`, `src/worker/openssl-runtime.ts`): offline, version- and certificate-based detection for PHP2Shell (CVE-2026-109618 / CVE-2026-109619), OpenSSL Dec 2026 / EOL branches, SC-081v3 short-lived certs (200d/100d/47d), distrusted CAs (eMudhra/Entrust), `clientAuth` EKU bans, and TLS 1.3/PQC readiness. Powers the free `php` and `tls` profiles; never send exploit payloads or add network lookups to this path.
- **Email/DMARC posture** (`src/worker/email-posture.ts`): DMARC discovery must accept standard `v=DMARC1;` syntax, join split TXT chunks, and fall back from `www.<domain>` to `_dmarc.<domain>`. Keep `tests/email-posture.test.ts` passing; do not tighten the version boundary back to whitespace-only.
- **Commercial surfaces** (`src/shared/pricing.ts`, `src/app/pricing`, `src/app/acceptable-use`, `src/app/support`): display prices are `$20/month` and `$200/year`; Stripe Prices remain the billing source of truth. `/support` is Premium-only and only shows the contact when `SUPPORT_EMAIL` is set.
- **UI theme** (`src/app/globals.css`, `src/app/components/ThemeToggle.tsx`): responsive security-console styling with light/dark themes and no decorative animation. Preserve accessible contrast and the static network backdrop.

## Documentation

- `README.md` is the user-facing feature, deployment, pricing, configuration, and limitations reference.
- `AGENTS.md` (this file) is the implementation guardrail; update it when architecture boundaries or verification commands change.
- `FUTURE-WORK.md` is the prioritized backlog; mark items complete only after code and tests land.
- `DEEPSEEK-V4-FLASH-*.md` are historical handoffs and must remain clearly marked as superseded.
- Keep `README.md`, `.env.example`, `docker-compose.yml`, and the config table in sync when adding or changing environment variables.

## Environment

`.env.example` is the authoritative list. Image/deployment vars: `SITEDIG_IMAGE`, `SITEDIG_TAG`, `DEPLOYMENT_MODE`, `APP_BASE_URL`, `SCAN_SERVICE_TOKEN`, `MFA_ENCRYPTION_KEY`. Recent vars: `EMAIL_PROVIDER`, `RESEND_API_KEY`, `EMAIL_FROM`, `WEB_BASE_URL` (worker), `SCAN_HISTORY_RETENTION_DAYS`, `MAX_SCHEDULES_PER_USER`, `ADMIN_DIGEST_ENABLED`, `ADMIN_DIGEST_HOUR`, `ADMIN_DIGEST_RECIPIENTS`, `DOH_ENDPOINT`, `IP_INTEL_ENDPOINT`, `SUPPORT_EMAIL`, `STRIPE_ANNUAL_PRICE_ID`. Keep `docker-compose.yml`, the README config table, and `.env.example` in sync when adding config.
