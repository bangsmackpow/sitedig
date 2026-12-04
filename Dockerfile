# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: dependencies
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# better-sqlite3 ships no prebuilt binary for this platform; its install script
# falls back to node-gyp, which needs Python and the toolchain.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/* \
    && npm ci

# ---------------------------------------------------------------------------
# Stage 2: production dependencies
# ---------------------------------------------------------------------------
# better-sqlite3 is built here so the runtime image does not need a compiler,
# Python, or development headers. The whole build toolchain stays in this
# discarded stage instead of adding hundreds of MB to the final image.
FROM node:22-bookworm-slim AS prod-deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/* \
    && npm ci --omit=dev --omit=optional \
    && npm cache clean --force

# ---------------------------------------------------------------------------
# Stage 3: build
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ARG APP_VERSION=0.1.0
ENV APP_VERSION=${APP_VERSION}
# Builds the scanner worker (tsc -> dist-worker) and the Next.js web app.
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 4: runtime
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim AS runtime

ENV NODE_ENV=production
ARG APP_VERSION=0.1.0
ENV APP_VERSION=${APP_VERSION}
# Ruby 3.1 moved `logger`/`base64` out of the default load path. wpscan's
# activesupport dependency references `Logger` without requiring it, so force
# both gems to be required at every Ruby process start.
ENV RUBYOPT="-rlogger -rbase64"

# Scanner tools + system dependencies.
# - nmap: TCP connect scans (no raw sockets / no root required)
# - whatweb: web technology detection
# - curl: available for operators and health checks
# - openssl/ca-certificates: TLS checks
# WPScan is a Ruby gem; it is optional and installed only when INSTALL_WPSCAN=true.
# NOTE: keep ALL build/apt packages after installing wpscan. Its native
# extensions (curb/nokogiri/rugged) link against runtime libraries; purging
# or `autoremove` after install breaks wpscan at load time. The `wpscan
# --version` gate below fails the build if this ever regresses.
ARG INSTALL_WPSCAN=true
ARG WPSCAN_VERSION=3.8.25
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      libcurl4 \
      libxslt1.1 \
      libyaml-0-2 \
      nmap \
      openssl \
      whatweb \
      zlib1g \
    && if [ "$INSTALL_WPSCAN" = "true" ]; then \
         apt-get install -y --no-install-recommends \
           build-essential \
           git \
           libcurl4-openssl-dev \
           libxml2 \
           libxml2-dev \
           libxslt1-dev \
           pkg-config \
           ruby \
           ruby-dev \
           zlib1g-dev \
         && gem install wpscan --no-document -v "$WPSCAN_VERSION" \
         # Ruby 3.1 moved `logger`/`base64` out of the default load path; wpscan's
         # activesupport dependency needs them at load time or it crashes.
         && gem install logger --no-document \
         && gem install base64 --no-document \
         && gem cleanup \
         && rm -rf /usr/local/lib/ruby/gems/*/cache/* /root/.gem \
         # The native extensions need the runtime libraries above, but not the
         # compiler, headers, git, or Ruby development package. Removing them
         # after the gems are built cuts the largest image layer substantially.
         && apt-get purge -y --auto-remove \
              build-essential \
              git \
              libcurl4-openssl-dev \
              libxml2-dev \
              libxslt1-dev \
              pkg-config \
              ruby-dev \
              zlib1g-dev \
         && { wpscan --version || { echo '==== WPScan runtime failure - output below ===='; wpscan --version 2>&1 | tail -40; exit 1; }; }; \
       fi \
    && rm -rf /var/lib/apt/lists/* /tmp/*

# Non-root application user. HOME is set so Ruby tools (wpscan) can write caches.
RUN groupadd -r scanner && useradd -r -g scanner -d /app scanner

# --- Paid module tools --------------------------------------------------
# subfinder, dnsx, nuclei (ProjectDiscovery), feroxbuster, testssl.sh, retire.js.
# Pinned versions; static binaries extracted from GitHub release archives.
# NOTE: verify release asset names exist before bumping versions (a bad URL
# silently breaks the whole toolchain). The version gates below fail the build
# if any binary is missing or broken.
ARG SUBFINDER_VERSION=v2.6.7
ARG DNSX_VERSION=v1.2.3
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_TEMPLATES_VERSION=v10.4.7
ARG FEROXBUSTER_VERSION=v2.11.0
ARG TESTSSL_VERSION=v3.2.5
ARG HTTPX_VERSION=v1.6.9
ARG WAYBACKURLS_VERSION=v0.1.0
RUN apt-get update && apt-get install -y --no-install-recommends unzip bsdmainutils dnsutils procps which \
    && cd /tmp \
    && curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION#v}_linux_amd64.zip" -o subfinder.zip \
    && curl -fsSL "https://github.com/projectdiscovery/dnsx/releases/download/${DNSX_VERSION}/dnsx_${DNSX_VERSION#v}_linux_amd64.zip" -o dnsx.zip \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION#v}_linux_amd64.zip" -o nuclei.zip \
    && curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/${HTTPX_VERSION}/httpx_${HTTPX_VERSION#v}_linux_amd64.zip" -o httpx.zip \
    && curl -fsSL "https://github.com/epi052/feroxbuster/releases/download/${FEROXBUSTER_VERSION}/x86_64-linux-feroxbuster.zip" -o ferox.zip \
    && curl -fsSL "https://github.com/testssl/testssl.sh/archive/refs/tags/${TESTSSL_VERSION}.tar.gz" -o testssl.tar.gz \
    && curl -fsSL "https://github.com/tomnomnom/waybackurls/releases/download/${WAYBACKURLS_VERSION}/waybackurls-linux-amd64-${WAYBACKURLS_VERSION#v}.tgz" -o waybackurls.tgz \
    && for f in subfinder.zip dnsx.zip nuclei.zip httpx.zip ferox.zip; do unzip -o "$f"; done \
    && mkdir -p /opt/testssl && tar xzf testssl.tar.gz -C /opt/testssl --strip-components=1 \
    && mkdir -p /tmp/waybackurls && tar xzf waybackurls.tgz -C /tmp/waybackurls \
    && chmod +x subfinder dnsx nuclei httpx feroxbuster \
    && mv subfinder dnsx nuclei httpx feroxbuster /usr/local/bin/ \
    # waybackurls release archive layout varies; locate the binary regardless.
    && WB_BIN="$(find /tmp/waybackurls -type f -name 'waybackurls*' | head -1)" \
    && test -n "$WB_BIN" \
    && mv "$WB_BIN" /usr/local/bin/waybackurls \
    && chmod +x /usr/local/bin/waybackurls \
    # testssl.sh must run via bash with its own dir intact; use a shim.
    && printf '#!/bin/sh\nexec bash /opt/testssl/testssl.sh "$@"\n' > /usr/local/bin/testssl \
    && chmod +x /usr/local/bin/testssl \
    && npm install -g retire@6.1.0 --silent \
    # Fail-fast runtime checks: every module binary must execute.
    && { { subfinder -version && dnsx -version && nuclei -version && httpx -version && feroxbuster --version && waybackurls -h && retire --version && bash /opt/testssl/testssl.sh -V; } >/dev/null 2>&1 \
       || { echo 'ERROR: one or more module tools failed to run at runtime'; subfinder -version 2>&1; dnsx -version 2>&1; nuclei -version 2>&1; httpx -version 2>&1; feroxbuster --version 2>&1; waybackurls -h 2>&1; retire --version 2>&1; bash /opt/testssl/testssl.sh -V 2>&1; exit 1; }; } \
    # Curated, non-destructive Nuclei template set (allowlist). Installed from a
    # pinned nuclei-templates tarball (deterministic; no HOME/config dependency).
    # FAIL the build if any allowlisted template file is missing.
    && mkdir -p /opt/nuclei-templates \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/${NUCLEI_TEMPLATES_VERSION}.tar.gz" -o nuclei-templates.tar.gz \
    && tar xzf nuclei-templates.tar.gz -C /opt/nuclei-templates --strip-components=1 \
    && for t in \
         http/technologies/tech-detect.yaml \
         http/exposures/configs/git-config.yaml \
         ssl/tls-version.yaml \
         ssl/deprecated-tls.yaml \
         ssl/self-signed-ssl.yaml \
         ssl/expired-ssl.yaml \
         ssl/weak-cipher-suites.yaml; do \
         test -f "/opt/nuclei-templates/$t" || { echo "ERROR: nuclei template missing: $t"; exit 1; }; \
       done \
    && rm -rf /tmp/* /var/lib/apt/lists/* \
    && apt-get purge -y unzip

WORKDIR /app
COPY --from=build /app/package.json /app/package-lock.json ./
# Production dependencies only, copied from the disposable prod-deps stage.
# `--omit=optional` drops Next.js's bundled `sharp` image-optimization stack,
# which this app never uses (image optimization is disabled in next.config).
# The node -e check verifies the native better-sqlite3 binding loads in the
# runtime image without needing a compiler.
COPY --from=prod-deps /app/node_modules ./node_modules
RUN node -e "require('better-sqlite3')"
# Build outputs.
COPY --from=build /app/.next ./.next
COPY --from=build /app/dist-worker ./dist-worker
COPY --from=build /app/next.config.mjs ./
COPY --from=build /app/public ./public
# Content-discovery wordlist and print fonts for PDF reports.
COPY --chown=scanner:scanner assets/wordlists/common.txt /opt/sitedig/wordlists/common.txt
COPY --chown=scanner:scanner assets/fonts /opt/sitedig/fonts
ENV REPORT_FONT_DIR=/opt/sitedig/fonts

# Artifact workspace owned by the scanner user.
RUN mkdir -p /tmp/sitedig-artifacts /data && chown -R scanner:scanner /app /tmp/sitedig-artifacts /opt/sitedig /data

USER scanner
ENV HOME=/app

EXPOSE 3000 8081

# Web service entrypoint (also used by Compose to start the worker).
CMD ["node", "node_modules/next/dist/bin/next", "start", "-p", "3000"]
