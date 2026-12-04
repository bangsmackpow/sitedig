/**
 * Remediation playbook catalog (Premium "remediation-playbook" module).
 *
 * Static, curated, stack-aware fix plans keyed by the `playbookKey` that the
 * findings builder attaches to each finding. Content is intentionally exact:
 * copy-paste commands, verification checks, owner, and effort.
 */

export type WebStack = 'nginx' | 'apache' | 'generic';
export type Effort = 'S' | 'M' | 'L';

export interface PlaybookStep {
  title: string;
  detail?: string;
  commands?: string[];
}

export interface PlaybookVariant {
  owner: string;
  effort: Effort;
  when?: string;
  steps: PlaybookStep[];
  verify: string[];
  refs: string[];
}

export interface PlaybookEntry {
  key: string;
  title: string;
  /** Why it matters, in plain executive language. */
  execSummary: string;
  generic: PlaybookVariant;
  stacks?: Partial<Record<WebStack, PlaybookVariant>>;
}

export function detectWebStack(input: {
  technologies: Array<{ name: string }>;
  serverBanner?: string | null;
  poweredBy?: string | null;
  wordpressDetected?: boolean;
}): WebStack {
  const hay = [
    input.serverBanner ?? '',
    input.poweredBy ?? '',
    ...input.technologies.map((t) => t.name),
  ]
    .join(' ')
    .toLowerCase();
  if (hay.includes('nginx')) return 'nginx';
  if (hay.includes('apache') || hay.includes('caddy') || hay.includes('litespeed') || hay.includes('iis')) return 'apache';
  if (input.wordpressDetected) return 'apache';
  return 'generic';
}

export function getVariant(entry: PlaybookEntry, stack: WebStack): PlaybookVariant {
  return entry.stacks?.[stack] ?? entry.generic;
}

const RE_FW = ['https://owasp.org/www-project-top-ten/'];

export const PLAYBOOKS: Record<string, PlaybookEntry> = {
  'open-port': {
    key: 'open-port',
    title: 'Internet-reachable TCP port',
    execSummary: 'A network port is reachable from the public internet. Every exposed port is a potential entry point; anything not deliberately published should be closed.',
    generic: {
      owner: 'Network / DevOps engineer',
      effort: 'S',
      steps: [
        { title: 'Confirm the service is intentional', detail: 'Check with the owning team that this port must be public. If it is only needed internally, keep it closed to the internet.' },
        {
          title: 'Restrict the port at the firewall',
          detail: 'For cloud workloads, tighten the security-group/firewall rule to your office/VPN CIDRs. On the host, allow only the required source ranges.',
          commands: ['ufw allow from 203.0.113.0/24 to any port <PORT> proto tcp', 'ufw deny <PORT>/tcp'],
        },
        { title: 'Or stop the service from binding publicly', detail: 'Change its listen address from 0.0.0.0 to 127.0.0.1 and front it with an internal proxy if it only serves localhost.' },
      ],
      verify: ['Re-scan the host and confirm the port no longer reports open from an external vantage point.'],
      refs: RE_FW,
    },
  },
  'open-db-port': {
    key: 'open-db-port',
    title: 'Database/cache port reachable from the internet',
    execSummary: 'A data store (database or cache) is answering on the public internet. These services have no user-facing reason to be public; exposed instances are routinely harvested and dumped.',
    generic: {
      owner: 'Database / DevOps engineer',
      effort: 'M',
      steps: [
        { title: 'Bind the service to a private interface', detail: 'Edit the server configuration to bind to a private IP or 127.0.0.1.' },
        {
          title: 'Block the port at the perimeter',
          detail: 'Remove any security-group/firewall rule allowing 0.0.0.0/0 to this port.',
          commands: ['iptables -I INPUT -p tcp --dport <PORT> -s 0.0.0.0/0 -j DROP'],
        },
        { title: 'Rotate credentials that may have been exposed', detail: 'If the service was public for any period, treat its accounts and any cached secrets as compromised.' },
      ],
      verify: ['External scan shows the port filtered/closed.', 'Application connects via the private path.'],
      refs: ['https://owasp.org/Top10/A05_Security-Misconfiguration/'],
    },
    stacks: {
      nginx: {
        owner: 'Database / DevOps engineer',
        effort: 'M',
        when: 'Same steps apply regardless of web server.',
        steps: [
          { title: 'Bind the service to a private interface', detail: 'Edit the server configuration to bind to a private IP or 127.0.0.1.' },
          { title: 'Block the port at the perimeter', detail: 'Remove any security-group/firewall rule allowing 0.0.0.0/0 to this port.' },
          { title: 'Rotate credentials that may have been exposed' },
        ],
        verify: ['External scan shows the port filtered/closed.'],
        refs: ['https://owasp.org/Top10/A05_Security-Misconfiguration/'],
      },
    },
  },
  'open-ssh': {
    key: 'open-ssh',
    title: 'SSH exposed to the internet',
    execSummary: 'SSH is reachable from anywhere on the internet. Key-only authentication plus source restrictions turns an always-brute-forced door into a manageable one.',
    generic: {
      owner: 'System administrator',
      effort: 'S',
      steps: [
        {
          title: 'Restrict source addresses',
          detail: 'Allow SSH only from office/VPN CIDRs.',
          commands: ['ufw allow from 203.0.113.0/24 to any port 22 proto tcp', 'ufw deny 22/tcp'],
        },
        {
          title: 'Disable password authentication',
          commands: ['# /etc/ssh/sshd_config', 'PasswordAuthentication no', 'PermitRootLogin no', 'systemctl reload sshd'],
        },
        { title: 'Prefer SSH over a VPN/bastion instead of public exposure' },
      ],
      verify: ['Password auth rejected externally (ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password host).'],
      refs: ['https://www.cisecurity.org/cis-benchmarks'],
    },
  },
  'missing-headers': {
    key: 'missing-headers',
    title: 'Missing HTTP security headers',
    execSummary: 'The web server does not send the response headers that modern browsers use to block clickjacking, MIME-sniffing, and downgrade attacks. Adding them is a low-cost, high-coverage win.',
    generic: {
      owner: 'Web developer / DevOps',
      effort: 'S',
      steps: [
        { title: 'Add the headers at the reverse proxy or application level', detail: 'HSTS (after confirming HTTPS is stable), X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors), Referrer-Policy: strict-origin-when-cross-origin, Permissions-Policy, and a Content-Security-Policy starting in report-only.' },
      ],
      verify: ['curl -sI https://<target>/ shows every header listed in the finding.'],
      refs: ['https://owasp.org/www-project-secure-headers/'],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Add the headers in the server block',
            commands: [
              '# /etc/nginx/sites-available/<site>',
              'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
              'add_header X-Content-Type-Options "nosniff" always;',
              'add_header X-Frame-Options "SAMEORIGIN" always;',
              'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
              'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
              '# Start CSP in report-only, then enforce once reports are clean:',
              'add_header Content-Security-Policy-Report-Only "default-src \'self\'; report-uri /csp-report;" always;',
              'nginx -t && systemctl reload nginx',
            ],
          },
        ],
        verify: ['curl -sI https://<target>/ lists all added headers.'],
        refs: ['https://owasp.org/www-project-secure-headers/', 'https://nginx.org/en/docs/http/ngx_http_headers_module.html'],
      },
      apache: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Add the headers in the vhost or .htaccess',
            commands: [
              '# /etc/apache2/sites-available/<site>.conf',
              'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
              'Header always set X-Content-Type-Options "nosniff"',
              'Header always set X-Frame-Options "SAMEORIGIN"',
              'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
              '# requires: a2enmod headers',
              'apachectl configtest && systemctl reload apache2',
            ],
          },
        ],
        verify: ['curl -sI https://<target>/ lists all added headers.'],
        refs: ['https://owasp.org/www-project-secure-headers/', 'https://httpd.apache.org/docs/current/mod/mod_headers.html'],
      },
    },
  },
  'server-banner': {
    key: 'server-banner',
    title: 'Server banner discloses software/version',
    execSummary: 'The Server header advertises the exact software and version, giving attackers a ready-made target list. Hiding it is one line of configuration.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Suppress or neutralize the Server header at the edge (CDN/reverse proxy) when possible.' },
      ],
      verify: ['curl -sI shows no version string (or an intentional value).'],
      refs: ['https://owasp.org/www-community/attacks/Server_Inclusion'],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Disable version tokens',
            commands: ['server_tokens off;  # http or server block', 'nginx -t && systemctl reload nginx'],
          },
        ],
        verify: ['curl -sI https://<target>/ shows only "Server: nginx".'],
        refs: ['https://nginx.org/en/docs/ngx_core_module.html#server_tokens'],
      },
      apache: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Reduce ServerTokens',
            commands: ['# /etc/apache2/conf-available/security.conf', 'ServerTokens Prod', 'ServerSignature Off', 'systemctl reload apache2'],
          },
        ],
        verify: ['curl -sI https://<target>/ shows only "Server: Apache".'],
        refs: ['https://httpd.apache.org/docs/current/mod/core.html#servertokens'],
      },
    },
  },
  'powered-by': {
    key: 'powered-by',
    title: 'X-Powered-By discloses the application stack',
    execSummary: 'The framework header tells attackers exactly which stack and version to target; removing it is trivial.',
    generic: {
      owner: 'Application developer',
      effort: 'S',
      steps: [
        {
          title: 'Remove the header in the framework',
          detail: 'Express: app.disable("x-powered-by"). PHP: header removal/expose_php=Off. ASP.NET: <httpProtocol> customHeaders remove X-AspNet-Version.',
          commands: ['// Express example', 'app.disable("x-powered-by");'],
        },
        { title: 'Strip it at the proxy as a belt-and-braces measure', commands: ['proxy_hide_header X-Powered-By;  # nginx'] },
      ],
      verify: ['curl -sI shows no X-Powered-By.'],
      refs: ['https://owasp.org/www-project-secure-headers/'],
    },
  },
  'cert-expired': {
    key: 'cert-expired',
    title: 'TLS certificate expired',
    execSummary: 'Browsers now block visitors outright ("your connection is not private"). Every visitor sees an error until this is fixed — it is an availability incident, not just a security item.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        {
          title: 'Re-issue the certificate',
          detail: 'For Let\'s Encrypt/certbot:',
          commands: ['certbot renew --force-renewal', 'or: certbot --nginx/-–apache -d <domain>'],
        },
        {
          title: 'Automate renewal so it cannot lapse again',
          detail: 'certbot timers handle this; or install an auto-renewing CA client. Verify the renewal hook reloads the server.',
          commands: ['systemctl list-timers | grep certbot'],
        },
      ],
      verify: ['openssl s_client -connect <host>:443 -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -dates'],
      refs: ['https://letsencrypt.org/docs/'],
    },
  },
  'cert-expiring': {
    key: 'cert-expiring',
    title: 'TLS certificate expiring soon',
    execSummary: 'The certificate will expire within the renewal window. Renew now while there is time, and fix the process so it cannot happen again.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Renew the certificate before the expiry date.' },
        { title: 'Enable/repair automated renewal (certbot timer, CA dashboard, or CDN-managed certs).' },
        { title: 'Add expiry monitoring' , detail: 'Alert at 30/14/7 days remaining.' },
      ],
      verify: ['openssl s_client -connect <host>:443 | x509 -noout -enddate shows the new date.'],
      refs: ['https://letsencrypt.org/docs/'],
    },
  },
  'tls-legacy': {
    key: 'tls-legacy',
    title: 'Legacy TLS/SSL protocol or weak cipher enabled',
    execSummary: 'Old TLS versions are forbidden by PCI-DSS and vulnerable to downgrade attacks. Modern browsers have also dropped support, so keeping them enabled only helps attackers.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'M',
      steps: [
        { title: 'Enable only TLS 1.2 and 1.3 with modern cipher suites.' },
        { title: 'Re-run the TLS audit to confirm.' },
      ],
      verify: ['testssl.sh / openssl s_client -tls1 / -tls1_1 fail against the host.'],
      refs: ['https://wiki.mozilla.org/Security/Server_Side_TLS'],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Pin protocols and ciphers',
            commands: [
              'ssl_protocols TLSv1.2 TLSv1.3;',
              'ssl_prefer_server_ciphers on;',
              '# modern suite recommendation (Mozilla Intermediate)',
              'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;',
              'nginx -t && systemctl reload nginx',
            ],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -tls1 fails.'],
        refs: ['https://wiki.mozilla.org/Security/Server_Side_TLS', 'https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols'],
      },
      apache: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Pin protocols and ciphers',
            commands: [
              '# /etc/apache2/mods-available/ssl.conf',
              'SSLProtocol -all +TLSv1.2 +TLSv1.3',
              'SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384',
              'systemctl reload apache2',
            ],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -tls1 fails.'],
        refs: ['https://wiki.mozilla.org/Security/Server_Side_TLS', 'https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslprotocol'],
      },
    },
  },
  'self-signed': {
    key: 'self-signed',
    title: 'Self-signed TLS certificate',
    execSummary: 'Visitors see a scary security warning and cannot verify they are talking to your real site. A free CA certificate removes this entirely.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Issue a certificate from a public CA', commands: ['certbot --nginx -d <domain>  # or --apache'] },
        { title: 'Set the CA cert as the default and automate renewal.' },
      ],
      verify: ['Certificate chain validates with openssl verify / browser padlock.'],
      refs: ['https://letsencrypt.org/'],
    },
  },
  'tech-versions': {
    key: 'tech-versions',
    title: 'Detected web technologies',
    execSummary: 'The report lists the software the site runs on. The job here is patch management: anything publicly fingerprinted should have a named owner and an upgrade cadence.',
    generic: {
      owner: 'Application owner',
      effort: 'M',
      steps: [
        { title: 'Inventory each technology against its vendor security advisory feed.' },
        { title: 'Upgrade anything with a released patch; schedule the rest.' },
        { title: 'Suppress version disclosure (see banner/header playbooks).' },
      ],
      verify: ['Re-scan: versions match patched releases or are hidden.'],
      refs: ['https://owasp.org/www-project-dependency-check/'],
    },
  },
  wordpress: {
    key: 'wordpress',
    title: 'WordPress detected',
    execSummary: 'WordPress powers a large share of the web and is continuously probed for outdated plugins and exposed files. Baseline hardening closes the most common doors.',
    generic: {
      owner: 'Site / WordPress administrator',
      effort: 'M',
      steps: [
        { title: 'Update core, themes, and plugins to current releases (Dashboard → Updates).', commands: ['wp core update && wp plugin update --all && wp theme update --all'] },
        { title: 'Delete unused themes/plugins; remove readme/license files where possible.' },
        { title: 'Limit login attempts and enable 2FA for admin users.' },
        { title: 'Disable XML-RPC if not required (a frequent DDoS/brute-force vector).', commands: ['# .htaccess', '<Files xmlrpc.php>', 'Order Deny,Allow', 'Deny from all', '</Files>'] },
      ],
      verify: ['wpscan --url https://<target> --enumerate p,t shows no outdated items.'],
      refs: ['https://wordpress.org/documentation/article/hardening-wordpress/'],
    },
  },
  'vuln-generic': {
    key: 'vuln-generic',
    title: 'Template-detected web misconfiguration/exposure',
    execSummary: 'A detection rule matched a known misconfiguration or exposed resource. These are almost always real and usually quick to fix at the web-server layer.',
    generic: {
      owner: 'DevOps / web developer',
      effort: 'M',
      steps: [
        { title: 'Read the finding\'s matched template description (CWE/reference where listed).' },
        { title: 'Reproduce with curl or a browser to confirm live exposure.' },
        { title: 'Remove the exposed file/directory or add an access rule; for server-status/config pages, restrict by IP.' },
      ],
      verify: ['Re-run the scan: the template no longer matches.'],
      refs: ['https://cwe.mitre.org/'],
    },
  },
  'cve-package': {
    key: 'cve-package',
    title: 'Component with known CVEs',
    execSummary: 'A specific software component is mapped to published vulnerabilities. Upgrading the component is the direct fix; the OSV record lists affected and fixed ranges.',
    generic: {
      owner: 'Application owner',
      effort: 'M',
      steps: [
        { title: 'Open the OSV advisory for the package and check fixed versions.', commands: ['# OSV lookup', 'curl -s https://api.osv.dev/v1/query -d \'{"package":{"name":"<pkg>","ecosystem":"<eco>"}}\' | head -50'] },
        { title: 'Upgrade to the patched release in a staging environment first.' },
        { title: 'If upgrade is blocked, apply the advisory\'s workaround or mitigate (WAF rule, feature disable).' },
      ],
      verify: ['Re-scan: OSV enrichment reports no critical/high for the version.'],
      refs: ['https://osv.dev/'],
    },
  },
  'exposed-paths': {
    key: 'exposed-paths',
    title: 'Discoverable web paths',
    execSummary: 'Content discovery found live directories/files beyond the public site. Anything here that was not deliberately published should be protected or removed.',
    generic: {
      owner: 'Site administrator / developer',
      effort: 'M',
      steps: [
        { title: 'Review each discovered path and classify intended vs accidental.' },
        { title: 'Remove stale content (old backups, installers, dev stubs); move anything sensitive behind authentication.' },
        { title: 'Disable directory listings.', commands: ['# nginx', 'autoindex off;', '# apache', 'Options -Indexes'] },
      ],
      verify: ['Re-run content discovery: paths of concern return 403/404.'],
      refs: ['https://owasp.org/Top10/A01_Broken-Access-Control/'],
    },
  },
  'archived-exposure': {
    key: 'archived-exposure',
    title: 'Sensitive path found in URL history',
    execSummary: 'The Internet Archive stored copies of sensitive-looking URLs (config dumps, backups, admin tools). Even if the file is gone now, the archived copy may still leak the data.',
    generic: {
      owner: 'Site administrator / security lead',
      effort: 'M',
      steps: [
        { title: 'Check the live site: if the path still serves content, remove/protect it immediately (see "Discoverable web paths").' },
        {
          title: 'Request removal of archived copies',
          detail: 'The Wayback Machine honours takedown for content you own: use the archive\'s contact/form, or mark the robots.txt exclusion and re-request.',
          commands: ['curl -sI "https://web.archive.org/web/<timestamp>id_/<url>"  # confirm archived bytes'],
        },
        { title: 'Rotate any credentials/keys contained in the exposed files, treating them as public.' },
        { title: 'Block crawlers for new captures of sensitive paths (robots.txt, X-Robots-Tag).' },
      ],
      verify: ['Archived URLs return 404/deleted or are flagged; live paths are closed.'],
      refs: ['https://help.archive.org/help/how-do-i-request-to-remove-something-from-the-internet-archive/'],
    },
  },
  'leaked-url-credentials': {
    key: 'leaked-url-credentials',
    title: 'Credential-like parameter in archived URL',
    execSummary: 'The archive history contains URLs whose query strings carried credential-like values. Assume those secrets are public and rotate them.',
    generic: {
      owner: 'Security lead / application owner',
      effort: 'M',
      steps: [
        { title: 'Identify the system that issued the token/key and revoke & rotate every affected value.' },
        { title: 'Stop passing secrets in URLs: move them to request bodies/headers; add "Cache-Control: no-store" to responses issued with them.' },
        { title: 'Request Wayback Machine removal for the affected captures.' },
        { title: 'Audit web-server/access logs for these parameter names going forward.' },
      ],
      verify: ['Rotated values; new scans show no credential-pattern URLs.'],
      refs: ['https://cwe.mitre.org/data/definitions/598.html'],
    },
  },
  'insecure-cookie': {
    key: 'insecure-cookie',
    title: 'Session cookie missing Secure/HttpOnly flags',
    execSummary: 'Cookies without Secure/HttpOnly can be stolen by script injection or sent over unencrypted connections — the classic session-hijacking path.',
    generic: {
      owner: 'Application developer',
      effort: 'S',
      steps: [
        { title: 'Set Secure, HttpOnly, and SameSite=Lax (or Strict) on every session cookie in the application framework.' },
        { title: 'Ensure HTTPS is enforced first — Secure cookies require TLS.' },
      ],
      verify: ['curl -sI shows Set-Cookie with Secure; HttpOnly; SameSite.'],
      refs: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
    },
  },
  'dmarc-missing': {
    key: 'dmarc-missing',
    title: 'No DMARC policy published',
    execSummary: 'Anyone can send email that looks like it comes from your domain today. DMARC is the industry-standard defense; without it, phishing using your domain works against customers, staff, and partners.',
    generic: {
      owner: 'DNS / email administrator',
      effort: 'S',
      steps: [
        {
          title: 'Publish a monitoring DMARC record first',
          detail: 'Start with p=none plus a reporting address so you can see every system that sends mail as your domain before you start blocking anything.',
          commands: ['# Add TXT record at _dmarc.<domain>:', '_dmarc.<domain>. TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@<domain>"'],
        },
        { title: 'Review aggregate reports for ~2 weeks; fix any legitimate senders that fail SPF/DKIM alignment.' },
        {
          title: 'Raise to enforcement',
          commands: ['# Once all legitimate mail passes:', '_dmarc.<domain>. TXT "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@<domain>"', '# Finally: p=reject'],
        },
      ],
      verify: ['dig +short TXT _dmarc.<domain> returns the policy; dmarc reports show senders aligned.'],
      refs: ['https://dmarc.org/overview/', 'https://support.google.com/a/answer/2466580'],
    },
  },
  'dmarc-none': {
    key: 'dmarc-none',
    title: 'DMARC policy is monitoring-only',
    execSummary: 'A DMARC record exists but does nothing to stop spoofed mail (p=none / no reporting address). The remaining work is small and mostly automated reporting setup.',
    generic: {
      owner: 'DNS / email administrator',
      effort: 'S',
      steps: [
        { title: 'Add a rua= reporting address if missing.' },
        { title: 'After 2–4 weeks of clean reports (all legitimate senders aligned), move to p=quarantine then p=reject.' },
        { title: 'Consider spf1/fo flags for easier report triage.' },
      ],
      verify: ['dig +short TXT _dmarc.<domain> shows p=quarantine/reject and a rua.'],
      refs: ['https://dmarc.org/overview/'],
    },
  },
  'spf-missing': {
    key: 'spf-missing',
    title: 'No SPF record published',
    execSummary: 'Without SPF, receiving mail servers cannot tell which hosts are allowed to send as your domain — enabling spoofing and hurting deliverability.',
    generic: {
      owner: 'DNS / email administrator',
      effort: 'S',
      steps: [
        {
          title: 'List every legitimate sender',
          detail: 'Include web hosts, marketing platforms (Mailchimp/SendGrid…), and internal mail.',
          commands: ['# TXT record at <domain>:', '<domain>. TXT "v=spf1 ip4:<mail-ip> include:_spf.<provider> -all"'],
        },
        { title: 'Check the record is under 10 DNS lookups (use RFC 4408 checker tools).' },
      ],
      verify: ['dig +short TXT <domain> shows one SPF record ending in -all.'],
      refs: ['https://www.cloudflare.com/learning/email-security/what-is-spf/'],
    },
  },
  'spf-permissive': {
    key: 'spf-permissive',
    title: 'SPF record allows any sender',
    execSummary: 'A trailing +all/?all in SPF means any IP on the internet can pass SPF checks for your domain — the record exists in name only.',
    generic: {
      owner: 'DNS / email administrator',
      effort: 'S',
      steps: [
        { title: 'Replace the end qualifier with -all.' },
        { title: 'Before hard-failing, verify with your mail provider that all senders are already listed.' },
      ],
      verify: ['dig +short TXT <domain> shows "… -all".'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc7208'],
    },
  },
  'mx-starttls': {
    key: 'mx-starttls',
    title: 'Mail server does not advertise STARTTLS',
    execSummary: 'Inbound mail to your domain can be relayed in clear text because your mail server does not offer encryption. Most providers can enable this in a setting or two.',
    generic: {
      owner: 'Email / Microsoft 365 or Google Workspace admin',
      effort: 'S',
      steps: [
        { title: 'Install/enable a valid certificate on the SMTP endpoint (port 25).' },
        { title: 'If the MX is a hosted service, confirm TLS is enforced in its admin console or open a ticket.' },
      ],
      verify: ['openssl s_client -starttls smtp -connect <mx-host> 25 succeeds.'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc8461'],
    },
  },
  'mta-sts': {
    key: 'mta-sts',
    title: 'No MTA-STS / TLS reporting published',
    execSummary: 'MTA-STS and TLS-RPT are how big mail providers enforce encrypted delivery to your domain and tell you when that fails. Low-effort, DNS-and-file-level work.',
    generic: {
      owner: 'Email / DNS administrator',
      effort: 'S',
      steps: [
        {
          title: 'Publish the policy TXT records',
          commands: ['# MTA-STS policy id (rotate on policy change):', '_mta-sts.<domain>. TXT "v=STSv1; id:20260101000000"', '# TLS reporting:', '_smtp._tls.<domain>. TXT "v=TLSRPTv1; rua=mailto:tls-reports@<domain>"'],
        },
        {
          title: 'Serve the policy file',
          detail: 'HTTPS, port 443, path must match:',
          commands: ['https://mta-sts.<domain>/.well-known/mta-sts.txt'],
        },
      ],
      verify: ['openssl/smtp probes show TLS enforced; reports arrive at rua mailbox.'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc8461'],
    },
  },
  'hsts-missing': {
    key: 'hsts-missing',
    title: 'HSTS missing or weak',
    execSummary: 'HSTS tells browsers to refuse plain HTTP for your domain. It is a one-line header and protects against downgrade and cookie-theft attacks.',
    generic: {
      owner: 'Web developer / DevOps',
      effort: 'S',
      steps: [
        { title: 'Confirm HTTPS works on the apex and all subdomains first.' },
        {
          title: 'Add the header at the edge or application',
          commands: ['add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;  # nginx', 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"  # Apache'],
        },
      ],
      verify: ['curl -sI https://<target>/ shows Strict-Transport-Security with max-age >= 15552000.'],
      refs: ['https://owasp.org/www-project-secure-headers/'],
    },
  },
  'csp-weak': {
    key: 'csp-weak',
    title: 'Content-Security-Policy missing or weak',
    execSummary: 'CSP is the strongest browser-side mitigation against injected scripts. A report-only or unsafe policy leaves most of the protection on the table.',
    generic: {
      owner: 'Web developer',
      effort: 'M',
      steps: [
        { title: 'Start with report-only and collect violations for a week.' },
        { title: 'Remove unsafe-inline/unsafe-eval, use nonces or hashes, and set object-src \'none\' and base-uri \'self\'.' },
        { title: 'Promote the policy to an enforcing Content-Security-Policy header.' },
      ],
      verify: ['Response includes an enforcing CSP; browser console shows no violations on key pages.'],
      refs: ['https://owasp.org/www-project-secure-headers/'],
    },
  },
  'mixed-content': {
    key: 'mixed-content',
    title: 'Mixed content loaded over HTTP',
    execSummary: 'An HTTPS page loading HTTP assets can be blocked by browsers or tampered with in transit. Every asset should use HTTPS.',
    generic: {
      owner: 'Web developer',
      effort: 'S',
      steps: [{ title: 'Replace hard-coded http:// asset URLs with https:// or protocol-relative URLs served over HTTPS.' }],
      verify: ['Browser console shows no mixed-content warnings.'],
      refs: ['https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content'],
    },
  },
  'missing-sri': {
    key: 'missing-sri',
    title: 'Third-party scripts lack Subresource Integrity',
    execSummary: 'SRI pins a third-party script or stylesheet to a known hash so a compromised CDN cannot silently alter it.',
    generic: {
      owner: 'Web developer',
      effort: 'S',
      steps: [{ title: 'Add integrity and crossorigin attributes to third-party script/style tags where the provider publishes hashes.' }],
      verify: ['View source shows integrity hashes on third-party assets; the page still loads.'],
      refs: ['https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity'],
    },
  },
  'robots-disclosure': {
    key: 'robots-disclosure',
    title: 'robots.txt discloses sensitive paths',
    execSummary: 'robots.txt is public. Listing admin or backup paths tells attackers exactly where to look, and it is not an access control.',
    generic: {
      owner: 'Web developer / DevOps',
      effort: 'S',
      steps: [{ title: 'Remove sensitive paths from robots.txt and enforce authentication/authorization on them instead.' }],
      verify: ['robots.txt no longer lists admin/backup paths; direct requests are denied.'],
      refs: ['https://www.rfc-editor.org/rfc/rfc9309'],
    },
  },
  'security-txt': {
    key: 'security-txt',
    title: 'No security.txt disclosure policy',
    execSummary: 'A security.txt file gives researchers a clear way to report vulnerabilities instead of guessing or going public.',
    generic: {
      owner: 'Security / DevOps',
      effort: 'S',
      steps: [{ title: 'Publish /.well-known/security.txt with Contact, Expires, and Policy fields.' }],
      verify: ['https://<target>/.well-known/security.txt returns 200 with at least Contact and Expires.'],
      refs: ['https://www.rfc-editor.org/rfc/rfc9116'],
    },
  },
  'caa-missing': {
    key: 'caa-missing',
    title: 'No CAA records',
    execSummary: 'CAA restricts which certificate authorities may issue certificates for your domain, blocking mis-issuance.',
    generic: {
      owner: 'DNS administrator',
      effort: 'S',
      steps: [{ title: 'Publish CAA records for your CA and an iodef contact.', commands: ['<domain>. CAA 0 issue "letsencrypt.org"', '<domain>. CAA 0 iodef "mailto:security@<domain>"'] }],
      verify: ['dig CAA <domain> returns the expected issue and iodef records.'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc8659'],
    },
  },
  'dkim-missing': {
    key: 'dkim-missing',
    title: 'No DKIM key found on common selectors',
    execSummary: 'DKIM cryptographically signs outbound mail. DMARC alignment is much stronger when DKIM is configured.',
    generic: {
      owner: 'Email / DNS administrator',
      effort: 'S',
      steps: [{ title: 'Confirm the selector used by your mail provider, then publish the public key at <selector>._domainkey.<domain>.' }],
      verify: ['dig TXT <selector>._domainkey.<domain> returns a v=DKIM1 record with a non-empty p= key.'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc6376'],
    },
  },
  'dnssec-missing': {
    key: 'dnssec-missing',
    title: 'DNSSEC is not enabled',
    execSummary: 'DNSSEC signs DNS answers so resolvers can detect tampering and cache-poisoning attempts.',
    generic: {
      owner: 'DNS administrator / registrar',
      effort: 'M',
      steps: [{ title: 'Enable DNSSEC at the DNS provider, then publish the DS record at the registrar.' }],
      verify: ['dig +dnssec <domain> DNSKEY returns keys and the resolver sets the AD bit.'],
      refs: ['https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en'],
    },
  },
  'php2shell': {
    key: 'php2shell',
    title: 'PHP2Shell: unauthenticated remote code execution in PHP core',
    execSummary:
      'The deployed PHP runtime is below the fixed release for PHP2Shell (CVE-2026-109618 / CVE-2026-109619). An unauthenticated attacker can run code as the PHP process account. Patching is the only complete fix; configuration changes reduce specific paths but do not close the vulnerability.',
    generic: {
      owner: 'DevOps / platform engineer',
      effort: 'S',
      steps: [
        {
          title: 'Confirm the deployed branch and version',
          detail: 'Check every PHP runtime that serves traffic, including containers and host packages.',
          commands: ['php -v', 'php-fpm -v'],
        },
        {
          title: 'Upgrade to the fixed release for the branch',
          detail: 'Fixed releases: PHP 8.2.35, 8.3.36, 8.4.27, 8.5.12. EOL branches (5.x-8.1.x) have no upstream fix and should be upgraded to a supported branch.',
          commands: [
            '# Debian/Ubuntu example for PHP 8.4',
            'sudo apt-get update && sudo apt-get install --only-upgrade php8.4-fpm php8.4-cli',
            '# RHEL/AlmaLinux example',
            "sudo dnf upgrade 'php*'",
          ],
        },
        {
          title: 'Restart every PHP worker',
          detail: 'The fix only takes effect after all PHP workers are restarted. Restart containers and rolling workers too.',
          commands: ['sudo systemctl restart php8.4-fpm'],
        },
        {
          title: 'Preserve logs and check for compromise',
          detail: 'Retain PHP and web-server logs, then look for new web shells, unexpected cron jobs, or newly created accounts tied to the PHP process.',
        },
      ],
      verify: [
        'php -v reports a fixed release for the deployed branch.',
        'Every PHP worker and container reports the same fixed version.',
        'curl -sI https://<host> shows no PHP/8.2.34 (or older) version banner if X-Powered-By is exposed.',
      ],
      refs: [
        'https://www.php.net/archive/2026.php#2026-10-21-5',
        'https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w',
        'https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp',
      ],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / platform engineer',
        effort: 'S',
        steps: [
          { title: 'Upgrade the PHP-FPM package to the fixed release for the deployed branch.' },
          { title: 'Restart PHP-FPM and reload nginx.', commands: ['sudo systemctl restart php8.4-fpm', 'sudo nginx -t && sudo systemctl reload nginx'] },
          { title: 'Confirm the version inside the FPM pool/container.', commands: ['php-fpm -v'] },
        ],
        verify: ['php-fpm -v reports the fixed release; nginx reload succeeds.'],
        refs: ['https://www.php.net/archive/2026.php#2026-10-21-5'],
      },
      apache: {
        owner: 'DevOps / platform engineer',
        effort: 'S',
        steps: [
          { title: 'Upgrade PHP and the Apache module or PHP-FPM package to the fixed release.' },
          { title: 'Restart Apache and every PHP worker.', commands: ['sudo systemctl restart apache2', 'sudo systemctl restart php8.4-fpm'] },
          { title: 'Prefer PHP-FPM over mod_php where possible.', detail: 'PHP identifies mod_php as the highest-risk deployment for PHP2Shell.' },
        ],
        verify: ['php -v reports the fixed release; Apache and PHP-FPM restarted cleanly.'],
        refs: ['https://www.php.net/archive/2026.php#2026-10-21-5'],
      },
    },
  },
  'cert-distrusted-ca': {
    key: 'cert-distrusted-ca',
    title: 'Certificate chains to a distrusted or compromised CA',
    execSummary:
      'Browsers and major OS/container trust stores have distrusted this CA or intermediate (e.g. eMudhra/emSign Oct–Nov 2026, Entrust, Chunghwa/NetLock). Visitors and API clients will fail TLS verification until the certificate is replaced.',
    generic: {
      owner: 'DevOps / security lead',
      effort: 'S',
      steps: [
        { title: 'Issue a replacement certificate from an actively trusted public CA', commands: ['certbot certonly --nginx -d <domain>  # or ACME / DigiCert / Sectigo / SSL.com'] },
        { title: 'Deploy the new fullchain certificate and reload the TLS terminator.' },
        { title: 'Update container/OS ca-certificates and certifi bundles on internal callers.' },
      ],
      verify: ['openssl s_client -connect <host>:443 -servername <host> -verify_return_error </dev/null exits 0.'],
      refs: ['https://ccadb.org/'],
    },
  },
  'cert-chain-invalid': {
    key: 'cert-chain-invalid',
    title: 'Incomplete or untrusted TLS certificate chain',
    execSummary:
      'The server is missing intermediate CA certificates or serving an untrusted chain. Browsers may paper over this via AIA fetching, while mobile apps, curl, and API clients fail outright.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Serve the full chain (leaf + intermediate CA bundle), not just the leaf certificate.' },
      ],
      verify: ['openssl s_client -connect <host>:443 -servername <host> -verify_return_error </dev/null succeeds.'],
      refs: ['https://whatsmychaincert.com/'],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Point ssl_certificate to fullchain.pem',
            commands: ['ssl_certificate /etc/letsencrypt/live/<domain>/fullchain.pem;', 'nginx -t && systemctl reload nginx'],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -servername <host> -verify_return_error </dev/null succeeds.'],
        refs: ['https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate'],
      },
      apache: {
        owner: 'DevOps / sysadmin',
        effort: 'S',
        steps: [
          {
            title: 'Include fullchain.pem (Apache 2.4.8+)',
            commands: ['SSLCertificateFile /etc/letsencrypt/live/<domain>/fullchain.pem', 'apachectl configtest && systemctl reload apache2'],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -servername <host> -verify_return_error </dev/null succeeds.'],
        refs: ['https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslcertificatefile'],
      },
    },
  },
  'cert-hostname-mismatch': {
    key: 'cert-hostname-mismatch',
    title: 'TLS certificate hostname / SAN mismatch',
    execSummary: 'The presented certificate does not list this hostname in its Subject Alternative Names (SAN), causing immediate browser/TLS errors.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Re-issue the certificate with all active hostnames (apex + www + subdomains) in the SAN list.', commands: ['certbot --nginx -d <domain> -d www.<domain>'] },
        { title: 'Check SNI virtual host defaults so requests do not fall back to the wrong vhost certificate.' },
      ],
      verify: ['openssl s_client -connect <host>:443 -servername <host> | openssl x509 -noout -ext subjectAltName lists <host>.'],
      refs: ['https://datatracker.ietf.org/doc/html/rfc6125'],
    },
  },
  'cert-short-lived-readiness': {
    key: 'cert-short-lived-readiness',
    title: 'Certificate lifespan incompatible with 2026–2029 short-lived schedule',
    execSummary:
      'CA/Browser Forum Ballot SC-081v3 dropped maximum certificate validity to 200 days in March 2026, 100 days in March 2027, and 47 days in March 2029. Long-lived or manually renewed certificates will break or cause outages without ACME/CLM automation.',
    generic: {
      owner: 'DevOps / platform engineer',
      effort: 'M',
      steps: [
        {
          title: 'Adopt automated ACME or CLM renewal',
          detail: 'Replace manual certificate uploads with Certbot, Caddy, acme.sh, or cloud-managed certificates.',
          commands: ['certbot --nginx -d <domain>', 'systemctl status certbot.timer'],
        },
        { title: 'Enable zero-downtime reload hooks', detail: 'Ensure renewal automatically triggers nginx/Apache/HAProxy reload.' },
        { title: 'Lower expiry alert thresholds', detail: 'Alert at ~33% remaining lifespan (e.g. 14d for 47d certs, 21d for 90d certs).' },
      ],
      verify: ['New certificate validity is <= 90 days and dry-run renewal succeeds: certbot renew --dry-run.'],
      refs: ['https://cabforum.org/working-groups/server/baseline-requirements/requirements/'],
    },
  },
  'cert-client-auth-eku': {
    key: 'cert-client-auth-eku',
    title: 'Public TLS certificate includes deprecated clientAuth EKU',
    execSummary:
      'Chrome Root Program policy prohibits public CAs from issuing server certificates with id-kp-clientAuth (1.3.6.1.5.5.7.3.2). Public CAs including Let\'s Encrypt, DigiCert, and Sectigo have retired clientAuth issuance; mTLS relying on public certs will break on renewal.',
    generic: {
      owner: 'Security / platform architect',
      effort: 'M',
      steps: [
        { title: 'Audit whether any service-to-service mTLS, VPN, or device workflow uses this public certificate as a client identity.' },
        { title: 'Deploy a private PKI (e.g. Smallstep step-ca, HashiCorp Vault PKI, AWS Private CA) for all clientAuth / mTLS certificates.' },
        { title: 'Keep public ACME/CA certificates strictly serverAuth-only for HTTPS traffic.' },
      ],
      verify: ['Public HTTPS cert only advertises TLS Web Server Authentication; mTLS clients authenticate against the private CA.'],
      refs: ['https://letsencrypt.org/docs/profiles/'],
    },
  },
  'cert-weak-crypto': {
    key: 'cert-weak-crypto',
    title: 'Weak TLS certificate key size or signature algorithm',
    execSummary: 'Keys smaller than RSA 2048-bit (or EC 256-bit) or SHA-1/MD5 signatures are rejected by modern clients and violate current cryptographic standards.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Generate an ECDSA P-256 (or RSA 3072-bit) key and re-issue the certificate with SHA-256 or stronger.', commands: ['certbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d <domain>'] },
      ],
      verify: ['openssl x509 -noout -text shows Public Key >= 256-bit EC or >= 2048-bit RSA and sha256/ecdsa signature.'],
      refs: ['https://wiki.mozilla.org/Security/Server_Side_TLS'],
    },
  },
  'cert-ocsp-must-staple': {
    key: 'cert-ocsp-must-staple',
    title: 'Deprecated OCSP Must-Staple extension present',
    execSummary: 'Major CAs and browsers have deprecated OCSP in favor of CRLite and short-lived certificates. Leaving Must-Staple enabled risks hard client failures if OCSP responders are retired.',
    generic: {
      owner: 'DevOps / sysadmin',
      effort: 'S',
      steps: [
        { title: 'Remove --must-staple (or tls_feature status_request) from your ACME/certbot config and re-issue.' },
      ],
      verify: ['Certificate no longer contains TLS Feature (1.3.6.1.5.5.7.1.24).'],
      refs: ['https://letsencrypt.org/2024/12/05/ending-ocsp/'],
    },
  },
  'tls-modern-upgrade': {
    key: 'tls-modern-upgrade',
    title: 'Upgrade TLS stack for TLS 1.3 and post-quantum readiness',
    execSummary:
      'Enabling TLS 1.3 and modernizing the TLS termination library (e.g. OpenSSL 3.5+ with hybrid PQC X25519MLKEM768) improves handshake latency, forward secrecy, and readiness against harvest-now-decrypt-later threats.',
    generic: {
      owner: 'DevOps / infrastructure engineer',
      effort: 'M',
      steps: [
        { title: 'Enable TLS 1.3 on the reverse proxy or CDN edge.' },
        { title: 'Upgrade the host OS/OpenSSL runtime to OpenSSL 3.5 LTS+ (or 4.x) to support hybrid PQC key exchange (X25519MLKEM768).' },
      ],
      verify: ['openssl s_client -connect <host>:443 -tls1_3 negotiates TLSv1.3 cleanly.'],
      refs: ['https://wiki.mozilla.org/Security/Server_Side_TLS', 'https://csrc.nist.gov/projects/post-quantum-cryptography'],
    },
    stacks: {
      nginx: {
        owner: 'DevOps / infrastructure engineer',
        effort: 'S',
        steps: [
          {
            title: 'Enable TLS 1.3 and modern groups in nginx',
            commands: ['ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;  # requires OpenSSL 3.5+', 'nginx -t && systemctl reload nginx'],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -tls1_3 succeeds.'],
        refs: ['https://nginx.org/en/docs/http/ngx_http_ssl_module.html'],
      },
      apache: {
        owner: 'DevOps / infrastructure engineer',
        effort: 'S',
        steps: [
          {
            title: 'Enable TLS 1.3 in Apache mod_ssl',
            commands: ['SSLProtocol -all +TLSv1.2 +TLSv1.3', 'apachectl configtest && systemctl reload apache2'],
          },
        ],
        verify: ['openssl s_client -connect <host>:443 -tls1_3 succeeds.'],
        refs: ['https://httpd.apache.org/docs/current/mod/mod_ssl.html'],
      },
    },
  },
  'openssl-upgrade': {
    key: 'openssl-upgrade',
    title: 'Upgrade OpenSSL for December 2026 advisories & EOL branches',
    execSummary:
      'The exposed banner reports an OpenSSL branch that is end-of-life (3.4 / 3.6 / <= 3.1) or below the December 1, 2026 security releases (3.5.10, 4.0.4, 4.1.1) fixing handshake memory DoS and ASN.1/ECH flaws.',
    generic: {
      owner: 'DevOps / platform engineer',
      effort: 'M',
      steps: [
        { title: 'Check installed OpenSSL and distribution backport status', commands: ['openssl version -a', 'apt-cache policy openssl libssl3  # or rpm -q --changelog openssl'] },
        { title: 'Upgrade to OpenSSL 3.5.10+, 4.0.4+, or 4.1.1+ (or the distro-patched equivalent) and restart TLS services.' },
      ],
      verify: ['openssl version reports a patched/supported branch and nginx/Apache have been restarted.'],
      refs: ['https://openssl-library.org/news/secadv/'],
    },
  },
};
