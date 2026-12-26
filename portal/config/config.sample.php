<?php
/**
 * 8 West IT RMM — configuration sample.
 *
 * COPY this file to config.php and fill in real values.
 * Keep config.php OUT of the web root and OUT of git (.gitignore covers it).
 *
 * On HostGator: create the MySQL DB + user in cPanel > MySQL Databases,
 * then paste those credentials below.
 */

return [
    // AI staff is on as soon as its migration is installed; this block is optional.
    // 'enabled' => false stops all unattended Westy work (the S1 Stop switch).
    // 'caps' can only LOWER the caps an administrator saves in Westy settings, never raise them,
    // so leave 'caps' out unless you want a ceiling the page cannot exceed. Spend is in micro-USD
    // (1000000 = $1).
    'ai_staff' => [
        'enabled' => true,
        'caps' => [
            'case_micro_usd' => 1000000,
            'client_month_micro_usd' => 20000000,
            'tenant_day_micro_usd' => 10000000,
            'device_day_actions' => 3,
            'client_day_actions' => 10,
            'tenant_day_actions' => 30,
        ],
    ],
    'westy_supervisor' => [
        'enabled' => true,
        'digest_recipients' => [], // Optional staff addresses for tenant 1. By default each tenant uses its own alert recipients.
        'digest_hour_utc' => 15,
        'recurrence_hours' => 24,
        'fault_lookback_hours' => 24,
        'spike_agents' => 3,
    ],
    // Verified ID signups only; existing dispatch switches/transports remain required.
    'customer_signup' => [
        'enabled' => false,
        'database_config_path' => null, // Root-readable mode 0600, dedicated milepost_signup_worker.
    ],
    // --- Database (from cPanel > MySQL Databases) ---
    'db' => [
        'host' => 'localhost',
        'port' => '',                      // leave blank for default 3306
        'name' => 'youracct_8westrmm',     // cPanel prefixes with your account name
        'user' => 'youracct_rmm',
        'pass' => 'CHANGE_ME_STRONG_PASSWORD',
        'charset' => 'utf8mb4',
    ],

    // --- App ---
    // Random 64-char secret used to sign sessions / tokens. Generate with:
    //   php -r "echo bin2hex(random_bytes(32));"
    // Changing app_secret ends every MSI enrollment code in downloaded installers, ENROLLTOKEN= deployment commands and MSI-installed computers. Read docs/security/SERVICE_SECRET_ROTATION_RUNBOOK.md section 7 first.
    'app_secret' => 'CHANGE_ME_64_HEX_CHARS',
    // 'enroll_refresh_recorded_before' => 'YYYY-MM-DD HH:MM:SS', // UTC. See docs/security/SERVICE_SECRET_ROTATION_RUNBOOK.md section 7.

    // Public base URL of the portal (used in the agent installer config).
    'base_url' => 'https://support.8westit.com',

    // Require HTTPS for all portal + API traffic (leave true in production).
    'force_https' => true,

    // Administrator file transfers default to on for supported Windows agents in every tenant.
    // Set enabled to false to stop transfers. Storage must be private. See docs/FILE_TRANSFER.md.
    'file_transfer' => [
        'enabled' => true,
        'storage_dir' => '/srv/8west/apps/milepost/file-transfers',
    ],

    // Let repeatedly refused legacy Windows agents wait three days between enrollment attempts.
    // Set false to return the ordinary refusal instead. Defaults to true when omitted.
    'enroll_refusals' => ['park_old_agents' => true],

    // --- Windows installer delivery ---
    // With no core catalog pin, 'legacy' (the default) serves no Windows installer. Set 'immutable'
    // to issue signed setup links for the .cmd bootstrap. It uses a short-lived ticket to fetch and
    // verify the installer before running it. With a core catalog pin, setup links serve the verified
    // core MSI in either mode and the .cmd remains available under Other options.
    // Agent updates without a catalog pin still use the release-pinned agent-template-<variant>.msi.
    'installer_delivery' => [
        'mode'                       => 'legacy',        // 'immutable' enables Windows setup without a core catalog
        'install_ticket_ttl_seconds' => 14400,           // install-ticket lifetime; HARD max 14400 (4 hours)
        'require_authenticode'       => false,           // when true, the bootstrap fails closed unless the
                                                         //   MSI is Authenticode-valid with an allowed signer
        'expected_publisher'         => '8 West Ventures, LLC', // required signer subject substring (when required; matches the issued Trusted Signing subject CN/O)
        'allowed_thumbprints'        => [],              // allowed 40-hex signer thumbprints (when required)
        // 'core_catalog_sha256' => '',   // SHA-256 of installers/windows-package-catalog-v2.json
        // Omit until the catalog and installers/packages/<source_commit>/core/agent-template-core.msi are published.
    ],

    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false, the public macOS installer endpoint
    // (public/mac-install.php) does not exist: every request fails closed with a generic 404, and the
    // Add-Computers page shows no Mac one-liner. Flipping it ON is a release — it exposes a new public
    // download surface (the Mac M1 presence/inventory/readiness agent). The one-liner it serves carries only
    // a signed share token; the enrollment key is delivered solely over a short-lived ticket, never in the
    // URL. Requires the arch binaries to be present in APP_ROOT/installers/mac/ (placed out-of-band, like
    // the Windows MSI templates).
    'mac_agent' => [
        'enabled'        => false,  // master gate for the macOS installer endpoint + Add-Computers one-liner
        // REQUIRED when enabled. Pin the exact reviewed build artifacts placed in installers/mac/.
        // Generate with: shasum -a 256 milepost-agent-arm64 (and milepost-agent-amd64).
        'sha256_arm64'   => '',
        'sha256_amd64'   => '',
        // OPTIONAL Westy Companion zip pin, set by tools/mac-release; empty = agent only.
        'companion_sha256' => '',
    ],

    // Mac Remote In verification lifetime. A successful unattended test keeps a Mac enabled until its
    // remote setup changes, for at most 30 days (720 hours). Set 1-720 to shorten it (24 = one day).
    'remote_access' => [
        'mac_verification_max_age_hours' => 720,
    ],

    // HARD KILL-SWITCH — DEFAULT OFF. Linux L1 provides heartbeat, bounded inventory, and read-only
    // host health only: no remote session, shell, package changes, service actions, or reboot jobs.
    // Enabling delivery also requires both reviewed Debian packages to be placed out-of-band at
    // APP_ROOT/installers/linux/milepost-agent-{amd64,arm64}.deb and both exact SHA-256 pins below.
    // Merging agent code is not authorization to enable this public release surface.
    'linux_agent' => [
        'enabled'       => false,
        'package_version' => '0.1.0-1',
        'sha256_amd64'  => '',
        'sha256_arm64'  => '',
    ],

    // --- RustDesk self-hosted relay (your $5 VPS) ---
    // Agents are configured to use this relay; the portal deep-links into it.
    'rustdesk' => [
        'relay_host' => 'relay.8westit.com', // VPS hostname or IP running hbbs/hbbr
        'relay_key'  => 'PASTE_RUSTDESK_PUBLIC_KEY', // contents of id_ed25519.pub from the VPS
    ],

    // --- Controlled RustDesk client updates (OFF by default) ---
    // Admin-approved, pinned upgrades only: the device page's "Update RustDesk" button
    // queues a rustdesk_update job carrying exactly this version/url/sha256; the agent
    // (1.6.0+) refuses a hash mismatch, skips active sessions, preserves the endpoint's
    // ID + permanent password, and fails the job if the installed version doesn't match
    // afterwards. Canary first: push to one device, verify, then roll on.
    // Get the hash of a downloaded installer with:  Get-FileHash rustdesk-x.y.z-x86_64.exe
    'rustdesk_update' => [
        'enabled'        => false,
        'target_version' => '',   // e.g. '1.4.8'
        'installer_url'  => '',   // https:// URL of the EXACT reviewed installer exe
        'sha256'         => '',   // 64-char hex SHA-256 of that file (required)
    ],

    // --- Milepost real-time backend integration (Phase 1) ---
    // Shared secret used to authenticate the VPS real-time backend <-> this portal.
    // MUST be byte-identical to the backend's MILEPOST_SERVICE_SECRET. Generate with:
    //   openssl rand -hex 32
    'service_secret'        => 'CHANGE_ME_64_HEX',
    'service_replay_window' => 300,                    // seconds; ±skew allowed on service calls

    // --- 8 West ID -> Milepost automated MSP tenant provisioning ---
    // Separate from the real-time service secret. The retired browser Stage-B switch no longer exists.
    // DEFAULT OFF. Requires pool mode, a dedicated 64-hex secret shared only with 8 West ID, a
    // timestamped HMAC, and a single-use nonce. Creating the receipt table does not open this gate.
    'tenant_provisioning' => [
        'enabled'       => false,
        'secret'        => 'CHANGE_ME_64_HEX',
        'replay_window' => 300,
    ],

    // --- Milepost -> Logbook read-only export (A03-F08) ---
    // Its own credential, NOT service_secret: Logbook is a second consumer with a different blast
    // radius, and a leak of one must not surrender the other channel. DEFAULT OFF; while 'enabled'
    // is anything but exactly true, /api/svc/logbook_export.php answers 503 before parsing anything.
    // Generate the secret ON THE SERVER and share it only with Logbook:  openssl rand -hex 32
    // 'tenant_id' is the ONE local Milepost tenant this credential may read. 'suite_tenant_id' is
    // that MSP's permanent, unique 8 West ID tenant id; it is returned so Logbook can bind the
    // response to the signed-in MSP without trusting a mutable slug. Neither may come from the
    // request body. The endpoint writes its replay nonce and one audit row, and nothing else.
    'logbook_export' => [
        'enabled'         => false,
        'secret'          => 'CHANGE_ME_64_HEX',
        'replay_window'   => 300,
        'tenant_id'       => 1,
        'suite_tenant_id' => 1,
    ],

    // --- Milepost -> Coastmark current device-count evidence for draft billing ---
    // Dedicated credential; never reuse Logbook, real-time or identity secrets. Pool-only.
    // tenant_id is local query scope; suite_tenant_id is the permanent 8 West ID organization ID.
    // Both must be verified before activation. No tenant or historical period comes from the body.
    'coastmark_billing_export' => [
        'enabled'         => false,
        'secret'          => 'CHANGE_ME_64_HEX',
        'replay_window'   => 300,
        'tenant_id'       => 0,
        'suite_tenant_id' => 0,
    ],

    // --- 8 West ID suite SSO (Phase 1: signed suite cookie from id.8westit.com) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false the portal ignores the
    // suite cookie entirely (lib/auth.php suite_sso_attempt() returns immediately).
    // User mapping: username == email local-part; unknown users are auto-provisioned
    // (8 West ID is the master user list). House owner/admin and MSP owner/admin map
    // to admin; house tech and msp_tech map to tech. msp_viewer and every client_* role are denied.
    'suite_sso' => [
        'enabled'     => false,
        'issuer'      => 'https://id.8westit.com',
        // Legacy identity-token key. Required only while HS256 remains in
        // token_algorithms; remove this field after the accepted RS256-only drain.
        'sso_secret'  => 'CHANGE_ME_96_HEX',
        // Always required, including in RS256-only mode. This purpose-specific
        // field verifies the issuer's HMAC-signed authorization feed and is never
        // used to verify or mint an identity token. During the legacy overlap its
        // value is byte-identical to the issuer's authorization-feed HMAC key.
        'authorization_feed_secret' => 'CHANGE_ME_96_HEX',
        'cookie_name' => 'ewid_token',
        // Deploy with both algorithms, flip ID, then leave RS256 only after
        // the eight-hour legacy-token drain. After contraction, remove sso_secret
        // but KEEP authorization_feed_secret so request-time access stays verifiable.
        'token_algorithms' => ['HS256'],
        'jwks_url' => 'https://id.8westit.com/.well-known/jwks.json',
        // Pre-provision 0700 for the isolated Milepost process UID; cache files are 0600.
        'jwks_cache_path' => '/var/cache/8west/milepost/jwks.json',
        // Checked at suite admission and on every SSO-authenticated request.
        // A signed legacy feed remains compatible until the issuer publishes
        // its authoritative authorizations inventory. Network/signature
        // failures may reuse only a still-valid signed snapshot (15m max).
        'revocation_url' => 'https://id.8westit.com/suite-revocations.php',
        'revocation_cache_path' => '/var/cache/8west/milepost/suite-revocations-v2.json',
        // compat | strict. Deploy consumers on compat first: observing either
        // v2 inventory field creates a no-downgrade cache latch. After the
        // issuer rollout is accepted, set strict so legacy is refused even if
        // that cache is later deleted or the host is rebuilt.
        'session_version_mode' => 'compat',
        // off | report | enforce. Keep report until the suite-wide rollout gate.
        'mfa_policy_mode' => 'report',
        'mfa_max_age' => 2592000,
    ],

    'realtime' => [
        'enabled'      => true,
        'backend_url'  => 'https://rt.8westit.com',    // portal -> backend /internal/* base
        'agent_ws_url' => 'wss://rt.8westit.com/agent', // advertised to agents via enroll/heartbeat
        // Phase 6.4: the BROWSER-facing WSS route for the interactive terminal (spec §4). Used by
        // terminal.php's JS; when absent it derives from agent_ws_url by swapping /agent for /term.
        'term_ws_url'  => 'wss://rt.8westit.com/term',
        'dispatch_timeout_ms' => 4000,                 // portal HTTP timeout to the backend
    ],

    // --- Agent auto-update (self-update / targeted push) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false no Windows agent receives an update.
    // Publish only a reviewed signed release and its trusted digest; code merges do not publish.
    // Automatic is the default once enabled: eligible unheld computers update on check-in.
    // Existing explicit fleet_wide=false stays canary mode until an administrator activates it.
    // Durable per-device holds override both automatic mode and one-release target selections.
    // Apply the agent_update_policy migration and seed intentional exceptions BEFORE activation.
    // enabled=false is the emergency stop for Windows directives/downloads and native updates;
    // fleet_wide=false pauses automatic admission while permitting explicit administrator requests.
    // Native automatic jobs also require their existing approved client scope, advertised native
    // update capability, and verified signed platform/architecture releases. Old clients need bootstrap.
    // See docs/AGENT_AUTOMATIC_UPDATES.md for rollout, in-flight boundaries and recovery.
    // Version-INCREASE-ONLY: agents only update when target > current. Recovery from a bad build
    // is FIX-FORWARD (ship a higher good version) — there is no auto-rollback.
    //
    // EnrollKey PRESERVED across auto-update (was a caveat through 1.1.5; fixed + validated live 1.1.6 -> 1.1.7):
    //   agent_update.php still streams the UNPATCHED template MSI so its SHA-256 matches the pin
    //   the agent verifies. That MSI carries the build placeholder ('8WESTIT-ENROLLKEY-PLACEHOLDER-...')
    //   in its ENROLLKEY.
    //   But the installer no longer clobbers a real registry key with it: Product.wxs runs a
    //   RegistrySearch (Property EXISTINGENROLLKEY, Bitness="always64" so it reads the 64-bit hive that
    //   cmpRegConfig writes) plus a SetProperty that overrides ENROLLKEY with the existing key ONLY when
    //   the incoming key is the placeholder. So a MajorUpgrade keeps HKLM\SOFTWARE\8WestIT\Agent\EnrollKey
    //   intact. Fresh installs using
    //   `msiexec ENROLLKEY=<real>` are unaffected (their key != placeholder). On the normal path nothing
    //   re-enrolls anyway: identity + bearer token live in state.json (untouched by the MSI). And it is now
    //   SAFE to reset/revoke an auto-updated agent's token — on the next HTTP 401 it clears the token and
    //   re-enrolls with its real registry EnrollKey, which passes enroll.php's /^[a-f0-9]{64}$/i check (no
    //   manual reinstall from download.php needed).
    // TRUST ANCHOR (required to enable): 'expected_sha256' pins the RELEASE hash of each template
    // MSI. The portal NEVER advertises or serves an update whose on-disk bytes do not match the pin
    // here — it fails closed (no directive, 404 on the pull). This is what makes a tampered/swapped
    // installers/agent-template-*.msi harmless: the advertised hash is no longer self-computed over
    // whatever file happens to be there. Compute the pin ONCE at template upload time, on known-good
    // bytes:  sha256sum portal/installers/agent-template-<variant>.msi   (or `certutil -hashfile
    // <file> SHA256` on Windows). Leave a variant '' to keep that variant unservable. Enabling
    // auto-update without a valid pin for the active variant simply never advertises anything.
    'agent_update' => [
        'enabled'        => false,  // master gate; false = nobody updates
        'target_version' => '',     // template or v1 package version; empty stops that track
        // 'core_target_version' => '1.29.0', // remove to stop core offers immediately; must match the pinned v2 catalog
        // Core MSI must be under 30,000,000 bytes for 1.28.x, under 60,000,000 for 1.29.0 and later.
        'variant'        => 'lite', // 'lite' | 'full' — which template MSI agents pull
        'fleet_wide'     => true,   // automatic default for eligible UNHELD devices; false = explicit canary/manual
        'expected_sha256' => [
            'lite' => '',           // 64-hex sha256 of agent-template-lite.msi (release-pinned)
            'full' => '',           // 64-hex sha256 of agent-template-full.msi (release-pinned)
        ],
    ],

    // --- Telemetry / time-series store (Phase 2) ---
    // Retention windows for the metric history maintained by the cron (cron/metrics_rollup.php,
    // run e.g. every 15 min). This whole block is OPTIONAL — the defaults below apply when it is
    // absent. The values MUST satisfy raw_days < hour_days < day_days; the cron refuses to run on
    // an inverted config so it can never prune an aggregate before the tier that feeds it.
    'telemetry' => [
        'raw_days'  => 14,   // 1/min raw samples (powers the 6h/24h/7d device charts)
        'hour_days' => 90,   // hourly rollups
        'day_days'  => 730,  // daily rollups (~2 years)
    ],

    // --- Smart alerting (Phase 2, Step 3) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false, metrics_snapshot.php evaluates NO
    // thresholds and the dispatch cron sends nothing, so importing the alerting migration + shipping
    // the code is a no-op until you flip this (mirrors realtime.enabled / agent_update.enabled).
    //
    // Thresholds themselves are NOT here — they live in policy docs (Alerts > Rules in the UI),
    // inherited Client->Site->Group->Device by lib/policy.php, with a built-in floor in lib/alerts.php
    // so alerting works out-of-the-box. This block is only the DELIVERY + evaluation switch.
    //
    // Channels for this step: in-app (always, when enabled) + email. Leave 'email_to' empty for
    // in-app-only (alerts still open/resolve and show in the portal; no mail is queued). When
    // 'smtp.host' is empty the mailer falls back to PHP mail() (fine for a quick start; real SMTP
    // creds deliver far more reliably from HostGator). Add the 1-min cron for near-real-time MTTA:
    //   * * * * * /usr/local/bin/php /home/qygiabte/public_html/8westit/cron/alerts_dispatch.php
    'alerts' => [
        'enabled'   => false,                       // master gate; false = no evaluation, no delivery
        'email_to'  => [],                          // recipients, e.g. ['ops@8westit.com']; [] = in-app only
        'from'      => 'milepost-alerts@8westit.com',
        'from_name' => 'Milepost Alerts',
        // PREFERRED for Microsoft 365: Graph API delivery (OAuth app-only). Wins over 'smtp' below
        // when all four fields are set; works with Entra security defaults ON (which BLOCK basic-auth
        // SMTP: "535 5.7.139 ... locked by your organization's security defaults policy") and is
        // unaffected by Microsoft's basic-auth retirement (default-off end of Dec 2026). One-time
        // setup: a single-tenant Entra app registration + client secret, then Exchange Online RBAC for
        // Applications: create the service-principal pointer, an exact-mailbox management scope, and an
        // `Application Mail.Send` role assignment constrained to that scope. Do NOT also grant tenant-wide
        // Microsoft Graph `Mail.Send`; Entra API grants and Exchange application RBAC are additive.
        // tenant_id/client_id are non-secret ids from the app Overview page; client_secret is a secret
        // (real config.php only); sender is the one mailbox admitted by the Exchange scope.
        // Verify any time from the admin-only portal page /email_test.php.
        // 'graph' => [
        //     'tenant_id'     => '',   // Directory (tenant) ID
        //     'client_id'     => '',   // Application (client) ID
        //     'client_secret' => '',   // client secret VALUE — real gitignored config.php only
        //     'sender'        => 'milepost@8westit.com',
        // ],
        //
        // Microsoft 365 / Exchange Online SMTP recipe (verified 2026-07): host 'smtp.office365.com',
        // port 587, secure 'tls', user = the FULL mailbox address, pass = the mailbox password,
        // and 'from' above MUST be that same mailbox (or one of its aliases) or Exchange rejects
        // the send. Prerequisite: "Authenticated SMTP" enabled on the mailbox (M365 admin center →
        // user → Mail → Manage email apps). NOTE: Microsoft disables basic-auth SMTP by default at
        // the END OF DEC 2026 (re-enablable per tenant; final removal announced later) — an OAuth /
        // Graph migration is a tracked follow-up in docs/UX_SWEEP_BACKLOG.md #5. Verify delivery
        // any time from the admin-only portal page /email_test.php.
        'smtp' => [
            'host'   => '',        // e.g. 'smtp.office365.com'; empty = use PHP mail()
            'port'   => 587,       // 587 for STARTTLS, 465 for implicit SSL, 25 for none
            'secure' => 'tls',     // 'tls' (STARTTLS) | 'ssl' (implicit) | '' (none)
            'user'   => '',        // e.g. 'missioncontrol@8westit.com' (a plain M365 mailbox login — no Mission Control system involvement)
            'pass'   => '',        // set ONLY in the real gitignored config.php — never committed
        ],
        'max_attempts'      => 5,   // per-delivery send attempts before it is marked failed
        // Offline-alert window (minutes an agent must be unseen before an offline alert opens).
        // OMIT this key to use the built-in default of 4320 (72 h / 3 days — endpoints are routinely
        // off overnight/weekends; sub-day windows drown the feed). Setting it OVERRIDES the built-in
        // default fleet-wide; a policy 'offline' rule overrides both per-scope. The Alerts page
        // header states the effective window and where it comes from.
        // 'offline_after_min' => 4320,

        // Optional outbound webhooks — the dispatch cron POSTs one notification per target for each
        // alert event, alongside email. Each entry: type 'slack'|'discord'|'generic' with an https
        // 'url', OR type 'telegram' with a bot 'token' + 'chat_id'. URLs MUST be https. [] disables.
        // Optional unacked-alert reminder chain (escalation v1) — ABSENT = OFF (the default).
        // When configured, an alert that stays OPEN and UNACKNOWLEDGED past 'after_min' minutes is
        // re-notified through the same outbox (same recipients/channels/backoff); acknowledging it
        // stops the reminders. 'repeat_min' 0 = one reminder only; 'severity' 'critical' (default)
        // or 'any'. Uncomment to turn on:
        // 'escalation' => ['after_min' => 30, 'repeat_min' => 60, 'severity' => 'critical'],
        // To enroll selected existing clients, include 'scope' in escalation:
        // ['tenant_ids'=>[1], 'customer_ids'=>['<immutable customer UUID>'], 'new_tenants_after'=>null].
        // A UTC cutoff admits only new non-house MSP tenants; absent scope keeps legacy behavior.
        //
        // Escalation TIERS (v2, optional): as an unacked alert ages past each tier's 'after_min',
        // that tier's addresses are ADDED to subsequent reminders — the audience only ever widens
        // (base recipients always stay included). Invalid tiers are dropped, never guessed at.
        // 'escalation' => ['after_min' => 30, 'repeat_min' => 60, 'severity' => 'critical', 'tiers' => [
        //     ['after_min' => 120, 'email_to' => ['lead@8westit.com']],
        //     ['after_min' => 480, 'email_to' => ['owner@8westit.com']],
        // ]],
        //
        // Optional baseline-anomaly alerting (Phase 2.3 slice 2) — ABSENT = OFF (the default).
        // Every 15 minutes the dispatch cron compares each device's recent behaviour (last 3 h)
        // with that device's OWN learned baseline (14 days of hourly rollups, hour-of-day aware)
        // and opens a standard alert (rule_key 'baseline:cpu' / 'baseline:mem') while a metric is
        // ANOMALOUS (≥3σ AND ≥15 points off the learned band); it auto-resolves once behaviour is
        // back to normal. Flows through the same alert engine, outbox, reminders, and maintenance
        // windows as every other alert. 'severity' info|warning|critical (default warning);
        // 'metrics' a subset of ['cpu','mem'] (default both). An invalid value turns the whole
        // feature OFF — it never half-runs. Uncomment to turn on:
        // 'baseline' => ['severity' => 'warning', 'metrics' => ['cpu', 'mem']],

        'webhooks' => [
            // ['type' => 'slack',    'url'   => 'https://hooks.slack.com/services/XXX/YYY/ZZZ'],
            // ['type' => 'teams',    'url'   => 'https://prod-XX.westus.logic.azure.com/workflows/...'], // Teams Workflows incoming webhook (Adaptive Card)
            // ['type' => 'discord',  'url'   => 'https://discord.com/api/webhooks/XXX/YYY'],
            // ['type' => 'telegram', 'token' => '123456:ABC-DEF...', 'chat_id' => '-1001234567890'],
            // ['type' => 'generic',  'url'   => 'https://example.com/milepost-hook'],
        ],
    ],

    // --- Service-to-service alert emission (Phase 8.1, Path B) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While false, alert open/resolve paths enqueue
    // nothing and production behaviour is byte-identical. When on, genuine alert
    // lifecycle transitions (threshold, offline sweep, baseline sweep — never
    // reminders or escalations) are frozen into svc_outbox and POSTed, signed with
    // HMAC-SHA256, to Safeharbor's intake by cron/svc_dispatch.php (1-min cron).
    // One direction only: no write-back, no remote commands, no remediation.
    // hmac_secret must match the 'svc.secrets.milepost' value in Safeharbor's
    // server config; both live ONLY in gitignored server config.php files.
    'svc' => [
        'enabled'     => false,                                            // master gate
        'endpoint'    => 'https://safeharbor.8westit.com/api/svc/alerts.php',
        'service'     => 'milepost',                                       // X-8W-Service identity
        'hmac_secret' => 'EXAMPLE_SVC_HMAC_SECRET',                        // server-only real value
    ],

    // --- Suite customer directory delivery (Milepost -> Safeharbor) ---
    // HARD KILL-SWITCH — DEFAULT OFF. Ordinary Milepost client creation/deletion still records a
    // frozen, durable managed_customer_outbox event while this is off; only the HTTPS sender stops.
    // Use a DEDICATED secret shared only with Safeharbor's /api/svc/customers.php receiver. Neither
    // the existing alert `svc` secret nor any OIDC, agent, billing, or remote-control credential may
    // open this channel. ALL allowlists are strict and DEFAULT EMPTY: enabled=true alone sends
    // nothing. `customer_ids` keeps the exact UUID canary mode. `tenant_wide_slugs` is a separate
    // opt-in, must be a subset of `tenant_slugs`, and admits only customers whose canonical active
    // v1 plus every later rename/inactive/reactivation event form one proven ordered lifecycle. Malformed,
    // associative, duplicate, skipped, or over-cap data fails closed. The worker accepts only an
    // exact, value-matching HTTP 200 receipt.
    'managed_customer_dispatch' => [
        'enabled'         => false,
        'tenant_slugs'    => [],
        'customer_ids'    => [],
        'tenant_wide_slugs' => [],
        'endpoint'        => 'https://safeharbor.8westit.com/api/svc/customers.php',
        'hmac_secret'     => 'CHANGE_ME_DEDICATED_CUSTOMER_DIRECTORY_HMAC_SECRET',
        'timeout_seconds' => 12,
    ],

    // --- Managed-customer identity receipt delivery (Milepost -> 8 West ID) ---
    // HARD KILL-SWITCH — DEFAULT OFF. This separate v2 channel copies only an already-frozen
    // identity projection to ID's immutable receipt endpoint. It does not create an ID tenant,
    // user, invitation, role grant, product grant, report, invoice, ticket, or endpoint action.
    // `enabled=true` alone still sends nothing: tenant + exact-customer allowlists are empty, and
    // the dedicated 64-lowercase-hex HMAC secret is absent. Start with one non-master customer UUID;
    // `tenant_wide_slugs` is a later, separate opt-in and must be a subset of `tenant_slugs`.
    // Never reuse the Safeharbor customer-sync secret, an OIDC secret, a suite token secret, or an
    // ID->Milepost provisioning secret. The worker accepts only the exact deterministic ID receipt.
    // `db_user`/`db_pass` are a second, mandatory protected credential for a worker account limited
    // to tenant/binding SELECT plus the six named outbox delivery-state columns. There is no
    // fallback to the portal-wide database login.
    'managed_customer_identity_dispatch' => [
        'enabled'           => false,
        'tenant_slugs'      => [],
        'customer_ids'      => [],
        'tenant_wide_slugs' => [],
        'endpoint'          => 'https://id.8westit.com/api/svc/milepost-customer-provision-v2.php',
        'hmac_secret'       => '', // dedicated 64-lowercase-hex value in real gitignored config only
        'db_user'           => '', // dedicated MySQL worker principal; never the portal DB user
        'db_pass'           => '', // generated 32+ character secret in real gitignored config only
        'timeout_seconds'   => 12,
    ],

    // --- Shared client directory: approved legacy businesses (roster only) ---
    // DEFAULT EMPTY. The suite-client-directory-v1 roster lists a bound customer only when it is an
    // approved legacy business pinned here, or when its own lineage carries a genuine created/restored
    // admission marker. The dispatch `customer_ids` above are delivery routing, never roster membership.
    // Each entry is exactly: tenant_id (the MP tenant id), provider_tenant_slug, issuer_suite_tenant_id
    // (the validated 8 West ID issuer), customer_id, identity_tenant_slug (the permanent binding),
    // initial_event_id, initial_payload_sha256 and initial_identity_payload_sha256 (SHA-256 of the
    // ORIGINAL stored v1 payload_json bytes on the Safeharbor and ID channels, never re-encoded JSON).
    // A malformed, duplicate or conflicting entry makes every directory unavailable; an entry whose
    // binding, birth event, digest, slug or issuer does not match makes its provider's whole directory
    // unavailable. The real entries are read back and installed only through the protected owner
    // window; never type them in by hand.
    'managed_customer_directory' => [
        'legacy_admissions' => [
            'contract' => 'milepost-legacy-business-admissions-v1',
            'entries'  => [],
        ],
    ],

    // --- Westy provider failure reporting (Milepost -> Safeharbor) ---
    // FAILURE-ONLY and DEFAULT OFF. A failed or empty Westy provider response is frozen into its own
    // westy_failure_outbox; the browser request never waits for Safeharbor. Successful/recovered calls
    // update only Milepost's local provider-health row: there is no resolved/closed wire event, so this
    // channel cannot close a ticket. Enabling the switch alone still sends nothing. This release accepts
    // only the exact tenant list ['8west'] and exact service list ['milepost-westy']; a second tenant is
    // blocked until the cross-app replay identity and model-length contracts are upgraded together.
    // Provision that dedicated identity in Safeharbor first, then install the matching server-only
    // secret here. Never reuse the alert, customer-directory, OIDC, agent, billing, or remote-control
    // credential. No question, chat history, reply, email, endpoint, telemetry, or response body is sent.
    'westy_failure_reporting' => [
        'enabled'         => false,
        'tenant_slugs'    => [],                 // activation accepts exactly ['8west'] in this release
        'services'        => [],                 // activation requires exactly ['milepost-westy']
        'endpoint'        => 'https://safeharbor.8westit.com/api/svc/westy.php',
        'hmac_secret'     => 'CHANGE_ME_DEDICATED_WESTY_FAILURE_HMAC_SECRET',
        'timeout_seconds' => 12,
    ],

    // --- Patch management (Phase 3) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While false, supporting agents do NOT scan/report and the
    // portal shows no patch data. The MVP is scan-and-report only (Windows Update, no installs yet).
    // Flip on, then patch visibility populates as scanning-capable agents report in.
    'patch' => [
        'enabled'             => false,  // master gate
        'scan_interval_hours' => 8,      // how often a supporting agent runs a Windows Update scan

        // Optional health-gated ring promotion — ABSENT = OFF (the default). When enabled, a
        // rollout will not promote to the next ring while the current ring's devices carry active
        // (open/acked) alerts: 'critical' holds on critical alerts only, 'any' on any severity.
        // It only ever HOLDS (re-checked each minute) — the max_failure_pct auto-halt is unchanged.
        // 'rollout_health_gate' => ['enabled' => true, 'block_on' => 'critical'],
        // The same optional 'scope' selects existing customers for client-scoped rollouts.
        // Shared/mixed rollouts are not held on behalf of an individually enrolled customer.
    ],

    // --- Third-party app patching (Phase 3, winget) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While false, supporting agents do NOT run `winget upgrade` and
    // the device page shows no third-party app data. Flip on and a 1.5.0+ agent reports available
    // application upgrades; admins can then queue winget_install jobs from the device page. NOTE:
    // winget runs in MACHINE context (the agent is LocalSystem) — user-scoped installs may not appear.
    'winget' => [
        'enabled'             => false,  // master gate
        'scan_interval_hours' => 12,     // how often a supporting agent runs `winget upgrade`
    ],

    // --- LAN discovery (PR 1: subnet scan + Wake-on-LAN) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false: agents receive no lan_scan
    // heartbeat directive (so 1.7.0+ agents never scan), /api/lan_report.php accepts-but-ignores
    // reports, and the Network page hides its Scan/Wake actions. NOTE: enabling asks every
    // supporting agent to actively ping-sweep and TCP-probe its own /24 subnet(s) — enable
    // deliberately, per the networks you manage. Wake-on-LAN itself never requires credentials:
    // the portal queues a wol_send job to an ONLINE agent on the same /24, which broadcasts the
    // magic packet. Push-deploy ('lan_deploy') is NOT this block — it is PR 2, separately gated.
    'lan_discovery' => [
        'enabled'             => false,  // master gate
        'scan_interval_hours' => 6,      // how often a supporting agent scans its subnet(s) (1..72)
    ],

    // --- Network SNMP discovery + monitoring (Phase 7.3 foundation) ---
    // SEVEN SEPARATE HARD GATES — ALL DEFAULT OFF. A 1.17.0+ authenticated Windows collector may
    // perform bounded identity discovery; exact saved-device health polling requires 1.18.0+; the
    // combined interface-history collector release is 1.21.0. Discovery, health, interfaces, and availability incidents
    // have independent emergency stops. SNMPv2c is a separate explicit legacy exception: v3 authPriv
    // remains the default.
    // Credentials live only in the encrypted database envelope; never put a community, auth secret,
    // or privacy secret in config.php.
    // Official customer-scoped UniFi Network reader. Install unifi_network migration and minute cron.
    // Generate a dedicated random 32-byte key; retain it securely to decrypt saved API credentials.
    'unifi_network' => [
        'enabled' => false,
        'credential_master_key_b64' => '',
    ],

    'network_snmp' => [
        'discovery_enabled' => false,
        'polling_enabled'   => false,
        // Read-only IF-MIB/IF-X-MIB snapshots for exact saved devices. No activation UI exists.
        // Beside ongoing health monitoring this may be true only after the controller's reviewed
        // enable-interfaces step has recorded a per-device opt-in in the admission; otherwise the
        // effective gate turns ALL health polling off. Never flip it here by hand while monitoring.
        'interfaces_enabled'=> false,
        // Read-only LLDP neighbors. Beside ongoing monitoring only after the controller's
        // enable-lldp step has recorded its own per-device opt-in; it never needs interfaces.
        'lldp_topology_enabled'=> false,
        'allow_v2c'         => false,
        // Ships ON. For an existing ongoing admission use enable-alerts, which records its own
        // device opt-in before switching on. Exact-device policies and alerts.enabled still apply.
        // Start/audit require both notification switches temporarily false; restore using the
        // controller after start-monitoring. Never flip either switch on over an unopted admission.
        'alerts_enabled'    => true,
        // Ships ON. enable-rules requires enable-interfaces for the same devices and history schema.
        // Rules consume fresh stored evidence only; no new SNMP operation. Disable rules first
        // before disabling interfaces. See docs/SNMP_HEALTH_PILOT_CONTROLLER.md for Stop/resume.
        'rules_enabled'     => true,
        'max_profile_hosts' => 4096, // hard implementation ceiling; each saved profile may be lower
        'collector_lease_sec'       => 180, // bounded 60..600; server-issued, renewable lease
        'collector_stale_after_sec' => 180, // bounded 60..900; stale agents cannot win assignment
        'health_raw_days'  => 30,  // exact health samples; bounded 2..90
        'health_hour_days' => 180, // hourly rollups; bounded 31..366
        'health_day_days'  => 730, // daily rollups; bounded 181..1825
        'interface_history_raw_days'  => 2,   // exact per-interface samples; bounded 1..14
        'interface_history_hour_days' => 90,  // per-interface hourly rollups; bounded 7..365
        'interface_history_day_days'  => 730, // per-interface daily rollups; bounded 90..1825
        // Dedicated 32-byte random key, standard Base64. Required before the runtime directive is
        // emitted. Keep only in ignored config.php; never reuse app_secret/service_secret.
        'credential_master_key_b64' => '',
    ],

    // --- LAN push-deploy (PR 2: silent agent install on discovered Windows machines) ---
    // HARD KILL-SWITCH — DEFAULT OFF, INDEPENDENT of lan_discovery. While 'enabled' is false:
    // the Network page hides all Deploy controls and no install job can be queued. Enabling lets
    // admins push-install the agent from the Network page: the portal queues a lan_deploy job to
    // an online agent on the target /24 with a short-lived install ticket (never the raw
    // enrollment key). That agent fetches the SIGNED, unmodified MSI through the immutable
    // delivery endpoints (so installer_delivery.mode must be 'immutable'), checks its SHA-256
    // and signer, and hands the key to Windows Installer in memory. The job may also carry
    // an optional cred_ref pointing at a stored deploy credential
    // (AES-256-GCM, decrypted ONLY into the claiming agent's job response). Auth chain per target:
    // agent identity -> stored credential -> one-time console prompt at the source computer.
    // No MSI is ever patched: the enrollment key is never written into an installer file.
    'lan_deploy' => [
        'enabled' => false,  // master gate
        'method'  => 'legacy',  // legacy | auto | v2
    ],

    // --- Automation & self-healing (Phase 4) ---
    // TWO INDEPENDENT HARD KILL-SWITCHES — BOTH DEFAULT OFF, BOTH FAIL CLOSED (missing or malformed = off).
    // They gate two different execution paths and neither implies the other:
    //
    //   'enabled'           → event-driven automatic fixes / self-healing (cron/automation_run.php).
    //                         While false, an OPEN alert never auto-runs a script.
    //   'scheduled_enabled' → scheduled-script dispatch ONLY (cron/script_dispatch.php). While false, that
    //                         dispatcher exits before touching the database: no schedule is queried, claimed,
    //                         stamped, or dispatched — even one whose own status shows On.
    //
    // Both run scripts as SYSTEM on the target device. TURNING EITHER ONE ON IS A RELEASE and requires Mary +
    // Frankie approval — it ships a previously-unreviewed execution surface and is NOT a Phase 4A sign-off.
    // Per-row is_enabled + cooldown + daily-cap are additional guardrails BELOW these gates, not substitutes:
    // a row can never be turned on while its master gate is off (portal/lib/scripts.php). Crons (1-min):
    //   * * * * * …/cron/automation_run.php      (needs 'enabled')
    //   * * * * * …/cron/script_dispatch.php     (needs 'scheduled_enabled')
    //   * * * * * …/cron/automation_verify.php   (passive outcome convergence; NEVER dispatches and keeps
    //                                              verifying in-flight work while 'enabled' is false)
    // Multi-computer saved scripts ship ON with the complete creation/UI release.
    // Set false to stop new admission; delivered receipts, Cancel and cron still settle.
    'script_runs' => ['enabled' => true],

    'automation' => [
        'enabled'           => false,  // master gate for event-driven automations / self-healing
        'scheduled_enabled' => false,  // master gate for scheduled-script dispatch (Phase 4A.2)
        'max_alert_age_min' => 360,    // autonomous fixes/intake only; older alerts remain open for staff
    ],

    // --- Community Script Library — tenant-to-tenant sharing and private-copy import ---
    // RELEASE SWITCHES — DEFAULT OFF AND LITERAL-TRUE ONLY (missing, malformed, 1, and "true" remain off).
    // Publishing accepts only an exact approved, tenant-owned, human-authored version after a separate review.
    // Import accepts only a consciously reviewed immutable publication and creates a tenant-private copy.
    // Upgrade separately replaces only an unchanged private copy after a full old/new review and explicit
    // confirmation. None approves, schedules, automates, dispatches, or runs a script. Publisher withdrawal is a
    // containment action and deliberately has no release switch: an owner can withdraw an active publication
    // even when new publishing and imports are off.
    'script_community' => [
        'publish_enabled' => false,
        'import_enabled' => false,
        'upgrade_enabled' => false,
    ],

    // --- Automation Assistant — AI-Assisted Scripting (Phase 4) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While 'enabled' is false OR the api_key is empty, the Automation
    // Assistant page shows a plain "not set up" notice and the action endpoint refuses every request —
    // NOTHING is ever sent to a provider. The API key lives here (server-side, gitignored config.php) and
    // is NEVER sent to the browser; all AI calls are made server-side. Generated scripts never auto-run.
    // Provisioning receipts must be verified in ID before enabling this consumer.
    // Distinct 32-byte hex service secret; no tenant provider key belongs here.
    'tenant_ai' => [
        'enabled'=>false, 'service_secret'=>'',
        'internal_tenant_id'=>null, 'internal_local_tenant_key'=>null,
        // Optional, absent by default. Only needed when an MSP connects an AI subscription (a ChatGPT,
        // Claude, Grok or Google AI plan) instead of an API key: those turns go to the internal
        // subscription runner. `app` is the name the runner knows Milepost by and `secret` is Milepost's
        // own 64-hex runner secret (not the service secret above). Without this block a subscription
        // selection reports that AI needs setup; it never falls back to another provider or a house key.
        // 'runner' => ['url'=>'unix:/run/8west-subscription-runner/runner.sock', 'app'=>'milepost', 'secret'=>''],
    ],
    'ai' => [
        // See docs/anthropic-federation.md before enabling this mode.
        'auth_mode' => 'api_key',
        'credential_file' => '/run/8west-westy/milepost/credential.json',
        'credential_app' => 'milepost',
        'credential_environment' => 'production',
        'enabled'    => false,               // master gate
        'provider'   => 'anthropic',         // DEFAULT provider when a request doesn't pick one; 'stub' is DEV/TEST only
        'api_key'    => '',                  // Anthropic API key (also readable as providers.anthropic.api_key). Server-side only.
        'model'      => 'claude-opus-4-8',   // default model id
        'effort'     => 'medium',            // default reasoning effort (low | medium | high | xhigh | max, per model)
        'max_tokens' => 8000,                // response ceiling (script + structured review)
        'timeout'    => 180,                 // seconds; cURL/PHP budget for one synchronous generate

        // --- Multi-provider selection (Claude / ChatGPT / Grok) ---
        // Each provider is chosen per request in the Assistant UI (Provider → Model → Effort); the SELECTION
        // is validated server-side against the catalog in lib/ai.php. Set one api_key per provider you use.
        // The Assistant is available while 'enabled' is true AND any provider below has a key. Keys are
        // server-side only and never sent to the browser. Optional: 'default_model' overrides the built-in
        // default, and a 'models' list REPLACES the built-in model catalog for that provider (use it to
        // correct model IDs without a code change — each row is ['id'=>, 'label'=>, 'efforts'=>[...]]).
        'providers'  => [
            'anthropic' => ['api_key' => ''],   // Claude — falls back to the top-level api_key above if empty
            'openai'    => ['api_key' => ''],   // ChatGPT (api.openai.com) — reasoning_effort maps to OpenAI's
            'xai'       => ['api_key' => ''],   // Grok (api.x.ai, OpenAI-compatible)
        ],

        // Server-side abuse/cost protection: a per-user sliding window over the audit log, shared by
        // generate + analyze. Throttled requests get HTTP 429 BEFORE any provider call. rate_limit = 0
        // disables the limit — WARNING: that removes the cost cap; leave it set in production.
        'rate_limit'      => 20,             // max generate+analyze per user per window (0 = unlimited for people, and STOPS unattended AI staff work)
        'rate_window_min' => 60,             // sliding window, minutes

        // DEV/TEST ONLY. Leave false in production. When true AND provider is 'stub', the Assistant returns
        // canned, clearly-marked "STUB" output for local testing without an API key. With this false the
        // stub is inert, so production can NEVER show canned output as if it came from a real provider.
        'allow_stub' => false,
    ],

    // --- Governed Quick Actions (Phase 5, Tier A) ---
    // HARD KILL-SWITCH — DEFAULT OFF. While false, the Quick Actions card is hidden, tools_data.php does
    // not expose the catalog, and tools_action.php refuses every request. Existing admin raw-command and
    // saved-script behavior is UNAFFECTED by this switch. Flip true after reviewing the seeded catalog.
    // Every action is curated (seed migration) and governed by tier -> role (read/standard = admin+tech,
    // elevated/destructive = admin-only). Single-device only (blast radius 1). The browser never receives
    // a command template — only safe display fields + the params it must fill.
    'tools' => [
        'enabled' => false,  // master gate for Governed Quick Actions
    ],

    // --- Technician Workspace (Phase 5.1) ---
    // UI KILL-SWITCH — DEFAULT ON since the Phase 5.1 completion. The device page (agent.php) renders
    // the tabbed Technician Workspace (Overview / Actions / Console / Software / Scripts / Timeline)
    // over the SAME data and the SAME server-side permission gates — presentation only; it activates
    // no automation, schedule, AI, or unattended execution. Set enabled => false to force the classic
    // stacked-card layout (turning it OFF is always honored); a missing block or key means ON.
    'workspace' => [
        'enabled' => true,
    ],

    // --- Terminal: the per-agent key behind the signed open (docs/TERMINAL_USER_SHELL_DESIGN.md §5) ---
    // Portal-only. Each agent's terminal key is HMAC(key_secret, agent id + token hash): it signs the
    // v2 terminal grant and the agent's signed answer, and the real-time backend never sees it. It
    // reaches each agent only in the HTTPS heartbeat response. Empty = no v2 grant and no key is ever
    // issued: the SYSTEM shell (admins) stays on the older v1 grant. Setting it is a
    // switch-on step for the owner. Use 64 random hex characters; never commit the real value.
    'terminal' => [
        'key_secret' => '',
        // New Linux terminals are on only if omitted or set to true, 1, '1' or 'true'.
        'linux_enabled' => true,
    ],

    // --- Vulnerability / USB visibility evidence (Phase 6.2a) ---
    // RELEASE SWITCH — DEFAULT OFF. Sensing-only evidence surface: while off (or the block/key
    // is missing), the device page's "Security posture" section renders nothing and touches no
    // database. When on, it shows OS security-update and curated third-party-software evidence
    // (never a pass/fail scan verdict — see lib/vuln.php's vuln_evidence_label()) plus a
    // USB-storage-present row when that sensor has reported. Flipping this ON in production is
    // a release: get approval first.
    'vuln' => [
        'enabled' => false,
    ],

    // --- Compliance evidence packs (Phase 6.3 slice 2 / 6.3b) ---
    // RELEASE SWITCH — DEFAULT OFF. Read-only, internal OPERATOR tool: Milepost is operator-facing,
    // and any customer-facing reporting belongs to Mission Control, not here. While off (or the
    // block/key is missing), compliance_pack.php and compliance_export.php return the neutral 404
    // and touch no database. When on, they map existing Milepost telemetry and audit records to
    // framework control areas FOR HUMAN REVIEW — never a pass/fail verdict, never a compliance
    // claim, never a certification (see lib/compliance.php's compliance_evidence_label()). Control
    // areas Milepost cannot evidence are always shown as "not evidenced", never omitted and never
    // as passing. Flipping this ON in production is a release: get approval first.
    'compliance' => [
        'enabled' => false,
    ],

    // --- Bitdefender / MDR provider evidence through 8 West Security Gateway (Phase 6.1d) ---
    // HARD KILL-SWITCH — DEFAULT OFF. This is an internal Milepost view over the separate Security
    // Gateway's normalized summary and endpoint routes. It never calls GravityZone directly and cannot
    // provision, validate, synchronize, install, quarantine, isolate, change policy, approve MDR actions,
    // or change licensing. `enabled=true` alone sends nothing: the HTTPS origin,
    // dedicated Milepost reader identity, dedicated 32+ byte secret, and exact tenant allowlist must
    // all be valid. Generate/store the secret through the protected server workflow and install the
    // same value as a Security Gateway HMAC identity with ONLY the `read` scope. Never reuse any
    // existing Milepost, 8 West ID, Safeharbor, agent, OIDC, database, or provider credential.
    'security_gateway' => [
        'enabled'         => false,
        'base_url'        => '', // absolute HTTPS origin only; no path, credentials, query, or fragment
        'key_id'          => '', // nonsecret identity, for example milepost-reader-v1
        'hmac_secret'     => '', // protected config.php only; 32-256 bytes
        'tenant_slugs'    => [], // exact lowercase Milepost tenant slugs; empty means no requests
        'timeout_seconds' => 5,  // bounded 1..15
        // Read-only provider reconciliation of already-linked installation receipts. Requires
        // the reviewed cron/bitdefender_reconcile.php entry; never queues or retries an install.
        'reconcile_enabled' => false,
        // Client/company visibility and mapping need Security Gateway migration 005 first.
        'customer_companies_enabled' => false,
        'customer_mapping_enabled' => false,
        // Protection > Threats: shows what Bitdefender's EDR found at each connected client. It only reads. Exactly true
        // switches it on, with customer_companies_enabled and customer_tenant_slugs. The Gateway needs its own switch,
        // GATEWAY_CUSTOMER_INCIDENTS_ENABLED. Off: no tab, and Bitdefender is not asked.
        'customer_incidents_enabled' => false,
        // Alerts for those threats, by themselves off. This is the switch and the start in one: a time such as
        // '2026-12-24T18:00:00Z'. An incident Bitdefender created at or after it gets one alert if it is Medium, High or
        // without a score and its computer is linked here. Empty or not a time: no alerts. Needs customer_incidents_enabled.
        'incident_alerts_since' => '',
        // Westy's diagnosis on the page of a threat: a person asks, and Westy looks at that computer with read-only checks
        // and emails the alert address. It never changes anything. Exactly true switches it on. Needs customer_incidents_enabled.
        'threat_diagnosis_enabled' => false,
        // Only for a test: the agent id of ONE computer of our own on which Westy may also run the checks that are off everywhere
        // else (WESTY_THREAT_CHECKS_OFF in lib/westy_threat_checks.php), and runs them first. A whole number; 0 is off.
        'threat_checks_trial_agent_id' => 0,
        // Protection > Detections, and threats that usually show up within a minute: what Bitdefender sends to the Security Gateway by
        // itself. It only reads, and the Gateway answers from its own records. Exactly true switches it on, with
        // customer_companies_enabled and customer_tenant_slugs. Threats are read again by it only with customer_incidents_enabled.
        // The Gateway needs its own switch, GATEWAY_EVENT_PUSH_ENABLED. Off: no tab, and the Gateway is not asked.
        'customer_events_enabled' => false,
        // Changes an administrator asks Bitdefender for, each with its own switch and by themselves off. They need the
        // Gateway's switches of the same purpose, migration 2026-12-24_bitdefender_actions.sql, and a key of their own that
        // no other channel uses. customer_isolation_enabled: cut a computer off the network and reconnect it.
        // customer_exclusions_enabled: alerts that Bitdefender no longer reports for programs our own Agent starts.
        'customer_actions_key_id' => '',
        'customer_actions_hmac_secret' => '',   // protected config.php only; 32-256 bytes
        'customer_isolation_enabled' => false,
        'customer_exclusions_enabled' => false,
        // Three more of the same kind, for Bitdefender's agent on one computer. customer_modules_enabled: switch one
        // module on or off. customer_uninstall_enabled: uninstall it. customer_logs_enabled: collect its logs.
        // customer_uninstall_moves_enabled: also uninstall it from a computer with an included place, once a replacement
        // computer is recorded. Switch this on only after a supervised test showed that Bitdefender still answers for the
        // removed computer's record.
        'customer_modules_enabled' => false,
        'customer_uninstall_enabled' => false,
        'customer_uninstall_moves_enabled' => false,
        'customer_logs_enabled' => false,
        // Separate admin-only company/package creation identity. Enable after gateway migration 007.
        'customer_provisioning_enabled' => false,
        'customer_provisioning_key_id' => '',
        'customer_provisioning_hmac_secret' => '',
        // Queue a company and per-client Windows package after admin onboarding. Enable after reviewing the backfill plan.
        'customer_auto_provision_enabled' => false,
        // Monthly GravityZone product for new companies. An empty or unsupported model pauses automatic writes.
        'customer_auto_provision_protection_model' => 'mspSecurePlus',
        'customer_tenant_slugs' => [],
        'customer_mapping_key_id' => '',
        'customer_mapping_hmac_secret' => '',

        // Separate mutation interlock — DEFAULT OFF and inert without its own credential. This channel
        // permits only the gateway-owned `quick_scan` contract; it cannot submit arbitrary actions or
        // agent jobs. Never reuse the read key or secret. The matching gateway identity gets only the
        // `action` scope. Enabling this is a separately approved release and provider action gate.
        'actions_enabled'    => false,
        'action_key_id'      => '', // nonsecret identity, for example milepost-action-v1
        'action_hmac_secret' => '', // protected config.php only; separate 32-256 byte secret

        // Separate DEPLOYMENT interlock (Phase 2D) — DEFAULT OFF and inert without its own THIRD
        // credential. This channel reads the tenant's normalized package catalogue and obtains a
        // private Bitdefender installation link for one confirmed deployment. It is deliberately
        // not the read key and not the action key: a key that can read evidence, and a key that
        // can start a scan, must not also be able to obtain software that can uninstall a
        // customer's existing security product. Never reuse either. The matching gateway identity
        // gets ONLY the `deploy` scope, with its own tenant allowlist, and the gateway's own
        // GATEWAY_DEPLOYMENT_ENABLED gate must also be on. Requesting a deployment additionally
        // requires an admin session and an exact typed confirmation. The installation link this
        // channel returns is never stored, logged, audited or rendered.
        'deploy_enabled'     => false,
        'deploy_key_id'      => '', // nonsecret identity, for example milepost-deploy-v1
        'deploy_hmac_secret' => '', // protected config.php only; third separate 32-256 byte secret
        // Mark an installation a staff member confirmed, without included protection, as
        // workflow "staff_install" when asking for its installer link. Set true only after every Security
        // Gateway that answers this portal accepts that field: older ones refuse the whole request.
        'staff_install_workflow' => false,
    ],

    // --- Included Windows protection for ID customers (T04 P6) ---
    // NEW-ADMISSION SWITCH — DEFAULT OFF. 'enabled' governs only NEW benefit-backed requests: while it is
    // anything but exactly true, the reviewed install page records no new benefit request and the Security
    // Gateway bridge refuses every 'start'. It never hides, frees or deletes what already exists.
    // 'bridge_key' is the dedicated key with which the Security Gateway resolves and reads requests that were
    // ALREADY recorded, by their original key. It stays in use while 'enabled' is false, so begun or unknown
    // work can still be reconciled; empty makes the bridge unavailable. Generate with: openssl rand -hex 32
    // 'gateway' is Milepost's own Security Gateway `customer-allocations` identity (that one scope, exactly
    // the 8west tenant), used only while 'enabled' is true. Never reuse customer_portal, security_gateway,
    // customer_security_orders or any other secret. Real values belong only in the protected config.php;
    // see docs/customer-benefit-protection.md. Enabling is a separately approved release.
    // 'replacement_enabled' — DEFAULT OFF — separately admits NEW replacement preparation: proposing that a
    // customer's included protection move to another computer, its INSTALL and the replacement's first-link
    // re-check. It needs 'enabled', the bridge key and the gateway identity. Finishing or reading back an
    // already started replacement needs only the bridge key and the gateway identity.
    'customer_protection' => [
        'enabled'    => false,
        'bridge_key' => '', // 64 lowercase hex; protected config.php only
        'gateway'    => ['origin' => '', 'key_id' => '', 'secret' => ''], // origin: absolute HTTPS, host only
        'replacement_enabled' => false,
        // Optional: ONE staff address emailed once per new customer protection request (owner/admin or
        // employee), naming the client and computer only. '' (or anything that is not one plain address)
        // sends no email. Mail failures never fail the customer's request. Uses the alerts mailer.
        'request_notify_email' => '',
    ],

    // Dedicated ID caller for the technician invitation grant check. Activation is a separate release.
    // Use only the dedicated key shared with ID's employee_house_invitations configuration.
    'employee_invitation_authority' => [
        'enabled'     => false,
        'hmac_secret' => '', // 64 lowercase hex; protected config.php only
    ],

    // --- SBE employee attribution: the private ID member-selection reader (joint v2 SBE) ---
    // DEFAULT OFF. While 'enabled' is anything but exactly true, the customer portal's
    // employee_protection_choices and employee_protection_request actions are unavailable; recorded
    // employee requests stay readable through employee_protection_status. 'origin' is the ID origin
    // (absolute HTTPS, host only). 'hmac_secret' is the dedicated key of ID's customer_member_selection_service,
    // shared with ID only, never with Safeharbor, and never a reuse of customer_portal, customer_protection,
    // security_gateway or customer_security_orders material. Real values belong only in the protected
    // config.php; see docs/customer-benefit-protection.md. Enabling is a separately approved release.
    'customer_member_selection' => [
        'enabled'     => false,
        'origin'      => '',
        'hmac_secret' => '', // 64 lowercase hex; protected config.php only
    ],

    // ── Multi-tenancy model (Phase 7). READ BY lib/tenancy.php tenant_mode(). ──────────────────
    // The schema, tenant-aware auth/enrollment/service/RT paths, explicit SQL predicates and the
    // two-tenant leak drill are implemented; production now runs 'pool'. This sample deliberately
    // retains the safe fresh-install 'single' default and is NOT a production-state mirror or an
    // activation mechanism. The only accepted values are the EXACT strings 'single' and 'pool'; a
    // typo refuses loudly, and 'single' also refuses once the registry contains anything beyond the
    // active 8 West house row. In pool mode, missing tenant proof and claim-less service traffic
    // refuse. Customer tenants are created only through the service-authenticated automatic
    // provisioning endpoint; the retired one-slug operator admission switch is intentionally not
    // part of this configuration. See docs/PHASE_7_POOL_ACTIVATION_READINESS.md for the permanent
    // mode, lifecycle/reclaim, provisioning, and rollback boundaries.
    // Westy alert -> ticket -> approved repair workflow. Separate, reviewed activation required.
    // Store a dedicated Safeharbor workflow key only in protected config, never in source.
    // auto_start entries: enabled, tenant_id, sponsor_user_id, exact rule_keys (max 20),
    // customer_ids and agent_ids. Both per-policy lists are required and intersect the global
    // workflow scope; widening staff queue access never widens unattended automatic starts.
    // Persistent staff-selected queues; migrate before enabling. Does not grant client/device scope.
    // See docs/WESTY_ALERT_QUEUE.md for activation and rollback requirements.
    // Set takeback_enabled to false in config.php to also hold already-pending system grants.
    'westy_queue' => ['enabled' => false, 'retry' => ['takeback_enabled' => true]],
    // Record a proven end with unknown result for eligible delivered jobs during the workflow tick.
    'repair_execution' => [
        'auto_settle' => true,
        // Unattended hold period in UTC days. Accepts integers from 1 through 30.
        // 'hold_days' => 7,
    ],
    'westy_repairs' => [
        // Set to false to allow a reviewed fix to be offered again after a recent no-action finding on this computer.
        // 'no_action_hold' => true,
    ],
    // Versioned SYSTEM claim delivery rollout, independent of execution permission.
    // devices selects exact tenant_id/agent_id pairs. enrollment_scopes selects
    // an explicit tenant_id with an optional exact client_id, including future enrollments.
    // Peers outside both selections keep the legacy protocol.
    // Disable new allocation before rollback; retain the compatibility reader.
    'endpoint_terminal_delivery' => ['enabled' => false, 'devices' => [], 'enrollment_scopes' => []],
    'westy_workflow' => [
        'enabled' => false,
        // An already-owned workstation CPU/memory alert can clear without a repair charge.
        // False stops new self-recovery decisions. Missing options use these defaults.
        'self_recovered' => [
            'enabled' => true,
            // 'after_handoff' => true, // Set false to keep handed-off tickets with the technician.
            'window_min' => 30,    // Monitoring window, 15 to 240 minutes.
            'max_wait_min' => 60,  // At least window_min + 15, at most 480 minutes.
            'repeat_limit' => 3,   // 2 to 10 previous closes before one weekly technician review.
        ],
        // Current registered independent providers and acknowledged client/device ownership.
        // Does not expand unattended auto_start policies or authorize a repair.
        'managed_providers_enabled' => false,
        'hmac_secret' => '',
        'tenant_slugs' => [],
        'customer_ids' => [],
        'agent_ids' => [], // Exact positive integer IDs; required for starts AND continued workflow actions.
        'escalation_assignees' => [], // Exact tenant_slug => active Safeharbor technician ID.
        'auto_start' => [],
    ],
    'tenancy' => [
        'mode' => 'single',
    ],
];
