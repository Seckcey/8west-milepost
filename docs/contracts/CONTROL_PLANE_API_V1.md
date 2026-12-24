# Milepost Control-Plane API — Contract V1

**Status:** authoritative inventory of every HTTP endpoint the portal exposes, with its
authentication class. This is the Phase 1.5 ("API-first control plane") **documentation slice**: it
makes the existing control plane explicit and machine-guarded. It does **not** add scoped tokens or
an external-integration API — see *Known gaps* at the end, which is why capability 1.5 remains
PARTIAL.

Guarded by `tests/repo/control_plane_contract.test.js`, in both directions: every endpoint file must
appear in this inventory with a class whose required auth markers are present in its code, and any
new endpoint file that is not added here — or that matches no known auth class — fails CI.

## Authentication classes

| Class | Mechanism | Rules |
|---|---|---|
| `session-page` | Browser session (`require_login()`) | HTML pages for tenant staff (admin + tech). Any state-changing POST must `csrf_check()`. In live `pool` mode, every read/write remains bound to the signed-in user's resolved tenant; a tenant's staff may view only that tenant's non-archived agents. |
| `session-page-admin` | `require_admin()` | Admin-only surfaces (user/key/policy management, approvals). CSRF on POST. |
| `file-transfer-admin` | `current_user()` and an explicit administrator check | The Files page accepts only GET. Every refusal returns an empty 404, including a missing session, disabled transfers or an ineligible computer. |
| `script-run-admin` | Closed `script_run_web_user()` boundary | HTTPS, staff login, current active same-tenant administrator, private/no-store. Preparation and control POSTs require CSRF. No technician access in PR 2b. |
| `session-json-read` | Session (`current_user()` else `json_err('Unauthorized', 401)`) | GET JSON endpoints for the UI. 404 (never 403) for missing/archived ids. No CSRF (no state change). |
| `session-json-action` | Session + `csrf_check()` | POST JSON endpoints that change state. Same 401/404 discipline. |
| `agent` | Per-device credential via `require_agent()` | The Windows agent's own endpoints (`api/*.php`). Never session-authed, never service-signed. |
| `desktop-native-capability` | Expiring hashed native capability via `desktop_native_dispatch()` | Only `api/desktop_native.php`; exact paired Windows session, fresh device/customer authority, task and epoch checks. The companion never receives an agent credential. |
| `desktop-session-service` | Dedicated desktop HMAC via `desktop_service_auth()` | Only `api/svc/desktop_sessions.php`; purpose/path/body signature, 60-second timestamp and durable replay nonce, then fresh customer identity, binding and device-policy checks. No generic service credential. |
| `service` | HMAC service signature via `require_service()` | Backend-only (`api/svc/*.php`); the real-time backend's ONLY persistence path. Timestamped, signed with `service_secret`. |
| `provisioning-service` | Dedicated provisioning HMAC via `mp_tenant_provision_authenticate()` | 8 West ID only; separate secret, timestamp, UUID nonce, signed exact body, durable correlation receipt, DEFAULT-OFF and pool-only. Never accepts the RT service secret. |
| `billing-export-service` | Dedicated Coastmark HMAC via `mp_coastmark_billing_authenticate()` | Read-only current device-count evidence; own credential-bound local and permanent suite tenant IDs, exact customer UUID, timestamp and replay nonce. DEFAULT-OFF and pool-only; no historical usage, price or invoice mutation. |
| `public-special` | Documented per-endpoint mechanism | The closed list below. Anything else unauthenticated is a contract violation. |
| `customer-portal-service` | Dedicated Safeharbor HMAC via `mp_cp_auth()` | Exact POST/body signature, 60-second timestamp and durable replay nonce; separate secret and allowed provider. Current signed identity authorization and immutable customer binding are independently checked. Enrollment mutations require customer owner/admin. |
| `suite-client-company` | Original configured suite-cookie bearer and `mp_client_company_dispatch()` | Only `suite_client_company.php`: closed JSON POST; current original subject/home/raw role/session authorization plus native client or exact personal CSA admin context, active provider/client and immutable binding. Name-only canonical CAS/receipt; no operator admission or cookie fallback. |
| `employee-invitation-authority-service` | Dedicated ID HMAC and `mp_eia_request()` | HTTPS-only exact JSON POST with durable replay exclusion. Fixed house technician and exact active CSA grant, immutable customer binding, and paired lifecycle evidence. Returns a signed check-time decision. The only write is to the existing nonce ledger. |
| `suite-customer-metadata` | Original configured suite JWT via `mp_customer_metadata_actor()` / `mp_customer_metadata_read()` / `mp_customer_metadata_mutate()` | Only `suite_customer_metadata.php`: JSON POST uses a bounded original Authorization bearer and closed read/receipt contract; HTML uses the configured original issuer cookie. Existing signature, active current provider tenant/user, immutable subject, staff role, product, session-generation/revocation and configured MFA checks remain authoritative. Canonical shared-name/state mutation requires the current existing admin and CSRF, with exact-state intent/audit receipts; no account provisioning, grant, service credential or second-sign-in permission gate. |
| `suite-feedback-scope` | Original configured suite bearer via `mp_feedback_scope_reply()` | Only `westy_feedback_scope.php`: HTTPS read-only POST, bounded closed contract, existing issuer verification and current active staff/tenant/role/product/MFA/revocation checks before and after reading existing client visibility. No caller-supplied authority, session creation, account provisioning or new credential. |
| `tenant-brand-media` | Current browser session and provider via `current_user()` / `mp_brand_current_provider()` | Only `tenant-brand-logo.php`; HTTPS GET with no query selectors, tenant-scoped read, private no-store binary raster or the fixed default logo. No mutation. |
| `tenant-branding-service` | Dedicated app-specific branding HMAC via `mp_brand_service()` | Only `api/svc/tenant-branding.php`; HTTPS, 512-byte request limit (513-byte bounded read), separate configured read keys, lazy database after authentication, current enrolled provider and durable replay check. Signed bounded raster response; no RT credential or domain mutation. |
| `customer-protection-bridge-service` | Dedicated Gateway bridge HMAC via `mp_cbp_bridge_auth()` | Only `api/svc/customer-protection-v1.php`; exact signed POST to that path from service `security-gateway-protection-bridge`, 4096-byte body, 60-second timestamp and durable single-use nonce, under its own default-off `customer_protection.bridge_key`. Fixed active `8west` tenant and closed `resolve`/`read`/`start`/`replacement-read`/`replacement-prepare-read`/`replacement-read-v2` actions. The key may not reuse the customer portal, Security Gateway reader/deployer or customer-order secrets; no RT service authentication. |

## Endpoint inventory

### Operator pages (session)

| Endpoint | Class | Purpose |
|---|---|---|
| `account.php` | session-page | Own-account settings (password change). |
| `help.php` | session-page | Technicians and administrators can read and search their guides. Search uses a CSRF-protected POST. The page shows the signed-in person's unexpired votes. |
| `tenant-brand-logo.php` | tenant-brand-media | GET-only private logo for the current signed-in tenant and current enrolled provider; no browser provider, tenant or revision selector. Missing logo or ineligible context uses the fixed default. |
| `agent_update_policy.php` | session-page | POST-only, CSRF-protected hold/resume. Current active admin, tenant/device ownership and policy revision rechecked under lock; mutation and audit commit together. |
| `agent.php` | session-page | Device detail page (workspace/classic) + operator actions. |
| `execution_review.php` | session-page-admin | Old commands for one current computer. CSRF-protected review and explicit confirmation. Record an unknown result after a proven restart or cancel a never-sent command. Recheck waiting saved runs and ownership before writing. |
| `agent_bitdefender.php` | session-page | GET returns the Bitdefender panel for an unarchived Windows computer in the signed-in user's tenant. The route releases the session lock before it reconciles deployment status. |
| `bitdefender.php` | session-page | Branded Bitdefender workspace for authenticated admin/tech users. Canonical GET tab/client selection; tenant/client inventory and receipt queries. GET shows saved provider status with the time of its check and never calls the provider; `fragment=<tab>` returns one tab's results. A separate default-off client/company connection permits admin-only, CSRF-checked POST with exact confirmation and a dedicated gateway identity. Customer UUID comes from the owned client record; browser tenant/customer/actor overrides are refused. The client installation section accepts admin/tech, CSRF-checked `install_computer` and the three named replacement forms (`replacement_propose`, `replacement_install`, `replacement_finalize`) with exact fields. Recording (`replacement_propose`) and INSTALL (`replacement_install`) need `customer_protection.replacement_enabled` on, and INSTALL needs a fresh Security Gateway prepare grant first; finishing an already started replacement (`replacement_finalize`) stays available while it is off. GET or reload performs none of them. No product purchase or billing mutation. |
| `alerts.php` | session-page | Alerts dashboard. |
| `automation.php` | session-page | Scripts and fixes page + Phase 4A readiness panel. |
| `baselines.php` | session-page | Dynamic-baseline anomaly review (read-only; detects and reports, never alerts). |
| `automation_assistant.php` | session-page | AI Automation Assistant page (gated by `ai.enabled`). |
| `automation_closeout.php` | session-page | Read-only Phase 4A.6 review closeout surface. |
| `automation_review.php` | session-page | Read-only Phase 4A.3 automation safety inventory. |
| `client.php` | session-page | Accepted client-dashboard route (see the Mission Control read contract). |
| `client_autonomy.php` | session-page | Per-client Autonomy tab for authenticated admin/tech users: how much Westy may do for one client without a person approving each action. GET writes nothing. CSRF-protected POST rechecks the signed-in user, role, client ownership and form revision under locks. Administrators save levels, resume and record or revoke optional consent evidence (only a SHA-256 of the uploaded document is kept; the file is never stored); raising a kind of work above its built-in default also needs an active sponsor. Administrators and technicians can Stop Westy for the client and Pause or Stop updates. Every change is audited. |
| `client_report.php` | session-page | Per-client executive report (read-only period summary; print-friendly; operator-facing). |
| `clients.php` | session-page | Client management. |
| `computers.php` | session-page | Read-only tenant fleet directory with current check-ins, measured isolation badges, and links through the existing governed remote/details action renderer. Retains the fleet polling view previously at index.php. |
| `deploy.php` | session-page | Guided client/system/computer setup. Creating or toggling a setup link remains session-authenticated, tenant-scoped and CSRF-protected; GET resume exposes only an owned active unexpired link, using the sensitive-response policy. |
| `install_report.php` | session-page | GET-only install results for the signed-in staff member's tenant, with daily Windows setup counts and the latest 100 matching attempts. |
| `index.php` | session-page | Read-only staff Home: tenant-scoped current work, client connection facts and resumable setup links. No commands or enrollment are triggered by viewing Home. |
| `noc.php` | session-page | Health board: fleet KPIs, per-client health, fleet performance graph (read-only). |
| `network.php` | session-page | LAN discovery fleet page: discovered nodes by client/network, on-demand scan + Wake-on-LAN queueing (gated by `lan_discovery.enabled`). |
| `onboarding.php` | session-page | Fact-derived setup checklist for automatically provisioned external admins. |
| `find_your_way.php` | session-page | "Got it" on Home's one-time "Find your way around" card. POST only, with the form's CSRF token: for a signed-in administrator or technician it writes only that person's own `onboarding_tutorial_state` row in their own tenant (key `find_your_way`), after checking the person belongs to that tenant; saying it twice is the same as once. A GET (or any other method) writes nothing and redirects to Home. Presentation only: it changes what Home shows that one person. |
| `patches.php` | session-page | Patch & app-update management. |
| `remote.php` | session-page | Remote access (RustDesk) page. |
| `frontera-policy.php` | session-page | HTTPS POST with CSRF and a current tenant administrator. Off uses the existing Milepost session even during an ID outage. On requires a recent, versioned 8 West ID sign-in. |
| `frontera-v2.php` | session-page | HTTPS POST for the nominated technician or an authorized fleet technician or administrator to open the viewer, request a connection to a selected enrollment, check status and stop with CSRF protection. Profiles with advance approvals require 8 West ID authentication to start and continue support. Fleet launches also require a verified second factor by default. Stop remains available to the original authenticated operator. |
| `frontera-v2-css.php` | session-page | HTTPS GET or HEAD for the verified viewer stylesheet with current staff and device access. |
| `frontera-v2-js.php` | session-page | HTTPS GET or HEAD for the verified viewer script with current staff and device access. |
| `frontera.php` | session-page | HTTPS POST for signed-in staff with CSRF protection, selected Windows enrollment checks and Stop. |
| `reports.php` | session-page | Read-only tenant client directory linking to existing staff-only client_report.php reports. Viewing or filtering the directory does not generate, deliver or share a report. |
| `security.php` | session-page | Default-off Security Gateway posture page for internal admin and technician roles. Reads are tenant-scoped through the dedicated signed gateway contract; its only POST is the separately keyed, separately default-off, CSRF-protected and audited Quick Scan request. Provider identifiers are not presented. |
| `script_audit.php` | session-page | Read-only Phase 4A.5 script-library safety audit. |
| `script_runs.php` | script-run-admin | Tenant-owned history, 50 runs per page, stable older-run cursor. |
| `script_run_new.php` | script-run-admin | Choose/review one client's 1–500 computers and current approved Windows script. CSRF on POST; stores a ten-minute server-session review. Does not create or dispatch work. |
| `api/script_runs.php` | script-run-admin | GET bounded result summaries. POST/CSRF create from the server review or cancel/pause/resume/release; unrecognized fields refused. Accepted request keys resolve the same run after uncertain responses. |
| `script_run.php` | script-run-admin | Tenant-owned evidence, controls, output/history links and explicit latest-version continuation review. |
| `script_run_output.php` | script-run-admin | Original parent/target-tenant-bound output, escaped HTML or private plain-text download. No output in result polling. |
| `script_run_export.php` | script-run-admin | Original parent/target-tenant-bound CSV, declared filters and required export audit in one consistent transaction; spreadsheet formula neutralization. |
| `software.php` | session-page | Software inventory + script library. |
| `terminal.php` | session-page | Phase 6.4 real-time interactive terminal page (admin/tech reach it; only roles that may open a shell see the tenant-scoped device picker, today admins; RT-presence-honest; vendored xterm.js; states sessions are not recorded). |
| `westy.php` | session-page | GET-only admin/tech staff hub: tenant-bound non-archived computer/client search, existing alerts, own-or-admin saved diagnostics, existing job history/links, and latest retained reply-feedback metadata from Safeharbor. Feedback filters, sort and paging use the original suite bearer and current staff/client intersection, checked again before output; private conversation text stays unavailable. Direct computer selections and current device/client visibility are rechecked. |
| `westy_feedback_export.php` | session-page | GET-only current admin/tech feedback CSV, using the same original suite bearer, closed projection, filters and fresh client visibility as the hub. One source read of the first matching set, capped at 1,000 rows or 4 MiB, with actual count/truncation facts and formula-safe cells. No stored export or source mutation. |
| `westy_help_health_action.php` | session-page-admin | POST with CSRF. Marks an item for fixing or dismisses it in the administrator's MSP using its current 7-, 30- or 90-day count. Local rows need only Milepost. Customer questions, disliked answers and shared guide votes return 503 when their source is unavailable and 404 when a successful lookup finds no visible row. A dismissed item returns when its count changes by at least half. |
| `westy_help_health_export.php` | session-page-admin | GET downloads all marked rows in this MSP with kind, key, title, count at marking, administrator and UTC marking time. Question text is resolved only from currently accessible, unexpired data. Cells are formula-safe. |
| `westy_diag.php` | session-page | Phase 6.3 Westy remote diagnostics console (admin/tech, tenant-scoped device picker; per-user permission level ask/auto/yolo; read-only probes run by level, mutations always prompt). |
| `westy_settings.php` | session-page | Tenant administrator capability restrictions and explicit intake Resume. Current role and tenant are rechecked on writes; CSRF, queue mutex and optimistic revision protect POSTs. Enabled defaults never grant credentials, desktop consent or dangerous-action approval. |
| `hardware_outcome.php` | session-page | Current admin/tech device email designation, explicit known-cleanup Stop/Allow, and evidenced hardware outcome on an existing original ticket. CSRF, current tenant/device/staff checks and optimistic contact/Stop revisions protect writes. Records no endpoint job and sends no email itself. |
| `api/svc/westy_hardware_contact.php` | hardware-contact-service | Fixed-path, HMAC-authenticated Safeharbor read of the current explicitly designated device email for one stored finding. Read-only snapshot, exact current tenant/customer/device/workflow lineage, nonce echo and signed 30-second response. Absent, stale and unavailable remain distinct; no recipient inference. |
| `westy_queue.php` | session-page | Persistent selected-alert queue and exact-action approval console; active admin/tech, tenant-scoped owner or administrator. Saved sessions are read-only. |
| `work_queue.php` | session-page | Needs attention reader, older-command history, and restore management. Admin/tech Ignore forms post to attention_action.php. |
| `attention_action.php` | session-page | POST-only, CSRF-protected admin/tech Ignore or Restore. Active tenant and actor are checked again under the tenant write lock. |
| `bitdefender_group.php` | session-page | Bitdefender on up to 10 computers of one tenant-owned client, for an admin or tech. GET (`client_id`, `agent_ids[]`) reads the client's two provider lists once, checks the operator again, holds one 15-minute review token for the computers that can be installed and creates nothing. POST is CSRF-checked and needs that token, one offered package and the ticked computers; each gets its own approval, job, receipt and audit line, or its own refusal. Both release the session lock while they read the provider. POST redirects to the client's Computers list with the result in the session. |
| `bitdefender_provision.php` | session-page | POST-only, CSRF-protected current-admin company/package creation, result reconciliation and explicit linking of a reviewed existing package. Tenant-owned client, tenant allowlist, separate provisioning identity and explicit confirmation required; linking consumes a five-minute user/client/operation-bound session token and keeps full settings verification pending. |
| `bitdefender_provision_review.php` | session-page | GET-only existing-package review for the current administrator and tenant-owned client. Reads fresh scoped facts and holds a five-minute user/client/operation-bound review token in the session; does not create or install a package. |
| `bitdefender_review.php` | session-page | GET-only live review of one unarchived computer of a tenant-owned client, for an admin or tech. Releases the session lock while it reads the provider, checks the operator again and holds the user/computer-bound review token in the session. `fragment=1` returns the review alone. Its forms post to `bitdefender.php`; it starts or changes no installation. |
| `bitdefender_threat.php` | session-page | GET-only page of one Bitdefender incident of a tenant-owned client, for an admin or tech, while `customer_incidents_enabled` is on. Opens from the saved list; `fragment=1` or `live=1` reads the details from the Security Gateway after releasing the session. The details are never saved, cached or logged; each view writes one audit line with the client and the incident number. Changes nothing. |

### Admin-only pages (session, admin)

| Endpoint | Class | Purpose |
|---|---|---|
| `audit_export.php` | session-page-admin | Audit-trail CSV export (read-only; same filters as the page; capped, honest-empty). |
| `file_transfer.php` | file-transfer-admin | Administrator Files page for an active Windows computer assigned to a client in the tenant while transfers are enabled. Offline or unsupported agents retain history. |
| `branding.php` | session-page-admin | Current own-tenant administrator upload/reset with CSRF and current enrolled provider rechecked under lock; raster validation, revision and metadata-only audit commit atomically. |
| `mobile_devices.php` | session-page | Read-only Phones & tablets view for authenticated admin/tech users. GET only; a client outside the tenant returns 404. Lists the tenant's customers with exactly one protected Intune binding and reads one chosen customer's Intune device list live through the read-only Graph connector, with counts by type and compliance. Nothing is stored and there are no device actions. |
| `android_devices.php` | session-page-admin | The Google Android view inside Phones & tablets. Customer-owned Android inventory, setup, policy/enrollment forms, operations and security alerts. Page reads do not contact Google or dispatch work; the dedicated CSRF-protected actions below require explicit admin submissions. |
| `api/admin/android_status.php` | session-page-admin | GET-only tenant-owned connection status. No credential, token or provider payload is returned. |
| `api/admin/android_mapping.php` | session-page-admin | POST-only, CSRF-protected local enterprise mapping. Rechecks active tenant and locked canonical customer against the trusted operator binding. Creates no Google object. |
| `api/admin/android_sync.php` | session-page-admin | POST-only, CSRF-protected bounded read from Google. Rechecks tenant, customer, binding and sync revision before replacing a complete local inventory snapshot. Partial results preserve previous inventory. |
| `api/admin/android_signup_start.php` | session-page-admin | POST/CSRF creates a signup URL only for an approved customer/admin/domain binding. Random single-use state and the current tenant/customer bind the callback. |
| `api/admin/android_signup_callback.php` | session-page-admin | Google GET callback requires the administrator session and exact unexpired signup state. Consumes the transient enterprise token once, binds only the returned enterprise, then redirects without secrets; uncertain creation is never blindly repeated. |
| `api/admin/android_enrollment.php` | session-page-admin | POST/CSRF creates a bounded, one-time enrollment token for the customer's published policy. Secret and locally rendered QR appear on one no-store/no-referrer page; only fingerprints and ownership are persisted. |
| `api/admin/android_policy.php` | session-page-admin | POST/CSRF validates the closed policy/app fields and publishes a customer-bound immutable revision. Provider outcomes and unknown state are recorded. |
| `api/admin/android_command.php` | session-page-admin | POST/CSRF requires exact typed device confirmation and an additional destructive approval for wipe. Locks current tenant/customer/device/policy and records one canonical operation; no automatic resend. |
| `api/admin/android_reconcile.php` | session-page-admin | POST/CSRF explicitly reconciles a scoped pending/unknown provider result by read-back, preserving uncertain state instead of recreating tokens or commands. |
| `audit_trail.php` | session-page-admin | Fleet-wide audit-trail review (read-only; filterable; exposes usernames/IPs, hence admin). |
| `automation_approvals.php` | session-page-admin | Version-bound automation approval gate (Phase 4A.4). |
| `repair_reconciliation.php` | session-page-admin | Read-only review and deliberate, default-off POST closeout for four pinned historical jobs. CSRF plus single-use server review token; current admin and exact evidence rechecked under device ownership locks. Appends a cessation receipt and audit; cannot run a command, alter the original result, or grant repair permission. |
| `compliance_export.php` | session-page-admin | Compliance evidence pack CSV export (read-only; per client; every control area emitted, including those Milepost cannot evidence). |
| `compliance_pack.php` | session-page-admin | Per-client compliance evidence pack (read-only; print-friendly; framework-mapped evidence for human review, never a compliance claim). |
| `customer_monitoring.php` | session-page-admin | Customer-scoped monitoring setup and current device coverage. CSRF-protected POST rechecks active tenant, administrator, customer ownership, policy assignment and form revision under locks before saving service lists, thresholds and antivirus monitoring through the existing policy system. Repairs, network credentials and external account consent remain separate. |
| `email_test.php` | session-page-admin | House Platform Operations only; outbound-email delivery check: non-secret SMTP config summary + send one test message via mailer_send() (CSRF, PRG, audited; changes no config, flips no switch). |
| `enroll-keys.php` | session-page-admin | Enrollment-key management. Administrators only (Frankie, 2026-11-11): key values are the sensitive output, and a technician is refused like on every other administrator-only page. POSTs are CSRF-protected. |
| `network_integrations.php` | session-page-admin | Per-client SNMPv3 credentials, disabled profile bindings, explicit one-target compatibility tests, saved-device discovery/health/interface evidence, and read-only LLDP neighbor/topology evidence, including a server-drawn network diagram built from those same snapshots, when each separately gated system is available. Secrets are write-only. The page cannot enable discovery, health, interface or LLDP polling, a profile, a collector, SNMPv1, or SNMPv2c. |
| `network_device_scan.php` | session-page-admin | Device scan for one client: an admin picks one of the client's online collector computers, one private range of /22 or smaller that contains the computer's address, and an SNMPv3 authPriv login (an existing one, or a new one saved encrypted through the client secrets store), then types consent for exactly that range. This records the client's scan admission (`network_scan_consents`) and enables only the client's own Device scan profile and collector. Stop revokes the consent and disables them. Every write is CSRF-checked; the tenant comes from the session. Health profiles are never touched. The page cannot turn on the server-wide `discovery_enabled` switch, health, interface or LLDP polling, SNMPv1 or SNMPv2c. Secrets are write-only. |
| `network_inventory.php` | session-page-admin | All devices for one client: a read-only GET list, one row per real device, merged from the client's Milepost computers, LAN scan, saved SNMP devices and the UniFi snapshot its own connections already saved. Every read carries the session tenant and the client; there is no form, no write, no export and no new UniFi or device request. An optional `seen` filter must be one of Milepost, SNMP, UniFi or Scan, and any other address is a 404. |
| `unifi_network.php` | session-page-admin | Per-customer UniFi Network inventory and connection settings. CSRF-protected connection creation, encrypted key replacement, verified site assignment, refresh, pause and removal. Tenant and customer ownership are checked for every operation; provider requests are restricted to inventory GETs. Keys are write-only and no network settings or devices are changed. |
| `unifi_account.php` | session-page-admin | Tenant-owned Site Manager key setup, bounded site discovery and explicit site-to-client mapping. CSRF-protected POSTs; no browser credential readback. Cached summary counts have a last-success time and do not imply detailed Network inventory or active protection. Existing client Network connections are preserved. Requires the additive account-sites schema; no automatic client assignment or provider write. |
| `snmp_interface_history_data.php` | session-page-admin | Read-only per-interface history JSON for one exact tenant/client/saved-device/interface scope. Returns bounded raw or hour/day rate series only; never aggregates ports or changes collection state. |
| `password_reset.php` | public-special | Self-service password reset (necessarily unauthenticated). Stateless single-use HMAC tokens bound to the account's current password_hash (nothing stored; any password change voids all outstanding tokens); 30-min expiry; constant-time compare; no account-existence disclosure (identical generic response always); coarse global rate cap via the audit log; CSRF on POST; audited outcomes only. Inert until the 2026-07-22 user-email migration is applied and a user has an email set. |
| `policies.php` | session-page-admin | Policy & device-group authoring (Phase 1F.2). |
| `policy_preview.php` | session-page-admin | Read-only effective-policy preview (Phase 1F.1). |
| `script_catalog.php` | session-page-admin | Built-in script catalog review + import into the library (Script Library v1.1; import creates inert `scripts` rows only — activates nothing). |
| `script_library.php` | session-page-admin | GET-only Script Library hub: body-free Community/Mine summaries, escaped frozen detail, and a read-only Built-in view. A literal-true, default-off gate may issue one session-bound import intent only from a complete visible Community detail; an older-copy link may open the separate confirmed-upgrade review. The page itself performs no mutation. |
| `script_library_import.php` | session-page-admin | POST-only, CSRF-protected, default-off Community import action. Accepts only action + opaque review token authority, durably burns the intent before import storage, and may create only a private tenant copy. Import itself cannot publish, withdraw, upgrade, approve scheduled/automatic use, schedule, dispatch, or execute a script; the existing confirmed per-device manual admin run remains available afterward. |
| `script_library_publish.php` | session-page-admin | POST-only, CSRF-protected, default-off Community publish action. Accepts only action + opaque review token authority, durably burns the intent before storage, and may freeze only the exact approved tenant-owned source version bound by the server-side review. It cannot approve, schedule, automate, dispatch, or execute a script. |
| `script_library_publish_review.php` | session-page-admin | GET-only exact-source share review. Displays the complete escaped tenant-owned script body, declared risk, derived signals, and current version-bound approval; only the literal-true, default-off publish gate may issue a single-use server-bound publish intent. The page itself performs no mutation. |
| `script_library_upgrade_review.php` | session-page-admin | GET-only confirmed-upgrade review. Resolves the tenant's unchanged private copy from one visible target publication, displays both complete escaped bodies plus risk/provenance differences, and may issue one single-use server-bound intent only behind its independent literal-true, default-off upgrade gate. The page itself performs no mutation. |
| `script_library_upgrade.php` | session-page-admin | POST-only, CSRF-protected, default-off confirmed-upgrade action. Requires an explicit finite replacement confirmation plus a single-use reviewed intent, durably burns that intent before storage, and may replace only the exact unchanged private copy with a newer active publication from the same publisher/source lineage. It increments the local version so old approvals become stale and cannot approve, schedule, automate, dispatch, or execute the replacement. |
| `script_library_withdraw.php` | session-page-admin | POST-only, CSRF-protected owner-withdrawal action. It deliberately has no sharing release gate, accepts only a finite reason code plus opaque review token, durably burns the intent before storage, and may append only the authenticated publishing tenant's exact terminal withdrawal. It never changes an existing private tenant copy. |
| `tenants.php` | session-page-admin | House-admin tenant lifecycle (Phase 7 T-6): rename, atomic suspend/close with endpoint reclaim to the reserved `8 West Reclaimed Devices` client, pending-work cancellation, pending alert-delivery skip, and undelivered service-outbox dead-lettering; status-only reactivate with manual device/key restoration cannot revive stale outbound work. Includes per-tenant alert recipients. Never creates or deletes tenants; the house tenant is protected; not billing or automatic provisioning/onboarding. |
| `users.php` | session-page-admin | User management. |

### UI JSON — read (session)

| Endpoint | Class | Purpose |
|---|---|---|
| `agent_jobs.php` | session-json-read | Device job list. |
| `agent_live.php` | session-json-read | Live metrics for the device page. |
| `bitdefender_progress.php` | session-json-read | GET the latest installation steps and history for one tenant-owned computer. Admin or tech only. An optional since timestamp excludes earlier installations. No caching or provider calls. |
| `bitdefender_progress_view.php` | session-page | Standalone installation progress window for an admin or tech. Same computer scope as the JSON read. Sign-in preserves the computer and optional start time. |
| `bitdefender_refresh.php` | session-json-action | POST: a Protection tab asks for newer saved status of the account and one tenant-owned client (`client_id=0` is the account only). Admin or tech, CSRF. It answers with the result, the time of the last answer and a failure code. It reads from the provider and starts or changes no installation. |
| `setup_status.php` | session-json-read | Whether the first computer of one setup link has checked in (one boolean). Same access as `deploy.php?resume=`; returns nothing about the link. |
| `agent_timeline.php` | session-json-read | Unified activity timeline (keyset-paginated; shared event model). |
| `alerts_data.php` | session-json-read | Alerts list data. |
| `job_status.php` | session-json-read | Job status/output polling. |
| `metrics_history.php` | session-json-read | Metrics history chart ranges (raw + hourly/daily rollups). |
| `network_topology.php` | session-json-read | One client's read-only network diagram model (`?id=<client>`): saved devices, resolved LLDP links only and unmanaged neighbours, built from the existing tenant/client-scoped LLDP and interface snapshots. Administrators only, like the network page that shows the same inventory; GET only; a malformed, missing or other-tenant client is 404; `no-store`. Device-supplied strings are cleaned and capped but stay untrusted. Never schedules a check or changes anything. |
| `network_map_designer.php` | session-page-admin | Administrator-only network map designer for one client (`?id=<client>`). The page and its canvas refresh (`&part=canvas`) both require `require_admin()` and a tenant-scoped client lookup. A malformed, missing or other-tenant client returns 404. Edits go through `network_map_edit.php`. |
| `network_map_view.php` | session-page-admin | Printable, read-only network map (`?id=<client>`). Requires `require_admin()` and a tenant-scoped client lookup. A malformed, missing or other-tenant client returns 404. |
| `network_map_edit.php` | session-page-admin | One administrator adjustment to a client's automatic network map (add/remove a manual device, rename, set type, hide/unhide, confirm/reject/undo an inferred link, add/remove a manual link, set/clear link media, save/reset positions, lock/unlock, mark reviewed). POST only. Checks `require_admin`, then `csrf_check`, then the tenant-scoped client (malformed, missing or other-tenant is 404). A CSRF refusal returns 403 and records one `security_action_denied` audit with the canonical client ID or `unknown`, `reason=csrf` and `page=network_map_edit`. Edits are validated against the saved map, fenced on the version shown (409 otherwise), stored in `network_map_edits` and audited with the client ID, action and edit count. An administrator accepting a Westy suggestion from the chat posts here with `source=westy`, allowed only for confirming or rejecting an inferred link or adding a manual link (422 otherwise). Only that fixed source word is added to the audit. Changes only the map's own edits table, never a device, job or alert. |
| `noc_data.php` | session-json-read | Fleet-average performance time-series for the NOC graph (same shape as `metrics_history.php`). |
| `palette_data.php` | session-json-read | Command-palette data: navigable pages (admin-gated) + device labels for jump-to-device. |
| `patches_data.php` | session-json-read | Patch/rollout data. |
| `patch_rollout_holds.php` | session-json-read | Waiting computers, release conditions and the latest hold result for each computer in a tenant-owned rollout. |
| `patches_export.php` | session-json-read | Patch-compliance report as a CSV download (aggregate counts only; same auth contract, `text/csv` body). |
| `status.php` | session-json-read | Fleet status polling for the dashboard. |
| `tools_data.php` | session-json-read | Governed quick-action catalog/status. |

### UI JSON — actions (session + CSRF)

| Endpoint | Class | Purpose |
|---|---|---|
| `alerts_action.php` | session-json-action | Alert acknowledge/close. |
| `file_transfer_api.php` | session-json-action | Administrators read agent support state and two days of history for an active Windows computer in their tenant by GET. CSRF-checked POST starts a transfer or lets its requester upload chunks, finish, cancel or download a streamed attachment. Only requester cancellation remains available while transfers are off. |
| `api/help_vote.php` | session-json-action | Technicians and administrators can set or clear their own vote on an article they can read. Accepts a form-encoded POST of up to 256 bytes with `csrf`, `article` and `helpful` (1, 0 or empty). Votes expire 400 days after the last vote. |
| `assistant_action.php` | session-json-action | AI assistant actions (gated by `ai.enabled`). |
| `api/assistant_chat.php` | session-json-action | Westy chat bubble — advise-only Q&A + optional validated policy-draft card (internal roles; Assistant approval-gated; bounded audit, lengths only). On a client page an optional `client_id` binds the read-only `get_network_topology` tool: resolved through the tenant-scoped client lookup (404 otherwise), run only for an administrator (like the network page), only for network questions and only once an administrator turns on Network map (off by default, because it sends customer network data to the AI provider); for a technician client_id is ignored entirely (no lookup, identical answers); device text reaches the model only as an ASCII-escaped data block (at most 48 KB) in the user turn, a network turn never returns a draft card, and the reply carries a Milepost-built diagram. |
| `api/assistant_apply.php` | session-json-action | Westy Drafts apply — the human approval click that persists a twice-validated policy proposal through the shared policy writers (admin-only; CSRF; confirm_global for fleet scope; audits via=westy). |
| `api/assistant_diag.php` | session-json-action | Phase 6.3 Westy remote diagnostics loop (start/poll/approve/deny/abort; admin/tech; CSRF; every probe classified by the read-only/mutation policy before dispatch — read-only runs per the user's ask/auto/yolo level, mutations always require explicit approval; audits probes, never content). |
| `api/assistant_queue.php` | session-json-action | Start/snapshot/pause/resume/stop/skip/retry/approve/deny; POST + CSRF, active admin/tech and tenant-scoped owner or administrator. Snapshot never advances work; exact single-use approval only authorizes later guarded worker dispatch. |
| `api/westy_runbook_action.php` | session-json-action | A signed-in administrator can withdraw or allow a runbook again in their own MSP. Form-encoded POST with CSRF, runbook ID and action. Rechecks active administrator membership and audits the change. The form returns to the Westy hub. Clients requesting JSON receive the action result and HTTP status. |
| `onboarding_state.php` | session-json-action | GET is a read-only fact/presentation poll; POST is an admin-only form-encoded CSRF update of the current tenant/user's versioned Westy presentation state. Neither path can create product progress, and completion is refused until fact-derived setup is complete. |
| `patches_action.php` | session-json-action | Patch rollout + patch-policy mutations (admin-checked in-file). |
| `patch_stop_action.php` | session-json-action | CSRF-protected POST. Technicians and admins can stop automatic updates or block a KB. Only admins can resume or unblock. |
| `terminal_open.php` | session-json-action | Phase 6.4 real-time terminal session open/close: audits the open/close pair, mints the short-lived grant+ticket, and hands the grant to the RT backend. Opening the SYSTEM shell (`mode=system`) is **admin-only**, checked in-file before anything is minted, with the typed computer-name confirmation checked server-side; a close is accepted only from a role that may open a shell, for a session that person opened. Tenant-seam, capability + RT-online gates in-file. No terminal content is accepted, stored, or logged. |
| `tools_action.php` | session-json-action | Governed quick-action invocation (tier/role gates in `lib/tools.php`). |

### Agent endpoints (per-device credential)

| Endpoint | Class | Purpose |
|---|---|---|
| `api/agent_update.php` | agent | Self-update check/download directives. |
| `api/agent_module.php` | agent | GET a published Westy tool by name and SHA-256. Supports one open-ended byte range. Four downloads can run at once, one per computer. A busy download returns 503 with a 120-second retry interval. |
| `api/file_transfer_content.php` | agent | GET the verified file pinned to this computer's running Send job. Supports one open-ended byte range. |
| `api/file_transfer_upload.php` | agent | POST one bounded chunk or the final size and digest for this computer's running Get job. |
| `api/desktop_pair.php` | agent | Pair a verified ordinary-user companion through the agent's local identity broker. Rechecks Windows device eligibility and policy; returns a short-lived native capability, never the agent credential. |
| `api/desktop_native.php` | desktop-native-capability | Bounded native consent, observation, action claim/result and Stop channel. Hashed capability resolves the exact Windows session; server rechecks current authority and task/epoch. One-use observations stay in private transient memory. See [desktop contract](../WESTY_DESKTOP_CONTRACT_V1.md). |
| `api/heartbeat.php` | agent | Heartbeat + directives. |
| `api/frontera-v2.php` | agent | HTTPS POST for an authenticated, nominated Windows enrollment to register and exchange support messages. With `X-Frontera-Support: v1`, a poll returning `launch` may include an attempt-bound `support` receipt for a matching active customer approval. The header alone grants no access. See [Frontera](../FRONTERA.md#recording-and-withdrawing-advance-approval). |
| `api/frontera.php` | agent | HTTPS POST for enrolled device proof and renewal. |
| `api/inventory.php` | agent | Inventory report. |
| `api/jobs.php` | agent | Job poll/claim (claims `status='queued'` only). |
| `api/lan_install_package.php` | agent | GET the verified core MSI pinned to the sending computer’s running install job. A changed or unavailable publication returns 410. |
| `api/lan_install_progress.php` | agent | POST progress for one selected IPv4 address in the sending computer’s running install job. Repeated states preserve the target record. |
| `api/native_telemetry.php` | agent | POST-only, bounded Linux/Mac telemetry for the approved native pilot. Rechecks current bearer, tenant, client, archive state and capability under locks; timestamps observations at receipt and prevents old-owner alert writes. |
| `api/native_update.php` | agent | GET signed, expiring Linux/Mac release manifest or exact verified artifact. Requires current native pilot/capability and closed architecture; no caller-selected URL, filename or signing authority. |
| `native_device.php` | session-page | Admin/tech native health, trends and customer-bound operation history. POST/CSRF requests read-only checks; scripts, privileged actions and updates require current admin/capability and exact RUN-device approval. Westy sees only the operator description and explicitly selected previewed health evidence and cannot dispatch work. |
| `api/bd_install.php` | agent | Bitdefender 2D deployment channel, default-off. The agent exchanges a one-shot ticket for ONE private installation link, and reports bounded progress codes. The job must belong to this authenticated agent and still be running; the exchange is an atomic UPDATE guarded on the link never having been delivered, so a replay gets nothing. The link is returned once and is never stored, logged, audited or rendered. A customer protection replacement job's first link also needs a fresh Security Gateway prepare grant for the same step, requested outside every lock and rechecked under the handoff locks; otherwise nothing is delivered and the job stays retryable. Outcomes are a closed vocabulary — agent text never reaches storage. |
| `api/lan_report.php` | agent | LAN discovery scan reports (gated by `lan_discovery.enabled`; sanitized in lib/lan.php). |
| `api/patch_report.php` | agent | Windows Update scan results. |
| `api/snmp_collector.php` | agent | Default-off, version-floored SNMP claim/renew/release. `discovery` assignments carry a bounded server-owned profile; `health_poll` assignments carry at most 128 exact saved device IDs/private addresses; `interface_poll` carries one exact saved non-retired device/private address with server-owned 256-interface and 60-second limits; `lldp_poll` carries one exact saved non-retired device/private address with server-owned 256-neighbor and 60-second limits. Credential tests, health, interface, LLDP, and discovery are claimed in that priority order. Every operation is derived from the authenticated agent and generation-fenced behind its independent gate. |
| `api/snmp_report.php` | agent | Default-off, lease-bound reports. Discovery accepts bounded system identity. Health polling accepts only exact assigned-device reachable/failed results, optional `sysUpTime.0` ticks and response milliseconds, or one closed safe failure category. Interface report v2 accepts one complete 1–256-row saved-device snapshot over a fixed IF-MIB/IF-X-MIB vocabulary, including nullable Counter64 octets, nullable uint32 `ifCounterDiscontinuityTime`, and nullable Counter32 `ifInDiscards`, `ifInErrors`, `ifOutDiscards`, and `ifOutErrors`. Absent or changed discontinuity evidence cannot produce a current rate; a Counter32 regression is unavailable rather than a guessed wrap; failed reports contain no partial rows. LLDP polling accepts one complete 0–256-neighbor snapshot over a fixed IEEE LLDP-MIB vocabulary, including required local chassis identity, pre/post-stable uptime and remote-table change evidence, and exact local/remote identifier subtypes; changed/rebooted walks and failed/unsupported reports contain no partial rows. Every operation is token/generation fenced and tenant/client/site ownership is derived server-side. |
| `api/winget_report.php` | agent | winget scan results. |

On its main bearer-authenticated heartbeat POST, a Windows agent running 1.29.1 or later with an MSI code in its credential slot
can send `"enroll_refresh":"<fingerprint>"` while no replacement is pending. The fingerprint is 32
lowercase hex characters. It is the first 16 bytes of SHA-256 over the ASCII label
`milepost/enroll-credential/v1`, one zero byte, and the lowercase credential.

The optional response field `"enroll_refresh":{"token":"<code>"}` carries the
current code for the same active setup link after the portal secret changes. The request must
match the last recorded code on this computer, that record must belong to the computer's current
sign-in, and the link must belong to its customer and tenant.
The stored enrollment time must be strictly earlier than `enroll_refresh_recorded_before`,
a valid UTC time in `YYYY-MM-DD HH:MM:SS` format no later than now. A missing or unusable cutoff
holds all code offers. Each computer can receive one audited offer per hour. An answer carrying
a code sends `Cache-Control: no-store, private` and `Pragma: no-cache`. A valid request from a
computer with no record after the migration, or whose record belongs to an earlier sign-in, can
receive `"rotate_token":true` to record an ordinary enrollment regardless of the cutoff.
Before the migration, the field has no effect. Agents 1.24.0 through 1.29.0 omit the field and
receive their usual answers. The agent takes a different, lowercase code for the same setup link
only from a successful answer to a request that carried the fingerprint. The exchange must accept
the replacement before it becomes last-good. If the portal refuses a pending credential, the
agent restores its previous credential and omits the field for 24 hours. Restarting the service
ends that quiet period. [S5b wire contract](../design/AGENT_INSTALL_S5B_CREDENTIAL_REFRESH.md#3-wire-format)

### Service-signed endpoints (backend-only)

| Endpoint | Class | Purpose |
|---|---|---|
| `api/svc/job_requeue.php` | service | RT→poll demotion after failed WS delivery (`agent_id`-bound). |
| `api/svc/central_devices.php` | central-read-service | Default-off customer device read. Dedicated Central secret, timestamp/HMAC/replay protection, explicit provider/customer/subject binding and version. Fixed projection, scoped pagination and current ownership recheck. Protection unavailable until current evidence exists. No provider request or domain write; only a replay nonce. See [Central device read](../CENTRAL_DEVICES_READ_V1.md). |
| `api/svc/coastmark_billing_snapshot.php` | billing-export-service | Current count of enrolled, non-archived agents for one canonical customer in the active credential-owned tenant. Includes offline computers; excludes archived agents, discovery-only nodes and current reclaimed holdings. Returns stable suite tenant/customer identity, UTC observation time and explicit snapshot basis. No domain writes; only replay nonce and audit receipt. Contract: `COASTMARK_BILLING_SNAPSHOT_V1.md`. |
| `api/svc/logbook_export.php` | export-service | Default-off, **read-only** Logbook export contract v2 (A03-F08): clients, agents, and detected LAN nodes. Requests must say `schema_version: 2`; older shapes are refused. The response carries the protected permanent `suite_tenant_id`, display-only tenant slug, and canonical `suite_customer_id` UUID on every customer-owned row. Logbook must authorize by the stable suite tenant id, never the mutable slug. Milepost's local `tenants.id` and numeric `clients.id` remain query-scope/cursor diagnostics only. Its own credential is never `service_secret`, and a request-body tenant is refused. The projection cannot carry credentials, remote-control identity, or logged-in users. Writes only its replay nonce and one audit row. |
| `api/svc/job_result.php` | service | Job result persistence from the RT channel. |
| `api/svc/metrics_snapshot.php` | service | Throttled, batched live-metrics persistence — the RT backend's only write path. |
| `api/svc/tenant_provision.php` | provisioning-service | Default-off 8 West ID MSP registry admission. Exact `{correlation_id,slug,name}` contract; 201 create, 200 exact active retry, fixed 400/401/409/503 refusals. Reserved slugs refuse; retries never reactivate suspended/closed tenants. |
| `api/svc/tenant-branding.php` | tenant-branding-service | Closed app-specific signed branding read with a 512-byte exact request, lazy database, current enrolled provider, durable replay protection and signed bounded raster response. Separate read keys; no RT service authentication. |
| `api/svc/verify_agent.php` | service | Agent credential verification for RT connects. |
| `api/svc/customer_portal.php` | customer-portal-service | Customer-scoped device status, single-use Windows enrollment grants and separately gated [customer-approved computer checks](../CUSTOMER_DEVICE_DIAGNOSTICS.md). Closed actions and projections; independent identity/binding checks before and after each operation. See [customer device self-service](../CUSTOMER_DEVICE_SELF_SERVICE.md). Same authentication also carries the owner/admin `protection_request` (exactly four inputs) and three closed SBE employee actions: `employee_protection_choices` (`device_reference`, required nullable `cursor`; result exactly `employees`/`next_cursor`/`issued_at`/`expires_at`), `employee_protection_request` and `employee_protection_status` (the four inputs plus one opaque `employee_reference`; result exactly `reference`/`computer`/`state`, with `state:absent` and `reference:null` only from the status readback). Milepost resolves the selection through ID's private, default-off member-selection service with its own key; Safeharbor holds no ID key. These record attribution only, never an install, job, role or account grant. See [customer benefit protection](../customer-benefit-protection.md). |
| `api/svc/employee_invitation_authority.php` | employee-invitation-authority-service | Default-off ID counterpart for managed-business employee invitations issued by internal 8 West technicians. One exact grant read with a signed lifecycle epoch. See [the wire contract](EMPLOYEE_INVITATION_AUTHORITY_V1.md). |
| `api/svc/customer_mobile.php` | customer-mobile-service | Read-only mobile status, enrollment guidance and support. `mp_mobile_auth()` uses the customer portal credential with a separate `safeharbor-customer-mobile-v1` POST/path/body signature, timestamp and durable nonce; `mp_mobile_handle()` rechecks current identity and immutable customer binding before and after reads. No device commands or customer/provider writes. See [mobile management](../CUSTOMER_MOBILE_MANAGEMENT.md). |
| `api/svc/customer-protection-v1.php` | customer-protection-bridge-service | Default-off Gateway → Milepost customer protection bridge; 503 until `customer_protection.bridge_key` is set and the benefit-protection intents table exists. `mp_cbp_bridge_auth()` requires an exact POST to this path with `X-8W-Service: security-gateway-protection-bridge`, a raw body of at most 4096 bytes, a 10-digit `X-8W-Timestamp` within 60 seconds, a 32-hex `X-8W-Nonce` recorded once in `service_nonces`, and `X-8W-Signature` = HMAC-SHA256 under the bridge key over seven LF-separated lines (`milepost-customer-protection-v1`, `POST`, the path, the service, timestamp, nonce, raw-body SHA-256). The body must be the canonical JSON of one closed action, with `version` 1 and `tenant_key` `8west`. The endpoint always serves the active `8west` tenant; nothing in the body selects a tenant. `resolve` and `read` answer only for an already recorded intent, by its original `allocation_request_key` and customer, with admission on or off; `read` may close an unstarted intent whose lease has ended. `start` needs `customer_protection.enabled` admission and creates at most the one canonical job, through `bd_deploy_create` and its rechecks. `replacement-read` reads one legacy original-unit relationship; `replacement-prepare-read` and `replacement-read-v2` (plus `relationship_ref`) read one replacement step of the unit whose ROOT original key this is, with both closed intent projections and, for v2, the consumed grant and completion digests. All three are read-only, with admission on or off. Never returns a ticket, private link, supplier ID or key. See [customer benefit protection](../customer-benefit-protection.md). |
| `api/endpoint_terminal.php` | agent | Authenticated SYSTEM participant for the exact v2 command claim, progress, input acknowledgment and Stop protocol. Agent tenant binding, current task/device authority and independent review govern every operation; no generic job fallback. |
| `api/svc/desktop_sessions.php` | desktop-session-service | Customer-scoped desktop and command tools over a bounded signed body with a durable replay guard. V1 retains local consent; v2 ordinary task actions use independent review and fresh native verification, with exact approval for dangerous actions. Both remain bound to the original conversation, operation, actor and origin. See [desktop contract](../WESTY_DESKTOP_CONTRACT_V1.md). |

> **Retired 2026-08-09 (founder decision, T-5 doc §8):** `api/svc/agent_policy.php` and
> `api/svc/job_create.php` were removed — both were caller-less (measured in T-5; the RT backend
> never called either). Job minting lives in `portal/lib/job_dispatch.php`/`lib/jobs.php`; policy
> directives reach agents via `api/heartbeat.php`. `tests/repo/tenancy_svc_claims.test.js` pins
> their absence.

### Suite feedback visibility (original bearer, read-only)

| Endpoint | Class | Purpose |
|---|---|---|
| `westy_feedback_scope.php` | suite-feedback-scope | HTTPS POST of only the bounded feedback-scope contract with the original Authorization bearer. Reuses configured suite verification and current active local user, signed tenant, staff role, Milepost product, MFA and revocation helpers; checks authority before and after reading tenant-owned client UUIDs. Returns only subject, tenant slug and current customer IDs. No PHP session, provisioning, new secret or domain write. |

### Shared customer metadata (original user)

| Endpoint | Class | Purpose |
|---|---|---|
| `msp_settings.php` | session-page-admin | Own-MSP operational recipients, current admin and CSRF, exact-state CAS, existing tenant settings storage; no SMTP configuration or send. |
| `suite_client_company.php` | suite-client-company | Original native/CSA Client Admin context and name-only canonical update/receipt. Fresh current authority supports ID delegated ordinary-member People/report adapter; ID alone proves primary ownership. [Frozen contract](../suite-client-company-v1.md). |
| `suite_customer_metadata.php` | suite-customer-metadata | Existing original-user canonical shared operational name and active/inactive editor. JSON POST permits only bounded read/receipt requests with the original bearer; HTML GET/POST uses the original configured cookie and current existing admin/technician visibility. Writes require current existing admin authority, CSRF and full exact-state preconditions under the active-tenant transaction. Signature, actual active tenant/user, immutable subject, role, products, session generation, revocation and configured MFA are rechecked by the reviewed helpers. Retains complete ordered history and actor-scoped unknown-intent recovery; removed clients are not recreated, and activation does not bypass downstream human restoration. No account/provisioning, new key, financial or device mutation. Missing/different local sessions change chrome only, never original-user authority. Private no-store/no-referrer. Contract: [canonical customer metadata](../suite-customer-metadata.md). |

### Public / special (closed list)

| Endpoint | Class | Mechanism & rationale |
|---|---|---|
| `login.php` | public-special | The login form itself (CSRF-protected POST; rate limiting in-file). |
| `logout.php` | public-special | Session destroy + redirect; no content is served. |
| `setup.php` | public-special | First-run admin creation; **self-disables** (403) once any user exists. |
| `download.php` | public-special | Windows setup download by signed share token: the published core MSI, or the ticket-based `.cmd`. Reads no enrollment key. |
| `installer_manifest.php` | public-special | Immutable-delivery manifest via short-lived install ticket (Phase 1D, DEFAULT-OFF mode). |
| `installer_enrollment.php` | public-special | Read-only POST with a header-only install ticket, current customer grant/issuer/binding, and exact existing device credential when present. Preflight checks ownership; verification requires a signed preflight proof and fresh check-in. Generic errors; no assignment or identity mutations. |
| `installer_artifact.php` | public-special | Immutable-delivery verbatim artifact stream via install ticket (Phase 1D). |
| `installer_stage.php` | public-special | HTTPS POST with an Authorization-header install ticket or `Milepost-Enroll-Token` and bounded JSON stage fields. The server records token-authenticated stages as `src=agent` in the enrollment client's tenant. The seven-day ticket reporting grace grants no delivery or enrollment authority. |
| `mac-install.php` | public-special | macOS installer one-liner (Slice 7.1b): share-token → bash script; binary/key only via short-lived install ticket. Behind DEFAULT-OFF `mac_agent.enabled` (404 while off). |
| `linux-install.php` | public-special | Linux L1 package/key delivery: signed share token opens a short-lived install ticket; package and enrollment key are fetched separately, never in URLs or process arguments. Behind literal-true, DEFAULT-OFF `linux_agent.enabled` (404 while off), with architecture-specific SHA-256 and Debian metadata verification. |
| `api/enroll.php` | public-special | An accepted enrollment key issues a per-device credential. Ordinary refusals are tracked in the platform table `enroll_refusals` (up to 20,000 computers). For a bad or expired key, a stop-aware caller can receive `410` with `Retry-After: 259200`, a three-day wait. An eligible legacy Windows caller can receive a three-day heartbeat with an empty token. |
| `api/enroll_exchange.php` | public-special | Direct MSI enrollment. An HTTPS POST carries `enroll_token` and device fields in up to 4,096 bytes of JSON. The portal resolves the token and passes only the allowed fields to `api/enroll.php`. Both routes share the enrollment transaction, refusal limits, stop and park responses, and bearer-authenticated rotation handling. |

## Cross-cutting invariants (guarded)

- Endpoints call `enforce_https()`. The invitation verifier checks HTTPS in its signed request boundary and refuses plaintext without a redirect. `logout.php` only destroys the session.
- `require_service()` appears **only** under `api/svc/`; `require_agent()` appears **only** under
  `api/` (non-svc). The dedicated provisioning authenticator appears only in
  `api/svc/tenant_provision.php`, and the dedicated Logbook export authenticator only in
  `api/svc/logbook_export.php`. None ever appears in a session surface.
- **Each consumer of the service channel has its own credential.** The real-time backend has
  `service_secret`; 8 West ID has `tenant_provisioning.secret`; Logbook has
  `logbook_export.secret`. They are not interchangeable, and the guard enforces that by refusing an
  endpoint that mixes two mechanisms. One stolen secret compromises one channel, and the audit log
  can say which system called.
- The real-time backend has no database: its writes exist only as `service` endpoints above.
- `jobs.id` stays the canonical idempotency key; jobs rows are minted only via `mp_job_insert()`
  (see `docs/PHASE_1_6_2_JOB_MINT_HELPER.md`) plus the two frozen engine sites.
- No customer identity: every session class authenticates 8 West staff only (see the Mission
  Control boundary in `CLAUDE.md`).

## Known gaps (why capability 1.5 stays PARTIAL)

- **No scoped API tokens** — no personal-access-token or per-integration credential exists; the only
  non-human credentials are the per-device agent key and the single backend `service_secret`.
- **No external-integration surface** — no versioned `/api/v1` for third parties, no OpenAPI
  description, no rate-limited public token auth.
- **Technician actions are not all API-first** — several operator actions exist only as HTML form
  POSTs on pages, not as JSON endpoints an integration could call.

Closing these is future approval-gated work (a token store implies a schema migration and a
security review); this contract is the baseline they will be measured against.
