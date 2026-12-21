# Windows fleet support in Milepost

Keep a verified connection or local operator until access works. A new offline PC cannot accept remote sessions. The core MSI brings the Agent, Westy and Frontera. RustDesk downloads first after enrollment and installer commit.

## Prepare once

1. Back up the database, portal, viewer, relay, proxy and protected settings. Keep `agent_update.enabled=false` and omit `fleet`. Apply `portal/db/migrations/2026-12-20_frontera_fleet.sql`. Ship compatible portal readers and the reviewed `viewer.js`, `viewer.css` and `manifest.json` under `portal/config/frontera-staff-tunnel/`. Verify hashes and switch both asset pins together.
2. Retain the pilot IDs, `console_pilot` and `support_approvals` under `frontera.staff_tunnel_v2`. Check `enabled=true`, HTTPS `viewer_origin` equal to `base_url`, distinct WSS `host_socket_target`, loopback `admin_origin`, private `secret`, `asset_js_sha256` and `asset_css_sha256`. Keep the default `host_origin`.
3. Drain sessions. Upgrade the gateway and proxy together per `deploy/links/FLEET.md`. Test private readiness, pilot, trusted forwarding, wake fallback and dynamic capacity.
4. Verify the signed ID feed, `suite_sso.session_version_mode=strict` and `suite_sso.mfa_max_age`. Prepare the profile?s `fleet` block privately with `source=owner`, `approval_ref`, `valid_from` in Unix seconds, `require_mfa=false` and `releases` below. Current tenant admins always need a second factor. This one switch extends it to technicians when true. Normal ID policy still applies.
5. Set `alerts.enabled=true`, verify recipients and run `portal/cron/alerts_dispatch.php` every minute. Test opening, delivery and resolution of `remote_access_lost` and `update_silent`. Silence monitoring covers pending offers and 30 minutes after confirmation. Track never-enrolled PCs separately through deployment.

## Sign, publish and activate

1. From reviewed clean source prepare `agent/New-FronteraRecoverySource.ps1` with the accepted 1.40.0 source available. Verify an approved signing route for the detached 1.40.3 checkout first. The normal `sign-release.yml` requires the exact current `main` tip. Keep that restriction.
2. Set protected `milepost-signing` variables `MP_FRONTERA_ARCHIVE_URL` (credential-free HTTPS), `MP_FRONTERA_ARCHIVE_SHA256` and `MP_FRONTERA_WAKE_TARGET` (same WSS authority). The ZIP contains only signed, timestamped `Frontera.exe`, `Frontera.Peer.exe`, `Frontera.Console.exe`, pinned `BouncyCastle.Cryptography.dll`, `ui/index.html`, `ui/main.js`, `ui/style.css` and `libsodium-LICENSE.txt`.
3. Sign and verify 1.40.3 with Westy 0.1.46 first, then 1.40.2 with Westy 0.1.45. Check publisher, timestamps, receipts, inventory, catalog and final size below 30,000,000 bytes. Use lowercase SHA-256 from signed media.

| Exact fields in each `fleet.releases` entry | Values |
|---|---|
| Fleet | `agent_version=1.40.2`, `helper_version=0.1.27`, `payload=frontera_console_v2`, `candidate_sha256` of final `frontera-console.json`, `installer_sha256` of signed MSI |
| Recovery | `agent_version=1.40.3`, `installer_sha256` of signed recovery MSI, `recovery=true` |

4. Verify redistribution approval, vendor signature, timestamp and RustDesk 1.4.8 pins against `agent/signing/signing-manifest.json`. Run `php portal/cron/publish_rustdesk.php <verified-file> <approved-sha256> 24464752`. Test authenticated resume and identical vendor fallback. Preserve existing IDs and passwords.
5. Under `portal/installers/` publish `modules/execution/<sha256>/codex.exe`, `modules/computer_use/<sha256>/cua-driver.exe` and each `packages/<source-commit>/core/agent-template-core.msi`. Retain both catalogs. Set `installer_delivery.mode=immutable`, `require_authenticode=true`, `expected_publisher` and `allowed_thumbprints`. Keep v1 `package_catalog_sha256` and `agent_update.target_version` for the 1.28.0 bridge. Clients below 1.26.19 need embedded media.
6. On real test PCs prove fresh enrollment, 1.36.0 and private 1.40.0 upgrades, helper takeover, both source outages, credentials, rename, disk, join state, service privileges, lock screen, physical Stop, Off, sign-out, automatic halt, alerts and recovery. Pass Linux load and proxy checks.
7. Run `agent/installer/Watch-FronteraUpgrade.ps1 -RecoveryMsi <local-file> -ApprovedSha256 <recovery-digest>` independently elevated before offers. It watches 120 minutes and tries once after committed 1.40.2 stays stopped for 150 seconds with sessions clear. Cover late arrivals separately.
8. Publish `windows-package-catalog-v2.json`, `installer_delivery.core_catalog_sha256` and the matching protected profile together. Check `portal/cron/agent_update_report.php`, enrollment and package drift. Set `agent_update.core_target_version=1.40.2`, `agent_update.fleet_wide=true` and `agent_update.enabled=true` together. Verify check-ins, launches, audit and alert recovery. Respect holds and busy sessions.

## Stop or recover

Use administrator Off for the PC, client or fleet. Confirm termination. Stale login progress blocks renewal at 150 seconds. Outstanding relay grants last up to 60 seconds.

One explicit failure or two consecutive incorrect installed reports from each of three current PCs stop an installer. Silence raises an alert. After investigation run `php portal/cron/clear_frontera_stop.php <tenant-id> <installer-sha256> <review-reference>`. A failed enrollment needs different media.

To withdraw, disable offers, switch Off and drain with the compatible viewer. Confirm RustDesk or hands-on access. Switch catalog, pin and target together to 1.40.3 and resume recovery offers. Verify service, check-in and access. Escalate hung services or uncertain results manually. Never restart PCs automatically.
