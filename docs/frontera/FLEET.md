# Windows fleet support in Milepost

Keep a verified connection or local operator until access works. A new offline PC cannot accept remote sessions. The 1.36.0 core MSI includes RustDesk. The 1.40.2 core MSI brings the Agent, Westy and Frontera. On 1.40.2 RustDesk downloads first after enrollment and installer commit.

## Agent 1.42.0

Agent 1.42.0 brings the same Frontera (helper 0.1.27, payload `frontera_console_v2`) and Westy 0.1.47. Its forward recovery is 1.42.1 with Westy 0.1.48. `agent/New-FronteraRecoverySource.ps1` and `agent/installer/Watch-FronteraUpgrade.ps1` now use these numbers. Add the `1.42.0` entry at the end of `fleet.releases` (and the `1.42.1` recovery entry when staging recovery media) in the same change that moves `agent_update.core_target_version`, `windows-package-catalog-v2.json` and `installer_delivery.core_catalog_sha256`. Keep the `1.40.2` and `1.41.0` entries in `fleet.releases` so PCs still on them stay working until they upgrade.

## Agent 1.41.0

Agent 1.41.0 brings the same Frontera (helper 0.1.27, payload `frontera_console_v2`) and Westy 0.1.45 as 1.40.2. Its forward recovery is 1.41.1 with Westy 0.1.46; `agent/New-FronteraRecoverySource.ps1` and `agent/installer/Watch-FronteraUpgrade.ps1` now use these numbers. Add the `1.41.0` entry (and the `1.41.1` recovery entry when staging recovery media) to `fleet.releases` in the same change that moves `agent_update.core_target_version`, `windows-package-catalog-v2.json` and `installer_delivery.core_catalog_sha256`, and keep the `1.40.2` entry in `fleet.releases` so PCs still on 1.40.2 stay working until they upgrade. The rest of this document remains the record for 1.40.2.

## Prepare once

1. Back up the database, portal, viewer, relay, proxy and protected settings. Leave the running 1.36.0 rollout enabled. Omit `fleet` until the two-PC test. Apply `portal/db/migrations/2026-12-20_frontera_fleet.sql`. Ship compatible portal readers and the reviewed `viewer.js`, `viewer.css` and `manifest.json` under `portal/config/frontera-staff-tunnel/`. Verify hashes and switch both asset pins together.
2. Retain the pilot IDs, `console_pilot` and `support_approvals` under `frontera.staff_tunnel_v2`. Check `enabled=true`, HTTPS `viewer_origin` equal to `base_url`, distinct WSS `host_socket_target`, loopback `admin_origin`, private `secret`, `asset_js_sha256` and `asset_css_sha256`. Keep the default `host_origin`.
3. Drain sessions. Upgrade the gateway and proxy together per `deploy/links/FLEET.md`. Test private readiness, pilot, trusted forwarding, wake fallback and dynamic capacity.
4. Verify the signed ID feed, `suite_sso.session_version_mode=strict` and `suite_sso.mfa_max_age`. Prepare the profile's `fleet` block privately with `source=owner`, `approval_ref`, `valid_from` in Unix seconds, `require_mfa=false` and `releases` below. Current tenant admins always need a second factor. This one switch extends it to technicians when true. Normal ID policy still applies.
5. Set `alerts.enabled=true`, verify recipients and run `portal/cron/alerts_dispatch.php` every minute. Test opening, delivery and resolution of `remote_access_lost` and `update_silent`. `remote_access_lost` opens only after a PC has been online for 15 minutes without Frontera or RustDesk ready. If the PC goes to sleep or one of the tools becomes ready, the wait starts over, so the test PC must stay online the whole time. The alert closes as soon as either tool is ready. Start offers while PCs are in use because the initial silence warning covers an hour without check-ins only when they stopped within ten minutes of the latest offer on the current enrollment, including early sleep but missing later stalls. A return clears the silence warning. An online PC still pending after 24 hours gets the same warning key until installation. Sleeping again does not clear it. Holds suppress warnings. After a matching installed heartbeat, the prior silence check still applies through 30 minutes after confirmation. Neither warning stops offers. Also test the independent warnings for unconfirmed RustDesk setup or required repair (`rustdesk_repair`) and a missing or mismatched signed release receipt (`frontera_receipt`). A degraded RustDesk setup (`degraded`) shows on the computer page only. Check setup before retrying. A late service completes the first configuration without a second installer launch. If an existing program lacks its service, the explicit RustDesk repair job restores the service and leaves credentials unchanged. On an already healthy service, credential repair still changes the password. For an unreadable or network MSI source, verify the signed media, copy it locally and reinstall from there. Check the next heartbeat. Track never-enrolled PCs separately through deployment.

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
6. Before the two-PC test, run `php portal/cron/agent_update_report.php --json`. Review `totals.rustdesk_review` and each flagged Windows PC (`unknown` or `legacy`) against the RustDesk status in Milepost. Verify access independently. Neither flag authorizes replacing a password or changing an unmanaged relay. A malformed fleet profile blocks Windows offers and logs the hold. Inventory standalone helpers with `agent/installer/Test-FronteraHelperTakeover.ps1`, including on the tower. Hold PCs with missing inventory, a failed check or a helper newer than 0.1.27 until compatible media is reviewed. The MSI refuses a downgrade. On real test PCs prove fresh enrollment, 1.36.0 and private 1.40.0 upgrades, helper takeover, both source outages, credentials, rename, disk, join state, service privileges, lock screen, physical Stop, Off, sign-out, automatic halt, alerts and recovery. Pass Linux load and proxy checks.
7. Run `agent/installer/Watch-FronteraUpgrade.ps1 -RecoveryMsi <local-file> -ApprovedSha256 <recovery-digest>` independently elevated before installing 1.40.2. It watches 120 minutes and tries once after committed 1.40.2 stays stopped for 150 seconds with sessions clear. There is no fleet delivery or scheduled task for this watcher. Start it on each PC with staged recovery media. Late, offline, never-enrolled, disabled or hung PCs and failures outside that window require separate coverage. A dead Agent cannot accept recovery offers. Arrange independent RustDesk or hands-on access, especially on new PCs.

## Two-PC test

1. Add the reviewed `fleet` block to the protected profile. Check both signed release digests and the profile tenant.
2. Keep `agent_update.enabled=true`, `agent_update.core_target_version=1.36.0`, the 1.36.0 catalog and its pin unchanged. Check that an eligible 1.28.0 PC and a new setup link still get 1.36.0. A future `valid_from` delays fleet releases only.
3. Install the signed 1.40.2 MSI by hand on just the two test PCs. Confirm both check in at 1.40.2 and neither gets a downgrade offer.
4. After a Windows check-in, check the portal log for `Invalid Frontera configuration. Windows Agent updates are on hold.` If present, correct the profile and verify ordinary offers again. The message normally logs once per hold, so check the log from when the block went in.

## After owner approval for all PCs

Switch `windows-package-catalog-v2.json`, `installer_delivery.core_catalog_sha256` and `agent_update.core_target_version=1.40.2` together. Keep the matching profile, `agent_update.fleet_wide=true` and `agent_update.enabled=true`. Verify the update report, enrollment, package drift, check-ins, launches, audit and alert recovery. Respect holds and busy sessions.

Only the profile tenant can receive a listed core MSI. At or above the lowest listed version, the target, catalog version and signed digest must match an active entry. Other tenants cannot get that MSI through setup links either. When the direct MSI is unavailable, Deploy offers the separate 1.28.0 .cmd path. A malformed block holds Windows updates and prevents direct core downloads. Removing the block restores ordinary catalog delivery across tenants, so never remove it while the fleet catalog is published.

## Stop or recover

Use administrator Off for the PC, client or fleet. Confirm termination. Stale login progress blocks renewal at 150 seconds. Outstanding relay grants last up to 60 seconds.

Agent 1.36.0 cannot report a finished rollback to Milepost. Its stall metric has no installer digest or exit code and can start before task admission. Repeat requests and old heartbeats cannot distinguish rollback from a broken transfer, a deferred start or a slow install. The real-PC proof in step 6 is the guard for that upgrade. Verify rollback, service health and recovery there before enabling 1.40.2 offers. Monitor stalls and investigate manually.

A matching explicit installer failure from a reporting Agent stops that digest. A transfer error only backs off locally. Two consecutive component mismatches on each of three current PCs running the target also stop it. Hold the affected PCs for a `multiple_bad_reports` stop before clearing it, or two more bad heartbeats per PC can stop it again. After investigation run `php portal/cron/clear_frontera_stop.php <tenant-id> <installer-sha256> <review-reference>`. A failed enrollment needs different media.

To withdraw, disable offers, switch Off and drain with the compatible viewer. Confirm RustDesk or hands-on access. Switch catalog, pin and target together to 1.40.3 and resume recovery offers. Verify service, check-in and access. Escalate hung services or uncertain results manually. Never restart PCs automatically.

## Disposable Windows rehearsal

Dispatch `frontera-pilot.yml` with the signing run ID, artifact name, relative path to the published signed 1.36.0 MSI and its independently reviewed lowercase SHA-256. Verify the signing artifact is still available. The runner checks the hash, publisher, signature, version and any sealed adjacent cabinets. It builds a standalone helper from pinned WiX source and both unsigned Agent packages. It checks both wake targets against a synthetic gateway and checks helper eligibility before takeover. The same job exercises upgrade, busy deferral, forward recovery, downgrade refusal and uninstall. Desktop, UI, console and peer are fixtures. The peer runs as a service for the busy check. Require a passing run and separate signed real-PC verification before release.
