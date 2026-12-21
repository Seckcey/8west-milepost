# Frontera portal integration

## When Windows is locked

In the private pilot, Frontera can show the real Windows lock and sign-in screens, including after a restart before anyone signs in. The technician enters the Windows password or PIN. Windows checks it. The same connection continues on the desktop and through another lock and unlock.

The pilot uses Agent 1.33.8 and Frontera Helper 0.1.21 on computers enabled for it. It has been tested on one Windows 11 virtual machine. It has not been released to customers. Agent 1.33.9 is the way back.

For computers without the lock screen pilot, Windows must be unlocked first. Frontera cannot show Windows sign-in on these computers. With a compatible Agent and relay, the computer page reports when Windows is locked. Unlock Windows, then refresh the status. A request from an older computer page also checks the current status before opening the viewer. Earlier installations can show a recent registration or **Waiting for Frontera to check in**.

After signing in to Windows, allow about 30 seconds for a status update. The last lock report expires after 15 seconds. The relay then waits for another authenticated device check-in before offering a new connection. An offline computer continues to show **Computer offline**. If a session ended during the lock, its Stop result remains a separate record.

The authenticated device route accepts only the protocol, the operation `console_locked` and the current enrollment generation for this report. Milepost derives the device identity and rechecks the enrollment before and after contacting the private relay. Only the selected technician can read this status. A locked response has no binding or connection target.

## Windows lock reporting in the private pilot

For computers without the new lock screen pilot, the installed Windows service checks the physical console while it has a current Frontera offer. A positive Windows lock flag sends a `console_locked` report to the existing HTTPS device route. The Agent repeats the report at most once per six seconds while the same lock persists. It sends no account name, desktop contents, input, or Windows credentials. A different console, a disconnected session, or an unknown flag cannot grant desktop access. The ordinary helper still requires a verified unlocked console.

The report runs separately from media renewal and Stop. Withdrawal of the offer, isolation, expiry, or shutdown prevents a new report. A missing acknowledgment has no bearing on the local cleanup result. There is no remote unlock command. The relay requires a fresh authenticated device poll after the lock report expires. To enable reporting, update the relay and portal in either order before updating the Agent. During rollback, restore the Agent first.

## What the lock screen pilot does not do yet

Milepost and the Agent check who may connect. A connection to a locked computer requires approval given in advance. Frontera has no password of its own. It does not save or log typed keys or screen images.

In the lock screen pilot, the desktop panel says **IT support connected** with the time and **Can see and control this PC**. It has one button, **Stop**. Windows does not show the panel on the lock screen. There, only the technician can stop the session; the page says so. On computers without the pilot, the desktop panel has **Pause** and **Stop**.

In Westy's tray menu, **Stop Westy computer control** stops Westy's computer control. It does not end a Frontera session. Use **Stop** on the Frontera panel or in its viewer to end that session. To allow new Frontera sessions after pausing them, choose **Allow Frontera sessions again** in Westy's tray menu.

Administrator prompts pause the view until someone answers at the computer. AltGr and dead keys are refused with a message. Ctrl+Alt+Del cannot be sent. The name under **Other user** cannot be typed in this pilot.

## Connecting with Frontera

RustDesk is the normal way to connect. When RustDesk is not ready and Frontera is ready, choose **Connect with Frontera**. When RustDesk is ready, choose **RustDesk didn't connect?**, then **Connect with Frontera** to use the fallback. If Frontera needs your 8 West ID sign-in, the button says **Connect with Frontera (8 West ID sign-in)**. Existing valid enrollment and current staff and device access are checked. A nominated test scope can limit the option to one selected computer and technician.

Use **Refresh status** to check the computer again. Start a request when Frontera is ready. Only one Frontera request can be open at a time. If one is still open, use **Stop** in its tab or wait for it to expire. If a request is still waiting, its **Refresh status** checks that request without starting another. Check the status on the page, or select **Stop** to cancel.

If the page says the last Frontera session did not finish, it usually clears by itself within about a minute. Choose **Refresh status**. If it stays, restart Windows on that computer. Choose **Restart**, not **Shut down**. If it still stays, use RustDesk and report it.

On an explicit managed launch, a supported browser checks viewer reachability when managed preview is enabled. If the viewer is known to be unavailable, open Milepost in a browser connected to the private network and try again. An inconclusive check continues the normal protected request. A viewer that fails or takes too long to load reports that condition. RustDesk remains available under its existing readiness rules.

The managed viewer is intended to provide fullscreen and a visible **Stop** control. A matching endpoint receipt is required to confirm that the remote session ended. If a receipt is missing or invalid, the outcome is unconfirmed. A pending request can be cancelled without claiming that a remote session ended.

Assigned employee access is a separate optional flow with its own current assignment checks. An eligibility check alone does not create a session or grant access. The portal integration depends on matching gateway and client components. This source and its synthetic fixtures do not establish a deployed service, a real endpoint session or customer acceptance.

## Staff support on Windows (v2)

Sign in through [8 West ID](https://id.8westit.com) and open the Windows computer in Milepost. Use the Frontera fallback described above. Standing approval lets the nominated technician connect whenever needed without anyone clicking **Allow** on the computer. The desktop sharing panel offers **Stop**. In the lock screen pilot, it is not visible on the lock screen; only the technician can stop the session there. The viewer offers **Fullscreen** and **Stop**. If Stop is unconfirmed, check the computer before treating the session as ended. RustDesk keeps its existing action and availability checks.

The portal reads one `frontera.staff_tunnel_v2` profile. It nominates one tenant, staff user and primary client and agent pair. The optional `additional_devices` list accepts up to 63 more distinct enrolled agents, each with its own `client_id` and `agent_id` in that tenant. Each request rechecks current staff access and enrollment. Adding a computer does not approve sharing.

### Recording and withdrawing advance approval

For a computer covered by advance approval, sign in to Milepost using **Continue with 8 West ID**. If you used a Milepost password, choose **Connect with Frontera (8 West ID sign-in)**. Save your work before selecting **Switch to 8 West ID** on the sign-in page. This ends your local Milepost sign-in across tabs in the same browser. After signing in, reopen the computer and choose the Frontera fallback. Signing in does not start a session. To keep your current login, use **Back to computer**.

Record an authorized managed support agreement in the protected profile's `support_approvals` list. An agreement can cover the Windows fleet. Record the covered enrollments individually so removing one computer leaves the others unchanged. A profile with advance approvals requires an active 8 West ID sign-in. A local Milepost login cannot use those approvals. Keep at most one record per nominated computer. Each record requires all of the following fields.

| Fields | Required match |
| --- | --- |
| `tenant_id`, `client_id`, `agent_id`, `enrollment_generation` | The exact current enrollment of the approved computer |
| `staff_user_id`, `role` | The nominated technician and current role, either `admin` or `tech` |
| `scope`, `approval_ref` | `screen_and_control` and a reference to the customer's approval. Use 1–96 letters, digits, dots, underscores or hyphens, beginning with a letter or digit. |
| `valid_from`, `expires_at` | Set the start as Unix time in seconds. Use the exact value `until_revoked` for standing access, or an exclusive end timestamp for a temporary approval. Leaving out the end field is invalid. |

Advance approval requires Windows Agent 1.33.4 or later advertising `frontera_support_v1` and a compatible helper. An older host or a computer without a matching active approval asks the person at the computer to select **Allow**. A malformed profile or duplicate record can make support unavailable. Remove the record to withdraw approval. Removal, expiry or a changed enrollment invalidates the old approval for future launches and renewals. Use **Stop** to end a current session and check its result. Standing approval continues across sessions. Each connection still requires fresh checks of the technician, device and session.

### Site configuration

The profile requires the matching HTTPS viewer origin, host WebSocket target, loopback admin service, a shared secret and pinned viewer files. The private viewer directory is `portal/config/frontera-staff-tunnel/` with `viewer.js`, `viewer.css` and `manifest.json`. Keep these files and all site settings outside version control. The standalone gateway, private links and Windows software ship separately.

A site without the v2 key retains its existing flow. Never mix the two profiles. Retire the old routes and profile first, preserve the previous configuration and verify the new services before switching on v2. For recovery, stop new requests, confirm outstanding sessions, restore the saved configuration and web routes, then withdraw v2 services. Keep the portal code in place until the site has restored its prior settings.

The following tests use synthetic staff, device and gateway data. The last test requires the same isolated, disposable loopback MySQL environment as the existing heartbeat test, including the explicit database-drop opt-in.

```sh
php portal/tests/frontera_tunnel_bridge_test.php
php portal/tests/frontera_tunnel_device_test.php
php portal/tests/frontera_tunnel_staff_test.php
php portal/tests/frontera_tunnel_heartbeat_mysql_test.php
```

## Optional fleet profile and withdrawal

The proposed fleet profile is inactive until configured. Retain the nominated pilot through each step. The tower path for 1.33.10, 1.34.0 and 1.35.0 keeps its original discovery and receipt. Verify the pilot, recovery media, compatible pinned viewer, Agent, gateway and helper before enabling any new release. Apply the four-table fleet migration first in a disposable test database. There is no password conversion, audit trigger or separate evidence store. Existing RustDesk handling stays in place.

The protected `frontera.staff_tunnel_v2.fleet` block contains `source` set to `owner`, the private `approval_ref`, Unix `valid_from` and `releases`. Each entry pins `agent_version`, `helper_version`, `payload`, `candidate_sha256` and `installer_sha256`. Only a valid profile for this tenant adds the core offer checks. Each new launch under the profile, including the pilot, checks current ID claims, role, session version and revocation. A completed second factor is required by default for admins and technicians. Only a protected boolean `require_mfa` set to `false` switches off this additional check. Global sign-in policy still applies. Verify that technicians actually receive the prompt. A local password sign-in has no second factor or ID version and must switch to 8 West ID.

Use **Frontera access** on a computer to turn off that PC, its client or all clients. Off accepts an existing tenant administrator session with CSRF, including password logins and old sessions, without contacting ID. On also checks the current revision, origin and a versioned ID sign-in within 15 minutes. That age limit applies only to On. A wider restriction still wins. A PC restriction follows a client transfer.

If the relay does not acknowledge withdrawal, leave access off, choose **Retry shutdown** and verify termination. The normal audit log distinguishes a withdrawal acknowledgment from a signed Stop. A removed or demoted user, or an unconfirmed withdrawal, can leave an existing grant valid for up to 60 seconds once Milepost knows of the change. Allow separately for ID feed refresh and cache delay. The next renewal checks current authorization. Dynamic sessions have no fixed duration.

An explicit failed report for an offered enrollment stops that installer for the tenant immediately. Otherwise three distinct current PCs must each report two consecutive bad heartbeats. Silence cannot trigger a stop. A gap beyond 2.5 heartbeat intervals restarts observation, and changed enrollments do not count. After reviewing the cause, run `php portal/cron/clear_frontera_stop.php <tenant-id> <installer-sha256> <review-reference>` on the protected portal host under the responsible operator account. Check for `frontera_offers_resumed` in the tenant audit log. The clear resets outstanding observations. Other digests stay independent. A stop cannot recall an installer already downloaded.

## Focused checks

The following PHP CLI tests use disposable synthetic fixtures in this checkout. They require PHP with SQLite support. The heartbeat, launch and assigned-access tests also require `mbstring`. The launch test needs DOM, and the assigned-access test requires 64-bit PHP. Review each test's output and prerequisites for the revision under test.

```sh
php portal/tests/frontera_access_test.php
php portal/tests/frontera_heartbeat_test.php
php portal/tests/frontera_launch_test.php
php portal/tests/frontera_wfh_test.php
```

`portal/tests/frontera_heartbeat_mysql_test.php` exercises real enrollment and agent check-in against a disposable synthetic MySQL database. It checks a reported version change from `1.31.0` to `1.31.1` while preserving enrollment, RustDesk and pending work. It requires explicit test-database and database-drop opt-in. Use only an isolated test server. It does not install Windows software.

The launch and assigned-access tests have optional Go integration modes that require matching Frontera gateway source and additional PHP extensions. Browser launch and media fixtures also require the matching gateway and Playwright. The media fixture needs its built web assets. The assigned-access browser fixture additionally needs the matching employee portal application. Optional Windows proof and readiness checks need their corresponding separate Windows test harnesses. These fixtures use synthetic identities and data. Their results do not prove a real connection.

For an optional isolated Linux staff relay check, set `MP_FRONTERA_TEST_SYNTHETIC_RELAY=1` and `MP_FRONTERA_TEST_RENEW=1` when running `portal/tests/frontera_media_browser_test.mjs` with the matching Frontera server directory and built relay assets. It uses an ephemeral synthetic device key, loopback TURN and two signed renewals. It excludes the Windows proof and readiness harnesses. The separate Windows relay mode uses `MP_FRONTERA_TEST_RELAY=1` with `MP_FRONTERA_TEST_RENEW=1` and the Windows CNG proof harness. Neither fixture establishes a real endpoint session.
