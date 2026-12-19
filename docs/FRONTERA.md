# Frontera portal integration

## When Windows is locked

With a compatible Frontera Agent and relay, **Connect** shows **Windows is locked** after the Agent reports a lock. A Frontera request from an older computer page also checks the current status before opening the viewer. Earlier installations can show a recent registration or **Waiting for Frontera to check in**. The browser viewer cannot display Windows sign-in.

Technicians who signed in with 8 West ID can use a separate Windows sign-in guide on approved computers where RustDesk is also available.

1. Choose **Connect** and **Windows sign-in via RustDesk** on the computer page.
2. If a Frontera request is still open, choose **Stop** in its original tab and check again. Choose **Open RustDesk**. The existing Milepost remote access page opens in a new tab and rechecks access. Sign in only on the computer’s Windows screen.
3. Keep RustDesk connected. Closing it can lock Windows again. Return to the original tab and choose **Check Frontera**.
4. Wait until you see the Windows desktop in RustDesk. A recent Frontera check-in can outlast a lock. Only then choose **Continue in Frontera** to start a fresh, independently authorized request.
5. Use **Stop** in Frontera first. Then end the separate RustDesk connection. Stopping one session does not close the other.

After signing in to Windows, allow about 30 seconds for a status update. The last lock report expires after 15 seconds. The relay waits for another authenticated check-in before offering a new connection. An offline computer continues to show **Computer offline**. If a session ended during the lock, its Stop result remains a separate record.

The authenticated device route accepts only the protocol, the operation `console_locked` and the current enrollment generation for this report. Milepost derives the device identity and rechecks the enrollment before and after contacting the private relay. Only the selected technician can read this status. A locked response has no binding or connection target.

The guide works with earlier Agent and relay versions. To enable automatic lock reporting, update both the portal and the relay in either order before updating the private Agent. Roll back the Agent first.

## Windows lock reporting in the private pilot

The installed Windows service checks the physical console once per second while it has a current Frontera offer. A positive Windows lock flag sends a `console_locked` report to the existing HTTPS device route. The Agent repeats the report at most once per six seconds while the same lock persists. It sends no account name, desktop contents, input, or Windows credentials. A different console, a disconnected session, or an unknown flag cannot grant desktop access. The ordinary helper still requires a verified unlocked console.

The report runs separately from media renewal and Stop. Withdrawal of the offer, isolation, expiry, or shutdown prevents a new report. A missing acknowledgment has no bearing on the local cleanup result. There is no remote unlock command. The relay requires a fresh authenticated device poll after the lock report expires. Roll out the matching relay and portal readers before the reporting Agent. During rollback, restore the Agent first. This candidate does not add sign-in or change Windows security settings.

This source adds a Frontera option to the intended support flow. For a configured eligible computer, a signed-in technician chooses **Connect**, then **Frontera**. Existing valid enrollment and current staff and device access are checked. A nominated test scope can limit the option to one selected computer and technician. RustDesk remains available through its existing action and readiness rules.

When the menu says it is waiting for Frontera to check in, **Refresh status** checks the computer again. Select **Connect > Frontera** to start a request when it is ready. If a request is still waiting, its **Refresh status** checks that request without starting another. Check that the desktop is unlocked and the Frontera window is visible, or select **Stop** to cancel.

On an explicit managed launch, a supported browser checks viewer reachability when managed preview is enabled. If the viewer is known to be unavailable, open Milepost in a browser connected to the private network and try again. An inconclusive check continues the normal protected request. A viewer that fails or takes too long to load reports that condition. RustDesk remains available under its existing readiness rules.

The managed viewer is intended to provide fullscreen and a visible **Stop** control. A matching endpoint receipt is required to confirm that the remote session ended. If a receipt is missing or invalid, the outcome is unconfirmed. A pending request can be cancelled without claiming that a remote session ended.

Assigned employee access is a separate optional flow with its own current assignment checks. An eligibility check alone does not create a session or grant access. The portal integration depends on matching gateway and client components. This source and its synthetic fixtures do not establish a deployed service, a real endpoint session or customer acceptance.

## Staff support on Windows (v2)

Sign in through [8 West ID](https://id.8westit.com), open the Windows computer in Milepost and select **Connect** and then **Frontera**. Standing approval lets the nominated technician connect whenever needed without anyone clicking **Allow** on the computer. The sharing panel identifies the technician and offers **Stop**. The viewer offers **Fullscreen** and **Stop**. If Stop is unconfirmed, check the computer before treating the session as ended. RustDesk keeps its existing action and availability checks.

The portal reads one `frontera.staff_tunnel_v2` profile. It nominates one tenant, staff user and primary client and agent pair. The optional `additional_devices` list accepts up to 63 more distinct enrolled agents, each with its own `client_id` and `agent_id` in that tenant. Each request rechecks current staff access and enrollment. Adding a computer does not approve sharing.

### Recording and withdrawing advance approval

For a computer covered by advance approval, sign in to Milepost using **Continue with 8 West ID**. If you used a Milepost password, **Connect** → **Frontera** shows a sign-in page. Save your work before selecting **Switch to 8 West ID**. This ends your local Milepost sign-in across tabs in the same browser. After signing in, reopen the computer and select **Connect** → **Frontera**. Signing in does not start a session. To keep your current login, use **Back to computer**.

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
