# Frontera portal integration

This source adds a Frontera option to the intended support flow. For a configured eligible computer, a signed-in technician chooses **Connect**, then **Frontera**. Existing valid enrollment and current staff and device access are checked. A nominated test scope can limit the option to one selected computer and technician. RustDesk remains available through its existing action and readiness rules.

When the menu says it is waiting for Frontera to check in, **Refresh status** checks the computer again. Select **Connect > Frontera** to start a request when it is ready. If a request is still waiting, its **Refresh status** checks that request without starting another. Check that the desktop is unlocked and the Frontera window is visible, or select **Stop** to cancel.

On an explicit managed launch, a supported browser checks viewer reachability when managed preview is enabled. If the viewer is known to be unavailable, open Milepost in a browser connected to the private network and try again. An inconclusive check continues the normal protected request. A viewer that fails or takes too long to load reports that condition. RustDesk remains available under its existing readiness rules.

The managed viewer is intended to provide fullscreen and a visible **Stop** control. A matching endpoint receipt is required to confirm that the remote session ended. If a receipt is missing or invalid, the outcome is unconfirmed. A pending request can be cancelled without claiming that a remote session ended.

Assigned employee access is a separate optional flow with its own current assignment checks. An eligibility check alone does not create a session or grant access. The portal integration depends on matching gateway and client components. This source and its synthetic fixtures do not establish a deployed service, a real endpoint session or customer acceptance.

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
