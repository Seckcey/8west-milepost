# Frontera portal integration

This source adds a Frontera option to the intended support flow. For a configured eligible computer, a signed-in technician chooses **Connect**, then **Frontera**. Existing valid enrollment and current staff and device access are checked. A nominated test scope can limit the option to one selected computer and technician. RustDesk remains available through its existing action and readiness rules.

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
