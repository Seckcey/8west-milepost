# Milepost help catalog

Milepost keeps one index and one `help-manifest.json` in each of
`portal/resources/help/customer/` and `portal/resources/help/staff/`. The
`v0.5.17` release contains 63 customer articles, 62 Milepost guides and 5 Safeharbor desk guides.
Both directories sit outside the web root and ship with the portal. The staff Help page filters Milepost and
Safeharbor desk guides by the signed-in person's role. It also includes every non-legacy
customer guide so staff can help clients. Search uses the same set. A page’s “?” link opens
its guide when the signed-in person can read it. Only signed-in
technicians and administrators can open the page. Customer sessions never receive staff articles.
The release comes from the [8 West help catalog](https://github.com/Seckcey/8_west_help_catalog).

## Sync a release

From the Milepost repository root, use Bash, Python 3 and PHP CLI. This command
downloads the release with an authenticated GitHub CLI.

```sh
bash tools/help/sync-help-catalog.sh --tag v0.5.17
```

For an offline sync, point `--from` at the directory containing
`help-customer-v0.5.17.zip` and `help-staff-v0.5.17.zip`.

```sh
bash tools/help/sync-help-catalog.sh --tag v0.5.17 --from /path/to/release-zips
```

The sync verifies both manifests, exact LF bytes, versions, approvals and audiences
before replacing the whole catalog in one operation. A download also checks the manifests
against the tagged commit on catalog `main`. When upgrading, update the source commit,
version, manifest hashes and expected article counts in `portal/tests/help_catalog_test.php`,
then run `php portal/tests/help_catalog_test.php` with the PHP mbstring extension enabled.

## Alert guides

`portal/lib/westy_alert_guides.php` binds alert families to approved Milepost technician guides and the reviewed fixes each guide names. For sessions linked to an alert, the diagnostic planner receives up to two whole entries in its last untrusted field, `help_guides`. A turn that includes a guide records the article IDs and catalog version under `assistant_diag_guides`.

| Alert | Staff article ID |
| --- | --- |
| Disk space | `mp-alert-disk-space` |
| Memory or CPU use (threshold and baseline alerts) | `mp-alert-memory-cpu` |
| Stopped service or process | `mp-alert-service-stopped` |
| Printing | `mp-alert-printing` |
| Restart pending (no built-in fix) | `mp-alert-restart-pending` |
| Event log | `mp-alert-event-log` |
| Antivirus and protection | `mp-alert-antivirus` |
| Windows or agent update | `mp-alert-windows-update` |
| Offline computer | `mp-alert-offline` |
| Linux | `mp-alert-linux` |

The restart guide explains how to check the alert. A person must restart the computer. The alert has no built-in fix or approval card.

The help-catalog repository owns the articles and their approval. Use the listed ID for both `id` and `anchor`, set `app` to `milepost`, `audience` to `["technician","msp_admin"]` and `legacy_guide` to `false`. Use ordinary search keywords and actual UI labels. In up to 1,100 bytes of plain text, the blocks should explain the alert, Westy's read-only checks, the reviewed fixes and when a technician takes over. Name fixes by their bound labels. For families with no fix, describe the diagnosis and handoff. Keep commands, script keys, identifying details and timing promises out of the article. Use the catalog's normal approval and verification fields.

With `WESTY_ALERT_GUIDES_REQUIRE_ARTICLES` enabled, `php portal/tests/help_drift_test.php` fails if a bound staff article is missing. It checks every bound key and label against the recipe registry, verifies that the article names each listed fix by label and flags any script key in its text that is absent from its binding. New recipes without a guide produce a notice.

For `baseline:mem`, the guide names the reviewed fix **Windows helper memory recovery (unusual behaviour)**. For `baseline:cpu`, it names **Windows helper CPU recovery (unusual behaviour)**.
