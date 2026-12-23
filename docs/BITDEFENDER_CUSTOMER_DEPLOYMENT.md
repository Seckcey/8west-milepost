# Client-specific Bitdefender installation

Current role rules and operational closeout: [Bitdefender operations](BITDEFENDER_OPERATIONS.md). Mapping never starts an installation; an admin or tech must confirm the selected computer, or up to ten selected computers of one client. Historical release records below retain their original scopes and counts.

September 14, 2026 UTC. Source implementation and the exact production activation packet below
are approved and deployed. The subsequently authorized installation succeeded with fresh
provider evidence at 04:30:04 UTC.
Any further endpoint installation remains separately scoped. The historical activation evidence
below precedes that installation and must be read with that later acceptance.

## Implemented behavior

From **Protection → Computers**, an admin or technician opens one compatible Windows computer with
**Install** (or **Install Bitdefender** on its computer page) to load its live review panel, or
ticks up to ten compatible Windows workstations of one client and presses **Review installation**
to review them on one page. The live review reads the selected client's verified company and
packages, preselects the client's standard package when there is one, and shows the package's
modules, warnings and competing-antivirus removal (plus any other antivirus on the computer) before
the admin or technician presses **Install on** followed by the computer's name (or **Install on the
ticked computers** for several computers; the form sends `INSTALL BITDEFENDER` for one computer,
and the server supplies it for each ticked computer in a multi-computer review; the server and
Security Gateway still check it). Existing CSRF, role, tenant, capability and version checks
remain. No company, package, policy, license or add-on is created or modified.

An immutable `bitdefender_customer_deployments` sidecar retains tenant slug, local client ID,
suite customer UUID, mapping revision, opaque company reference and exact package/module facts,
bound to the existing deployment and canonical job. The installed agent's strict payload stays
exactly `deployment_id`, `package_ref`, `ticket`; no agent release or generic execution is needed.
Foreign keys retain the referenced client, receipt and canonical job; routine archival preserves
history, and hard deletion of those referenced rows is refused.
A server review token freezes the computer and package the operator saw. Exact retries reuse the
receipt and job; substitutions require another review.

Claim re-reads computer ownership, current tenant-owned, active admin/tech authority, stored job payload and fresh client
package evidence. Outages leave queued claims retryable; changed ownership/mapping/package fails
closed. Private-link issuance repeats these checks and forces fresh Gateway package evidence.
Final ticket delivery locks tenant/computer ownership and rechecks the same active human actor and returns the URL once to the authenticated
agent. No URL enters listings, receipts, events or audit logs. Progress refuses moved/archived devices.

Background reconciliation uses the receipt's customer inventory. Only a unique exact match can
link automatically; ambiguity requires fresh admin/tech confirmation. Completion requires
fresh enrollment, applied policy, installed BEST and every explicitly enabled package module:
`policy_applied → modules_active → succeeded`. AV-only packages do not falsely require EDR;
EDR packages do require it. Installer exit status cannot complete a receipt. Licensing, current
protection and MDR operation remain separate facts. History retains its original client after moves.

Customer caches and references are separate from legacy account packages/mappings. Customer mode
never falls back to an account installation. Until the new Milepost table exists, client installation
is unavailable and the existing workspace/legacy receipt reads continue. Package lists are capped
at 50, complete customer inventories at 500, and Milepost transports at 15 seconds. The existing
small pilot worker's limits remain; fleet expansion is outside scope.

## Commercial decision

Frankie approved **$15/device/month** as the standard Secure Plus price for AV/EPP, EDR and MDR
Foundations. The corrected Rain quote supports a **provisional $5.70 supplier allowance including
its fee**; actual recurring supplier terms still need verification. That client's assigned
`mspSecurePlus` and active MDR Foundations service were verified during the authorized endpoint
acceptance. Supplier cost remains configurable in future Coastmark commercial records, never a
hard-coded Milepost billing rule. Included components must not be charged again as add-ons. No
invoices or charges are authorized.

## Validation and release

Local checks execute the real PHP receipt, claim and reconciliation functions against isolated
SQLite rows, real DDL against MySQL 8.0.46, and checksum/tamper guards. Gateway tests cover memory
and MySQL isolation, signed HTTP identity boundaries, exact retries and provider evidence. Linux
Go race checks use a disposable MySQL database. Browser preview uses the actual view and synthetic
records; it issues no provider or endpoint action. Final CI/PR/browser/release evidence follows here.

[Milepost PR #496](https://github.com/Seckcey/8westit_webapp/pull/496) merged as
`13be3e172ce85a892cf19f5132707792b4d79d35`. Its
[PR CI](https://github.com/Seckcey/8westit_webapp/actions/runs/34800005768) passed all required
lanes: 1,492 repository checks passed, zero failed, and 23 expected platform checks skipped.
PHP syntax, realtime, shell and real MySQL suites passed. Focused local evidence includes 63
customer request/claim/link/reconciliation checks, 12 MySQL migration checks, nine payload-verifier
checks, 249 tenancy seam checks and 144 two-tenant database checks. The committed migration
package built successfully and its exact manifest passed validation.
The [exact-main CI](https://github.com/Seckcey/8westit_webapp/actions/runs/34800569472)
also passed every lane, including Windows/macOS/Linux agent validation, signing readiness and
Westy browser contracts. This slice changes no agent source or installed agent version.

The real installation view was checked with synthetic records at desktop width and a 390×844
browser viewport. Package selection, exact confirmation, all three antivirus-removal disclosures,
separate protection facts and layout were inspected; no horizontal overflow or browser warnings/
errors were observed. This was browser emulation, not a physical-device test or a real installation.
The temporary preview and disposable local MySQL instance were removed after verification.

[Gateway PR #16](https://github.com/Seckcey/8_west_it_security/pull/16) merged as
`a34bdb49cb4b72a51d6606027b941dbc5fd893ba`; its
[exact-main CI](https://github.com/Seckcey/8_west_it_security/actions/runs/34800047911) passed,
including MySQL race tests and no reachable Go vulnerabilities. Its documentation closeout is
[PR #17](https://github.com/Seckcey/8_west_it_security/pull/17), with
[green main CI](https://github.com/Seckcey/8_west_it_security/actions/runs/34800395216).
At portal release time Gateway still ran `dcca004a43b1ce7055e327a6cfe83d665abefd53`;
the subsequent approved activation below replaces it with `a34bdb49cb4b72a51d6606027b941dbc5fd893ba`.

The **portal portion is deployed** at `13be3e172ce85a892cf19f5132707792b4d79d35`:
[pre-audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34801036078),
[deployment](https://github.com/Seckcey/8westit_webapp/actions/runs/34801098144), and
[post-audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34801168372) all passed.
The release changed 15 portal files with zero deletions, `migration=none`, and no config or agent
change. The final audit found zero changed/deleted files against the new live baseline.
Protected rollback evidence is retained at
`/srv/8west/apps/milepost/deploy-state/backups/milepost-backup-20260914T030112Z-13be3e172ce85a892cf19f5132707792b4d79d35.drBHuu/deploy-receipt.json`.

Before the infrastructure activation below, signed-in acceptance as Frankie Gonzalez verified the existing client 2 company assignment,
three scoped computers, the new single-computer review, and all four legacy receipts. On the
previously installed computer, the historical successful receipt, active license and current
**Needs review** protection state remain distinct. New installation is unavailable while the
customer table/Gateway routes are absent; there was no confirmation button. Desktop and 390×844
browser checks had no page overflow or browser warnings/errors. No installation was submitted.
Production reads confirmed the expected host and portal SHA, the unchanged Gateway image, no
customer sidecar table, and unchanged pilot totals: three failed receipts/jobs and one successful
receipt/done job, with no pending installation. At that stage, live client-specific package reads
awaited the activation below; fresh customer installation acceptance still needs separate endpoint approval.
The existing five-minute worker ran after deployment at **2026-09-14 03:05:01 UTC** and reported
`checked=0 advanced=0 unavailable=0 backlog=0 failed_tenants=0`. This confirms the scheduled
worker remains operational; with no pending receipts, it does not prove a fresh deployment.

Windows full repository testing is not reported as passing: Bash/WSL and CRLF baseline differences
affect the harness, and endpoint protection removed the unrelated Westy test. Its deletion is not
staged. Required Linux CI must pass on the committed tree before the scoped portal release.

## Approved production activation packet

Frankie answered **“all approved”** to this exact packet. Execution and readback follow below.

Target: `milepost-ec2` / expected host `ip-172-31-31-195`, existing tenant **8west**, Milepost
client **2 — 8 West Ventures, LLC**, verified existing company **8 West IT**. Re-read live host,
portal SHA, Gateway image, immutable UUID/mapping and pending jobs immediately before action.
This infrastructure approval does not include an endpoint installation.

1. Preserve protected Gateway/Milepost DB backups and current image/config/release receipts.
   Verify migrations 001–005 and the existing Milepost deployment ledger prerequisites.
   Build and verify `8west-security-gateway:a34bdb49cb4b72a51d6606027b941dbc5fd893ba` from that
   exact reviewed source before running its migration command.
2. Apply Gateway `006_customer_deployment.sql` with the protected migration identity and reviewed
   pinned image. LF SHA-256: `120470408be6c234e7124afa93db49d95a8096783ca4e24211485e85e2ed50fd`.
   It adds isolated package-cache and request-digest tables. Verify checksum history, repeat
   migration, schema health and retained legacy rows.
3. Apply Milepost `bitdefender_customer_deployments` through the protected workflow, exact target
   SHA and synced/hash-checked tooling. Artifact: `2026-09-14_bitdefender_customer_deployments.sql`,
   1,410 bytes; full SHA-256 `e871c6fabc05a4e89a17042b9cd9d49f9f6745ede1243ae1fe70826d6cfe43b0`;
   executable SHA-256 `4053881a871cfc3d39ad3ced45417b44fdc7cde27e6940970b245f1de3216794`.
   Require exact S0 pre-state and empty S2 post-state. An empty-table retry requires the matching
   protected receipt; a populated-table retry stops for review and preserves all rows.
4. Recreate only `8west-security-gateway` with that verified image and the existing protected environment.
   Keep existing tenant/partner allowlists and HMAC identities. No credential expansion is planned;
   any newly discovered permission need requires a separate decision.
5. Verify signed-in package/module and computer review displays, legacy cache isolation and the
   existing five-minute worker. Stop before installation confirmation. A later endpoint approval
   must name the exact computer, package fingerprint/modules, removal behavior and verification plan.

Rollback restores the previous pinned Gateway image and protected portal release/config; disable
customer deployment gates if containment is needed. Retain additive tables and historical receipts.
A DB restore would discard later history and needs separate authorization. No rollback uninstalls
BEST; any future endpoint uninstall requires its own explicit approval.

## Production activation acceptance

The approved activation ran on `milepost-ec2` / `ip-172-31-31-195` on September 14 UTC.
Preflight re-read portal `13be3e172ce85a892cf19f5132707792b4d79d35`, the previous Gateway image,
the exact stable client UUID/company binding at revision 1, and zero pending installation jobs.
All five existing Gateway migration checksums matched the reviewed source.

Gateway migration 006 applied after stopping only Gateway and backing up its dedicated database.
It passed a repeat migration; all pre-existing tables other than migration history retained their
checksums. Both new tables started empty. At **03:26:44 UTC**, only `8west-security-gateway` was
replaced with image `8west-security-gateway:a34bdb49cb4b72a51d6606027b941dbc5fd893ba`, image ID
`sha256:bf676808eeab0a2a98d1cab5e70a8eea0ecf2a5ef50df5fc25d6dce59ba9a7bd`.
The full container environment, portal config, host networking, restart policy and mounts matched
their pre-activation values. Loopback health/readiness passed; public health/events stayed 404,
and an unauthenticated tenant request stayed 401. No credentials or allowlists were expanded.

Gateway backup/config/container evidence is retained root-only at
`/srv/8west/apps/security-gateway/backups/customer-deployment-20260914T032426Z-a34bdb4`.
The database backup checksum is `66bb6348ad79a7106139fa9b1349ac47d708133444be4bf006fa58c724f202d8`.
The old service is retained stopped as `8west-security-gateway-prev-dcca004-20260914T032644Z`.
Its image can be restored without dropping the additive tables or historical rows.

Milepost's exact reviewed migration tooling was hash-checked against source `322eea5f1bc31aa43c39dedff7e3d72554c0f8e4`.
Only its two dispatch files and new applier/contract were synced. Existing dependencies matched;
the server's unused older confirmation helper and receiver configuration were preserved.
Tool backups are under `deploy-state/tool-sync-backups/customer-deployment-322eea5`.
The [protected pre-audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34802364153) passed.
The [database-only migration](https://github.com/Seckcey/8westit_webapp/actions/runs/34802521848)
passed at **03:25:17 UTC**, with exact S0 prerequisites and empty S2 readback, `schema_ok=true`,
`drift=false`, zero mismatches. It did not advance or change the deployed portal SHA.
Protected receipt:
`/srv/8west/apps/milepost/deploy-state/backups/milepost-migration-receipt-20260914T032514Z-322eea5f1bc31aa43c39dedff7e3d72554c0f8e4.json`.
Its 130,742,974-byte database backup was rehashed successfully:
`4ba3e109e03cbc724b99b8e6cf443b28fc091b26f4244ba98d994156744706d9`.
The [post-activation audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34802773452)
passed with zero changed/deleted deployable files, unchanged config and the expected live SHA.
The next scheduled worker tick at **2026-09-14T03:30:01Z** reported
`checked=0 advanced=0 unavailable=0 backlog=0 failed_tenants=0`. This verifies scheduled execution
after the Gateway replacement; with no pending receipts, it does not prove a fresh installation.

Real Milepost transports returned two packages and two complete provider endpoints for the exact
client binding. Package and endpoint reads took 1.18 and 1.55 seconds. The customer cache contains
one `8west`/revision-1 catalogue with two packages; legacy package/endpoint caches and the immutable
binding retained their checksums. An unknown customer was refused with `conflict`; another tenant
was refused with `customer_connection_unavailable`. No private installation link was requested.
Live signed requests using the reader identity on customer package routes and the deployment
identity on customer endpoint routes both returned 403 (`forbidden`).

Both real Windows packages enable antimalware, EDR, advanced threat control, anti-exploit,
network attack defense, firewall and content control; device control is disabled. Both report
`removes_competitors=yes`. Observed package fingerprints (re-read before any later approval):

| Package | Facts SHA-256 |
| --- | --- |
| 8 West IT-Default-Install | `315fa512a2b7f5b40b1234201647685bc1d39bb45d8e9fe57059604216d85d31` |
| 8 West IT - Windows Workstation - MDR Pilot | `2a1adbb13049c15f514b05a5233352afe3700610b0823d5bd72331400a85c7f9` |

Signed-in acceptance as Frankie Gonzalez exercised Products & add-ons → expanded module/removal
details → Choose a computer → Review installation → Deployment history. Page identity, content,
rendering, interactions and console checks passed in the Codex in-app browser at 1280×720 and
390×844. Document widths matched their scroll widths (1265/1265 and 375/375). This is browser
emulation, not a physical-device test. Temporary viewport settings were reset.

The existing `8WVFRANKIE_DESKTOP` review shows its historical provider-confirmed installation,
active license and current **Needs review** protection separately, and correctly blocks reinstall.
The older `8WV-FRANKIE` agent still requires an agent update; macOS remains unsupported by this
Windows installation path. Client inventory uses independent opaque endpoint references, so
legacy installations appear under “Provider computers needing a link” until explicit adoption;
they are not silently relinked. Historical review evidence remains visible through its receipt.
All four historical receipts/jobs remain three failed/error and one succeeded/done. The new
customer receipt and installation-request tables remain empty. No endpoint installation occurred.

Fresh installation/claim/private-link/reconciliation acceptance still needs a separately named,
compatible computer and exact package/removal approval. Existing endpoints must be reviewed for
adoption rather than reinstalled merely to test this path. Current protection and MDR monitoring
remain unproven by the infrastructure activation; supplier terms/bundle assignment and billing
remain outside this slice.

## Subsequently authorized installation accepted

Frankie named one computer and authorized getting that client ready. Its signed native agent update
to 1.25.2 succeeded at **2026-09-14T04:02:43Z**, with `bitdefender_install` advertised and the
one-computer opt-in consumed. Original updater config and MSI bytes were restored. Fresh
Defender telemetry reports active real-time/tamper protection and current signatures.
After Frankie signed in, company ownership checks led to that client's qualified GravityZone
company and its own Secure Plus workstation package. The normal signed-in connection and install
flow submitted only that computer, receipt 6 / job 4353. Customer claim, private-link delivery and
fresh provider reconciliation completed; the receipt **succeeded at 04:30:04 UTC**. BEST 8.26.9.664
is licensed, product/signatures current, AV/EDR enabled, and the MDR recommended workstation policy
applied. GravityZone independently lists MDR Foundations active. No SOC response or compliance
certification is inferred.
