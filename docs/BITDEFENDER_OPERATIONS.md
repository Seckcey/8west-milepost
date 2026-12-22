# Bitdefender operational integration

Scope confirmed by Frankie on September 14, 2026 UTC: close out the operational integration.
Client connections, customer-specific packages, one-computer installation and provider verification
are accepted, including RPM-STEPH. The admin/tech authorization amendment is merged, deployed
and verified; exact CI, deployment and post-release evidence is recorded below.
The [roadmap](MILEPOST_PRODUCT_ROADMAP.md) is the authority for the current production revision.
The selected-client dashboard's updated source/freshness/attention presentation shipped with the
September 25 Milepost release.
Signed-in product, directory and RPM client views rendered; RPM's provider detail status remained
unknown, so this UI acceptance does not establish new endpoint protection.

## Supported operations and permissions

| Operation | Who can initiate it | Behavior |
| --- | --- | --- |
| Browse clients, protection, packages and receipts | Tenant admin or tech | Scoped reads; unavailable/stale evidence stays visible |
| Connect a Milepost client to a GravityZone company | Tenant admin | Exact verified company, stable suite customer identity, typed `CONNECT BITDEFENDER CLIENT` |
| Create a GravityZone customer and connect it | Active tenant admin | Review monthly product, type `CREATE BITDEFENDER CLIENT`; durable result and verified automatic mapping |
| Create a client-specific installer package | Active tenant admin | Explicit modules/settings, type `CREATE BITDEFENDER PACKAGE`; verified result, no installation |
| Choose EDR for a client's automatic Windows packages | Active tenant admin | Choose **EDR on** or **EDR off** on the client's Protection page. Technicians can view the choice. |
| Check a creation result | Active tenant admin | Read-back and pending mapping only; never repeats a creation mutation |
| Install BEST on a selected managed Windows computer | Active tenant admin or tech | Review exact client/package/modules and removal behavior, then type `INSTALL BITDEFENDER` |
| Resolve an ambiguous installed-computer match | Active tenant admin or tech | Choose only from freshly offered endpoints in the receipt's company |
| Quick Scan from the existing endpoint action surface | Authorized admin or tech | Separate action identity/gate, exact confirmation and provider task receipt |
| Check an already-requested installation | Page load or approved receipt worker | Reads provider evidence; creates no installation job |
| Edit company/package/policy/license or MDR setup | Authorized GravityZone operator | GravityZone owns these settings; Milepost does not sell or edit them |

**There is no automatic installation across a client's computers.** Client creation, mapping,
agent enrollment, policy evaluation, scheduled sync and page reads do not create BEST jobs.
A bulk installation UI is not implemented. Any future multi-computer workflow must retain an
explicit admin/tech decision, a reviewable target list and individual receipts.

## How status is decided

**Protection → Computers** checks one client at a time and retries an interrupted check once. Tile counts exclude pending
computers and those whose client report failed. If a report fails, use **Try again** for that client. Without JavaScript, open the
client report. The time on a failure is the time of the attempt.

The client's report takes priority. **Protected** requires a linked computer that Bitdefender
reports as current. Outdated definitions, incomplete checks, a possible name match or a managed
installation missing from the report mean **Needs a look**. An old account receipt can explain
an earlier installation but cannot override the client's report.

For a disconnected client, Milepost can use a linked, current account record seen within 30 days.
A nonempty software list up to 14 days old can establish **No managed Bitdefender**. A managed installation
in that list still needs review. Other products and Defender observations from the last 24 hours
are supporting details only. **No antivirus seen** highlights Windows computers with a current list
showing no recognized antivirus and no recent Defender reading showing it on. They come first
and have a separate count. Empty, old or missing lists and Mac or Linux inventories never trigger that warning.
**Cannot tell** means evidence is missing, unreadable or simulated.
The status endpoint only reads reports. Opening the computer panel still recovers and reconciles
existing installations. Installation remains Windows-only.

## Connect a new client

1. In Milepost, open **Protection → Clients & computers**. Search the client directory and use
   its setup/review filter. The counters distinguish connected clients from those needing setup.
2. Select the exact client. If its suite customer identity is missing, finish the client's
   normal 8 West onboarding before mapping it; never invent a customer UUID or tenant.
3. An admin selects an available company from the verified GravityZone catalogue and confirms
   `CONNECT BITDEFENDER CLIENT`. Tenant and customer identity come from the signed-in session
   and server-owned client row, not browser input. Existing assignments cannot be silently replaced.
4. If the company is absent, follow the workspace's GravityZone setup guidance. An authorized
   operator verifies the correct partner/customer, licensed bundle, policy and exact Windows
   package in GravityZone, then returns to Milepost and refreshes. A name collision or ambiguous
   company must be resolved there; never substitute the MSP's internal company for a client.
5. Review the selected client's report. The directory reads that same company report for its
   computers. Account-wide endpoint and license totals do not measure a client's coverage.

The selected-client dashboard now leads with the client's company connection, provider-computer count, reported active device licenses and Milepost-managed computer count. These are separate evidence types: an active license counts only when that device's detail is complete, and a managed computer is not proof of protection. Unavailable or mock customer evidence is shown as unavailable rather than zero. The attention line links to the existing per-computer review flow when detail, protection or a link needs review. The account refresh timestamp remains explicitly labeled as an account report, not a client verification time.

Tenant integration setup remains default-off and operator-configured: exact partner binding,
activation proof, dedicated scoped HMAC identities, tenant allowlists and migrations are required.
The enabled tenant is `8west`; this closeout does not enable every tenant or map the seven clients
still needing setup in the September 14 nine-client directory.

## Automatic company and Windows package setup

When automatic setup is enabled, adding a client as an administrator queues its GravityZone
company. After the company binds, Milepost checks that client's package catalogue and creates
**&lt;client name&gt; - Windows** if the read succeeds and the catalogue is empty. The template
enables Antimalware, Advanced Threat Control, Advanced Anti-Exploit and Network Attack Defense.
EDR Sensor is on by default, including when the company model is unknown. With the default
choice, a confirmed Secure Essentials plan leaves EDR off. Firewall, web protection, Device Control,
competitor removal and pre-install scanning are off. Installation still requires reviewing
a particular computer and its package.

Under **EDR for this client**, an administrator sees the plan for the bound company and can save a
choice. Before an EDR-on submission the worker also reads the plan through the provisioning identity
using `GET /v1/tenants/{tenant}/customers/{customer}/subscription`. A missing route, refusal, stale
observation or different binding leaves the plan unknown. The worker can still use the plan from
its own fresh, successful company creation in the same pass when the binding matches.

- **EDR on** requires an EDR package. Confirmed Secure Essentials blocks this choice. Change the
  plan in GravityZone or choose Off. If Bitdefender rejects the EDR parameters, setup waits for an
  administrator. After a license correction, **Retry now** submits the EDR-on template again.
- **EDR off** omits the sensor on new automatic packages. Choosing Off for an existing license
  fallback keeps that package and records that the administrator chose Off.
- Before the company is bound, Milepost stores the choice for initial setup. A queued or submitted
  package must finish before another choice can be saved. For a bound client with no prior choice
  or package request, saving On keeps the default and saving Off queues a new package.

When a different package is needed, Milepost queues a new name, such as **Harbor - Windows - EDR
off (2)** followed by **Harbor - Windows - EDR on (3)**. A confirmed successor is preselected
when it appears in the live client catalogue. Until then the earlier packages are available.
The install pages show the preparation notice only while that replacement is queued or submitted.
Milepost retains up to 50 exact retired automatic names per client. Other manual and customer-order
packages stay selectable. Installed computers keep their setup until reinstall, and installs already
queued continue using their original package. GravityZone retains the earlier packages.

The `bitdefender_edr_choice` audit entry records the actor, client, previous and new EDR mode,
generation and whether a new package was queued. An explicit Off submission uses `edr_off_admin`.
If a choice save overlaps a held-package update or a backfill refresh, MySQL can report deadlock
error 1213 and roll back one transaction. Refresh the saved choice and queue state before retrying.

Release the gateway first to enable rejection details. Milepost tolerates either release order.
If a provisions read or package create with `rejection_detail=1` returns HTTP 400 with the
old gateway's exact JSON refusal `{"error":{"message":"query strings are not accepted"}}`,
Milepost retries once without the query and uses the older contract for that gateway for the
rest of the worker process or web request. Other HTTP 400 responses return `invalid_request` on the first send.

With the default choice, if the gateway confirms that an EDR-on package request failed with `rejection_code=provider_rejected_parameters`,
the worker submits one fresh request with EDR off and the same package settings. It records the
fallback intent on the queue row before sending. A gateway 429, 401, 403 or 404 before the
provider call leaves the fallback available. After the normal backoff, the worker checks the
original rejection and package catalogue again. Three fallback reservations refused with 401, 403
or 404 put the row in **Needs an administrator**. Only these three statuses count toward the limit.
Older rows without a recorded count start at zero. **Retry now** resets the count.
An unknown outcome, a different rejection, or a receipt
without that detail follows the existing receipt and retry rules. Historical requests with no
evidence of their EDR setting use the ordinary template. A failed fallback receipt requires
**Retry now**. An administrator can retry the normal template, but the row has already used its fallback.

The fallback submission has the fixed audit reason `edr_off_license`. Once its receipt reports
creation, Protection shows “Created without EDR: Bitdefender rejected the EDR setting for this client's license.”
After a lost response or an HTTP 409 on the fallback POST, the worker keeps the reservation and the
original rejected request's reference. It checks for a replacement receipt without resending the POST.
Milepost assumes the gateway and MySQL clocks are synchronized to within five seconds. A replacement
receipt is eligible when its gateway creation time is at or after the MySQL intent time minus five seconds.
For older intents recorded to the second, Milepost uses the start of the next second as the intent time.
The notice requires the client catalogue to confirm EDR is off on the package identified by that receipt.
If no receipt can be attributed, a single package whose name exactly matches the template in the live
catalogue for the same client binding closes the request as `package_available`. The EDR setting remains
unconfirmed.

Operator-created clients queue in `needs_admin`. Signup and existing unmapped clients without a
queue row are discovered on the client's **Protection** tab when automatic setup is enabled, where
an active administrator can choose **Set up now** (or run backfill). **Set up now** queues setup
for the signed-in administrator, and **Retry now** takes over a held request. The worker checks
that person’s active tenant role before every gateway call. The client-add request only writes the
local queue. If that write is unavailable, the client is retained and Protection discovery or a
later backfill can pick it up.

### Release and backfill

1. With migration approval, apply `2026-12-07_bitdefender_provision_requests.sql` and then
   `2026-12-08_bitdefender_client_protection.sql` from `portal/db/migrations/` through the normal
   migration release. The choice table starts empty. An administrator's first save creates its first
   row for that client. Saving a choice requires MySQL 8.0.19 or later.
   If the choice table is missing or unreadable, the install pages offer the bound client's full live
   catalogue. Automatic provisioning stops before sending a request until the worker can read the table.
2. Check the existing provisioning identity, customer-companies reader and tenant allowlists.
   Client package reads also require the existing deployment identity. Keep
   `security_gateway.customer_auto_provision_enabled` false during the first plan. From the
   portal application root, run the read-only command below. Omitting `--plan` has the same effect.

   ```sh
   php cron/bitdefender_backfill.php --tenant=8west --plan
   ```

3. Review each client ID, name and action. `create_company` and `create_package` identify the
   setup needed. For an open creation receipt the worker checks the existing operation first.
   `none` means the initial catalogue has a package, or the exact requested generation is already present. A failed catalogue read is
   `blocked:catalogue_unavailable`. Check that connection before treating the client as empty.
4. After reviewing the plan, set `security_gateway.customer_auto_provision_enabled` to boolean
   `true` and `security_gateway.customer_auto_provision_protection_model` to the approved product.
   The sample and omitted-model default are `mspSecurePlus`. Other supported values are
   `mspSecureEssentials`, `mspSecure` and `mspSecureExtra`. This setting selects the product for a
   new company. A false switch or an explicitly empty or unsupported model pauses automatic writes.
5. Substitute the numeric ID of an active administrator of that tenant. Apply checks the
   catalogues again, enqueues work and runs one bounded worker pass. The existing five-minute
   reconcile cron picks up further work under its separate provisioning lock.

   ```sh
   php cron/bitdefender_backfill.php --tenant=8west --apply --admin-user-id=ADMIN_ID
   ```

6. Review the clients in **Protection**. Confirm the company connection and the child company's
   available package. Transport failures back off from five minutes to an hour. Creating or
   created receipts use gateway reconciliation. A package receipt still in `created` after 24
   hours moves to **Needs an administrator**. For an unknown package receipt, the worker and
   **Retry now** require the operation's original name to match the current template exactly.
   Exactly one package with that name in the connected company's catalogue closes the local
   request as `package_available`. Other package names can be present. A rename, a missing or
   duplicate match, a changed binding or a failed read leaves the hold in place. This check
   only reads the gateway. The original creation outcome stays unknown.
   To pause enqueues and worker writes, set the automatic switch to false. Existing company,
   package and receipt records remain available for review.

| Queue or backfill reason | Operator action |
| --- | --- |
| `admin_required` | An active tenant administrator opens the client in Protection and chooses **Set up now** or **Retry now**. |
| `missing_customer_id` | Finish suite onboarding to establish the client's permanent identity. |
| `company_name_too_long`, `name_invalid` | Review the client name. GravityZone company names allow up to 64 characters. |
| `client_changed` | Recheck the client details and suite identity before retrying. |
| `company_name_exists` | Verify the existing GravityZone company and connect it in Protection. |
| `package_name_exists` | Review the packages and creation results for the mapped client. |
| `not_bound` | Verify and connect the client's GravityZone company. |
| `checking_receipt` | Wait for the worker to check the existing operation. |
| `outcome_unknown`, `receipt_unavailable` | Review Creation results and the client catalogue. An unknown creation is never replayed. |
| `provider_rejected`, `attempts_exhausted` | After three definitive rejections, an active tenant admin can select **Retry now**. The worker checks the failed receipt and the client's catalogue before sending a fresh create with the current template. |
| `edr_fallback_rejected` | Bitdefender also rejected the EDR-off request. Review the connection and product, then use **Retry now** for the normal template. |
| `edr_needs_plan` | This client is on Secure Essentials. Change the plan in GravityZone or turn EDR off. |
| `edr_not_licensed` | Bitdefender rejected an explicitly requested EDR-on package. Check the client's plan before using **Retry now**, or choose Off. |
| `fallback_access_refused` | The gateway refused three fallback reservations. Check the provisioning identity and its access to this client, then use **Retry now**. |
| `catalogue_unavailable`, `gateway_unavailable`, `gateway_refused` | Check the scoped connection, credentials and access. Temporary gateway failures are scheduled for another check. |
| `verified`, `package_available` | Company or package setup is ready. Check computer installation separately. |

An administrator can separately choose **Review existing package** in Creation results. When
Bitdefender omits a requested default description or pre-install scan setting, a gateway that
supports this review marks it **Not reported by Bitdefender**. Acknowledgement is required for
any unreported module or setting before linking a package. If the review is refused, the page
shows the reason supplied by the gateway when it recognizes the code.

## Install and verify one computer

The review uses **ordinary** when included protection is off, the provider is outside 8west or the
client has no 8 West ID binding. Otherwise, **staff_direct** means staff can install without a current
customer request for this computer. It uses an ordinary seat and leaves the customer's included
protection unused. A current request selects **included** and requires a verified member. If the
basis changes, review the installation again.

1. An admin or tech opens the selected client's computer and reviews its offered packages.
   Use the accepted signed agent 1.25.2 or newer, active on Windows and advertising
   `bitdefender_install`. The technical capability floor remains 1.25.0; the earlier
   1.25.0/1.25.1 installers predate the canary fixes, so use the accepted build.
   Existing protection, ambiguous/stale evidence, another active request, an unavailable package,
   a changed client assignment or an archived computer blocks installation.
2. Review modules and the provider's competing-antivirus removal disclosure. Choose the exact
   package and type `INSTALL BITDEFENDER`. The review expires after 15 minutes and binds that
   computer, company mapping revision and package facts. One submission creates one canonical job;
   an exact retry reuses it. No generic script or private download link is shown to the technician.
3. At claim and link delivery, Milepost rechecks the current tenant-owned active requester.
   The Gateway receives the actual `admin` or `tech` role, never a fabricated admin identity.
   The final ticket transaction rechecks that same actor after the provider read. Revocation,
   tenant movement or demotion blocks delivery. A role change during an already-issued retry may
   require a fresh reviewed request because the Gateway refuses changed idempotency payloads.
4. The authenticated agent receives the private URL once, verifies the download's trusted
   Bitdefender signature and runs BEST. The URL is never in jobs, receipts, logs or listings.
   Installer completion means **awaiting enrollment**, not confirmed protection.
5. Reconciliation checks the exact company's fresh endpoint evidence, applied policy, installed
   BEST and every selected enabled module. A unique match can advance automatically; ambiguous
   matches require an admin/tech choice. The approved cadence for the `8west` worker is every five minutes.
6. Check **Installed**, **Licensed** and **Active protection** separately. A successful historical
   receipt is not current health; licensing, signatures, updates and MDR activation need their own
   provider evidence. Do not reinstall an enrolled endpoint to hide an alert or an unknown result.

## Reconcile cron (installed by ops, not deploy.sh)

Ops manages this entry in its own file, `/etc/cron.d/milepost-bitdefender-reconcile` (installed and verified live 2026-11-17). Check for it with `grep -r bitdefender_reconcile /etc/cron.d/`; output goes to syslog under the tag `milepost-bitdefender-reconcile`.
Without the entry, an install can sit at `awaiting_enrollment` until someone opens the computer's Bitdefender panel.
The first phase checks installation evidence when `security_gateway.reconcile_enabled` is the boolean `true` and the reader allows the tenant. The second phase processes automatic company and package setup under its own switch and tenant lock.

The production entry (approved five-minute `8west` schedule):

```cron
*/5 * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_reconcile.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-reconcile
```

## Move included protection to a replacement computer (source only, default off)

Only a customer's included protection moves, and only when `customer_protection.replacement_enabled`
is on. Work from the NEW computer's installation page; the old computer keeps its history.

1. **Record replacement.** The customer has stated in the portal that the new computer is a different
   computer. Choose the computer it replaces (the choice starts blank), review the package and type
   `INSTALL BITDEFENDER`. This records the request only: nothing is installed or sent.
2. Remove Bitdefender from the old computer through the normal provider process.
3. **Install moved protection.** Only the staff member who recorded this replacement can perform this
   step; another administrator or technician cannot install that recorded step on their behalf. Type
   `INSTALL BITDEFENDER` again. Milepost asks the Security Gateway first. If Bitdefender still shows the
   old computer installed or licensed, or cannot confirm it within
   30 seconds, nothing is created; try again after it is removed. Otherwise the new computer's one job is
   created for the same protection. Its first download link is checked the same way once more.
4. **Finish replacement** after the new computer shows installed, licensed and current protection.
   The Gateway checks both computers again; until it proves the move, nothing moves and the request can
   be finished later with the same request.

A newer request replaces an uninstalled one; one with its installation must be finished first. A
protection with an earlier immediate replacement record is not continued here.

## Troubleshooting and rollback

| Symptom | Next action |
| --- | --- |
| Client/company missing or unavailable | Verify onboarding, exact parent/customer and mapping; refresh verified catalogue |
| No compatible package | Review the client's Windows package in GravityZone; confirm modules and removal behavior |
| Update Milepost agent link | Opens that computer's Device details tab at Monitoring software version in Advanced device details. The destination remains available when the existing update button is unavailable; update eligibility is unchanged. |
| Job remains queued | Check agent presence/version/capability and requester authority; provider outages remain retryable |
| Ownership, mapping or package changed | Resolve the assignment and review a new request; do not replay an old confirmation |
| Awaiting enrollment or ambiguous match | Check the exact company in GravityZone; review only offered matches; wait for fresh provider evidence |
| Unknown outcome or reboot required | Inspect the endpoint and provider state before retrying; never presume installer failure |
| Receipt succeeded but protection needs review | Treat current evidence as authoritative; troubleshoot policy/modules/updates/licensing in GravityZone |

Rollback new portal code through the protected release workflow and Gateway code with its retained
previous container/image and unchanged runtime environment. Disable the existing deployment gate
if containment is needed. Preserve receipts and additive migrations. Code rollback neither
uninstalls BEST nor reverses a package's competing-product removal. Database restoration and AV
uninstall require a separately reviewed operation; they are not release rollback steps.

## Accepted endpoint and explicit limits

RPM-STEPH, tenant `8west`, RPM client 1, agent 7: receipt 6 / job 4353 reached `succeeded` at
**2026-09-14 04:30:04 UTC**. The exact **RPM - 8 West IT** company and **RPM - Windows Workstation -
Secure Plus** package were verified. BEST 8.26.9.664 was licensed, product/signatures current,
AV/EDR enabled and the MDR recommended workstation policy applied. GravityZone independently
showed **Active — MDR Foundations for MSP**.
This evidence does not certify CMMC/NIST compliance or test SOC incident response.

Incident retrieval/Event Push reporting, policy/package/license editing in Milepost, uninstall,
isolation/repair and automatic security-usage invoicing are outside this operational closeout.
Customer usage remains incomplete; account totals are never substituted. Coastmark owns invoicing.
The approved Secure Plus selling price is $15/device/month; $5.70 is a provisional supplier
allowance, with actual recurring invoice cost unverified. No charges were issued.

## Authorization release verification

The focused suite covers admin/tech requests, actual role propagation, revoked/foreign/missing
actors, unchanged strict agent payload, exact retry behavior, current package/company checks,
manual matching and the fact that reads/reconciliation create no jobs. Mapping still refuses techs.
Browser acceptance uses the actual view with synthetic roles and read-only signed-in production
checks. No new endpoint installation is needed to validate this permission amendment.

[Milepost PR #503](https://github.com/Seckcey/8westit_webapp/pull/503) merged as
`db272dde6bc2009613469660f49b732db2ffd67e`. [PR CI](https://github.com/Seckcey/8westit_webapp/actions/runs/34809850112)
and [exact-main CI](https://github.com/Seckcey/8westit_webapp/actions/runs/34810464984)
passed: 1,492 repository checks, zero failures, 23 expected platform skips, PHP syntax,
real MySQL isolation, realtime, all platform agent checks, signing/repair and browser contracts.
Focused local tests passed 148 deployment, 76 customer deployment, 75 mapping and 44 workspace
checks, plus 49 repository guards and 46 production-reference checks (8 platform skips).

Protected [pre-audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34811019612),
[deployment](https://github.com/Seckcey/8westit_webapp/actions/runs/34811169114) and
[post-audit](https://github.com/Seckcey/8westit_webapp/actions/runs/34811246343) passed for this exact SHA.
The receiver's canonical current marker agrees. Retained portal rollback backup:
`/srv/8west/apps/milepost/deploy-state/backups/milepost-backup-20260914T055222Z-db272dde6bc2009613469660f49b732db2ffd67e.z2BTRG`.
No migration, feature gate, credential, installer template or endpoint agent changed.

The Gateway companion [PR #21](https://github.com/Seckcey/8_west_it_security/pull/21) is deployed
as `ee912c48d42a5f964421c9d59f618091f757236a`, image ID
`sha256:0de44657e2c5e13683d2bf97293d0fd3842229cc0b7add502e3287ddfc6e4e37`.
Its [PR CI](https://github.com/Seckcey/8_west_it_security/actions/runs/34809848467) and
[main CI](https://github.com/Seckcey/8_west_it_security/actions/runs/34810072650) passed, including
race tests and shared MySQL receipt contracts. Full runtime environment equality, unchanged
mounts/network/security settings, health/readiness and retained-container rollback were verified.
See the [Gateway release record](https://github.com/Seckcey/8_west_it_security/blob/main/docs/BITDEFENDER_OPERATIONS.md).

At **2026-09-14 05:53:09 UTC**, live PHP/HMAC reads confirmed both permitted roles, viewer refusal and the
requester's current database authority. RPM-STEPH remained `succeeded`, licensed and
`agent_current`, BEST 8.26.9.664, applied policy and enabled AV/EDR. The five historical
installation jobs remained unchanged in count; latest job is still 4353. The RPM package and
two verified client mappings remained readable. Configuration fingerprints were unchanged:
Gateway environment `ca2e40b862297dd1d7dc2907752caaad2f23019f8da97fd8cedf24a97f4a956b`,
portal config `85e524f822c7efc6e57d11207e37f3df36ae394998309d57d0a9793eb51a6ec1`.

Actual-view synthetic admin/tech/unauthorized-role previews passed on desktop and at 390px,
including module/removal review and exact confirmation, with no browser warnings/errors.
Signed-in production acceptance confirmed RPM's current report, receipt and reinstall refusal.
The role amendment was verified without a new installation or a real technician account rollout.
Both repositories' open PR lists were reviewed; implementation and documentation PRs were merged
only after their selected checks passed. Historical source-only/pending-installation notes now
point to the accepted operational workflow.

## Provider UX follow-up — deployed and visually accepted (2026-09-25)

The client overview now counts managed computers without an explicit linked provider report.
It does not subtract provider totals from managed totals: only a provider link to that exact
managed computer counts. Unavailable inventory leaves the link count unavailable; an empty
successful inventory explicitly identifies missing evidence. The warning directs operators to
check existing installations before redeploying. Active license counts remain separate from
protection, and the selected-client overview no longer promotes an all-client mapping action.
Stale or unavailable endpoint detail cannot display security software as current in the computer list.
Managed-computer rows stack with labels on narrow screens and have visible keyboard focus.

The signed-in RPM baseline showed four managed computers, one provider report with unknown
protection, and one active license. The existing overview warned about the provider report but
did not call out the three managed computers without linked evidence. At 390px, the computer
table required horizontal scrolling (480px content in 339px). Client selection and Review
computers navigation worked; no console warnings/errors were captured.

`php portal/tests/bitdefender_workspace_test.php` now also checks exact-link coverage,
other-computer links, empty/unavailable provider evidence and the rendered missing-report warning.
These tests do not establish current endpoint protection. The paragraph above records the
pre-release baseline. After the protected release, signed-in Chrome desktop and 390px checks
confirmed RPM's new missing-report warning and labelled computer rows, without horizontal
page overflow or captured application console errors. The earlier rejected synthetic preview
was not retried. The release changes no licensing, provider configuration, company
assignments, installation permissions or endpoint jobs.
