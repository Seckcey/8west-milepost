# Bitdefender operational integration

Scope confirmed by Frankie on September 14, 2026 UTC: close out the operational integration.
Client connections, customer-specific packages, one-computer installation and provider verification
are accepted for one selected computer. The admin/tech authorization amendment is merged, deployed
and verified; exact CI, deployment and post-release evidence is recorded below.
The [roadmap](MILEPOST_PRODUCT_ROADMAP.md) is the authority for the current production revision.
The selected-client dashboard's updated source/freshness/attention presentation shipped with the
September 25 Milepost release.
Signed-in product, directory and selected-client views rendered; that client's provider detail status
remained unknown, so this UI acceptance does not establish new endpoint protection.

## Supported operations and permissions

| Operation | Who can initiate it | Behavior |
| --- | --- | --- |
| Browse clients, protection, packages and receipts | Tenant admin or tech | Scoped reads from saved status and Milepost records; each page shows when it was checked, older checks carry a notice, checks over a day old are not shown and failed tries appear separately |
| Browse a client's threats and open one threat | Tenant admin or tech | **Threats** shows the saved list for all clients or one; opening one threat reads its details live from Bitdefender without saving, caching or logging them, changes nothing at Bitdefender, and records one audit line with the client and incident number |
| Ask Westy to investigate a threat | Tenant admin or tech | When switched on (with **Threats** and Westy on), open **Westy's diagnosis** on a threat page, confirm or pick one online Windows computer, and press **Ask Westy to investigate**; Westy runs up to 8 Milepost-written read-only checks, shows its result on the page, emails the tenant's alert address once when done or unable to finish, and changes nothing on the computer or at Bitdefender |
| Browse detections | Tenant admin or tech | Reads only; changes nothing at Bitdefender and never asks Bitdefender directly. **Detections** shows the saved list of malware, phishing and ransomware events from the Security Gateway's own records for all clients, one client or one computer |
| Connect a Milepost client to a GravityZone company | Tenant admin | Exact verified company, stable suite customer identity, typed `CONNECT BITDEFENDER CLIENT` |
| Create a GravityZone customer and connect it | Active tenant admin | Review monthly product, type `CREATE BITDEFENDER CLIENT`; durable result and verified automatic mapping |
| Create a client-specific installer package | Active tenant admin | Explicit modules/settings, type `CREATE BITDEFENDER PACKAGE`; verified result, no installation |
| Choose EDR for a client's automatic Windows packages | Active tenant admin | Choose **EDR on** or **EDR off** on the client's Protection page. Technicians can view the choice. |
| Check a creation result | Active tenant admin | Read-back and pending mapping only; never repeats a creation mutation |
| Install BEST on a selected managed Windows computer | Active tenant admin or tech | Press **Install** in the client's **Computers** list (or **Install Bitdefender** on the computer page for a connected client) to open the live review panel, check the package (the standard package is chosen already when there is one), its modules and removal behavior, then press **Install on** followed by the computer's name (on the computer page when client connections are not in use, press **Deploy Bitdefender** and confirm the dialog) |
| Install BEST on up to ten Windows computers of one client | Active tenant admin or tech | Tick up to ten eligible Windows workstations in the client's **Computers** list, press **Review installation**, review the named computers, one package (with its modules and removal behavior) and any other antivirus from a live check, then press **Install on the ticked computers**; Milepost reads the client's packages and computers live once more, checks every ticked computer separately against them, and gives each its own approval, job, receipt and audit line |
| Resolve an ambiguous installed-computer match | Active tenant admin or tech | Choose only from freshly offered endpoints in the receipt's company |
| Say whether a Bitdefender record is this computer | Active tenant admin or tech | Choose **It is this computer** or **It is an old record**; starts nothing and can be changed later |
| Record that Bitdefender is not installed on a computer that needs a check | Active tenant admin or tech | Type `NOT INSTALLED` (or `I CHECKED THE COMPUTER` when the original company can no longer be read) and choose **Record as not installed**; starts nothing |
| Quick Scan from the existing endpoint action surface | Authorized admin or tech | Separate action identity/gate, exact confirmation and provider task receipt |
| Check an already-requested installation | Computer panel, live installation review or approved receipt worker | Reads live provider evidence (never saved status); recovers and reconciles existing installations and creates no installation job |
| Cut a computer off from the network or reconnect it | Active tenant admin | When switched on, open the **Network** card on a Windows computer's page (or **Stop it from spreading** on a threat page), check Bitdefender's live state, and press **Cut off from the network** (typing the computer's Bitdefender name for a server) or **Reconnect**. Technicians can open the page to check whether a computer is cut off. |
| Exclude an alert from Milepost's Agent or remove an exclusion | Active tenant admin | When switched on (with **Threats** on for adding), open **Exclude this alert…** / **Exclude an alert…** on a threat page where Milepost's own Windows Agent started the flagged program and no antivirus part raised an alert on a program it started, choose up to 100 connected clients, and press **Exclude this alert** to ask Bitdefender to make no new threat from that EDR alert (an exclusion covers only alerts of Bitdefender's EDR, not its antivirus); remove Milepost-shaped exclusions for this tenant's clients under **Excluded alerts**. Technicians can view **Excluded alerts**. |
| See or switch a Bitdefender module on one computer | Active tenant admin | When switched on, open **Bitdefender on this computer** on a Windows computer's page (under **Run**) to see Bitdefender's live module list. Switching one of the six changeable modules on or off is offered only while every other standard module is reported On (never Antimalware, Power user, web protection, paid extras or any module on a server); on nearly every computer nothing can be switched here, so use **Reconfigure agent** in GravityZone. |
| Collect Bitdefender's logs from one computer | Active tenant admin | When switched on (with file transfer on and `bitdefender_agent_work` present), open **Bitdefender on this computer** on a Windows computer's page and press **Collect the logs**; Milepost's Agent prepares the folder, Bitdefender collects its logs, and Milepost's Agent copies the file back for the requesting administrator to download for 24 hours and deletes the copy on the computer. |
| Uninstall Bitdefender from one computer | Active tenant admin | When switched on (with `bitdefender_agent_work` present), open **Bitdefender on this computer** on a Windows computer's page (or the link in a replacement section), review the checks (Windows workstations only, no paid order, and a recorded replacement first for an included place when moving is on), type the computer's Bitdefender name and press **Uninstall Bitdefender**; Milepost's Agent checks the computer itself to confirm **Removed**. |
| Edit company, package, policy, license or MDR setup | Authorized GravityZone operator | GravityZone owns these settings; Milepost does not sell or edit them (switching a module on one workstation is separate) |
| Stop a program or change an incident | Authorized GravityZone operator | Done in GravityZone; Milepost cannot stop a program or change an incident |

**There is no automatic installation across a client's computers.** Client creation, mapping,
agent enrollment, policy evaluation, scheduled sync and page reads do not create BEST jobs.
An admin or tech can tick up to ten Windows computers of one client in **Computers**, review
every named computer and one package on one page, and start them with **Install on the ticked
computers**. Milepost reads the client's packages and computers live once more, checks every
ticked computer separately against them, and gives each its own approval, job, receipt and audit
line. One refusal or failure does not stop the others. Sending the same review again only adds
what is missing.

## How status is decided

Protection pages (**Computers**, **Threats**, **Detections**, **Packages**, **Licenses** and
**Client setup**) open at once from the last saved answer and Milepost's own data. A five-minute
background job and a background check on each visit keep those answers current (a one-minute job
also refreshes changed clients' detections and threats sooner). Every page says when its status was
checked ("Checked …."). For all clients on **Computers**, **Threats** and **Detections**, the page
gives the oldest and newest check ("Oldest check …, newest …."). When a saved answer is older than
1 hour or twice its refresh interval, whichever is longer (1 hour for computers, threats,
detections, account summary and company list; 2 hours for account packages; 12 hours for a client's
packages, plan, creation results and a refused threats check), it stays visible with "This check is
older than usual." (or "The check of 1 client is older than usual." / "The checks of N clients are
older than usual." for all clients). After 24 hours, an answer is too old to show as current
status: only the time is shown, with "Last checked …. That is too long ago to show." for one client
or tab and "Newest check …. That is too long ago to show." for all clients when no client has a
current check.

A failed try is stored and shown apart from the last good answer, so a failure never erases an
earlier check or its time ("The last try, …, failed: …. The earlier answer is shown. Milepost keeps
trying."). On **Client setup**, when only one part failed while the rest worked, the note names that
part ("The last try to read the company list, …, failed: …" or "The last try to read the creation
results, …, failed: …"). What went wrong with a client's plan stands beside **EDR for this client**
instead, visible only to an administrator: "Plan: not known yet. You can save the EDR choice without
it." (or "Plan: not checked yet. Milepost checks this in the background. You can save the EDR choice
without it." before the first check), with its failed-try note underneath. On **Computers**, a
client that is not connected says so first: "This client is not connected to a Bitdefender company
yet. Until then, Milepost looks for its computers in the list of your whole Bitdefender account."
When some computers have a current check and others do not, one sentence counts the unchecked ones:
"5 computers have no current check. For those, Milepost shows only what it knows itself." (or
"1 computer has no current check. For it, Milepost shows only what it knows itself.").

With JavaScript, opening a tab asks Bitdefender (or the Security Gateway's own records for
**Detections**) in the background when the saved answer is at least 2 minutes old, and replaces the
results automatically unless someone is using them (then it shows "Newer results are ready." and
**Show new results**). Without JavaScript, the saved page is complete as rendered. **Check now**
checks the chosen client on **Computers**, **Threats** or **Detections**, or what **Packages**,
**Licenses** or **Client setup** shows, and skips only what was checked within the last 15 seconds.
On **Computers**, **Threats** and **Detections** for all clients there is no **Check now** button
("Milepost checks every client in the background. Open a client to check it now."). If a check takes
longer than the 25-second page limit, Milepost hands it to the background job and says "This check
takes a while, so it runs in the background. Look again in 5 to 10 minutes." When part of a tab
finished in time and the rest was handed off, it says "This check takes a while, so part of it runs
in the background. Look again in 5 to 10 minutes." and the page already shows the part that was
read.

Every computer on **Computers** has one of five statuses, one sentence and at most one button,
ordered with what needs someone first. An installation that is still open decides first. Otherwise
Bitdefender's report decides, with the client's report taking priority over any old account
receipt. Milepost's own reason not to install only refines **No 8 West Bitdefender** (for example,
**Update Milepost agent** when the agent is too old, **Set up client** when the client is not
connected, or no button on Mac and Linux). A missing package is found only by the live review.

- **No 8 West Bitdefender**: The client's Bitdefender report does not list this computer, or (for
  a disconnected client) a nonempty software list up to 14 days old shows no managed Bitdefender.
  Eligible Windows computers of a connected client show **Install** (and a note if another
  antivirus is seen). **No antivirus seen** highlights Windows computers in this status whose
  current software list shows no recognized antivirus and no Microsoft Defender reading from the
  last 24 hours showing real-time scanning on. They come first and have a separate count. Empty,
  old or missing lists and Mac or Linux inventories never trigger that warning.
- **Needs attention**: Something requires action or review: an open installation waiting for a
  restart ("Restart this computer to finish the installation.", **Open computer**) or a check
  ("Milepost can't confirm how the last installation ended. Check the computer before anyone
  installs again.", **Check this computer**); or, from the report, an infection, incomplete
  details, outdated definitions or program, an expired or pending license, an unconfirmed or
  problem protection state, a possible name match (**Answer the question** for the computer's own
  name on Windows, **Open computer** for a shared display name), or managed Bitdefender in the
  software list missing from this client's report or on an unconnected client. An earlier record
  under another client is found only by the live review.
- **Installing**: An installation is queued, installing or waiting for Bitdefender to confirm it
  (**Watch progress**; offline computers say "This computer is offline. The installation starts
  when it is back.", and missing package parts are named while awaiting confirmation). A finished
  installation that ended at or after the last saved check also shows **Installing** ("Installed.
  The next check shows whether it is protected.", **Check now**) until a newer check arrives,
  unless Bitdefender already reports an infection.
- **Protected**: A linked computer that Bitdefender reports as protected and up to date
  ("Bitdefender reports this computer is protected and up to date.", **Open report** on Windows).
  For a disconnected client, Milepost can use a linked, current account record seen within 30 days.
  **Protected** means Bitdefender reports its software is current; it does not prove a computer is
  free of threats.
- **Can't tell**: Evidence is missing, unreadable, out of date or simulated, the computer has no
  client or an unknown platform, or the client is not connected and the computer sent no current
  software list. **Can't tell** never becomes **No 8 West Bitdefender**.

A saved answer only words a status on the page and never allows an installation. Saved-status
refreshes (the background job, page visits and **Check now**) only read from Bitdefender and never
start, change or recover an installation. Opening a computer for installation shows what is known
under "From the last check, 4 minutes ago (21:07 UTC):", for example, and "Reading this computer's
live Bitdefender report…" (or an **Open the live review** link without JavaScript) while
`bitdefender_review.php` loads the live review; nothing can be installed until that live review is
there. Choosing a package, approving, starting and recovering an installation always ask Bitdefender
live and never use a saved answer. Changes on **Client setup** ask Bitdefender live too. Opening the
computer panel or the live review still recovers and reconciles existing installations. Installation
remains Windows-only.

## Connect a new client

1. In Milepost, open **Protection**, choose **All clients**, and open **Client setup**. Search the
   client directory and use its setup/review filter. The counters distinguish connected clients from
   those needing setup.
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
packages stay selectable. Installed computers keep their setup unless someone changes a module on
the computer or reinstalls Bitdefender, and installs already queued continue using their original
package. GravityZone retains the earlier packages.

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

1. In **Protection → Computers**, an admin or tech presses **Install** on a Windows computer (or
   **Answer the question** when its name matches a Bitdefender record) to open its live review
   panel. For a connected client, the computer's own page has no install form of its own; its
   **Install Bitdefender** link opens this same review panel. The panel shows the package, its
   modules, what it does to another antivirus, any other antivirus found on the computer (other than
   Microsoft Defender, which Windows turns off by itself) and one button, **Install on** followed by
   the computer's name. License, Bitdefender's report, last installation from Milepost and
   installation history are under **Details** (labeled **Details, and replacing an old computer**
   when **Record replacement** is offered there, as long as no replacement was recorded for this
   computer with its present client and company and the client has another computer whose included
   protection can move).
   Use the accepted signed agent 1.25.2 or newer, active on Windows and advertising
   `bitdefender_install`. The technical capability floor remains 1.25.0; the earlier
   1.25.0/1.25.1 installers predate the canary fixes, so use the accepted build.
   The client's current Bitdefender report decides first. A missing or incomplete report, a listed
   computer, a name match nobody has answered, another installation that is running or waits for a
   check, an unavailable package, a changed client assignment or an archived computer blocks
   installation. Milepost then looks at the Bitdefender record of the computer's last installation,
   in the lists where that record was found: an earlier client's company, or 8 West's own company
   (the account) for an installation from before client connections existed. The old record blocks
   only while such a list still shows it or another record that may be this computer, or while
   Milepost cannot check the list. Otherwise staff can review and start a new installation. This
   holds for staff installations, included protection and replacements. Paid customer orders have
   their own check.
   If only the computer's display name matches a Bitdefender record, the page says "Not linked: a
   computer in this client's Bitdefender has this name. Check before installing." (**Open computer**
   in **Computers**; **Install Bitdefender** on the computer page opens the review panel).
   If Bitdefender lists a record with the computer's name, staff answer **Is this the same computer?**
   with **It is this computer** or **It is an old record**. Both answers can be changed later, except
   while an installation is running, and the latest answer counts. An old record can never prove a new
   installation, also not after the computer moves to another client.
   An archived computer keeps no Bitdefender record. When a computer enrolls again and its old entry in
   Milepost is archived, its record becomes a question for the new entry. While the old entry is still
   in use, the record stays with it, so archive the old entry first.
2. Review the package, its modules and what it does to another antivirus. The client's standard
   package is chosen already: first the recorded current package, else the package with the name
   Milepost gives its automatic package, else the only package offered (unless Milepost is still
   making a package for this client). A retired package is never chosen as the standard one. If
   there is no standard package, nothing is chosen for the person and they pick one (even when only
   one package is offered).
   Press **Install on** followed by the computer's name to start the installation. An accepted
   installation returns to the client's **Computers** list, which says what started. A refused one
   returns to the computer's review with the reason. **Deploy Bitdefender** with its confirmation
   dialog ("Install Bitdefender on this computer?") stays only on the computer's own page for
   tenants where client connections are not in use. The form sends
   `INSTALL BITDEFENDER`, and the server and Security Gateway still check it; a request without it
   gets "The installation was not confirmed. Open the page again and press the confirm button." The
   review expires after 15 minutes. It binds that
   computer, its name, the company mapping revision, package facts, staff answers for its records and
   which computers own those listed records. If an answer, the owner of a listed record, the computer's
   name, the package or the client connection changes after a review, the installation does not start
   and the page asks for a new review. The same holds for included protection and replacements, which
   start later than their approval.
   Someone who signs out, or loses their role, while Milepost waits for Bitdefender starts nothing and
   changes nothing.
   One approved installation is one job and one installer link. An exact retry reuses that job, and a
   second link is never handed out. No generic script or private download link is shown to the
   technician.
   If what was recorded with an approval is damaged, nothing starts with it. Without a delivered link,
   the installation ends and needs a new review.
3. Before sending a queued installation, Milepost checks Bitdefender for the client's current packages.
   If Milepost cannot check Bitdefender, only that installation waits, 1 to 15 minutes between tries.
   The progress window shows why and adds "Milepost tries again by itself. Other work on this computer
   continues." Nothing has to be done. If the client's packages changed or two have the same name, the
   window shows "The Bitdefender packages of this client changed, or two of them have the same name.
   Check them in GravityZone." A queued installation goes out by itself once the packages are fine
   again; if the approved package itself changed, the installation ends with that same message.
   At claim and link delivery, Milepost rechecks the current tenant-owned active requester, computer
   ownership, client mapping, package and ticket. The Gateway receives the actual `admin` or `tech`
   role, never a fabricated admin identity. An interrupted link request is taken up again instead of
   issuing a second link. If Milepost's database is busy when a computer asks for its link, the request
   waits as long as the computer does. Every check runs again under locks after the one Gateway
   request, before the ticket is consumed and the link is returned. Revocation, tenant movement or
   demotion blocks delivery. If the requester's role changes after the first link request, the
   installation ends and needs a new review.
   `security_gateway.staff_install_workflow` (default off) sends the `workflow` field on staff
   installations only. Turn it on only when every Security Gateway that answers this portal accepts
   that field. It is never sent for included protection or replacements. Turn it off before a Gateway
   rollback. An installation interrupted while it asked with that field ends when the older Gateway
   refuses it, and a new installation starts without the field.
4. The authenticated agent receives the private URL once, verifies the download's trusted
   Bitdefender signature and runs BEST. The URL is never in jobs, receipts, logs or listings.
   A Bitdefender job may run for 60 minutes before Milepost calls it expired. Other short jobs keep
   15 minutes.
   Installer completion means **awaiting enrollment**, not confirmed protection. The last step in the
   progress window is "Installation verified".
   After the computer gets its installer link, an installation that ends without proof moves to
   `pending_verification` ("Milepost needs to check this computer"), never to `failed`. That includes
   a timeout, an unknown result, a cancellation, a missing result, a report that the link never arrived
   or a report that contradicts an earlier one. A damaged approval with a delivered link also moves to
   `pending_verification`. In an unclear installation, the current step in the progress window says
   "Needs a check", and steps nobody reported say "Not reported".
   Installations that an earlier version closed without proof after link delivery are put back into
   `pending_verification` by the computer page and the background check. That starts nothing. If that
   earlier version already let a new installation start right after such an ending, the new one gets no
   installer link during the first hour, ends, and the earlier one is the question again.
5. Reconciliation checks the exact company's fresh endpoint evidence, applied policy, installed
   BEST and every selected enabled module. Bitdefender keeps the last details of a computer that is
   switched off. They count only when Bitdefender last saw the computer after the installation was
   approved. A unique match can advance automatically; ambiguous matches require an admin or tech
   choice. If the computer gets another name after the approval, a record with the new name is a
   question first. Capital letters do not count as another name. The approved cadence for the `8west`
   worker is every five minutes.

   A finished installer that Bitdefender has not confirmed for 24 hours moves to `pending_verification`
   ("Milepost needs to check this computer"). So does a computer that still needs a restart after 24
   hours, and an older installation without a client connection whose Bitdefender record disappears
   after Bitdefender confirmed a part of it.

   In `pending_verification`, Milepost cannot confirm the installation. Usually nobody can be sure
   whether Bitdefender is installed. It also stays in `pending_verification` when staff said which
   Bitdefender record is this computer, but Bitdefender does not yet confirm every module of the
   package. The computer stays reserved and no new installation can start. While a computer needs a
   check, the page asks about every record with its name, also when an earlier record is already linked
   to it. A record that staff linked to an unclear installation stays a question while Bitdefender lists
   it, also when the computer or the record has another name by now. For an older installation without a
   client connection, the page can show the question and a separate choice from the account's own
   Bitdefender company next to each other. That company holds only the computers of the provider
   account itself, never a client's.

   Linking a record on the computer page (**Link this computer**) counts as the same answer as
   **It is this computer** and can be changed the same way. That also holds after Bitdefender confirmed
   the installation with that record. Changing **It is this computer** to **It is an old record** then
   puts the installation back to "Milepost needs to check this computer", with the reason "Your team
   said the Bitdefender record that confirmed this installation is not this computer." It starts
   nothing. While a paid order for the computer is open, that change is refused and nothing is saved.

   After a computer moves to another client, or its client is connected to another Bitdefender company,
   an unclear installation is settled from the list of the client and company it has now. Only a record
   that staff called this computer counts there, and only when it shows the approved package at work. If
   the earlier client still lists a computer with the same name, the page says to check that record in
   Bitdefender first.

   `pending_verification` ends when Bitdefender confirms the installation, when a late result arrives,
   or when an admin or tech looks at the computer itself, types `NOT INSTALLED` and chooses
   **Record as not installed**. That answer needs a complete, current answer from Bitdefender and starts
   nothing. While an installer may still be running, for one hour after the computer got its link, the
   answer is refused and the page says to answer again later. If the client was since connected to
   another Bitdefender company or to none, or the approval is damaged, Milepost can never read the
   company the installation went to again. Then `NOT INSTALLED` is refused, and the message asks for
   `I CHECKED THE COMPUTER` instead. With that phrase, the person confirms they looked at the computer
   itself. It is still refused while the client's present company lists a computer with the name, or
   cannot be read right now. A client without any Bitdefender company has no list to check, so that is
   no obstacle.
6. Check **Installed**, **Licensed** and **Active protection** separately. If a computer has two
   Bitdefender records of its own, an earlier one and a new one, Protection shows what the one that was
   in contact last says. A successful historical receipt is not current health; licensing, signatures,
   updates and MDR activation need their own provider evidence. Do not reinstall an enrolled endpoint
   to hide an alert or an unknown result.

### Install on several computers of one client

When client connections are in use, an active admin or tech can install Bitdefender on up to ten
Windows computers of one client at once:

1. Open that client in **Protection → Computers**. When more than one eligible Windows workstation
   on the page shows **Install**, checkboxes appear beside them with **Review installation** ("Tick
   up to 10 computers to install on all of them at once.").
2. Tick up to ten computers and press **Review installation**. Milepost reads the client's packages
   and computers live once and opens **Install Bitdefender on several computers**.
3. Check the computers under **Install on**. Any computer that already has another antivirus (other
   than Microsoft Defender) is not ticked at first; the page shows a notice above the computers
   (for example, "Milepost left 3 computers unticked because they already have another antivirus.
   Tick one only if you want to install on it anyway.") and "Has …." under each such computer.
   Offline computers show "Offline. The installation starts when it is back."
4. Check **Not in this installation** for computers left out of the batch: Windows servers (or
   Windows computers Milepost cannot confirm as workstations), computers named by a current request
   for included protection or an open replacement, computers with an earlier Bitdefender record that
   must be looked up first, computers whose Milepost agent is too old or lacks `bitdefender_install`,
   and computers with an open question (or another ordinary refusal such as already protected or an
   installation already open). The page gives the reason for each one. **Review this computer**
   leads to its own review, except for an archived computer or one of another client. Some can be
   installed there; others first need an answer, a newer agent or the end of an open installation.
5. Check the package for all ticked computers (the client's standard package is chosen already by
   the same rule above when there is one) and press **Install on the ticked computers**. The review
   lasts 15 minutes.

Milepost creates no group record. Milepost reads the client's packages and computers live once more,
checks every ticked computer separately against them, and gives each its own approval, job, receipt
and audit line. One refusal or failure does not stop the others. Sending the same review again
reuses any job already created and only adds what is missing. Milepost returns to the client's
**Computers** list and reports what started ("Installation started on …." or "No new installation
started.") with a line for each computer.

## Reconcile cron (installed by ops, not deploy.sh)

Ops manages this entry in its own file, `/etc/cron.d/milepost-bitdefender-reconcile` (installed and verified live 2026-11-17). Check for it with `grep -r bitdefender_reconcile /etc/cron.d/`; output goes to syslog under the tag `milepost-bitdefender-reconcile`.
Without the entry, an install can sit at `awaiting_enrollment` or `pending_verification` until someone opens the computer's Bitdefender panel.
The first phase checks installation evidence when `security_gateway.reconcile_enabled` is the boolean `true` and the reader allows the tenant. It checks unfinished installations, unclear installations (`pending_verification`) and installations an earlier version closed without proof after link delivery (putting those back into `pending_verification`, without starting anything). It checks the installation that has gone longest without a check first, so a long list does not starve later records, and makes at most one Bitdefender read per client per run. Archived computers already in `pending_verification` are skipped. The second phase processes automatic company and package setup under its own switch and tenant lock.

The third phase asks the Security Gateway about included protection that is not settled yet. It runs for tenant `8west` when `customer_protection.enabled` is the boolean `true`, with valid `customer_protection.bridge_key` and `customer_protection.gateway` settings and the included-protection tables present, independently of `security_gateway.reconcile_enabled` and `security_gateway.customer_auto_provision_enabled`. It asks about two cases: included protection on a non-archived computer whose installation succeeded and is not confirmed yet (the Gateway can confirm it only while Bitdefender is on the computer, and a later replacement needs that confirmation), and requests without an installation whose outcome stayed open (`pending` or `unknown`), once their 15-minute review is over (the Gateway ties later requests for that computer to the open one and settles it only when the same request is repeated). It asks about at most 5 records per run within a 40-second budget, with up to 20 seconds for each record, so a slow client leaves time for the next. Every client has one turn before any client has a second, with the record waiting longest first. Before asking, Milepost moves the record to the back of the line, so one that gets no answer does not hold up another client. A succeeded installation that gets no confirmation has its turn again after 1 hour; an open request without an installation that gets no answer waits its turn from the back of the line on later runs. This phase starts, repeats and changes no installation (for open requests, the review is already over, so Milepost refuses any `start`). It cannot settle an installation without a link of its own (for example, when Bitdefender was already on the computer), because the Gateway can never confirm that case, so the job leaves it out. A computer that took over another computer's protection through a replacement has no allocation request of its own at the Gateway and is confirmed when the replacement finishes. Each run logs `Included protection: asked=0 confirmed=0 failed_tenants=0`.

The production entry (approved five-minute `8west` schedule):

```cron
*/5 * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_reconcile.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-reconcile
```

## Status refresh cron (installed by ops, not deploy.sh)

Ops manages this entry in its own file, `/etc/cron.d/milepost-bitdefender-status-refresh`. Check for it with `grep -r bitdefender_status_refresh /etc/cron.d/`; output goes to syslog under the tag `milepost-bitdefender-status-refresh`.
Without the entry, Protection pages say "Not checked yet" or show older checks (and stop showing them after 24 hours), and the cron heartbeat check raises a heartbeat alarm.

Every five minutes, the job first deletes saved detections older than 2 days (48 hours) from `bitdefender_saved_status` across every tenant, even while everything else is switched off, before checking whether status checks are enabled or taking its lock. Because that cleanup runs first, the job needs the database even when checks are off and it then writes `Bitdefender status checks disabled.`. If `bitdefender_saved_status` does not exist yet, there is nothing to delete; any other cleanup failure logs `Bitdefender status: old detections could not be deleted.` (with the exception class) to the error log, lets the rest of the run go on when enabled, and causes the job to exit with 1 (including when it writes `Bitdefender status checks disabled.`).

When the reader is on, the job then follows up open Bitdefender changes (cutting off, reconnecting, exclusions, module changes, uninstalls and log collections) within a 100-second budget per tenant, sends their emails to the tenant's alert address, and checks every 10 minutes whether settled isolated computers are still cut off. Next, it spends up to 30 seconds per tenant starting removal checks on the computer for sent uninstalls, and up to 60 seconds per tenant advancing open log collections and removal checks (staying inside the 4-minute run limit with time left for one log-collection call to Bitdefender). It then updates saved antivirus software summaries for up to 500 changed computers per tenant and asks Bitdefender for the due status answers, longest overdue first (incidents of at most 8 clients), at most 3 Bitdefender calls per second on average within a 4-minute run limit. With several allowlisted tenants, every run begins with the next tenant in turn so a tenant with many clients does not starve the others. It never sends a change again, and never starts, repeats or changes an installation; the one change it can ask Bitdefender for is to collect the logs of a collection an administrator began, and everything else at Bitdefender it only reads.

Each kind of answer is asked on its own interval (when its feature is enabled for the tenant):

- Every 10 minutes: account summary, account computers, company list, each client's computers and each client's detections (while Detections is on; read from the Security Gateway's own records, so it makes 0 Bitdefender API calls).
- With every run, in turn when there are more than 8 connected clients: each client's incidents (while Threats is on). A client that the Security Gateway calls not connected takes none of the 8 turns in a run. A client whose incidents Bitdefender refuses is asked again after 6 hours (or after 10 minutes until the company list names its company).
- Every hour: account packages.
- Every 6 hours: each client's packages, creation results and plan (a client's plan is asked only while automatic setup is on).

When the current company list shows a client is not connected, Milepost records that without calling Bitdefender or the Gateway again for that client's computers, incidents, detections, packages or plan. A question that fails is tried again after 5, 10, 20, then every 30 minutes. Failing questions show on their own pages. The job exits with 1 (shown by the heartbeat check) when nothing at all was read for 30 minutes (and then in every run until something is read again), when a tenant pass throws an error, when deleting saved detections older than 2 days fails (including when checks are disabled), or when an uncaught error stops the run (for example, the database cannot be reached, writing `Bitdefender status refresh failed.` to stderr).

Each normal run writes one line to syslog: `Bitdefender status: software=0 saved=0 failed=0 skipped=0 calls=0 left=0 incidents=0 failed_tenants=0`. `software` is the number of computers whose saved antivirus software summary was updated from Milepost inventory; `saved` is the number of status questions answered and saved; `failed` is the number of questions whose check or save failed; `skipped` is the number of due questions skipped (already running, checked recently, dropped, missing client or switched off); `calls` is the estimated number of Bitdefender API calls made (Gateway-only reads count as 0); `left` is the number of due questions left for the next run, because the 4-minute limit was reached or 8 clients had been asked for their incidents; `incidents` is the number of clients asked for their incidents; and `failed_tenants` is the number of tenants whose whole pass threw an error. When old saved detections were deleted, `deleted=` is added after `incidents=` (only when non-zero). When any Bitdefender changes are checked, settled or emailed during the run, `changes_checked=`, `changes_settled=` and `changes_mailed=` are added before `failed_tenants=` (only when non-zero). When removal checks are started or open Agent work steps move during the run, `checks_begun=`, `checks_refused=`, `checks_failed=`, `work_moved=`, `work_ended=`, `work_failed=` and `work_left=` are added in the same way (only when non-zero). When threat alerts are on and any change during the run, `alerts_opened=`, `alerts_escalated=` and `alerts_resolved=` are added before `failed_tenants=` (only when non-zero). When the reader is off, the line is `Bitdefender status checks disabled.`; when the previous run still holds the lock, it is `Bitdefender status: the previous run is still working.`

The production entry (five-minute schedule):

```cron
*/5 * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_status_refresh.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-status-refresh
```

## One-minute job (installed by ops, not deploy.sh)

Ops manages this entry in its own file, `/etc/cron.d/milepost-bitdefender-events`. Check for it with `grep -r bitdefender_events /etc/cron.d/`; output goes to syslog under the tag `milepost-bitdefender-events`. Without the entry, detections and threats wait for the five-minute status refresh job and the cron heartbeat check raises a heartbeat alarm.

The job runs while `security_gateway.customer_events_enabled` is literal boolean `true` and client connections are configured. It only reads; it starts and changes nothing, and opens no alerts (threat alerts still come from the five-minute status refresh job). Detections and threats usually show up within a minute. Clients with more than 300 threats on record need two Bitdefender incident lists and can take up to about a minute and a half, and busy minutes can spill into the next run or the five-minute check.

Every minute, the job runs passes over active allowlisted tenants with events enabled, every 15 seconds while the next pass starts before 50 seconds are up (up to four times a minute), with a 57-second run limit. With several allowlisted tenants, each minute begins with the next tenant in turn so one tenant does not starve the others. In each pass, the job sends one GET (`event_marks`, up to 10 seconds) to the Security Gateway's own database to ask when the latest detection event and incident event arrived for each client (up to 1,000 clients; 0 Bitdefender API calls).

For clients Milepost knows, the job reads a client's detections (from the Security Gateway's own records) or incidents (from Bitdefender, only when `security_gateway.customer_incidents_enabled` is also on) whenever a mark is newer than the saved check. Because the Gateway may finish storing a detection up to 30 seconds after marking the event's arrival, a detections check completed within 30 seconds of a mark is read again once 30 seconds have passed; an answer from the exact same second as a mark is also read once more. Due questions are read in this order:

- Fresh questions first: all detections before all incidents (detections come straight from the Gateway, while incidents wait for their turn at Bitdefender), oldest mark first within each kind.
- Timed-out questions behind them: questions that already timed out (`slow`) on the same mark, longest ago asked first, so a slow client does not block other clients.

Before starting a read, the job checks that enough time remains before the 57-second limit (including the extra wait for a second Bitdefender list when a client already has more than 300 threats on record). Any question that would not finish in time is not started, is counted in `left`, and stays for the next minute's run. A question that times out (`slow`) stays with this job until its mark is 2 minutes old, then the five-minute status refresh job takes over. After any other failure, this job leaves the question to the five-minute check right away. Anything missed is also picked up by the five-minute check.

Each normal run writes one line to syslog: `Bitdefender events: marks=0 unread=0 saved=0 failed=0 skipped=0 left=0 failed_tenants=0`. `marks` is the number of tenant passes in which the Security Gateway returned event marks; `unread` is the number of tenant passes in which reading event marks failed (the first such failure in a run also logs `Bitdefender events: the Security Gateway did not say what changed.` to the error log); `saved` is the number of client detection or incident answers read and saved; `failed` is the number of client reads or saves that failed; `skipped` is the number of due client questions skipped (already running, checked recently enough, dropped because the client changed, missing client or switched off); `left` is the number of due client questions left unasked after the last pass because the 57-second limit was too close; and `failed_tenants` is the highest number of tenants whose whole pass threw an error in any pass of the run. When events are off, the line is `Bitdefender events disabled.` (exits 0); when the previous run still holds the MySQL lock (`milepost:bd-events`), it is `Bitdefender events: the previous run is still working.` (exits 0).

The job exits with 1 (reported by the heartbeat check) when any tenant pass throws an error (`failed_tenants` > 0), when reading event marks failed at least once and no marks read succeeded in the whole run (`unread` > 0 and `marks` = 0), or when an uncaught error stops the run (writing `Bitdefender events failed.` to stderr). A single client failing to read does not cause exit 1; it shows on that client's page.

The production entry (one-minute schedule):

```cron
* * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_events.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-events
```

## Move included protection to a replacement computer

Only a customer's included protection moves, and only when `customer_protection.replacement_enabled`
is on. Work from the new computer's live review panel; the old computer keeps its history. The
replacement section shows only what was recorded for the client (and company connection) the
computer belongs to now.

The order of the first two steps depends on whether `security_gateway.customer_uninstall_enabled`
and `security_gateway.customer_uninstall_moves_enabled` are both on. The numbers below are this
guide's. When both are on, the page itself counts: 1 record, 2 uninstall, 3 install, 4 finish.
Quoted texts use the page's numbers.

1. **Remove Bitdefender from the old computer, or record the replacement first.**
   - **By hand (when uninstalling from Milepost for a move is off):** Remove Bitdefender on the old
     computer yourself through the normal provider process first, and wait until Bitdefender no
     longer shows it installed or licensed there. A recorded replacement lasts 15 minutes from when
     the page to record it was opened, so removing Bitdefender before recording saves recording it
     twice. Then continue at step 2.
   - **In Milepost (when `customer_uninstall_enabled` and `customer_uninstall_moves_enabled` are
     both on):** Record the replacement first (step 2 below), because Milepost's uninstall page
     refuses to uninstall an included place until a replacement computer is recorded. Any admin or
     technician who may install can record it; that installs nothing and starts the 15-minute clock
     counted from when the page to record it was opened. Next, an **active tenant administrator**
     uninstalls Bitdefender from the old computer in Milepost — once the replacement is recorded,
     step 2 on the replacement section shows a link (**Uninstall Bitdefender from …**) for an
     administrator, or "Ask an administrator to uninstall Bitdefender from … in Milepost." for a
     technician (if Milepost can't uninstall it there, remove it on the old computer yourself). Wait
     until the uninstall page says **Removed** and Bitdefender no longer shows the old computer
     installed or licensed. If the 15 minutes run out while waiting, record the replacement again on
     the new computer's page before step 3; anyone who may install can record it again, and whoever
     records it last presses **Install replacement**.
2. **Record replacement.** The customer has stated in the portal that the new computer is a different
   computer. As long as no replacement was recorded for this computer with its present client and
   company, **Record replacement** is under **Details, and replacing an old computer**, if the
   client has another computer whose included protection can move. A recorded replacement stands
   above it, and can be recorded again until its installation has started, once its installation
   failed or was canceled for certain, or after another replacement has withdrawn it. After a
   finished replacement the panel shows only that result.
   Under **Old computer**, choose the computer it replaces (the choice starts blank), choose the
   package and press **Record replacement** (the form sends `INSTALL BITDEFENDER`, which the server
   checks). This records the request only: nothing is installed or sent. The review lasts 15 minutes,
   counted from when the page to record it was opened.
3. **Install replacement on** followed by the computer's name. Once recorded, the replacement
   section appears directly on the review panel. It names the old computer ("Recorded: … replaces ….
   Nothing is installed yet. Next is step 3." when removing by hand, "Recorded: … replaces ….
   Nothing is installed yet. Next is step 2." when uninstalling in Milepost is on, or "Old computer:
   …" when it cannot be installed yet), and its form names the package it will install ("Package for
   the moved protection: …", with its modules and antivirus-removal behavior). The **Install
   replacement on** button is shown only while any other installation could start, never beside an
   open question.
   A recorded replacement that cannot be installed says so on the page at once and has no button
   then: somebody else recorded it ("Only the staff member who recorded this replacement can install
   it. Nothing was sent."), its review is more than 15 minutes old ("The review of this replacement
   is more than 15 minutes old, so it can no longer be installed. Nothing was sent."), the recorded
   package changed or is gone ("The Bitdefender packages of this client changed, or two of them have
   the same name. Check them in GravityZone."), or something the review rested on changed, such as
   the computer's name or an answer about it ("The client connection, the package, the name of this
   computer or an answer about it changed. Review the installation again."). The page then offers
   **Record replacement** again ("Record it again to go on. That replaces the earlier record.").
   Whoever chose the wrong old computer or package opens **Choose another old computer or package**
   below that button and records it again, until the installation has started.
   Pressing **Install replacement on** followed by the computer's name sends `INSTALL BITDEFENDER`
   again. Only the staff member who recorded this replacement can perform this step; another
   administrator or technician cannot install it on their behalf. Milepost first reads this client's
   packages and computers from Bitdefender again, before asking the Security Gateway to check the
   old computer and prepare the move. It refuses the installation for the same reasons as an ordinary installation, or when the
   client's connection or the recorded package changed. Next, Milepost asks the Security Gateway to
   confirm the old computer is free. If Bitdefender still shows the old computer installed or
   licensed, or cannot confirm it within 30 seconds, nothing is created; try again after it is
   removed. Otherwise the new computer's one job is created for the same protection. Its first
   download link is checked the same way once more. While the installation is underway, nothing else
   can be recorded for that computer before **Finish replacement**.
4. **Finish replacement** after the new computer shows installed, licensed and current protection.
   The Gateway checks both computers again; until it proves the move, nothing moves and, while the
   installation is underway, the request can be finished later with the same request.

When the installation of a replacement failed or was canceled for certain, the replacement section
shows "The installation on … failed or was canceled, so it did not move the included protection."
(followed by "You can record the replacement again." when that old computer's protection is still
available, or "… can't be recorded again: its included protection has moved to another computer, or
is moving there now. Record another old computer only if … replaces that one." if it moved or is
moving elsewhere) and "Recorded last time: …". Nothing has moved: the included protection stays with
the old computer, and the replacement can be recorded and installed again, for the same computer or
another one. While it is not certain that the installation ended (for example, the agent never
reported back after it received the link, so the installation stays in `pending_verification` or
ended without proof), it still blocks recording another replacement until it is settled. **Finish
replacement** is not offered for a failed replacement and cannot complete one, not even after
somebody installs Bitdefender by hand.

The replacement recorded last for a computer counts, also when it names another old computer. A
newer request for the same protection withdraws an uninstalled one or one whose installation failed
or was canceled for certain. Only an installation that is underway (including one whose ending is
not certain, or a succeeded one waiting to be finished) blocks recording another replacement for
that computer or that protection before **Finish replacement**. A protection with an earlier
immediate replacement record is not continued here.

## Threats

When `security_gateway.customer_incidents_enabled` is on for a tenant, **Threats** shows what
Bitdefender's EDR found at connected clients. **Threats** itself only reads and changes nothing at
Bitdefender; cutting a computer off or excluding an alert happens on its own page when switched on.
Only tenant administrators and technicians can open **Threats** or the page of one threat; other
users receive HTTP 403 ("Unavailable"). While the switch is off, the tab, row links and threat
pages are hidden, and direct requests return HTTP 404.

Threats appear in three places:

- **Protection → Threats**: shows the saved list for **All clients** or one chosen client (or
  narrowed to one computer of a client), with an **Excluded alerts** link above the list when
  exclusions are switched on. It opens on **Open** threats and can switch to **All**,
  with search and 50 rows per page, ordered open first, then highest score, then latest change.
  Statuses are **Open**, **In progress**, **Closed**, **False alarm**, **Closed by Bitdefender**
  (closed by Bitdefender's own analysts, its MDR service) and **Not known**; an incident with
  status **Not known** counts as open here because nobody said it is closed. Where Milepost cannot
  match a computer, Bitdefender's name for it appears with "No matching computer known in Milepost"
  underneath.
- **Protection → Computers**: when a client's saved computer list and threat list are both usable,
  a computer with open threats shows a link under its status ("1 open threat" or "N open threats",
  prefixed with "at least " when Bitdefender has more open threats than are listed, and followed by
  "as of …" when the threat list is older than usual or its last check failed). Only records proven
  to belong to that computer by a finished installation or a staff match answer are counted here; a
  shared name alone never links a threat to a computer. A computer can have several records at
  Bitdefender, because the earlier one stays after a new installation: every record that is
  certainly this computer's counts, and their open threats are added up. A record that two
  computers claim, or that staff called an old record, belongs to nobody. While Milepost cannot
  read the answers from staff, it puts no threat on any computer. The link opens **Threats**
  narrowed to that computer.
- **The page of one threat** (`bitdefender_threat.php`): opened from **Threats**, from a threat
  alert on **Alerts** or **Needs attention**, or from a **Part of** link ("A threat on several
  computers"). Directly under the threat's name, every threat page shows "This is incident N in
  GravityZone. To change its status, isolate a computer or stop a program, open it there. Milepost
  only shows it." while `security_gateway.customer_isolation_enabled` is off, or "This is incident N
  in GravityZone. To change its status or stop a program, open it there." when isolation is switched
  on for the tenant. When switched on, the page also shows the **Stop it from spreading** card and
  (for administrators, once live details load) the **False alarm from Milepost?** card. It opens
  with the facts from the last saved check ("From the last check, …:")
  while asking Bitdefender live for the full details ("Asking Bitdefender how it unfolded…", or a
  **Show the details** link without JavaScript). When the live details are there, the page says
  "Read from Bitdefender at HH:MM UTC:". A threat on several computers shows "N computers.
  GravityZone names them under incident N." (or "Several computers. GravityZone names them under
  incident N.", or "1 computer. GravityZone names it under incident N." when one computer is
  reported).

Milepost saves only the **list** of incidents in `bitdefender_saved_status`, like the other
Protection answers. The five-minute background job refreshes each client's list when it is due
(every five minutes, up to 8 clients per run, longest overdue first, paced at least 21 seconds apart
because Bitdefender gives at most three of these lists a minute across the whole key and never two
at once; with more than 8 connected clients, clients are read in turn over several runs). When
`security_gateway.customer_events_enabled` and the one-minute job are also on, Bitdefender's own
events prompt Milepost to refresh changed clients' threat lists sooner (see
[One-minute job (installed by ops, not deploy.sh)](#one-minute-job-installed-by-ops-not-deploysh)).
Opening one client's **Threats** tab after 2 minutes or pressing **Check now** after 15 seconds also
refreshes that client's list. A client whose threats Bitdefender refuses is saved as refused and
asked again after 6 hours (or after 10 minutes until the company list names its company).

The **details** of one threat — summary, cause, unfolding entries, command lines, file paths,
registry data, network addresses, detections, techniques and names of people — are never saved,
cached or logged. They are read live from Bitdefender through the Security Gateway, drawn as
escaped text on the page (never as links, and without Westy scripts), and gone when the page is
left. Usually the answer is there in a second or two. Milepost waits up to 50 seconds; it can take
that long only after a Security Gateway restart, when the Gateway has to read the client's list
first. Because names, commands and paths can be chosen by an attacker, Milepost never puts
Bitdefender's incident title or details into a page title, URL, log, alert or message. When a live
detail read succeeds, the audit trail records one line (`bitdefender_threat_viewed`) with only the
client ID and incident number (`client=… incident=…`).

Each client's saved list holds at most 400 incidents: every open incident, up to 300, and the 100
that changed last. When Bitdefender has more open threats than fit in the list, **Threats** shows
"Bitdefender has N open threats. The M that changed last are here." (prefixed with the client name
on **All clients**), and if a view or search is empty it says "Nothing found among the threats
listed here. Bitdefender has more open threats than are listed." When **All** is selected and
Bitdefender has more closed threats than are listed, it shows "Bitdefender has more closed ones
than are listed here. Of each client, this list has the open ones and the 100 that changed last."
(and "Nothing found among the threats listed here." when no rows match). On the page of one threat,
if the Gateway shortened the live details, the page shows "Bitdefender has more … than are shown
here. Open incident N in GravityZone to see everything." and, for shortened fields, "Long texts are
shortened. A shortened text ends with “…”."

A client's threats are not known for four reasons:

- **Not connected**: the client is not connected to a Bitdefender company yet ("This client is not
  connected to a Bitdefender company yet." for one client, with **Open Client setup**; "Not
  connected to Bitdefender: …" on **All clients**).
- **Refused**: Bitdefender refused to let Milepost read that client's threats ("Bitdefender doesn't
  let Milepost read this client's threats. Its Bitdefender plan may not include threat detection
  (EDR). Check the plan in GravityZone. Last asked …." for one client; "Bitdefender doesn't let
  Milepost read the threats of: …" on **All clients**).
- **Not read yet**: no saved threat list exists yet ("This client's threats have not been read yet.
  Milepost checks every client in the background." for one client; "Not read yet: …" on **All
  clients**).
- **Expired**: the last check is more than 24 hours old ("Last checked …. That is too long ago to
  show." for one client; "Read too long ago to show: …" on **All clients**).

On **All clients**, whenever any client falls into one of those groups, the page shows **Threats
are not known for every client.** with the reasons and client names. Milepost never says "No open
threats." when a client's threats are unknown, old or incomplete: for an unknown client it shows
only the reason; on **All clients** when only some clients could be read and those have none, it
says "No open threats at the clients that could be read."; when a list is older than usual or its
last check failed, it says "No open threats at the last check that worked, …." (one client) or "No
open threats in the lists shown here. Not every list is up to date." (all clients). Plain "No open
threats." appears only when every list in view is complete and current.

A search without a result says "No threats match your search." only when every client in view is
known, complete for the chosen view and current (including the client's saved list of computers
when one computer is chosen). Otherwise it says "Nothing found among the threats listed here." (or
"Nothing found among the threats listed here. Bitdefender has more open threats than are listed."
when a list is cut). When one computer is chosen and the client's saved list of computers is not
current, an empty list says "No open threats are listed for this computer. Milepost last read this
client's computers …, so a threat may be missing here. To be sure, choose Show all of this client."
(or "No threats are listed…" under **All**); Milepost never gives that time as the time of a check
for threats.

Severity follows Bitdefender's 1–100 score:

- **Low**: score 1–50.
- **Medium**: score 51–75.
- **High**: score 76–100.
- **Not rated**: Bitdefender gave no score.

The **Blocked** column shows what Bitdefender reported doing:

- **Blocked**: Bitdefender blocked the threat.
- **Partly blocked**: Bitdefender blocked part of the threat, not all of it.
- **Only reported**: Bitdefender detected and reported the threat without blocking it. On the page
  of one threat, **Only reported** is followed by "Bitdefender did not block it." ("Only reported.
  Bitdefender did not block it.").
- **Not known**: Bitdefender did not report whether it blocked the threat.

## Detections

When `security_gateway.customer_events_enabled` is literal boolean `true` for a tenant (along with
`security_gateway.enabled`, `security_gateway.customer_companies_enabled` and
`security_gateway.customer_tenant_slugs`), **Detections** shows malware, dangerous web pages and
ransomware activity that Bitdefender sent to the Security Gateway as events. It only reads, changes
nothing at Bitdefender and never asks Bitdefender directly: the Security Gateway answers from its
own records. Only tenant administrators and technicians can open **Detections**; other users receive
HTTP 403 ("Unavailable"). While the switch is off, the tab and computer-row links are hidden, and
direct requests return HTTP 404 ("Unavailable").

**Detections** and **Threats** show different things. **Detections** shows "Single files, web pages
and ransomware activity that Bitdefender stopped or saw." (when **Threats** is also on, it adds
"Attacks it put together from many signs are under **Threats**.", and **Threats** shows "Attacks
that Bitdefender put together from many signs. Single files and web pages are under
**Detections**."). Detections cover **Malware**, **Phishing** (shown as "Phishing page", "Fraud
page" or "Untrusted page" for those standard names) and **Ransomware** (shown as "Ransomware attack
from another computer" or "Ransomware attack started on this computer"). Detections have no separate
detail page in Milepost and do not open Milepost alerts. At the bottom of the tab, Milepost states:
"Milepost only shows detections. To act on one, or to see full paths and web addresses, open
GravityZone. Nothing from before a client was connected is here."

Detections appear in two places:

- **Protection → Detections**: shows the saved list for **All clients**, one chosen client, or
  narrowed to one computer of a client ("Only detections on …." with **Show all detections for this
  client**). It filters by **All**, **Malware**, **Phishing** and **Ransomware** (each with its
  count), supports search and shows 50 rows per page, newest first, with a summary count (`N
  detections`, plus `· M to check` when any row needs a check). Columns are **When** (UTC),
  **What**, **Client** (on **All clients**), **Computer** (a link when proven, otherwise
  Bitdefender's computer name with "No matching computer known in Milepost" underneath, or
  "Bitdefender does not name the computer"), **File or site** (with `N file` / `N files` for
  ransomware or `seen N times` for phishing when reported, or "Not reported"), and **Result**.
- **Protection → Computers**: when a client's saved computer list and detections list are both
  usable and staff match answers can be read, a proven-linked computer with detections in the last
  30 days shows a link under its status ("1 detection in the last 30 days" or "N detections in the
  last 30 days", prefixed with "at least " when the client's list is cut and followed by "as of …"
  when the detections list is older than usual or its last check failed). The link opens
  **Detections** narrowed to that computer. Matching uses only records proven by a finished
  installation or a staff match answer, never a shared name alone; if Bitdefender sends two
  references that lead to different computers in Milepost, neither is matched.

Each client's detections are saved in `bitdefender_saved_status` (kind `detections`), refreshed by
the one-minute job when events arrive and every 10 minutes by the five-minute status refresh job.
Opening one client's **Detections** tab refreshes from the Security Gateway in the background after
2 minutes, and **Check now** refreshes one client after 15 seconds ("Checking for newer
detections…"). On **All clients** there is no **Check now** button ("Milepost checks every client in
the background. Open a client to check it now."). Saved detection rows that are not renewed are
deleted after 2 days by the five-minute status refresh job, even when everything is switched off.

Milepost saves and shows only the delivery state, the 30-day total and each detection's reference,
kind, time, computer name and up to two endpoint references, detection name, short file or site
text, result and optional count. Names of people, full file paths and whole web addresses are never
saved or shown. Because names, files and sites can come from an attacker, they are always shown as
escaped plain text (never as links, with hidden and direction-reversing characters refused) and
never leave the page into a page title, URL, log, alert or message.

Detections are kept for **30 days** ("Detections are kept for 30 days."). Any detection in a saved
answer that is now older than 30 days is dropped from the list and counts. Each client's saved list
holds at most the **newest 200** detections. When a client has more than 200 detections in the last
30 days (and none of the 200 listed have aged past 30 days), the page shows "The newest N of M
detections are here. Look in GravityZone for older ones." (prefixed with the client name on **All
clients**).

The **Result** column uses nine words. The last five carry a check note and count in `to check`:

- **Blocked**: Bitdefender blocked it.
- **Deleted**: Bitdefender deleted it.
- **Moved to quarantine**: Bitdefender moved it to quarantine.
- **Cleaned**: Bitdefender cleaned it.
- **Restored**: "It was put back. Check that this was meant."
- **Ignored**: "Bitdefender left it alone. Check this computer."
- **Still there**: "Bitdefender did not remove it. Check this computer."
- **Only reported**: "Bitdefender did not block it. Check this computer."
- **Not known**: "Bitdefender did not say what it did. Check in GravityZone."

When Milepost cannot know a client's detections, or cannot confirm that Bitdefender is still
sending, the page states why:

- **Not connected**: "This client is not connected to a Bitdefender company yet." (with **Open
  Client setup**) for one client; "Not connected to Bitdefender: …" on **All clients**.
- **Not read yet**: "This client's detections have not been read yet. Milepost checks every client
  in the background." for one client; "Not read yet: …" on **All clients**.
- **Expired** (older than 24 hours): "Last checked …. That is too long ago to show." for one client;
  "Read too long ago to show: …" on **All clients** (and "Newest check …. That is too long ago to
  show." when no client has a current check).
- **Company not available** (the Gateway accepts no new events for that company; earlier saved
  detections stay listed): "New detections don't reach Milepost for this client. Its Bitdefender
  company is not available right now." (with **Open Client setup**) for one client; "No new
  detections, Bitdefender company not available: …" on **All clients**.
- **All clients summary**: whenever any client falls into the four groups above, **All clients**
  shows **Detections are missing or incomplete for some clients.** with the lines above.
- **Company list missing or too old**: "Milepost can't tell right now whether Bitdefender still
  sends detections for this client." (one client) or "Milepost can't tell right now whether
  Bitdefender still sends detections for every client." (**All clients**).
- **Last check failed**: for one client, "The last try, …, failed: Milepost's link to Bitdefender
  …" (`was busy`, `took too long to answer` or `gave no usable answer`, or "The last try, …, failed:
  the connection changed during the check."), with "The earlier answer is shown." when an earlier
  answer is still usable, and "Milepost keeps trying."; on **All clients**, "The last try failed for
  1 client: …" / "The last try failed for N clients: …".
- **Unmatched computer**: when narrowed to a computer Milepost cannot link to a Bitdefender record,
  "Milepost can't match … to a computer in Bitdefender, so it can't show its detections." with
  **Show all detections for this client**.
- **Delivery status** (checked hourly by the Security Gateway; Milepost treats a delivery check
  older than 3 hours as unknown):
  - Off: "Bitdefender isn't set up to send everything this page shows. Some detections may be
    missing. Ask 8 West IT to check it."
  - Unknown (or older than 3 hours): "Milepost can't tell whether Bitdefender is still sending
    detections. New ones may be missing here."
  - On: "Detections are kept for 30 days. Bitdefender has been set up to send them since …." (or
    "At the last check that worked, Bitdefender had been set up to send them since …." when the
    newest saved answer is older than usual or its last check failed).

Milepost never says that there were no detections when it cannot know (when a kind filter is active,
"No detections" becomes "No malware detections", "No phishing detections" or "No ransomware
detections"):

- When a client's list is cut: "Nothing found among the detections listed here. Milepost has
  received more than are listed."
- When a search is active while any list in view is incomplete, unsure, late or failed (or the
  client's computer list is late or failed): "Nothing found among the detections listed here." Plain
  "No detections match your search." appears only when everything in view is complete and current.
- When delivery is off or unknown, or any client's company is unavailable or unsure: "No detections
  are listed here. That doesn't mean that Bitdefender found nothing."
- When narrowed to one computer whose client's saved computer list is late or failed: "No detections
  are listed for this computer. Milepost last read this client's computers …, so a detection may be
  missing here. To be sure, choose Show all detections for this client."
- When a detections list is late or its last check failed and earlier detections have aged past 30
  days since that check: "No detections from the last 30 days are saved here. Newer ones may be
  missing." Otherwise, "No detections at the last check that worked, …." (one client) or "No
  detections in the lists shown here. Not every list is up to date." (**All clients**).
- When everything in view is complete and current: "No detections are listed for this computer."
  (one computer), "No detections for the clients that could be read." (**All clients** with some
  unknown clients), "No detections received in the last 30 days." (only when Bitdefender has been
  sending for at least 30 days), or "No detections received since …." (when Bitdefender has been
  sending for less than 30 days). When a tenant has no clients yet, **All clients** says "There are
  no clients to show yet."

## Alerts for threats

Threat alerts are opened, escalated and closed by the five-minute status refresh job from the saved
lists alone; the alert pass does not call Bitdefender. It runs only while `alerts.enabled` is on,
`security_gateway.customer_incidents_enabled` is on for the tenant, and
`security_gateway.incident_alerts_since` holds a valid UTC timestamp. Alerts flow through Milepost's
normal alert channels (the **Alerts** and **Needs attention** pages, email, webhooks and Safeharbor
alert emission when enabled) and respect quiet hours, dependency suppression and standing alert
ignore rules.

An incident opens an alert only when all of these hold:

- Its status is **Open** or **In progress**. An incident with status **Not known** neither opens
  nor closes an alert.
- Bitdefender created it at or after `security_gateway.incident_alerts_since`.
- It belongs to one non-archived Milepost computer that is proven to own that Bitdefender record (by
  a finished installation or a staff match answer; never by a shared name alone, and never for
  multi-computer or unnamed incidents).
- Its severity is **Medium**, **High** or **Not rated**.

Alert severity follows Bitdefender's score and whether Bitdefender blocked the threat:

- **Low** (score 1–50): no alert.
- **Medium** (score 51–75) or **Not rated** (no score): `warning` (**Can wait**).
- **High** (score 76–100) and **Blocked**: `warning` (**Can wait**).
- **High** (score 76–100) and not **Blocked** (**Partly blocked**, **Only reported** or **Not
  known**): `critical` (**Urgent**).

If an open or acknowledged `warning` threat alert worsens to `critical` on a later saved list (for
example, its score rises to High while not blocked), Milepost escalates that same alert to
`critical`, updates its text and queues an escalation notification unless the computer is in quiet
hours.

Each incident gets at most one alert ever across active computers. Milepost checks for any existing
alert row for that incident in any status (`open`, `acked` or `resolved`), so an alert closed by a
person on **Alerts** stays closed even while Bitdefender still lists the incident as open. Archiving
a computer closes all of its alerts (which says nothing about the threat) and removes it from future
threat-alert checks. The alert's rule key keeps the client ID and the last 8 characters of the
GravityZone company reference
(`bitdefender_threat:<client_id>:<last 8 characters of the company reference>:<incident_ref>`), so
if the computer moves to another client, only the original client's list can close that alert.

An alert can turn out to be on the wrong computer, because staff answered **It is an old record**
for that computer's Bitdefender record or because its record became another computer's. Milepost
then no longer escalates that alert, opens no second alert for the incident, and names it on
**Needs attention** until the threat is dealt with, also after somebody closes the alert.

An open threat alert closes when a person marks it resolved on **Alerts**, when the computer is
archived, or during a background pass (outside quiet hours) when the client's saved incident list
is **current** (not late and not expired) with **no failed check since** and either:

- Bitdefender lists the incident with a closed status (**Closed**, **False alarm** or **Closed by
  Bitdefender**), which closes the alert even on a cut list; or
- the incident is no longer in the list, the list holds every open incident (not cut), and the alert
  came from the same GravityZone company. After a client is connected to another company, alerts
  from the first company stay open until a person closes them or Bitdefender lists the incident as
  closed.

Nothing else ever closes a threat alert. A missing, refused or unconnected answer, a failed last
check, an old list (older than 1 hour or expired after 24 hours), a cut list where the incident is
simply absent, a list for a different GravityZone company where the incident is absent, status
**Not known**, quiet hours, or emptying `incident_alerts_since` all leave open threat alerts as
they are.

**Nothing automatic follows a threat alert.** Event-driven automations and self-healing scripts
never match any threat alert, even when a rule matches every alert. On **Needs attention**, threat
alerts have no checkbox for a Westy alert queue, and Westy's alert queue refuses them. A person
decides what to do: an administrator can cut the computer off from the network in Milepost when
isolation is switched on, or use GravityZone to isolate a computer, stop a program or change an
incident.

Alert text is fixed so that attacker-chosen text never leaves Milepost in email, webhooks or
helpdesk tickets:

- Alert message: "Bitdefender found a threat on this computer. Severity `<severity>`, `<action>`.
  Incident `<number>` in GravityZone." where `<severity>` is `High`, `Medium` or `not rated` and
  `<action>` is `blocked`, `partly blocked`, `not blocked` or `not known whether it was blocked`.
- Summary on **Alerts** and **Needs attention**: "Open the threat to see what happened and what
  Bitdefender did about it." For administrators and technicians, opening the alert opens the
  threat's page (`bitdefender_threat.php`).
- Left out: Bitdefender's incident name, attack types, command lines, file paths, addresses and
  names of people.

When a threat has no alert, sits on the wrong computer, or a connected client's threats cannot be
checked, **Needs attention** shows warning banners (Current work view, for administrators and
technicians) with a **Show threats** link instead:

- Open alert-eligible threats created at or after `incident_alerts_since` with no alert yet, whose
  computer is not proven-linked in Milepost or that span several computers:
  "1 open threat has no alert, because its computer isn't linked in Milepost or it is on several
  computers." (or "N open threats have no alert, because their computers aren't linked in Milepost
  or they are on several computers.").
- Open alert-eligible threats created at or after `incident_alerts_since` with no alert yet, when
  Milepost has no usable saved computer list for that client:
  "1 open threat has no alert yet, because Milepost could not read its client's computers from
  Bitdefender. Milepost keeps trying." (or "N open threats have no alert yet, because Milepost could
  not read their clients' computers from Bitdefender. Milepost keeps trying.").
- Open alert-eligible threats whose alert is on the wrong computer (even if the wrong alert has
  already been closed):
  "The alert of 1 open threat is on the wrong computer. Its Bitdefender record is an old one or
  belongs to another computer now. The alert does not move by itself." (or "The alerts of N open
  threats are on the wrong computers. Their Bitdefender records are old ones or belong to other
  computers now. The alerts do not move by themselves.").
- Connected clients whose saved threat list is expired (older than 24 hours):
  "Bitdefender threats of 1 client have not been checked in the last day." (or "Bitdefender threats
  of N clients have not been checked in the last day.").
- Connected clients with no usable saved threat list after 3 or more failed tries:
  "Bitdefender threats of 1 client could not be checked yet." (or "Bitdefender threats of N clients
  could not be checked yet.").

`security_gateway.incident_alerts_since` is both the switch and the start time, written as a UTC
timestamp (in `YYYY-MM-DDTHH:MM:SSZ` format). Only incidents Bitdefender created at or after that
time can open an alert or appear in the no-alert banners. The start time exists so that switching
threat alerts on does not flood email, webhooks and the helpdesk with alerts for every older open
threat already in Bitdefender. Empty or invalid text keeps threat alerts off.

To stop threat alerts, clear `security_gateway.incident_alerts_since` (set it to an empty string).
No new threat alerts open, no open ones escalate, and the threat banners disappear from **Needs
attention**. Close any already-open threat alerts on the **Alerts** page, because nothing closes
them automatically while the setting is empty.

## Ask Westy to investigate a threat

When `security_gateway.threat_diagnosis_enabled` is `true` (with **Threats** on and the
`westy_threat_diagnoses` table installed), the page of one threat (`bitdefender_threat.php`) shows
a **Westy's diagnosis** card above the threat details for connected clients. The card loads from
Milepost's own tables without asking Bitdefender, and updates automatically when Bitdefender's live
threat answer arrives.

**Who can ask, and which computer.** Any active tenant administrator or technician can ask Westy to
investigate a threat; other users receive HTTP 403 ("Unavailable"). One threat can have at most one
open investigation at a time, and each run checks **one online Windows computer** of that client
whose Milepost Agent can run PowerShell jobs (not an archived computer, Mac or Linux).

- When Milepost already knows the threat's computer (from a proven link on a single-computer
  threat), that computer is fixed on the card. If it cannot run PowerShell checks, the card says
  "Westy can't look at …. It needs a Windows computer with a current Milepost Agent."; if it is
  offline, it says "… is offline now. Westy needs it online. Open this page again when it is back."
- When Milepost does not know which computer the threat is on — because the threat is not in the
  saved list yet, spans several computers, names no computer, or does not match a linked computer —
  the card explains why and lists only the client's online eligible Windows computers ("Only
  computers that are online are listed."). Computers whose Milepost Agent requires approval before
  each check are marked `(asks for your OK before each check)`.
- Pressing **Ask Westy to investigate** saves the request (`westy_threat.php`, returning "Westy is
  on it.") so the background minute job (`cron/westy_workflow.php`) can read the threat live from
  Bitdefender and drive the investigation. If Bitdefender's live answer names a different linked
  computer than the one chosen, the job stops and says "Bitdefender says this threat is on another
  computer. Ask Westy again for that one."

**What Westy may do, and who answers checks.** Westy only looks: it never changes, stops, removes or
repairs anything on the computer or at Bitdefender. It may run at most **8 checks** per run (or
none, if the evidence is already clear), chosen only from the six read-only PowerShell checks that
Milepost wrote itself, and no others:

- `file` (one file or folder from an entry of this threat that Milepost marked checkable; Westy can
  pick only an entry ID from this threat, never a path of its own),
- `connections` (open network connections and listening ports),
- `new_files` (programs and scripts made or changed in the last 7 days in writable folders),
- `sign_ins` (local and Remote Desktop sign-ins and failed sign-ins of the last 7 days),
- `accounts` (local accounts, Administrators members and account changes of the last 30 days), and
- `protection` (security services, antivirus status, firewall, Microsoft Defender settings and
  detections, and cleared logs).

Five earlier checks — `startup`, `tasks`, `services`, `programs` and `powershell_log` — are gone for
good, and so are `WESTY_THREAT_CHECKS_OFF` and the setting
`security_gateway.threat_checks_trial_agent_id`. If that setting is still in a `config.php`, it
does nothing and can be deleted. Bitdefender stopped some of the checks that describe commands
(`startup`, `tasks`, `services`) and raised a new threat for each. They are never brought back, and
a check is never reworded just to get past an antivirus. So Westy cannot check what starts by
itself, scheduled tasks, services, running and installed programs, and the PowerShell log. It is
told to list these in every report as "not checked", never as "nothing found", and to say so when a
technician must look at one of them. Older diagnoses that name such a check are still shown.

Everything else (any free-form script, any change or repair, any script that is not one of the six
checks, any check that the antivirus already blocked in the same investigation, and even Milepost's
other diagnostic scripts) is refused on the server before any reviewer or person sees it, and
re-checked at the autonomy gate, reservation and delivery. A person cannot approve anything else,
whatever their Westy permission or client settings. A refused proposal never runs and still counts
as one of the 8 checks.

When the requester's Westy permission and the client's Westy settings allow automatic read-only
checks and the computer has a current Milepost Agent with independent review, checks run
automatically. Westy waits for an OK before each check when:

- the requester's Westy permission is **Ask first** ("Your Westy permission is Ask first, so Westy
  waits for your OK before each check."),
- the client's or tenant's Westy settings hold read-only checks to **Ask first** ("The Westy
  settings of this client are Ask first, so Westy waits for your OK before each check."), or
- the computer has an older Milepost Agent without independent review ("This computer has an older
  Milepost Agent, so Westy waits for your OK before each check.").

Only the person who started the investigation or a tenant administrator can open **Review and answer
the check** (or **See the checks** on `westy_diag.php`), approve or deny a waiting check, or press
**Stop**. Another technician sees "Westy is waiting for … to allow its next check." (or "Westy is
waiting for an administrator to allow its next check.") and has no link to the checks or **Stop**
button. Pressing **Stop** cancels any waiting check and closes the investigation without sending an
email ("Westy stopped. A check that already runs on the computer still finishes.").

When other work is waiting or running on the computer (for example, a routine job of Milepost), the
next check waits. Nothing is sent, no check is used up, and waiting costs no further AI call. The
same check is tried again on the next pass of `cron/westy_workflow.php`, and is sent once, within
the 2-hour limit of the investigation. Every other refusal (the person, the tenant, a stop by staff,
or a job that needs reconciliation) still ends the investigation. When a person approves a check
while the computer is busy, nothing is sent and the question stays open; the person reads: "Other
work is waiting or running on this computer. No command was sent. Approve the check again in a few
minutes."

**While Westy works, closing the page, and the 2-hour limit.** While an investigation is open, the
card refreshes by itself (or via **Show how far it is** without JavaScript) and shows one status
line:

- "Westy is starting. This can take a minute."
- "Westy is waiting for other work to finish first." (an alert queue is running for the tenant)
- "… is offline. Westy starts when it is back online." / "… is offline. Westy goes on when it is
  back online."
- "Westy is choosing its first check."
- "Westy is looking at …: check N of at most 8."
- "Westy needs your OK for its next check." (with **Review and answer the check**) or "Westy is
  waiting for … to allow its next check."
- "Westy has finished. Milepost is saving the result." or "Westy was stopped. Milepost is saving
  that."

When checks run automatically, the card says "You can close this page. Westy emails the alert
address when it is done. If it can't finish within 2 hours, it stops and says so." When **Ask
first** or an older Milepost Agent requires approval before each check, the card tells the requester
or administrator "Keep this page open or come back to it to give your OK." — the minute job still
runs if you leave, but Westy waits until someone answers each check.

Every investigation has **2 hours** from the click to finish, including time spent waiting for
approvals, an offline computer or other Westy work. Once 2 hours pass, no further AI call or check
can run; the minute job closes the investigation, deletes the threat copy, records why it timed out
("Westy did not finish within 2 hours.", "A check waited 2 hours for approval.", "The computer was
offline for too long.", "The computer was busy with other work for 2 hours.", or "Westy is turned
off or can't work on this computer."), and emails the alert address.

**Checks blocked by the antivirus.** The antivirus on a computer can block one of Westy's
PowerShell checks before its first line runs. The check then did not run, and Westy continues with
other checks.

- **How Milepost recognises a blocked check:** when a check does not return its expected JSON
  answer, Milepost inspects what Windows printed. It records "Blocked by the antivirus on this
  computer, as Windows reports. The check did not run." when the entire output matches Windows
  PowerShell's `At line:1 char:1` block repeating the exact first line (or at least the first 20
  characters followed by ` ...`) of the check script Milepost sent, underlined to the exact length
  with `~`, followed by the English Windows message "This script contains malicious content and has
  been blocked by your antivirus software.". It records "Windows refused to run this check. Maybe
  the antivirus on this computer blocked it. The check did not run." when Windows refuses the check
  in another language (recognised from PowerShell echoing the beginning of a check script,
  `+ if($ExecutionContext.SessionState` or `+ $entry=`, underlined with at least 10 `~` characters)
  or prints that English message without the full format Milepost knows. Any other unreadable output
  is recorded as "The check gave no answer that Milepost can read.". Because all of this text comes
  from the computer itself, a computer that has been taken over can return the same refusal text to
  make it look as if the antivirus blocked a check. Westy is instructed to name blocked or
  maybe-blocked checks in the report and state what is therefore not known, and to treat a blocked
  check as neither a sign of an attack nor proof that nothing is there.
- **Counts on the card:** the **Checks** line shows "None done yet" while open or "None done" once
  ended if no automatic or approved check has returned a result (checks that never started on the
  computer are excluded). Otherwise it lists each non-zero count separated by commas: for example
  "4 done, 2 blocked by the antivirus, 1 maybe blocked", or when only maybe-blocked checks occurred
  (no confirmed blocked checks), "1 maybe blocked by the antivirus" (or "4 done, 1 maybe blocked by
  the antivirus").
- **Warning on the card:** whenever at least one check was blocked or may have been blocked, the
  card shows a warning box. While Westy is still working, it appears below the facts list with a
  shorter text, for example: "The antivirus on the computer blocked one of Westy's checks. Westy
  goes on with the others. If Bitdefender shows a new threat on this computer now, it may be that
  blocked check." (for multiple checks, "N of Westy's checks" and "one of those blocked checks.";
  when maybe-blocked checks are involved, "may have blocked …" or "and may have blocked M more").
  Once Westy finishes, a finished diagnosis shows the warning right under the result (and an ended
  diagnosis without a report shows it below the facts list), for example: "The antivirus on the
  computer blocked 2 of Westy's checks and may have blocked 1 more. What they would have shown is
  not known. If Bitdefender shows a new threat on this computer from the same time, it may be one of
  Westy's blocked checks." (for a single check, "one of Westy's checks", "What it would have shown
  is not known." and "Westy's blocked check.").
- **No second try:** within the same investigation, once a check is blocked or maybe blocked,
  Milepost does not send that same check again. Any repeat proposal is refused on the server before
  any reviewer or person sees it ("Refused by Milepost. It never ran. The antivirus on this computer
  already stopped this check, so asking again would only make another alarm."), re-checked at the
  autonomy gate, reservation and delivery, and still counts as one of the 8 checks.

**Results, asking again, and earlier diagnoses.** A finished investigation shows one of five
verdicts with Milepost's own fixed guidance, followed by **In short**, **Next step** and
**Everything Westy wrote** (all shown as escaped plain text, never links; if all three are empty,
"Westy ended without a report."):

- **Looks like a real attack** (`attack`): "Read the report now and act on it."
- **Needs a closer look** (`suspicious`): "Read the report and look at the computer before you close
  the threat."
- **Westy thinks it is harmless** (`harmless`): "Nothing proves this for certain. Read why Westy
  thinks so before you close the threat."
- **Set off by Milepost's own work** (`ours`, confirmed by Milepost): "Milepost itself ran the
  command that Bitdefender flagged. Read the report, then close the threat in GravityZone." This is
  the only verdict with a green tag. Milepost confirms it only when a `process` entry of the threat
  ran Windows PowerShell (`WindowsPowerShell\v1.0\powershell.exe` under `Windows\System32` or
  `Windows\SysWOW64`) with only the exact command of one of Milepost's own PowerShell jobs (on that
  computer, or on any other computer of the same client in the threat's time window when the threat
  spans more than one computer), and the runs of that one script together explain every alarm and
  detection entry in a threat whose entries, links and detections are uncut. For a job started from
  a script file (Agent 1.41.0 and later), the command must be only
  `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<path>"` with the exact file path the
  Agent reported in `jobs.launch`, the entry's process ID must match the process ID the Agent
  reported, both the process start time the Agent reported and the entry's time in the threat must
  lie while that job was running (from pick-up to finish, or while still running, 5 seconds each
  side for the computer's clock), and the entry's time must be no more than 5 seconds before the
  process start time the Agent reported. For an older Agent or a job that started as an encoded
  command, the command must be only
  `-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand` with an uncut encoded script
  byte-for-byte identical to a job that did not report starting from a file, and each entry that ran
  that script must have started while such a job was running (from pick-up to finish, or while still
  running, 5 seconds each side for the computer's clock). The matched job named is the first run
  that has to do with an alarm or detection. Without a time in the threat, or when a job never
  answered, nothing is confirmed. A command matched only by its beginning (marked with `…` or ending
  with its encoded part without `=`) is only "likely but not certain", never proven as Milepost's
  own work, and never sets the matched job or confirms this verdict. A script file name alone
  (without the matching program, exact options, process ID and times, or with no compared job
  reporting that file), a copy of the same script text inside another command, or Agent work that is
  not a job (updates, Westy's startup entry and network scans), only fits, proves nothing and never
  confirms it either.
  - Westy may choose `ours` when every entry that raised the alarm or has detections ran exactly a
    script of Milepost or is likely Westy's own check, and nothing else in the threat is
    unexplained. Milepost does not confirm a likely check, so whenever Westy chooses `ours` without
    server-side confirmation, the card instead shows a warning tag **Needs a closer look: may be
    Milepost's own work** with a warning notice: "Milepost can't confirm that its own work set this
    off. Read the report and look at the computer before you close the threat."
  - If Milepost did confirm its own matching command while Westy picked another verdict, the card
    adds "Milepost itself ran the command that Bitdefender flagged."
- **Westy can't tell** (`unclear`, also used whenever Westy's report does not begin in the agreed
  format): "Read what Westy found and look at the computer yourself."

**Westy can be wrong.** Every finished diagnosis reminds you: "Westy can be wrong. The threat stays
open in GravityZone until someone closes it there." Because Westy read text that an attacker may
have written, reassuring verdicts without Milepost's own job match carry a warning box.

Once an investigation ends (finished, failed or stopped), an **Ask again** section with **Ask Westy
again** lets staff start a new run. Up to **5 earlier diagnoses** stay below the newest one under
**Earlier diagnoses (N)** (6 total shown, newest first). If any earlier run gave the attack verdict,
the summary shows `· M said: Looks like a real attack` so it is not hidden. Each earlier diagnosis
opens in full, so links from older emails remain useful even after someone asks again.

**The email.** When an investigation finishes — and also when it fails without finishing —
`cron/westy_workflow.php` sends one plain-text email to the tenant's configured alert email
recipients. No email is sent when a person presses **Stop**, when investigating threats is switched
off while a run is open, or when the tenant has no alert email address configured.

Milepost reserves the email before handing it to the mail transport. Clear pre-send failures retry
up to 3 times (after 1 minute, then 2 minutes). If the job stops mid-send (marked unknown after 10
minutes) or the mail server returns an uncertain failure, Milepost marks the email unknown and never
sends it again, so the same diagnosis is never emailed twice.

The email contains only Milepost's own words and IDs:

- **Included:** subject `Threat on <computer>: <result>` (using the verdict wording above or `Westy
  did not finish`), result, reason when it did not finish (`Why: …`), scrubbed client and computer
  names, incident number and severity when known, Milepost's fixed next-step sentence (or "Open the
  threat to see what is known, or to ask Westy again." when it did not finish), a `Keep in mind: …`
  line with the same blocked-check warning as the finished card whenever any check was blocked or
  may have been blocked, a `Checks: …` line with the same check counts as the card whenever at least
  one check finished or was blocked or maybe blocked, and a direct link to `bitdefender_threat.php`.
- **Not included:** nothing that Bitdefender, an attacker or Westy wrote — no incident title, attack
  types, commands, file paths, addresses, user names, check output, **In short**, **Next step** or
  report text.

While an email is still on its way, the card keeps checking for up to 15 minutes after the
investigation ends. The **Email** line on the card shows:

- "Milepost is about to send it."
- "Milepost is sending it."
- "It could not be sent yet. Milepost will try again."
- "Sent at … UTC."
- "Not sent: no alert address is set."
- "It could not be sent."
- "Milepost can't tell if it was sent."

**What goes to the AI, what does not, and what is kept.** Everything from Bitdefender and from the
computer is sent to the AI inside an untrusted-data envelope, never as instructions.

- **Sent to the AI:** basic computer details from Milepost; a bounded, scrubbed summary of the
  Bitdefender threat (incident metadata, shortened plain-word summary/cause, detections, MITRE
  ATT&CK techniques, and unfolding entries with plain file/program paths, account names, hostnames
  or IP addresses, sizes, hashes and Bitdefender actions); Milepost's own activity around the threat
  (from 15 minutes before the first entry to 15 minutes after the last, up to 24 hours around the
  alarm); and the schema-checked JSON answers from the read-only checks Westy runs (or Milepost's
  fixed blocked, maybe-blocked or unreadable notice), which can hold account names (unexpected
  fields or values are dropped and counted). At most 15 detections are listed by name and the rest
  are counted. Among threat entries, those with detections (each says how many it has) and those
  that raised the alarm take turns at the front: the entry with the most detections, then one that
  raised the alarm, and so on, so that neither pushes the other out. Next come what led to them,
  what came from them and the rest; files that did not raise the alarm and have no detection or
  Bitdefender action come last, so in a big threat they are what is left out, with a count.
  Milepost's own activity includes:
  - **Jobs on the chosen computer:** up to 40 jobs nearest the alarm in the window, plus the
    PowerShell jobs that were running when an encoded command or a script file of the threat
    started, also outside the 24-hour window (at most 100 such times and 200 jobs). For a job that
    reported starting from a script file in `jobs.launch`, Milepost marks a threat entry as running
    exactly that job's script only when Windows PowerShell ran only
    `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<path>"` with that file, the process
    ID matches what the Agent reported, and both the reported start time and the entry's time fit
    while the job ran (5 seconds each side for the clock, and no more than 5 seconds before the
    process started). An entry that merely names that job's file without all of those fitting is
    noted only as naming the file, which proves nothing alone; an entry naming a script file in the
    Agent's folder (`job-…` for a job, `patch-…` for Windows updates) that no compared job reported
    is told the same way, because anyone can write such a name. Older Agents and jobs that started
    as an encoded command are still compared by their text: Milepost notes whether an encoded
    command in the threat ran the exact script of a Milepost job the way the Agent starts it, began
    like it, or merely held the script's text in another command (a job that reported starting from
    a file is never matched as an encoded start, only as holding the text). An encoded entry is
    only tied to a run whose time fits (from pick-up to finish, or while still running, 5 seconds
    each side for the clock), when both times are known; a job that never answered can still be
    tied up to an hour after pick-up when no known run fits. An entry without a time is tied to
    every run of its script. It confirms nothing, and it takes no check of Westy away from the
    entry that has the time of that check. An entry with a script of Milepost but no run at its
    time is told as exactly that: no job explains it, and why it ran then is a question for a
    person. When not everything was compared, the text instead says that no run was found among the
    compared jobs and that it is not known whether a job explains it. The text then also says at
    its start that a script of Milepost can be missing. Because Bitdefender can cut a command
    without a `…` mark, a command with at least 40 encoded characters that is marked with `…` or
    ends with its encoded part without `=` is compared by its beginning unless a job matches it
    whole (a command of exactly 511 characters, where Bitdefender was seen to cut, always counts as
    cut); that is told as "likely but not certain", never as Milepost's own proven work, and never
    sets the matched job. When a whole or beginning match is one of Westy's checks, the text names
    the check.
  - **Westy's own checks on the chosen computer:** up to 100 checks of Westy's threat
    investigations, earlier ones included, for the same tenant, client and computer, from 15 minutes
    before the first entry to 15 minutes after the last (here without the 24-hour limit), blocked
    and maybe-blocked checks first: job, name of the check (also of a check Milepost no longer has),
    times, and blocked, maybe blocked or the job's result. On a threat about one computer, a process
    entry not already matched by its script at that time is marked "LIKELY OWN CHECK" only when it
    is Windows PowerShell, the threat shows it was started by `codex.exe` and that this `codex.exe`
    was started by `EightWestAgent.exe`, and its time lies within a finished check job (5 seconds
    each side for the computer's clock); a check that also ran at another time keeps its own entry.
    A further entry of the same process (same process ID and path, started by PowerShell) counts
    too, but only during the same check. What its command says is not used. An entry that fits two
    checks equally well stays unexplained. When more than one process fits one check, the text says
    that only one can be it and the others stay unexplained. It is labelled "likely, not certain",
    never sets the matched job and explains no other entry.
  - **Milepost's own relay:** when set, the name in `rustdesk.relay_host` and the address it has at
    that moment (up to 4 addresses, looked up when the threat is read), and which entries of the
    threat have that name or address (up to 10). The AI is told that a connection of RustDesk to it
    means that Milepost's remote control is running, not who used it, and that it explains no other
    program and no other address. The relay key is never sent.
  - **Jobs on the client's other computers (multi-computer threats):** when a threat spans more than
    one computer, Milepost also compares encoded scripts and script file paths in the threat
    against PowerShell jobs on all other computers of that client in the same time window (matching
    script file paths against `jobs.launch` once that column is installed), checking at most 5,000
    jobs nearest the alarm (and up to 100 script beginnings, `WESTY_THREAT_BEGINNINGS`), sending
    only matching jobs and stopping once at least 40 matches are found. There too, a script file
    entry counts as that job's script only when the program, exact options, file, process ID and
    times all fit what the Agent reported, and an encoded entry is only tied to a run whose time
    fits, when both times are known. Westy still checks only the one chosen computer and must not
    advise action against another computer without saying it has not checked it. When not all jobs
    could be compared (more than 5,000 jobs in the window, more than 100 beginnings, 40 or more
    matches found, or cut threat entries or text), the text tells the AI "There was too much to
    compare all of it, so a script of Milepost can be missing here."
  - **Milepost Agent work that is not a job:** Agent updates recorded in `audit_log` during the same
    window (for the chosen computer, or across the client's computers on a multi-computer threat, up
    to 5 computers), noting that an update replaces programs in the Agent folder and writes Westy's
    startup entry; whether a threat registry entry matches Westy's own startup entry written by the
    Agent installer (same Run key, `8WestWesty` value and program command); and, when LAN discovery
    is enabled, up to 5 private IPv4 addresses from threat entries (with no port or on the Agent's
    scan ports 22, 445, 3389 or 5900) checked against devices known to the Agent's network scan for
    that client (known open ports, reporting computer ID, last-seen time and the configured scan
    interval). Updates, the startup entry and network scans only fit and never prove or confirm that
    Milepost set off the threat; before Westy advises isolating, cutting off, resetting or
    reinstalling a computer, it must compare the threat with all of Milepost's work (scripts,
    network scan, updates and Westy's startup entry) and report what fits and what remains
    unexplained.
  - **Computer and device names kept apart:** in Milepost's own activity sentences, other computers
    and scan reporters are referred to by numeric ID (`computer <id>`). The names that those
    computers and discovered network devices report for themselves are scrubbed to letters, numbers,
    dots, underscores and hyphens (up to 40 characters) and listed separately on one line (up to 12
    names, labelled "Names that these computers and devices give themselves, never evidence: …"), so
    they stay apart from Milepost's sentences and are never treated as evidence.
- **Not sent to the AI:** raw command lines, raw scripts, raw scheduled-task/startup/service
  commands and raw registry data — Milepost describes them in fixed general terms instead, and a
  script that matches a Milepost job is only named as that job, never quoted or described. User
  profile folder names in paths are replaced with `(user)`. Full web addresses are reduced to host
  or IP only, and text that looks like a password, token or encoded secret is hidden. The map of
  checkable file paths stays on the server. Recent Milepost alerts and prior Westy case history are
  omitted. On computers with independent review, the reviewer sees only the session's Milepost-made
  task line, the proposed check with Westy's reason for it, the checks already done and the results
  of the last two — never the threat copy.
- **Temporary copy of the threat:** while an investigation is working, Milepost keeps the scrubbed
  threat copy and any buffered AI reply waiting for the next minute in the `threat` and `late`
  columns of `westy_threat_diagnoses`. The exact database statement that closes the row (`done`,
  `failed` or `stopped`) sets both columns to `NULL`, and a table check constraint refuses any
  closed row that still holds either one. No Bitdefender threat text enters the session's task line
  ("Investigate Bitdefender incident N on this computer." or "Investigate a Bitdefender threat on
  this computer."), audit log, error log or email.
- **What stays:** the diagnosis metadata row in `westy_threat_diagnoses` (without `threat` or
  `late`) and the linked Westy diagnostic session (`westy_diag_sessions` and `westy_diag_probes`:
  the task line, the checks proposed or run, their validated JSON excerpts and Westy's final
  report).

**Known limits.**

- **No history of single network scans:** Milepost keeps only the latest discovered-device records
  (`lan_nodes`), not a log of when individual Agent network scans ran. A matching device and scan
  port therefore only fits Milepost's periodic scan and never proves that the Agent caused the
  flagged network activity.
- **Links and cloud placeholders are skipped:** the `file` check opens only files on fixed local
  drives and refuses links, cloud placeholder files and files behind links without opening or
  recalling them; it also skips version descriptions when a link sits in the same folder, skips
  hashing files over 200 MB, and skips signature checks whose certificate names an issuer server
  Milepost does not know. The `new_files` check skips links and cloud placeholders.
- **One Westy session or alert queue per tenant:** while a threat investigation has an open Westy
  session, Westy's automatic alert queue (and new staff-started alert queues) for that tenant waits
  until the investigation closes and its checks finish. Likewise, while an alert queue is active for
  the tenant, a threat investigation waits for it first ("Westy is waiting for other work to finish
  first.").

## Switching threats and threat alerts on and off

Prerequisites: `security_gateway.enabled` is on, `security_gateway.customer_companies_enabled` is
boolean `true`, `security_gateway.customer_tenant_slugs` lists the allowed tenants, and the
five-minute status refresh cron (`/etc/cron.d/milepost-bitdefender-status-refresh`) is running.
Threat alerts also require `alerts.enabled` to be on.

Switch on in this order:

1. **Security Gateway first:** enable `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` on the Security Gateway
   so the client incident-list and single-incident routes answer.
2. **Threats in Milepost:** set `security_gateway.customer_incidents_enabled` to boolean `true` in
   `config.php`. The **Threats** tab, the open-threat links on **Computers** and individual threat
   pages become available, and the five-minute status refresh job starts saving client incident
   lists (at most 8 clients per run, longest overdue first). Confirm the saved lists load as
   expected before enabling alerts.
3. **Alerts for threats:** set `security_gateway.incident_alerts_since` to a UTC timestamp (for
   example, the current UTC time in `YYYY-MM-DDTHH:MM:SSZ` format). From the next status refresh
   run, qualifying incidents created at or after that time open alerts and **Needs attention** shows
   the threat banners.

Switch off in the opposite order. Each switch can be taken away on its own:

1. **Stop threat alerts only:** clear `security_gateway.incident_alerts_since`. **Threats** and
   background incident-list refreshes keep running; no new threat alerts open, no open ones
   escalate, and the **Needs attention** threat banners disappear. Close any already-open threat
   alerts on the **Alerts** page.
2. **Stop Threats in Milepost:** set `security_gateway.customer_incidents_enabled` to `false`. The
   **Threats** tab, row links and threat pages disappear (returning HTTP 404), Milepost stops
   asking Bitdefender for incidents, and threat alerts stop even if `incident_alerts_since` is still
   set (existing open threat alerts remain until closed on **Alerts**).
3. **Disable on the Security Gateway last:** turn off `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` on the
   Security Gateway after Milepost has stopped asking, so Milepost does not log repeated failed
   incident checks.

## Switching Westy's investigations on and off

No Security Gateway or Milepost Agent change is needed. Threat investigations use the existing
Security Gateway incident-read channel and the existing Windows PowerShell job channel (older
Windows Agents without independent review also work, with approval before each check).

Prerequisites:

- **Threats** is on for the tenant (`security_gateway.enabled`,
  `security_gateway.customer_companies_enabled`, `security_gateway.customer_tenant_slugs` and
  `security_gateway.customer_incidents_enabled` set to boolean `true`, with
  `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` on at the Security Gateway).
- **Westy** is on and allowed for the tenant and client: AI is enabled and approved in **Automation
  Approvals**, computer checks are enabled in Westy settings, `ai_staff.enabled` is not `false`, and
  the client is not stopped or set to Off for read-only checks.
- The existing one-minute Westy workflow cron (`cron/westy_workflow.php`) is running. That job does
  all background threat work — reading threats from Bitdefender, stepping through open
  investigations in the remaining seconds of each minute after normal alert work, and sending the
  finished or failed emails. For emails to be delivered, the tenant also needs alert email
  recipients configured.

Switch on in this order:

1. **Apply the migration first:** apply `portal/db/migrations/2026-12-24_westy_threat_diagnoses.sql`
   through the normal migration release. It adds `westy_threat_diagnoses` and changes no existing
   table, column, trigger or switch.
2. **Switch on in `config.php`:** set `security_gateway.threat_diagnosis_enabled` to boolean `true`
   (default `false`; literal `true` only). The **Westy's diagnosis** card then appears on threat
   pages for connected clients.

**While the switch is off or the table is missing.** While
`security_gateway.threat_diagnosis_enabled` is `false` (or `customer_incidents_enabled` is `false`),
the **Westy's diagnosis** card is hidden and direct requests to `westy_threat.php` or
`bitdefender_threat.php?…&fragment=diagnosis` return HTTP 404 ("Threat not found."). If portal code
is deployed before the migration is applied, the card stays hidden and those routes return HTTP 404
even if the switch is `true`, ordinary Westy sessions and alert queues are unaffected, and
`cron/westy_workflow.php` skips threat work cleanly without error. **Threats**, live threat details,
threat alerts, cutting computers off and exclusions all keep working normally either way.

**Switch off, and what happens to open investigations.** Set
`security_gateway.threat_diagnosis_enabled` to `false` in `config.php` (turning off
`customer_incidents_enabled` also turns investigations off).

- **Immediately:** the card disappears, new requests return HTTP 404, and no further AI call, check
  or job delivery can start for any open investigation — even if a person still has a pending check
  open on `westy_diag.php`.
- **On the next run of `cron/westy_workflow.php`:** every investigation that is still open (waiting
  to read the threat, or working with an open session) is closed as stopped with reason
  `switched_off` ("Investigating threats was turned off."). Its pending check is cancelled, its
  diagnostic session closes as aborted, its temporary threat copy (`threat` and `late`) is deleted,
  and **no email is sent** for it. A check already running on a computer still finishes there and
  its result is ignored.
- **Already-finished investigations:** any investigation whose Westy session had already finished or
  failed before that pass still settles with its result and sends its email, and any email already
  queued for delivery is still sent by `cron/westy_workflow.php`.

### Scripts that start from a file

Agent 1.41.0 and later start PowerShell jobs, and the Agent's own Windows Update scripts, from a
plain script file instead of `-EncodedCommand`:
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\8WestIT\Agent\scripts\job-<32 hex>.ps1"`
(or `patch-<32 hex>.ps1` for Windows updates). Older Agents keep using `-EncodedCommand`. Only
`SYSTEM` and `Administrators` can open `C:\ProgramData\8WestIT\Agent\scripts` (and its parent
folders). The Agent holds each script file open while Windows PowerShell runs and deletes it
afterwards, and removes any leftover `.ps1` files on its next start. The aim is to run scripts
openly; this does not promise that Bitdefender stops flagging a script.

An encoded command is used only when Group Policy on the computer is known to block script files,
the Agent's folder for script files cannot be made safe, or the disk is full. When a PowerShell job
falls back to `-EncodedCommand`, its result in Milepost shows why in one line ("Started as an
encoded command because Group Policy on this computer blocks script files. Bitdefender may flag
this. That is expected.", "Started as an encoded command because the Agent could not lock down its
folder for script files. Bitdefender may flag this. That is expected." or "Started as an encoded
command because this computer's disk was full. Bitdefender may flag this. That is expected."), and
if the script is too long for a command line (over 24,000 base64 characters) the job does not run
and says so. A script file that was blocked, changed or removed before it could start is never
started another way: the job fails with "Not run: the script file was blocked, changed or removed
before it could start. Security software on this computer probably did that, so the Agent did not
try another way." (and if the file is removed after starting before Windows PowerShell can read it,
the output adds "[The script file was removed before Windows PowerShell could read it. Security
software on this computer probably did that.]").

For a PowerShell job, the Agent reports how it started the script (both over real-time and over
polling), and Milepost keeps it in `jobs.launch` (Windows Update scripts do not write
`jobs.launch`). Westy calls a threat entry exactly a job's script only when Windows PowerShell, its
exact options, the file path, the process ID and the times all fit what the Agent reported (5
seconds each side for the computer's clock). A file name alone proves nothing. Older Agents and
encoded starts are still compared by their text.

Release in this order:

1. **Migration and portal first:** apply `portal/db/migrations/2026-12-26_job_launch.sql` with the
   portal release. It adds one nullable `JSON` column (`launch`) at the end of `jobs` with
   `ALGORITHM=INSTANT`, without rebuilding the table.
2. **Realtime server next:** update the realtime server so `cmd_result` passes `launch` through to
   `/api/svc/job_result.php`.
3. **Agent 1.41.0 last:** roll out Agent 1.41.0 to Windows computers (see
   [docs/frontera/FLEET.md](frontera/FLEET.md)).

Each part works with the older version of the others: the portal works before and after the
migration and keeps matching older Agents by encoded text, an older realtime server simply omits
`launch` until updated while polling results already carry it, and an older portal ignores
`launch`. Rolling the portal back leaves `jobs.launch` in place, which does no harm.

Agent 1.42.0 and Westy 0.1.47 and later start a check of Westy, the terminal's commands and the
Westy Companion's commands with a readable
`powershell.exe -NoLogo -NoProfile -NonInteractive -Command "..."` instead of `-EncodedCommand`.
Older versions keep using `-EncodedCommand`. The command only holds a short starter. The script
itself goes through a private pipe (`8West-Westy-Terminal-<32 hex>` or
`8West-Westy-Shell-<32 hex>`), so it is not in the command and not on the disk. If it does not
arrive in full, nothing runs and the exit code is 125. Westy recognises the Terminal pipe name in
both forms (`-Command` and `-EncodedCommand`). Anyone can use such a name, so it proves nothing.
The aim is openness; this does not promise that Bitdefender stops flagging it.

## Switching detections and the one-minute job on and off

Prerequisites: `security_gateway.enabled` is on, `security_gateway.customer_companies_enabled` is
boolean `true`, `security_gateway.customer_tenant_slugs` lists the allowed tenants, and the
five-minute status refresh cron (`/etc/cron.d/milepost-bitdefender-status-refresh`) is running. For
the one-minute job to also refresh **Threats** sooner, `security_gateway.customer_incidents_enabled`
(and `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` on the Security Gateway) must also be on.

Switch on in this order:

1. **Security Gateway first:** turn its event receiver on (`GATEWAY_EVENT_PUSH_ENABLED`), set up
   Bitdefender Event Push to send to the Security Gateway, and confirm that a test event is received
   and counted by the Gateway.
2. **One-minute job entry next:** install `/etc/cron.d/milepost-bitdefender-events` right after
   this version is deployed, not days later (see
   [One-minute job (installed by ops, not deploy.sh)](#one-minute-job-installed-by-ops-not-deploysh)).
   `portal/resources/milepost.crontab.manifest` lists `bitdefender_events`, so until its first run
   `cron_heartbeat_check.php` reports `bitdefender_events` as `missing`, also while
   `customer_events_enabled` is off. While `customer_events_enabled` is still off, each run writes
   `Bitdefender events disabled.` and exits 0.
3. **`customer_events_enabled` in Milepost last:** set `security_gateway.customer_events_enabled` to
   boolean `true` in `config.php`. The **Detections** tab and computer-row links appear, the
   one-minute job begins polling event marks, and the five-minute status refresh job begins saving
   detections every 10 minutes.

Switch off in the opposite order:

1. **`customer_events_enabled` in Milepost first:** set `security_gateway.customer_events_enabled`
   to `false` in `config.php`. The **Detections** tab and row links disappear (returning HTTP 404),
   the one-minute job writes `Bitdefender events disabled.` and stops asking the Gateway, and the
   five-minute status refresh job stops refreshing detections (while still deleting saved detections
   older than 2 days).
2. **One-minute job entry next:** remove `/etc/cron.d/milepost-bitdefender-events`. Note: while the
   portal remains on a version whose `portal/resources/milepost.crontab.manifest` lists
   `bitdefender_events`, `cron_heartbeat_check.php` expects a tick from it; to pause events without
   rolling back or triggering a heartbeat alarm, leave the cron entry installed while
   `customer_events_enabled` is `false`.
3. **Security Gateway last:** turn off Event Push in Bitdefender and disable the event receiver
   (`GATEWAY_EVENT_PUSH_ENABLED`) on the Security Gateway once Milepost has stopped asking.

To roll back to an earlier version without detections and `cron/bitdefender_events.php`, with
clean-up by hand:

1. Set `security_gateway.customer_events_enabled` to `false` (if still on) and remove both cron
   entries: `/etc/cron.d/milepost-bitdefender-events` and
   `/etc/cron.d/milepost-bitdefender-status-refresh`.
2. Wait until neither `bitdefender_events.php` nor `bitdefender_status_refresh.php` is running.
3. Roll back the portal code to the earlier version (`deploy.sh --rollback` or deploy the earlier
   commit).
4. Delete the saved `detections` rows from `bitdefender_saved_status` (`kind = 'detections'`) by
   hand, because the earlier version does not clean them up. (If `bitdefender_events` also wrote a
   row in `cron_heartbeats`, delete that row too so `cron_heartbeat_check.php` does not flag it as
   stale.)
5. Put `/etc/cron.d/milepost-bitdefender-status-refresh` back, leaving
   `/etc/cron.d/milepost-bitdefender-events` removed.

## Cut a computer off from the network

When `security_gateway.customer_isolation_enabled` is on for a tenant, an active tenant
administrator can cut a computer off from the network and reconnect it through Bitdefender.
Technicians can open the page to see whether a computer is cut off, but cannot start a change
("Only an administrator can cut a computer off or reconnect it."). Other users receive HTTP 403
("Unavailable"). While the switch is off, the cards are hidden and direct requests to
`bitdefender_isolate.php` return HTTP 404 ("Computer not found.").

Cutting a computer off starts in two places:

- **A Windows computer's page** (`agent.php`, under the **Run** tab): the **Network** card appears
  below **Bitdefender protection**. It asks Bitdefender nothing on page load; it shows Milepost's
  own record of the last request if there is one, and a button (**Cut off from the network…** or
  **Reconnect…** for an administrator, **Check whether it is cut off** for a technician) that opens
  `bitdefender_isolate.php`. Mac and Linux computer pages do not show this card.
- **The page of one threat** (`bitdefender_threat.php`): the **Stop it from spreading** card shows
  the same link when Milepost knows the threat's computer. Otherwise, an administrator sees why the
  computer cannot be opened from there ("Milepost doesn't know which of your computers this is. Link
  it in Protection first, or cut it off in GravityZone.", "GravityZone names the computer of this
  threat. Open its page in Milepost to cut it off from the network.", or "This threat is on several
  computers. Open the page of each one to cut it off from the network.").

Opening `bitdefender_isolate.php` loads right away and asks Bitdefender live ("Asking Bitdefender
whether this computer is cut off…", or **Show its state** without JavaScript). **Whether a computer
is cut off is always Bitdefender's live answer**, never what was asked for or saved earlier. Once
Bitdefender answers, the page shows **Cut off from the network**, **Not cut off** or **Can't tell**
with "Bitdefender's answer at HH:MM UTC.", plus **Name at Bitdefender**, **System** and **Last seen
by Bitdefender**. If Bitdefender's name differs from Milepost's name, the heading shows both so the
person checks it is the right computer. If Bitdefender does not say whether the computer is cut off,
Milepost shows **Can't tell** ("It does not say whether this computer is cut off. Look in
GravityZone."), never **Not cut off**.

Before an administrator presses **Cut off from the network**, the page states what happens:

- "Ask Westy first, unless it is urgent. Westy can't look at a computer that is cut off."
- "The computer can then only talk to Bitdefender. Whoever works on it loses the internet, shared
  folders and printers."
- "Milepost's Agent goes offline too. Westy and the remote tools stop working on it."
- "You can reconnect it on this page. That works because Bitdefender still reaches it."

**Servers** require an extra check. A computer counts as a server if either Bitdefender or Milepost's
own operating system name says it is a server. The form warns "This is a server. Everyone who uses
it loses access to it." and requires typing the computer's exact name at Bitdefender (letter case
does not matter) before cutting it off. Reconnecting a server does not ask for its name.

Before sending a submitted cut-off or reconnect, Milepost reads Bitdefender live once more and
checks that the person is still a signed-in active administrator, that the computer still maps to
the same Bitdefender record, that its name at Bitdefender has not changed, and that Bitdefender
allows the action. Each drawn form carries a one-time key, so submitting or reloading the same form
again never sends the request twice.

While Bitdefender has taken a request and has not confirmed it yet, the page checks only the
receipt (every 5 seconds) and shows **Being cut off** (or **Being reconnected**) with "Cut off from
the network: on its way. Bitdefender has not confirmed it yet." (or "Reconnect to the network: on
its way. Bitdefender has not confirmed it yet."). If the computer has not picked the task up yet,
the page adds "The computer has not picked it up yet. It may be turned off or offline." An offline
or switched-off computer may still take the cut-off later when it turns back on. While a computer
is **Being cut off**, an administrator can already press **Reconnect** under "Changed your mind?".

**Which record at Bitdefender counts for a computer.** To act on a computer, Milepost looks up its
Bitdefender record in the client's usable saved computer list, using only a proven link (a finished
installation or a staff match answer, never a shared name alone). When Bitdefender keeps more than
one proven record for a computer (for example after a reinstall), Milepost picks the current record
only when it is proven newer than every other linked record (see
[Change a Bitdefender module on a computer](#change-a-bitdefender-module-on-a-computer)); otherwise
Milepost refuses to guess and points to GravityZone. To decide whether a saved cut-off request still
speaks for a computer (on its card, on a threat page and in offline alerts), Milepost checks in this
order:

1. **Staff's answer first:** if staff called that Bitdefender record an old record of this computer
   (without calling it this computer), it never counts, no matter what else is known or switched on.
   While staff match answers cannot be read, no saved request counts.
2. **No usable computer list right now:** a saved request still counts, so a real cut-off is not
   forgotten while the client's computer list is missing or expired.
3. **Usable computer list:** only the computer's current record counts, or — when Milepost cannot
   tell which proven record is current — any proven record still linked to the computer. A request
   for a record that is no longer linked to this computer does not count.

**Offline alerts.** Cutting a computer off takes Milepost's Agent offline. The offline alert sweep
checks Milepost's own saved cut-off record (it asks Bitdefender nothing) and rewords the offline
alert as long as the computer has not checked in more than 15 minutes after the cut-off time:

- Confirmed with Bitdefender's time: "Offline — cut off from the network on purpose (<time> UTC)."
- Confirmed, with only Milepost's time known: "Offline — cut off from the network on purpose
  (Milepost saw it <time> UTC; when it was confirmed is not known)."
- Asked for, not yet confirmed: "Offline — someone asked Bitdefender to cut it off from the network
  (<time> UTC), not confirmed."

If a plain offline alert was already open before anyone asked, only a confirmed cut-off replaces its
text, because the computer may already have been offline beforehand. When a computer is later
confirmed, reconnected, or checks in again more than 15 minutes after the cut-off time, the sweep
updates that same open alert (or returns it to the plain offline text if being cut off no longer
explains why it is offline).

**Reconnecting, including in GravityZone.** Pressing **Reconnect** on `bitdefender_isolate.php`
restores network access ("After you reconnect it, the computer can use the network again.
Milepost's Agent, Westy and the remote tools come back by themselves."). When Bitdefender confirms
the reconnect, Milepost marks earlier cut-off records for that endpoint as ended. If someone
reconnects the computer directly in GravityZone, Milepost notices in two ways: whenever anyone opens
`bitdefender_isolate.php` and Bitdefender reports the computer is not cut off (with no request open),
or during the five-minute status refresh job, which asks Bitdefender every 10 minutes whether each
settled cut-off computer is still cut off. Once Bitdefender reports it is not cut off, Milepost
marks the cut-off as ended.

**When nothing can be confirmed.** If the answer to a sent request is lost, Milepost never assumes
nothing happened. The request stays open ("it is not known yet whether this was done. Milepost keeps
asking, and doesn't send it again."), and Milepost checks the Security Gateway by receipt reference
or idempotency key without resending. Only if the Gateway reports no receipt for that key at least
2 minutes after the request began does Milepost mark it refused ("It never reached the Security
Gateway."). If a cut-off or reconnect gets no clear answer from Bitdefender, the Security Gateway
gives up after 15 minutes and ends it as unknown; everything else it follows for 24 hours. If
nothing is settled after 25 hours, Milepost stops asking, settles it as unknown ("Milepost could
not find out whether this was done." followed by the reason or "Look in GravityZone."), and the
background job still checks Bitdefender every 10 minutes for an unknown cut-off until Bitdefender
confirms the computer is not cut off.

## Exclude an alert

When `security_gateway.customer_exclusions_enabled` is on for a tenant, an active tenant
administrator can ask Bitdefender to exclude an alert of its EDR set off by Milepost's own Windows
Agent (when **Threats** is also on) and remove Milepost-shaped exclusions. Technicians can open
**Excluded alerts** to view the list, but cannot add or remove exclusions (HTTP 403, "Administrator
access required"). Other users receive HTTP 403 ("Unavailable"). While
`customer_exclusions_enabled` is off, links are hidden and direct requests to
`bitdefender_exclude.php` and `bitdefender_exclusions.php` return HTTP 404.

**EDR alerts only, not Bitdefender's antivirus.** An exclusion asks Bitdefender to make no new
threat, and that covers only alerts of Bitdefender's EDR. An alert raised by one of Bitdefender's
antivirus parts — class `Hyper Detect Report`, `AntiMalware` or `Antimalware Scan Interface`, or an
alert whose name begins with `Illusion.` — still becomes a threat. Seen live on 2026-12-27 (UTC) on
one of our own computers: a HyperDetect alert made a new threat while two rules for that exact
alert were switched on, one of them of Milepost's shape and days old, the other one hour old.
Whether a rule keeps an EDR alert from making a new threat has not been seen live yet either way;
Milepost only asks Bitdefender to make no new threat. Under **What Bitdefender detected** on a
threat page (`bitdefender_threat.php`), Milepost names those antivirus parts **Antivirus
(HyperDetect)** (for `Hyper Detect Report`), **Antivirus** (for `AntiMalware`) and **Antivirus
(script check)** (for `Antimalware Scan Interface`).

**Which alerts can be excluded, and why only those.** Milepost makes only one kind of exclusion
rule: one exact alert name of Bitdefender's EDR, only when Milepost's own Windows Agent
(`C:\Program Files\8 West IT\Agent\EightWestAgent.exe`) started the program, for chosen connected
clients. It is limited to Milepost's own Agent so Milepost can ask Bitdefender to make no new
threat from false alarms caused by scripts, tasks and commands run through Milepost, without asking
it to ignore the same alert when an attacker or another program triggers it. Milepost offers no
exclusion on a threat when an antivirus part raised an alert on a program Milepost's Agent started,
also when alerts of Bitdefender's EDR are beside it. Because Bitdefender usually reports only the
parent's file name, Milepost recognizes a flagged program started by its Agent when the parent is
either the whole path or `EightWestAgent.exe` alone (unless the threat tells of
`EightWestAgent.exe` in another folder, when only the whole path counts). The rule sent to
Bitdefender always names the whole path, so it asks Bitdefender nothing about another program,
though it still applies to that alert whenever Milepost's own Agent sets it off for the chosen
clients. While Bitdefender does not give the folder of every program named `EightWestAgent.exe` in
the threat, the card says "may have set off" (or "may have started" for an antivirus alert) and,
when alerts are offered, both the threat page and `bitdefender_exclude.php` warn "Bitdefender
doesn't give the folder of every program named EightWestAgent.exe here. One may be another program
with that name. If you can't rule that out, treat this threat as a real one: an exclusion would not
stop that program's alerts, but it would hide this alert whenever Milepost's own Agent sets it off,
for every client you choose." When `EightWestAgent.exe` runs from another folder, both pages also
show "A program named EightWestAgent.exe, like Milepost's own Agent, runs here from another folder.
Treat this threat as a real one." beside any alert that can still be excluded. An alert name must
also be complete and contain no characters forbidden in a rule (no `<`, `>`, `'`, `"`, `*`, `?` or
`…`, and at most 200 bytes). On a threat page (`bitdefender_threat.php`), once live details load,
an administrator sees the **False alarm from Milepost?** card:

- If one or more alerts fit, the card says "Milepost's own Agent set off an alert here. If it was
  your own script or task, you can ask Bitdefender to make no threat from it." (with "may have set
  off" when Bitdefender does not give the folder of every program named `EightWestAgent.exe` in the
  threat, and "N alerts" when more than one fits) and offers **Exclude this alert…** (or **Exclude
  an alert…**), which opens `bitdefender_exclude.php`, with the warning above when Bitdefender does
  not give the folder of every program named `EightWestAgent.exe` in the threat or names
  `EightWestAgent.exe` in another folder. The link at the bottom of the card reads **Excluded
  alerts**.
- If a program named `EightWestAgent.exe` runs from another folder and nothing fits, it says "A
  program named EightWestAgent.exe, like Milepost's own Agent, runs here from another folder. Treat
  this threat as a real one. Milepost excludes nothing here."
- If an antivirus part raised an alert on a program Milepost's own Agent started (also when alerts
  of the EDR are beside it), no exclusion is offered. Without the folder warning, the card says
  "Bitdefender's antivirus raised this alarm, on a program that Milepost's own Agent started.
  Milepost can't exclude it: an exclusion covers only alerts of Bitdefender's EDR, not those of its
  antivirus.", then "If it was your own script or task, set the threat to False positive in
  GravityZone.", then "If the alarm comes back every time that script or task runs, switch it off."
  When Bitdefender does not give the folder of every program named `EightWestAgent.exe` here, the
  first paragraph uses "may have started" instead of "started" ("Bitdefender's antivirus raised
  this alarm, on a program that Milepost's own Agent may have started. Milepost can't exclude it:
  an exclusion covers only alerts of Bitdefender's EDR, not those of its antivirus."), followed by
  the highlighted warning "Bitdefender doesn't give the folder of every program named
  EightWestAgent.exe here. One may be another program with that name. If you can't rule that out,
  treat this threat as a real one.", and then the same two paragraphs ("If it was your own script
  or task, set the threat to False positive in GravityZone." and "If the alarm comes back every
  time that script or task runs, switch it off."). The link at the bottom of the card reads **See
  the alerts that are excluded now** (as on every card where no alert can be excluded, instead of
  **Excluded alerts**).
- If an alert's name cannot be used, it says "Milepost's own Agent set off an alert here, but
  Milepost can't exclude it: Bitdefender gives its name cut short, or with characters that a rule
  can't have. Use GravityZone for it." (with "may have set off" when Bitdefender does not give the
  folder of every program named `EightWestAgent.exe` in the threat).
- If Bitdefender's answer has parts missing or does not say what started a program, it says
  "Milepost can't tell whether its own Agent started a program that set off an alert here:
  Bitdefender's answer about this threat doesn't say everything. Look in GravityZone."
- If the answer is complete without Milepost's Agent starting a flagged program, it says
  "Milepost's own Agent did not start a program that set off an alert here, as far as Bitdefender
  says. Milepost can exclude only alerts from programs that its Agent started. For anything else,
  use GravityZone."

`bitdefender_exclude.php` reads the threat live from Bitdefender when opened and again on submit,
taking the alert name from Bitdefender's answer rather than from the form or URL (if no alert can
be excluded, it shows the same text as the card). Like the threat page, it is drawn without Westy
scripts. The administrator chooses one alert (if more than one fits) and ticks 1 to 100 connected
clients (the threat's client starts ticked; the Security Gateway checks every chosen client again
and refuses the whole rule if any client fails), then presses **Exclude this alert**. If an active
rule of Milepost's shape already covers that alert for all chosen clients, nothing changes
("<alert> was already excluded for these clients. Nothing was changed.").

Before an administrator presses **Exclude this alert**, **What changes** on
`bitdefender_exclude.php` states:

- "For all computers of the clients you tick, Milepost asks Bitdefender to make no new threat from
  this alert when Milepost's own Agent started the program. That covers scripts, tasks and commands
  you run through Milepost."
- "This covers only alerts of Bitdefender's EDR. If its antivirus raises the alarm too, a threat
  still comes."
- "Bitdefender still reports this alert when any other program sets it off. It still reports every
  other alert."
- "If someone misuses Milepost to run something harmful, this alert will not warn you."
- "The threat you came from stays as it is. Close it in GravityZone."

**The page with all exclusions.** **Excluded alerts** (`bitdefender_exclusions.php`, subtitle
"Alerts that Bitdefender's EDR is asked not to turn into threats.", linked from **Protection →
Threats**, from a threat's **False alarm from Milepost?** card, from `bitdefender_exclude.php`,
and — when **Threats** is off — from "What Milepost can and can't do with Bitdefender" on
**Protection**) reads every exclusion rule live from Bitdefender ("Asking Bitdefender for its
exclusions…", or **Show the exclusions** without JavaScript; then "Read from Bitdefender at HH:MM
UTC."). A list that cannot be read completely is never shown as empty ("This does not mean that
there are none."). Any open exclusion add or removal appears at the top while it is unsettled. The
page splits rules into two sections:

- **Alerts from Milepost's own Agent**: rules matching Milepost's shape (including any created with
  that shape in GravityZone), introduced with "Each one asks Bitdefender to make no threat from its
  alert when Milepost's own Agent started the program. That covers only alerts of Bitdefender's
  EDR. Alerts of its antivirus still become threats." (when empty and **Threats** is on: "No
  exclusions. An administrator can exclude an alert of Bitdefender's EDR on the page of a threat
  that Milepost's Agent set off."). Each rule shows the alert name, a **Switched off** tag if
  inactive or a **Has no effect** tag if active and its alert name begins with `Illusion.`, and the
  clients covered.
- **Other exclusions in GravityZone**: all other rules in GravityZone, read-only here, showing the
  rule name (or "Exclusion without a name"), **Switched off** if inactive or **Has no effect** if
  active and its alert name begins with `Illusion.`, clients or tags, alert, description and rule
  criteria.

Any active rule in either section whose alert name begins with `Illusion.` (a HyperDetect antivirus
alert) carries the **Has no effect** tag with "Bitdefender's antivirus (HyperDetect) raises this
alert. An exclusion covers only alerts of Bitdefender's EDR, so Bitdefender still makes threats
from this one." below it. Only an administrator viewing a rule that can be removed here also reads
"You can remove it." at the end of that sentence ("Bitdefender's antivirus (HyperDetect) raises
this alert. An exclusion covers only alerts of Bitdefender's EDR, so Bitdefender still makes
threats from this one. You can remove it.").

**What can be removed here, and what only in GravityZone.** An active administrator can remove a
rule under **Alerts from Milepost's own Agent** (even if someone added it in GravityZone) as long as
it does not also name a client that is not in this Milepost tenant. Before removing it, Milepost
reads the live list from Bitdefender again. Two kinds of rules can only be changed or removed in
GravityZone:

- Every rule under **Other exclusions in GravityZone** ("Someone added these in GravityZone.
  Milepost only shows them. Change or remove them there."; if submitted directly, "This exclusion
  was not made in the way Milepost makes them. Remove it in GravityZone.").
- Any rule under **Alerts from Milepost's own Agent** that also includes a client not in Milepost
  ("It is also for a client that is not in Milepost. Remove it in GravityZone.").

**Removing one of two leaves the other.** Bitdefender can hold more than one active rule of
Milepost's shape for the same alert. Removing one rule deletes only that rule and leaves any other
active rule in place. Before removing an active rule marked **Has no effect**, the confirmation says
"This exclusion has no effect. Bitdefender reports the same as before when you remove it." (and
shows no overlap notice). For any other active rule, when another active rule still covers some or
all of the same clients for that alert, the removal confirmation warns "Another exclusion in this
list is for the same alert. It stays, so the alert stays excluded for <clients>." and lists only
the remaining clients (if any) with "After that, Bitdefender can report this alert again for
<clients>." If the rule is already **Switched off**, the confirmation notes "It is switched off, so
Bitdefender reports the same as before when you remove it."

Exclusion rules have no receipt at the Security Gateway: Bitdefender's live exclusions list is the
truth. If the response to adding or removing a rule is lost, Milepost checks the live list in the
background without resending and stops asking after 15 minutes (settling as unknown with "The
exclusion does not show in the list at Bitdefender." or "The exclusion is still in the list at
Bitdefender.").

## Change a Bitdefender module on a computer

When `security_gateway.customer_modules_enabled` is on for a tenant, an active tenant administrator
can see Bitdefender's live module list on a Windows computer and, when it is safe, switch one
Bitdefender module at a time on or off on a Windows workstation. Only administrators can open this
page; technicians and other roles do not see the card and receive HTTP 404 ("Computer not found.")
from `bitdefender_agent.php`.

**On nearly every computer, nothing can be switched here.** Bitdefender reports **Off** both for a
module that is off in the applied policy and for one that is not installed. Sending a change sends
the whole module list, and a module sent as off can be uninstalled. So Milepost offers a change of
one module only while every other standard module is reported **On**. The 12 standard modules are
all 16 except the four extras (**Encryption**, **Update management**, **Integrity monitoring** and
**Container protection**). On nearly every computer, **User control**, **Device control** or
**Power user** is off, so there is no switch. To change a module on those computers, use
**Reconfigure agent** in GravityZone, which can add or remove single modules.

**Where.** On a Windows computer's page (`agent.php`, under the **Run** tab), the **Bitdefender on
this computer** card appears below **Bitdefender protection** (and **Network**, when isolation is
on). It asks Bitdefender nothing on page load: it lists what is enabled ("See its modules",
"collect logs", "uninstall") or the latest still-open change or Agent work, and links through
**Open Bitdefender on this computer** to `bitdefender_agent.php`. Opening `bitdefender_agent.php`
loads at once and asks Bitdefender live ("Asking Bitdefender about this computer. This can take a
minute…", or **Show it** without JavaScript). **What is on is always Bitdefender's live answer**
("What Bitdefender reported at HH:MM UTC for ….", followed by "Off can also mean that a module is
not installed." whenever any module is reported **Off**), never a saved status. While another
change or Agent work on the page is under way, the list is hidden ("The list of modules comes back
when the work on this page is over. The page updates by itself; you can leave it and come back.").
While an uninstall is open at Bitdefender, and once Bitdefender or Milepost's Agent has confirmed
it, the **Modules** section is hidden. If it ends without either confirming it, the section comes
back.

**What is shown.** Under **Modules**, the table lists all 16 Bitdefender modules in the Security
Gateway's order with **State** (**On**, **Off** or **Not known**): Antimalware, Advanced threat
control, Anti-exploit protection, Network attack defense, Firewall, Content control, Antiphishing,
Traffic scan, User control, Device control, EDR sensor, Power user, Encryption, Update management,
Integrity monitoring and Container protection. Only six of them can be switched in Milepost:
**Advanced threat control**, **Anti-exploit protection**, **Network attack defense**, **Firewall**,
**Device control** and **EDR sensor**.

- **When no changeable module can be changed safely** (which is true on nearly every computer, and
  whenever the Security Gateway refuses with `modules_unreadable`), the table shows **Module** and
  **State** only, with no **Change** column and one note above it: "Milepost can't change this
  safely: it can't tell which modules are installed on this computer, so changing one could remove
  another. To change a module, use Reconfigure agent in GravityZone: it can add or remove single
  modules."
- **When exactly one of the six changeable modules is Off and every other standard module is On**,
  only that one module can be switched on. When it is offered and no earlier change is open, the
  note above the table says "Here you can only switch `<Module>` on. It is off, and changing any
  other module from here could remove it. To change another module, use Reconfigure agent in
  GravityZone: it can add or remove single modules." If that module cannot be offered or an earlier
  change is open, the general "Milepost can't change this safely: …" note appears instead. The
  **Change** column appears, and the other five changeable rows say "Can't be changed here now.
  Change it in GravityZone." The non-changeable rows keep their own reasons.
- **When all 12 standard modules are On** on a workstation and the Security Gateway allows changes,
  the **Change** column appears and any of the six changeable modules can be switched off.

Opening **Switch on…** or **Switch off…** shows what the computer gains or loses (switching
**Firewall** off notes to check that Windows Firewall is on; switching **EDR sensor** off notes
"Milepost then gets no more threats from this computer."; switching any module off notes "It stays
off until someone switches it on again."), then **Switch `<Module>` on** or **Switch `<Module>`
off**. Before sending, Milepost re-reads Bitdefender live (and the client's plan when switching
**EDR sensor** on) and refuses without sending if the computer moved to another client, linked to
another Bitdefender record, changed its Bitdefender name, or any module changed from what the
person saw ("By now the modules at Bitdefender are not as you saw them. Nothing was sent. Look at
them again before you change one."). Each drawn form carries a one-time key so submitting it again
never sends the change twice.

**Why some modules can't be changed here:**

- **Antimalware:** "Milepost never changes this one. Without it the computer would have no
  protection."
- **Power user:** "With it on, the person at the computer could change protection settings. Change
  it in GravityZone." Milepost blocks it even if the Security Gateway allows it.
- **Content control**, **Antiphishing**, **Traffic scan** and **User control:** "This belongs to
  Bitdefender's web protection. Change it in GravityZone." **Content control** stands for the web
  protection and is not changed here.
- **Encryption**, **Update management**, **Integrity monitoring** and **Container protection:**
  "This is a paid extra, or not meant for this kind of computer. Change it in GravityZone." Whether
  any of these four is on or off does not hold another module back.
- **EDR sensor (switching on only):** Milepost reads the client's Bitdefender plan through the
  provisioning identity. If the plan cannot be read, it says "Milepost doesn't know the client's
  Bitdefender plan, so it can't tell whether EDR is included." If the plan is not **Secure Plus**,
  **Secure Extra** or **Secure Unified**, it says "EDR can only be switched on here with the Secure
  Plus, Secure Extra or Secure Unified plan. This client has another plan." Switching **EDR sensor**
  off does not require reading the plan.
- **State is Not known:** "Bitdefender doesn't say whether this is on." A standard module in state
  **Not known** also blocks changing any other module as unsafe.
- **Unsafe to change and Gateway refusals:** Whenever another standard module is **Off** or **Not
  known**, Milepost refuses the change with `modules_unreadable` ("Milepost can't change this
  safely: it can't tell which modules are installed on this computer, so changing one could remove
  another. To change a module, use Reconfigure agent in GravityZone: it can add or remove single
  modules."). The Security Gateway refuses the same with `modules_unreadable` before anything is
  sent. It also refuses with `modules_unreadable` for other things it cannot prove (the scan
  engine, licensed extras, PHASR, or a relay or Exchange role). The Security Gateway can also mark
  one module not changeable ("The Security Gateway doesn't allow a change of this module.") or
  disable module changes for the tenant ("Changing modules is switched off at the Security Gateway
  for your company."). Because the Security Gateway checks more when a change is sent, a change
  that was offered can still end as "…: not done. Milepost can't change this safely: it can't tell
  which modules are installed on this computer, so changing one could remove another. To change a
  module, use Reconfigure agent in GravityZone: it can add or remove single modules." Nothing was
  changed then.

**Servers.** A computer counts as a server if either Bitdefender or Milepost's own operating system
name says it is a server. Every changeable module is blocked on a server ("Modules are not changed
on a server here, because Bitdefender may ask for a restart. Change them in GravityZone.").

**What Bitdefender may change besides.** Every module review warns of two side effects:

- "With this change Bitdefender also updates its agent on this computer to the newest version."
- "The computer may ask for a restart."

The Security Gateway receipt also records every module's state before and after the change. Once a
change settles with both readings, Milepost shows "Bitdefender reported before and after: …." If any
other module changed state without being asked, the page highlights **"Changed too, although nobody
asked for it:** …. If that is not wanted, change it back in GravityZone." When the Gateway settles
a change as `failed` for `other_modules_changed`, the result says "…: done, but not only that.
Other modules changed too. Compare what was on before and after."

**When the outcome is not known, and the 30-day hold.** While a module change is still open
("…: it is not known yet whether this was done. Milepost keeps asking, and doesn't send it again."),
Milepost holds any offered module button on the page ("Milepost does not know yet whether the
change above was done. You can change a module again when it does." / "Waiting for the change
above.") and never resends the request. The Gateway follows a computer change for up to 24 hours;
Milepost stops asking after 25 hours and settles it as unknown ("…: Milepost could not find out
whether this was done."). Because Bitdefender may still carry out that change later (for example
when an offline computer comes back on), changing a different module would send an outdated module
list and could undo it. Once an unknown module change settles — as long as the page would not
refuse that module as unsafe now — the page shows: "If the list doesn't show this change, ask for
the same one again: `Switch <Module> on/off`. Until Bitdefender shows it, for up to 30 days,
another module can be refused here, because this change may still be carried out."

- The way out is to check the live list and, if the change is not shown and the page still offers
  it, ask for the **same** change again. If even the same change is refused, the earlier task is
  still waiting for the computer: try again later, or stop it in GravityZone.
- If an administrator asks for a **different** module during those 30 days and the Gateway refuses
  it (`in_progress`), Milepost keeps showing the earlier unknown change above that refusal so the
  administrator can see which exact change to repeat. Once the 30 days pass (or no earlier unknown
  change is waiting), an old refusal shows "Another change was still open at Bitdefender then, or an
  earlier one could still be carried out. If the list does not show this one and you still want it,
  ask for it again."
- The page does not ask anyone to repeat a change that it would now refuse as unsafe
  (`modules_unreadable`). For such a module, it omits the prompt to ask for the same change again
  on a settled unknown change, and an `in_progress` refusal shows only "Another change was still
  open at Bitdefender then, or an earlier one could still be carried out." In the module list,
  Milepost also shows the unsafe notice instead of asking to repeat an open change.

**When Bitdefender has two records of a computer.** When Bitdefender was installed again,
Bitdefender keeps the earlier record beside the new one and can go on calling the earlier record
online for up to an hour after its program is gone. For switching modules, collecting logs,
uninstalling and cutting off/reconnecting, Milepost looks up the computer's proven linked records in
the client's current saved computer list (`mp_bd_isolation_latest()` in
`portal/lib/bitdefender_isolation.php`) and acts only on the single record proven to be the one the
computer has now. One linked record beats another only when Bitdefender reports a last-seen time for
the other record AND either:

- Bitdefender last saw this record later than the other, and the other is not the only one
  Bitdefender calls online; or
- Bitdefender gives no last-seen time for this record, calls only this record online (not the
  other), and its online contact time is more than 1 hour after the other record's last-seen time.

A record is chosen only if it beats every other linked record of the computer. Whenever Milepost
cannot prove which record is current, it does nothing and shows "Bitdefender has more than one
record of this computer, and Milepost can not tell which one is current. Use GravityZone." Then
GravityZone is the way.

## Collect Bitdefender's logs from a computer

When `security_gateway.customer_logs_enabled` is on for a tenant (with `file_transfer` on and
`bitdefender_agent_work` present), an active tenant administrator can collect Bitdefender's support
logs from a Windows computer under **Bitdefender's logs** on `bitdefender_agent.php`. The computer's
Milepost Agent must support PowerShell jobs and file transfers. The person at the computer can go on
working, and the administrator can leave the page once started: the page advances a requester's own
collection every 10 seconds while open, and the five-minute status refresh job advances every open
collection in the background.

**Folder on the computer.** `C:\Program Files\8 West IT\BitdefenderLogs`. Milepost's Agent checks
that `C:\Program Files`, `C:\Program Files\8 West IT` and `BitdefenderLogs` are ordinary folders
(never links) and that `BitdefenderLogs` has protected permissions owned by and allowing only
`SYSTEM` and `Administrators`. If an existing folder is a link or allows other users, Milepost
leaves it alone and stops immediately so a person can check the computer. Each new collection
empties, deletes and recreates `BitdefenderLogs` before Bitdefender runs.

**Steps in order:**

1. **Prepare the folder (Milepost's Agent):** Runs a fixed PowerShell script (queued via polling in
   the requesting administrator's name and checked by SHA-256) that recreates
   `C:\Program Files\8 West IT\BitdefenderLogs` empty and checks free disk space. If drive `C:` has
   less than 1 GB free, the collection stops ("The computer has less than 1 GB of free space, and
   logs could fill it.").
2. **Collect logs (Bitdefender):** Milepost checks the computer live and sends one `collect_logs`
   request through the Security Gateway (using a stable key for this step so it is never sent
   twice). Bitdefender collects its logs into `BitdefenderLogs`. This can take several minutes.
3. **Find the file (Milepost's Agent):** Runs a fixed script that rechecks the folder, finds the
   newest ordinary file directly inside `BitdefenderLogs` (skipping links and subfolders), confirms
   no program still holds it open, and returns its name and size. An empty file is retried; a file
   over 100 MB stops here without copying.
4. **Copy the file (Milepost's Agent / File transfer):** Starts a normal administrator `file_pull`
   transfer in the requesting administrator's name to copy the file into Milepost's private transfer
   storage.
5. **Delete the copy on the computer (Milepost's Agent):** Once Milepost holds the verified file, a
   fixed script deletes that exact file from `BitdefenderLogs` and the collection finishes ("Milepost
   has the logs."). If the copy on the computer cannot be deleted (see **How long Milepost keeps
   trying** below), the collection still finishes and shows "A copy is still on the computer,
   because it could not be deleted: …. Delete it there, or collect the logs again: that empties the
   folder."

**Who can download, and for how long.** Only the administrator who asked for the logs can download
the file, for **24 hours** from when the file transfer began ("You can download it until …. Then
Milepost deletes it."). After 24 hours Milepost deletes the stored file ("Milepost had the logs and
deleted them after 24 hours. Collect them again if you still need them."). Another administrator
viewing the page sees "Only … can download it, until …. Ask … for the file, or collect the logs
again yourself." If `file_transfer` is turned off while a file is waiting, it cannot be downloaded
until file transfer is on again. If the same administrator starts a newer collection while an
earlier file of theirs is still within its 24 hours (and file transfer is on), the earlier download
button stays available ("The logs you collected before are still here too:").

**When the computer is off, the file is too big, or the transfer fails:**

- **Computer is off or offline:** Waiting for the computer is not a failed try. An offline
  computer can still start a collection ("Bitdefender says that the computer is offline now, so it
  begins when it is back."). On Agent steps, Milepost does not queue a job while the computer is
  offline, and waits until it is back. On the Bitdefender step, if Bitdefender refuses because the
  computer is offline, Milepost waits and asks again later. If the computer goes offline partway
  through copying the file, Milepost waits for it to come back without using up a try or the
  transfer-slot wait (see **How long Milepost keeps trying** below).
- **File is too big:** The file transfer limit is **100 MB**. A larger file ends as "The file with
  the logs is too big for Milepost to copy. The limit is 100 MB." Milepost leaves the file on the
  computer and shows its exact path (`C:\Program Files\8 West IT\BitdefenderLogs\…`) and size with
  "You can copy it yourself in a remote session. Copy it first: collecting the logs again deletes
  this file from the computer."
- **Transfer fails:** If another transfer is running, Milepost's transfer store is full, or file
  transfer is off when copying begins, Milepost waits and tries again while the computer is online
  before failing (see **How long Milepost keeps trying** below). An online failure partway through
  copying is tried again. A refused file name, missing/unreadable file, cancelled transfer or
  deactivated administrator ends immediately. Whenever a collection fails after our Agent found a
  non-empty file, the file stays in `BitdefenderLogs` and the page gives its path and size so you
  can copy it in a remote session before collecting again.

**How long Milepost keeps trying.** A collection gives up **7 days** after it was started if it has
not finished ("Milepost did not get the logs. It was not done within 7 days."). Within those 7 days:

- **Computer off or busy:** The five-minute job looks again until the computer is back. Waiting for
  the computer is not a failed try. Only a script that it had already begun and never answered
  counts as one.
- **Preparing, finding and copying:** Up to **3 attempts in all**, with the next runs of the
  five-minute job, except unsafe folder links/permissions, low disk space, a refused file name, a
  missing or unreadable file, a cancelled transfer or a deactivated administrator, which fail at
  once.
- **Asking Bitdefender:** When Bitdefender or the Gateway cannot be asked (or another change is in
  progress or evidence is stale), up to **15 attempts**, one with each run of the five-minute job,
  which is about 70 minutes. Once sent, Bitdefender's task receipt is followed for up to 25 hours
  (the Gateway follows for 24 hours).
- **All places for file transfers taken (or storage full, or file transfer off):** Milepost tries
  again with each run of the five-minute job, for about **30 minutes** while the computer is online.
- **Deleting the copy on the computer:** Up to **3 attempts in all**, and at most **24 hours** from
  when that began. After 3 failed attempts the file can still be downloaded until its own 24 hours
  are over. After 24 hours without deleting it (the computer stayed off), Milepost's own file has
  expired by then. Both show the notice about the copy that is left.
- Archiving the computer, moving it to another client, or removing the requester's administrator
  role stops the collection at once.

## Uninstall Bitdefender from a computer

When `security_gateway.customer_uninstall_enabled` is on for a tenant (and `bitdefender_agent_work`
is present), an active tenant administrator can ask Bitdefender to uninstall its agent from a
Windows workstation under **Uninstall Bitdefender** on `bitdefender_agent.php`. Milepost never sends
a second uninstall after one that was sent, or may have been sent, for this computer. One that was
refused or failed can be asked for again.

**What is checked first.** Both when the page loads and again live right before sending, Milepost
checks the computer (including earlier or archived enrollments linked by Bitdefender records or
physical bindings) and refuses to uninstall when any of these holds:

- **Server or unknown Windows edition:** Only Windows desktop workstations are allowed ("Milepost
  can't uninstall Bitdefender from a server yet. Ask 8 West if it has to be removed." or "Milepost
  doesn't know yet whether this computer runs Windows for desktops or for servers. Keep it online
  until its Windows version shows on its page. Then open this page again.").
- **Open installation:** An installation on this computer is still open or unproven.
- **Paid order:** A paid Secure Plus order protects this computer or an earlier enrollment of it
  ("This computer has a paid Secure Plus order. The client may go on paying for it after an
  uninstall, and Milepost can't end the order. Ask 8 West before you remove the protection.").
- **Included place and replacement:**
  - If this computer is the **new** computer of an open replacement, finish that replacement or wait
    15 minutes for an unstarted record to expire first.
  - If Milepost cannot tell for certain whether this computer holds an included place, or its
    included place is not yet confirmed at the Security Gateway, uninstalling is refused.
  - If this computer holds a confirmed included place and
    `security_gateway.customer_uninstall_moves_enabled` is off, Milepost refuses ("This computer has
    the client's included protection. Remove Bitdefender on the computer itself. The protection can
    move to another computer only while Bitdefender still has its record of this one, and an
    uninstall from here could delete that record. The installation page of the new computer shows
    the next steps.").
  - When `customer_uninstall_moves_enabled` is on, a replacement computer must be recorded first
    (otherwise Milepost refuses with **Record replacement** instructions and a link to **Computers
    of this client**). Uninstalling is also refused if that replacement's installation already
    started or if the recorded replacement computer already received Bitdefender or a paid order
    in another way.
- **Live Gateway check or changed state:** Bitdefender must also allow the uninstall, and nothing
  about the computer's client, Bitdefender record, Bitdefender name, paid orders, included place,
  replacement or old-record warnings may change between opening the page and submitting ("What
  Milepost knows about paid orders and included protection has changed since you opened this page.
  Read it again before you uninstall Bitdefender. Nothing was sent.").

**Warnings in the form and the typed name.** The form warns that Bitdefender will no longer protect
the computer and nothing takes its place by itself, that the client's bill in Coastmark does not
change (Coastmark counts computers in Milepost, not Bitdefender), and that an uninstall cannot be
undone here (only reinstalled).

- **Warning about a computer whose record staff called an old one:** If staff previously answered
  **It is an old record** for a Bitdefender record of this computer, and another computer of this
  same client (or an earlier enrollment of it) linked to that record has a paid Secure Plus order or
  an included place, Milepost cannot tell whether both are the same physical computer or two
  computers that merely shared a name. The form does not block automatically; instead it warns:
  **"Staff called a record of … at Bitdefender an old one of this computer. It has a paid Secure
  Plus order.** If both are the same computer, don't uninstall Bitdefender here. Ask 8 West first."
  (or **"It has, or may have, the client's included protection."**). Verify whether both are the
  same physical computer before continuing; if they are the same computer, stop and ask 8 West first
  so the client is not left paying for an unprotected computer or losing an included place. (Entries
  of other clients are never named here.)
- **Typed name:** To submit, the administrator must type the computer's exact name at Bitdefender
  (letter case does not matter; spaces at the ends are trimmed) under **Type the computer's name to
  confirm:** and press **Uninstall Bitdefender**. A mismatch sends nothing ("The name you typed is
  not …. Nothing was sent.").

**How removal is confirmed.** Once sent, the page shows two separate lines — **At Bitdefender:** and
**On the computer:** — because Bitdefender's answer and the computer itself can disagree:

- **Bitdefender** may confirm that it removed the computer from the client's list and created the
  uninstall task (an offline computer still gets that task later), or Bitdefender **may never
  confirm** the uninstall (its receipt settles as unknown after 24–25 hours) and **can go on listing
  the computer** for a while.
- **Milepost's Agent decides "Removed".** Without waiting for Bitdefender to confirm, the
  five-minute status refresh job starts a read-only PowerShell check on the computer for any sent,
  unknown or done uninstall (within 30 days). Our Agent looks for the Bitdefender Endpoint Security
  registry key (64-bit and 32-bit views) and the `EPSecurityService` and `EPIntegrationService`
  services — never taking an unreadable check as removed. While Bitdefender is still installed (or a
  check fails temporarily), Milepost checks again every 5 minutes during the first hour, then every
  hour, for up to 7 days, waiting automatically while the computer is offline. When our Agent finds
  neither the key nor either service, the check ends as **Removed** with the time the computer
  finished the check.

**What each heading on the page means:**

- **Being uninstalled:** Milepost is sending the request or Bitdefender is still running it, and our
  Agent has not found the program gone yet.
- **Removed:** Milepost's Agent looked on the computer and did not find Bitdefender there any more,
  and Milepost has a current list of this client's computers from Bitdefender with no newer sighting
  of this computer's name since.
- **Was removed:** Milepost's Agent found Bitdefender gone, **but** either Milepost has no current
  list of this client's computers from Bitdefender ("Milepost has no current list of this client's
  computers at Bitdefender, so it can't tell whether Bitdefender was installed again since."), or
  Bitdefender has seen an unlinked computer with this name since ("Bitdefender has seen a computer
  with this name since. If Bitdefender was installed here again, link that record on the page of
  this computer."). If a linked record of this computer is seen by Bitdefender again (or called
  online more than 1 hour after removal for the uninstalled record), or Bitdefender is installed
  again from Milepost, the earlier uninstall no longer applies.
- **Removal not confirmed yet:** Bitdefender's request is no longer `sending`/`running` (for example
  it is `done` or `unknown`), our Agent has not found Bitdefender gone yet, and Milepost is still
  checking (either Bitdefender's receipt is still open or our Agent's check is still open).
- **Removal not confirmed:** **Final.** Milepost has stopped checking — Bitdefender's receipt is no
  longer open and our Agent never confirmed removal (for example, 7 days ran out, the requester
  stopped being an administrator, or the Agent could not run the check). **A person must look on the
  computer itself** to verify whether Bitdefender is still installed. If Bitdefender did not confirm
  it either, the page says "Neither Bitdefender nor Milepost's Agent could confirm that Bitdefender
  is gone." If Bitdefender confirmed its side, the page says "Treat this computer as unprotected
  from now on."
- **No heading, but "Uninstall Bitdefender: not done. …":** the uninstall was refused or failed.
  When the checks still allow it, the form is there again and an administrator can ask once more.

**What comes next:**

- **Ordinary computer:** Once the page says **Removed** (or after you confirm on the computer that
  it is gone), use **Install Bitdefender again** if the computer needs protection again. Remember
  that Coastmark billing does not change until the computer itself is removed from Milepost.
- **Included place with a recorded replacement:** Wait until the page says **Removed** (or confirm
  on the computer), then follow the link to **the replacement on …** on the new computer's
  installation page. Whoever recorded the replacement presses **Install replacement** there (if the
  15-minute review has expired or the installation failed, record the replacement again first —
  anyone who may install can do that). While Bitdefender itself has not confirmed the uninstall, it
  may still list the old computer for a while and refuse **Install replacement**; try again later.
  Once the new computer shows **Protected**, press **Finish replacement** there — only then does the
  included protection move.
- **Included place without a replacement recorded:** The uninstalled computer cannot get the
  client's included protection back; open the installation page of the new computer and press
  **Record replacement**.

## What is written down and emailed

Every cut-off, reconnect, exclusion add, exclusion removal, module change, uninstall and Bitdefender
log-collection request is written to `bitdefender_actions` before Milepost sends anything to the
Security Gateway. Every log collection and post-uninstall removal check also has one row in
`bitdefender_agent_work` recording its step, reason, job and transfer references, and (for logs) the
file name and byte size. These tables hold no installer links, keys, log file contents or raw
provider error texts. The log file itself is only in Milepost's private transfer storage, for 24
hours.

Each Westy threat investigation writes one row to `westy_threat_diagnoses` recording the client,
computer, requester, incident reference and number, severity, state, reason, linked session ID,
matched Milepost job ID (if any), timestamps and email status. Its `threat` and `late` columns hold
the scrubbed threat copy and any buffered AI reply only while the row is open, and are cleared when
the row closes. The checks and final report stay in the linked Westy diagnostic session
(`westy_diag_sessions` and `westy_diag_probes`).

**Audit entries.** Changes and Agent work write these entries to the audit log:

- **`bitdefender_change_asked`** (with the person): written before Milepost calls the Security
  Gateway (for `collect_logs`, when the collection reaches the Bitdefender step). It records the
  administrator's user ID and request address (no address when the background job sends a log
  collection; `bitdefender_logs_asked` has it), the computer ID (for computer changes), the client
  ID (when a Milepost client applies), `change=` (`isolate`, `reconnect`, `exclusion_add`,
  `exclusion_remove`, `set_module`, `uninstall` or `collect_logs`), `state=sending`, for `set_module`
  `module=<name> to=<on|off>`, and for exclusions the alert name and client IDs (plus any unmapped
  company count).
- **`bitdefender_change_result`** (without a person): written once, in the same transaction that
  settles the `bitdefender_actions` row, with no user ID and no request address. Settlement may
  happen later in the background job or when another person opens a page, while
  `bitdefender_change_asked` already records who asked and from where (no address when the
  background job sends a log collection; `bitdefender_logs_asked` has it). It carries the same
  identifiers plus the final `state=` (`done`, `failed`, `refused` or `unknown`), `reason=` (if any)
  and `ref=` (receipt or rule reference, if any).
- **`bitdefender_logs_asked`** (with the person): written when an administrator starts a log
  collection (before the collection may wait for the computer or Bitdefender), recording the
  administrator's user ID, request address, computer ID, `client=` and `work=`. (A post-uninstall
  removal check writes no separate asked entry because the uninstall already wrote
  `bitdefender_change_asked`.)
- **`queue_job`** (with the requesting administrator): written each time Milepost's Agent queues one
  of the fixed PowerShell scripts, with `type=powershell via=poll job=<id> bitdefender_step=<step>`
  (`prepare`, `find`, `clean` or `check`).
- **File transfer entries:** copying and downloading a collected log file write Milepost's standard
  transfer entries (`file_transfer_request`, `file_transfer_result`, `file_transfer_download`, and
  `file_transfer_refused` if refused) in the requesting administrator's name, with transfer ID,
  `direction=pull`, outcome, byte size, SHA-256 and remote path.
- **`westy_threat_started`** (with the person): written when staff ask Westy to investigate a
  threat, recording the requester's user ID, request address, computer ID, `diagnosis=<id>`,
  `client=<id>` and `incident=<number|unknown>`.
- **`westy_threat_stopped`** (with the person) and **`westy_threat_finished`** (without a person):
  written once when an investigation closes. `westy_threat_stopped` records the person and request
  address for a **Stop** click (`state=stopped reason=stopped`); `westy_threat_finished` is written
  by `cron/westy_workflow.php` with no user ID or request address for `done`, `failed` or
  background-stopped runs (including `reason=switched_off`). Both record the computer ID,
  `diagnosis=<id>`, `session=<id>` (if started), `state=`, `reason=` (if any) and `checks=<count>`.
- **`westy_threat_mail`** (without a person): written when an investigation's email settles to
  `sent`, `failed`, `unknown` or `no_address`, with computer ID, `diagnosis=<id> mail=<state>
  tries=<count>`.
- **Westy diagnostic session entries:** `cron/westy_workflow.php` and the session endpoints also
  write `assistant_diag_start` (with `diagnosis=<id>`), `assistant_diag` (each planner and
  independent-reviewer AI call, counted toward the requester's assistant rate budget),
  `assistant_diag_note` (refused or pending checks, errors and completion metadata),
  `assistant_diag_exec` (each dispatched check job and its script SHA-256 prefix), and
  `assistant_diag_abort` if stopped on `westy_diag.php`. When a check could not be sent, the audit
  line `probe dispatch failed/refused` ends with the class of the error in brackets, never its
  message. `RepairExecutionStaffRefused` there means that the computer or the person was refused.
  None of these entries records Bitdefender threat text, check output, Westy's report or echoed
  provider error text.

**One email to the tenant's alert address.** The five-minute status refresh job sends at most one
plain-text email per `bitdefender_actions` row to the tenant's configured alert email recipients
(nothing is sent if no recipients are configured). No email is sent for a refused request (nothing
was changed), for an exclusion that was already covered (nothing changed), or for a log collection
that failed before asking Bitdefender. Our Agent's own steps (`bitdefender_agent_work`: folder
preparation, file transfer, cleanup and removal check) do not send separate emails. For every other
change, the job claims and sends the email once the change settles — or after 15 minutes if the
change is still open (so the team is told even while a computer is off or the outcome is
unconfirmed). Sending is tried up to 3 times in all.

The email subject is `Bitdefender: <action>` (`Cut off from the network`, `Reconnect to the
network`, `Exclude an alert`, `Remove an exclusion`, `Switch <Module> on`, `Switch <Module> off`,
`Uninstall Bitdefender` or `Collect Bitdefender's logs`), with ` (other modules changed too)` when a
module change failed for `other_modules_changed`, ` (not done)` when failed for any other reason,
` (not done yet)` when still running, or ` (not confirmed)` when unknown or news is unavailable.
The body states the outcome (for `uninstall`, Bitdefender's side; for `collect_logs`, that
Bitdefender finished collecting and that the computer's page shows whether Milepost got the file),
what was asked for, the client or clients (or "not known in Milepost"), who asked for it, when it
was asked for, the warning "If nobody on your team did this, check who can sign in to Milepost as an
administrator.", and a link to `bitdefender_agent.php` (for module changes, uninstalls and log
collections), `agent.php` (for cut-off and reconnect) or **Excluded alerts** (for exclusions).

For a **Westy threat investigation**, `cron/westy_workflow.php` sends at most one plain-text email
to the tenant's configured alert email recipients once the investigation finishes or fails (nothing
is sent if no recipients are configured, if a person pressed **Stop**, or if investigating threats
was switched off while it was open). Clear pre-send failures retry up to 3 times; an uncertain send
outcome settles as `unknown` and is never resent. The subject is `Threat on <computer>: <result>`
(using Milepost's verdict label or `Westy did not finish`). The body carries only Milepost's own
fixed words and IDs — result, reason when unfinished, scrubbed client and computer names, incident
number and severity when known, Milepost's next-step note and a link to `bitdefender_threat.php` —
never Bitdefender's threat details, check output or Westy's report.

**Which time each text shows.** Milepost keeps three clocks distinct in UTC and names which one it
is showing:

- **Asked (`created_at`):** when the administrator submitted the request. Shown in the email
  (`Asked for at: <time> UTC`), on a repeated submission of the same form ("This form was already
  sent at <time> UTC, and nothing was sent again."), on a computer, threat or agent-action page
  ("Asked for by …, …." or "Asked for at <time> UTC."), and in an unconfirmed offline alert
  ("Offline — someone asked Bitdefender to cut it off from the network (<time> UTC), not
  confirmed.").
- **Confirmed by Bitdefender (`completed_at` on the Gateway receipt):** when Bitdefender confirmed
  a computer change, which can be earlier than when Milepost read the receipt. Shown in the done
  message and email ("Bitdefender confirmed it at <time> UTC."), on an active cut-off card or page
  ("Cut off from the network since <time> UTC"), and in a confirmed offline alert ("Offline — cut
  off from the network on purpose (<time> UTC).").
- **Seen by Milepost (`settled_at`):** when Milepost saw that the change had taken effect, used
  whenever there is no Bitdefender confirmation time (always for exclusions, which have no receipt,
  and for any computer change settled without `completed_at`). Every text says so explicitly:
  "Milepost saw it at <time> UTC. Bitdefender gave no time of its own." in the done message and
  email, "Cut off from the network (Milepost saw it at <time> UTC; when Bitdefender confirmed it is
  not known)" on the card and page, and "Offline — cut off from the network on purpose (Milepost saw
  it <time> UTC; when it was confirmed is not known)." in the offline alert.

Live page reads separately label the current check time ("Bitdefender's answer at HH:MM UTC." on
`bitdefender_isolate.php`, "What Bitdefender reported at HH:MM UTC for …." on
`bitdefender_agent.php`, and "Read from Bitdefender at HH:MM UTC." on `bitdefender_exclusions.php`).
Post-uninstall removal confirmation separately shows when Milepost's Agent finished its check on the
computer ("Removed. Milepost's Agent looked on … and did not find Bitdefender there any more.").

## Switching cutting off and excluding alerts on and off

Prerequisites: `security_gateway.enabled` is on, `security_gateway.customer_companies_enabled` is
boolean `true`, `security_gateway.customer_tenant_slugs` lists the allowed tenants, and the
five-minute status refresh cron (`/etc/cron.d/milepost-bitdefender-status-refresh`) is running.
Creating an exclusion from a threat page also requires `security_gateway.customer_incidents_enabled`
(**Threats**) to be on; viewing and removing exclusions on **Excluded alerts** works with
`customer_exclusions_enabled` alone.

Switch on in this order:

1. **Apply the migration:** apply `portal/db/migrations/2026-12-24_bitdefender_actions.sql` through
   the normal migration release. It adds the `bitdefender_actions` table and changes no existing
   table, trigger or switch.
2. **Security Gateway first:** enable the Security Gateway's matching isolation and/or exclusions
   switches for the tenant, and create a dedicated actions HMAC identity on the Security Gateway.
3. **Configure the dedicated key in `config.php`:** under `security_gateway`, set
   `customer_actions_key_id` and `customer_actions_hmac_secret` (32 to 256 bytes, no control
   characters, in protected `config.php` only). Both the key ID and the secret must be their own
   values and must not reuse the reader (`key_id` / `hmac_secret`), quick-scan (`action_*`),
   deployment (`deploy_*`), mapping (`customer_mapping_*`) or provisioning
   (`customer_provisioning_*`) credentials; reusing any of them keeps both switches off.
4. **Enable each switch on its own:** set `security_gateway.customer_isolation_enabled` and/or
   `security_gateway.customer_exclusions_enabled` to boolean `true` in `config.php`. Both default
   to `false` and are independent of each other.

Switch off in the opposite order: set `customer_isolation_enabled` and/or
`customer_exclusions_enabled` to `false` in `config.php` before turning off the Security Gateway's
side. Either switch can be turned off on its own.

**What still works while a switch is off.** Turning off `customer_isolation_enabled` or
`customer_exclusions_enabled` stops new requests and hides the pages (returning HTTP 404), but
leaves read-only follow-up working as long as the reader (`security_gateway.enabled`,
`customer_companies_enabled` and `customer_tenant_slugs`) and the Security Gateway remain on:

- The five-minute status refresh job keeps checking every request that is still open (using the
  reader key, never resending a change), settles it, writes `bitdefender_change_result` to the
  audit log, and sends its one email to the tenant's alert address (including the 15-minute notice
  for still-open requests).
- The status refresh job keeps checking settled isolated computers every 10 minutes, so a reconnect
  done in GravityZone still marks the cut-off as ended in Milepost.
- Offline alerts keep showing the cut-off message for computers that remain cut off in Milepost's
  record until Bitdefender confirms they are reconnected or the record no longer counts.

## Switching modules, logs and uninstall on and off

Prerequisites: `security_gateway.enabled` is on, `security_gateway.customer_companies_enabled` is
boolean `true`, `security_gateway.customer_tenant_slugs` lists the allowed tenants,
`portal/db/migrations/2026-12-24_bitdefender_actions.sql` is applied, the dedicated actions
credentials (`security_gateway.customer_actions_key_id` and
`security_gateway.customer_actions_hmac_secret`) are set in `config.php` without reusing any other
channel's key or secret, and the five-minute status refresh cron
(`/etc/cron.d/milepost-bitdefender-status-refresh`) is running.

Additional prerequisites for specific features:

- Switching **EDR sensor** on also needs the provisioning identity
  (`security_gateway.customer_provisioning_enabled` and its credentials) so Milepost can read the
  client's Bitdefender plan. Without it, EDR can still be switched off, and switching it on is
  refused.
- **Collecting logs** also needs `file_transfer.enabled` on (default `true` when omitted) and a
  private `file_transfer.storage_dir` outside the application and document roots.
- **Uninstalling an included place** also needs `customer_protection.enabled` and
  `customer_protection.replacement_enabled` on so a replacement computer can be recorded first.

Switch on in this order:

1. **Apply the migration:** apply `portal/db/migrations/2026-12-24_bitdefender_agent_work.sql`
   through the normal migration release. It adds `bitdefender_agent_work` and changes no existing
   table, trigger or switch. **Without `bitdefender_agent_work`, only modules are offered:**
   Milepost hides logs and uninstall even if their switches are `true`, because logs need that table
   and an uninstall could never be checked on the computer.
2. **Security Gateway first:** enable the matching modules, logs and/or uninstall switches on the
   Security Gateway for the tenant, and verify the dedicated actions HMAC identity is allowed to use
   them.
3. **Verify `file_transfer` (if enabling logs):** confirm `file_transfer.enabled` is boolean `true`
   or left out and `file_transfer.storage_dir` is present, writable and private.
4. **Enable each switch on its own in `config.php`** (under `security_gateway`, all default `false`
   and literal boolean `true` only):
   - `customer_modules_enabled`: show Bitdefender's live modules on a Windows computer, and switch
     one on or off on a workstation when safe.
   - `customer_logs_enabled`: collect Bitdefender's logs from one computer.
   - `customer_uninstall_enabled`: uninstall Bitdefender from one workstation (without an included
     place).
   - `customer_uninstall_moves_enabled`: also allow uninstalling a workstation that holds a client's
     included place once a replacement computer is recorded. **Turn this on only after a supervised
     test proves Bitdefender still answers for the removed computer's record**, because the Security
     Gateway moves an included place only while it can read that record. By itself it does nothing
     while `customer_uninstall_enabled` is `false`.

Switch off in the opposite order: set the switch(es) in `config.php` to `false` before turning off
the Security Gateway's side. Each switch can be turned off on its own. Turning off
`customer_uninstall_moves_enabled` alone stops uninstalling computers with an included place (the
replacement steps return to removing by hand first) while ordinary workstation uninstalls stay on.

**What still works while a switch is off.** Turning off `customer_modules_enabled`,
`customer_logs_enabled` or `customer_uninstall_enabled` hides that section and stops new requests of
that kind (with all three off, the card on `agent.php` is hidden and `bitdefender_agent.php` returns
HTTP 404). As long as the reader (`security_gateway.enabled`, `customer_companies_enabled` and
`customer_tenant_slugs`) and the Security Gateway remain on:

- The five-minute status refresh job keeps checking every open `set_module`, `uninstall` and
  already-sent `collect_logs` request (using the reader key, never resending), settles it, writes
  `bitdefender_change_result` to the audit log, and sends its one email to the tenant's alert
  address (including the 15-minute notice for still-open requests).
- For any uninstall already sent, the job still starts and runs the removal check on the computer
  until our Agent confirms `removed` or settles as `not_confirmed`.
- For an open log collection whose request was **already sent** to Bitdefender before
  `customer_logs_enabled` was turned off, the job still checks Bitdefender, finds the file, fetches
  it (while `file_transfer` is on) and deletes the copy on the computer — though the **Bitdefender's
  logs** section stays hidden until `customer_logs_enabled` is on again. An open collection that had
  **not** yet asked Bitdefender does not send a new `collect_logs` request while
  `customer_logs_enabled` is off; it keeps trying to ask until its attempts run out and ends as
  failed (see **How long Milepost keeps trying** under
  [Collect Bitdefender's logs from a computer](#collect-bitdefenders-logs-from-a-computer)).
- Turning off `file_transfer.enabled` while `customer_logs_enabled` stays on blocks new log
  collections and pauses downloading already-fetched files until file transfer is turned back on; an
  open collection that reaches copying waits while the computer is online until its wait runs out
  and then fails, leaving the file on the computer with its path shown (see **How long Milepost
  keeps trying** under
  [Collect Bitdefender's logs from a computer](#collect-bitdefenders-logs-from-a-computer)).

## Troubleshooting and rollback

| Symptom | Next action |
| --- | --- |
| "Not checked yet" | **Technician:** Wait a few minutes for the background job, or open one client (or **Packages**, **Licenses** or **Client setup**) and press **Check now**. If **Check now** says "This check takes a while, so it runs in the background. Look again in 5 to 10 minutes.", look again later. Opening a computer to install still runs a live check. **Operator:** Check that `/etc/cron.d/milepost-bitdefender-status-refresh` is installed (`grep -r bitdefender_status_refresh /etc/cron.d/`), inspect syslog tag `milepost-bitdefender-status-refresh` and `cron_heartbeat_check.php`, confirm `bitdefender_saved_status` and `bitdefender_saved_software` exist, and check `security_gateway` reader settings and tenant allowlists. |
| "The last try … failed" | **Technician:** The earlier saved answer stays visible while Milepost keeps trying. If the note names a part (such as "The last try to read the company list, …, failed: …" or "The last try to read the creation results, …, failed: …"), everything else on the page is still right. Wait for the retry or press **Check now** after a minute; do not reconnect the client for busy or slow answers. **Operator:** Check syslog tag `milepost-bitdefender-status-refresh` for `failed=` and `left=`, check Gateway reachability and Bitdefender rate limits or timeouts, and check `cron_heartbeat_check.php` (the job exits 1 if nothing at all was read for 30 minutes). Failing questions back off to 5, 10, 20, then every 30 minutes. |
| "Plan: not known yet" on **Client setup** | Only an administrator sees the plan line ("Plan: not known yet. You can save the EDR choice without it.") and its failed-try note beside **EDR for this client**; technicians do not see them. **Administrator:** You can save **EDR on** or **EDR off** without waiting (saving asks Bitdefender live), or press **Check now**. **Operator:** Check that automatic setup (`security_gateway.customer_auto_provision_enabled`) and the provisioning identity are enabled and allowlisted for the tenant (the background job asks for a client's plan only while automatic setup is on), and confirm the Security Gateway serves the customer subscription route and reaches Bitdefender. |
| "This check is older than usual" | **Technician:** The saved answer is still shown, but is older than 1 hour or twice its refresh interval, whichever is longer (and still under 24 hours; after 24 hours it says "That is too long ago to show."). Press **Check now** for that client or tab if you need fresher status now, or open a computer to run a live installation check. **Operator:** Check that `/etc/cron.d/milepost-bitdefender-status-refresh` is installed and running, run `cron_heartbeat_check.php`, and inspect syslog tag `milepost-bitdefender-status-refresh` for `left=` backlog, `failed=` backoff, `failed_tenants=`, or "Bitdefender status: the previous run is still working." lock delays, plus Gateway response times. |
| Client not linked or not connected | "This client is not linked to a Bitdefender company, or the link needs review. An admin links it in Protection.", "This client is not connected to Bitdefender. An admin connects it first." (with **Set up client**) and "This client is not connected to Bitdefender." appear only when that is certain. Verify onboarding, exact parent/customer and mapping, then refresh the verified catalogue. |
| Gateway busy, slow or out of reach | "Milepost is already checking Bitdefender for this client. Try again in a minute.", "Bitdefender took too long to answer for this client. Try again in a minute." and "Milepost could not reach Bitdefender for this client right now. Try again shortly." mean the client connection is fine. Nothing has to be linked again. Wait and try again. |
| Package problem or duplicate name | "The Bitdefender packages of this client changed, or two of them have the same name. Check them in GravityZone." appears when an installation cannot start, when a queued one waits (it goes out by itself once the packages are fine again), and when an installation ended because its package changed. Check the client's Windows packages in GravityZone. |
| No compatible package | Review the client's Windows package in GravityZone; confirm modules and removal behavior. |
| Update Milepost agent link | Opens that computer's Device details tab at Monitoring software version in Advanced device details. The destination remains available when the existing update button is unavailable; update eligibility is unchanged. |
| Old record under another client | "Bitdefender still lists a computer that may be this one, but not under this client. Check its current and previous names in Bitdefender. If you cannot identify the record, contact 8 West IT." Look the computer up in GravityZone, also under earlier names. If Bitdefender is still installed from the other company, uninstall it first. If the record is only a leftover, delete it in GravityZone. The account's own list follows with its next sync, a client's list within minutes. |
| Old record, report out of date | "Bitdefender information about this computer is out of date, so Milepost cannot tell whether it is already protected. Wait for the next sync." The report of the account's own company is late or incomplete. The next Gateway sync settles it; one runs every 15 minutes. |
| Old record cannot be checked | "Milepost could not check this computer's earlier Bitdefender record, so it cannot install yet. Try again shortly. If you still see this, contact 8 West IT." Check that the Gateway reaches Bitdefender, that the account and its scheduled sync are switched on, and that the account's own list has fewer than 500 records. The Gateway keeps every record of that list. |
| Job remains queued | Check that `portal/db/migrations/2026-12-22_bitdefender_install_recovery.sql` is applied; without it, Bitdefender jobs stay queued and no link is requested. Check agent presence, version and capability. If Milepost cannot check Bitdefender before sending the job, only that installation waits, 1 to 15 minutes between tries, while other work on the computer continues. The progress window shows why and adds "Milepost tries again by itself. Other work on this computer continues." |
| Ownership, mapping, review, role or approval changed | Resolve the assignment, package, match answer or role change and review a new installation; do not replay an old confirmation. Someone who signs out or loses their role while Milepost waits for Bitdefender starts nothing and changes nothing. A requester role change after the first link request ends the installation. A damaged approval ends an installation that has no delivered link, or moves one with a delivered link to `pending_verification`. |
| Awaiting enrollment, name match or re-enrolled computer | Check the exact company in GravityZone and wait for fresh provider evidence. Details of a switched-off computer count only when Bitdefender last saw it after the approval. Answer **Is this the same computer?** (from **Answer the question** in **Computers**, or **Link this computer** on the computer page) when Bitdefender lists a matching name. If only the display name matches, open the computer (the page says "Not linked: a computer in this client's Bitdefender has this name. Check before installing.") and choose **Install Bitdefender** to open the installation review. For a re-enrolled computer, archive its old Milepost entry first so its Bitdefender record becomes a question for the new entry. After 24 hours in `awaiting_enrollment` or `reboot_required` without confirmation, the installation moves to `pending_verification`. |
| `pending_verification` ("Milepost needs to check this computer") | The computer stays reserved and no new installation can start. In **Computers**, the row shows **Needs attention** with "Milepost can't confirm how the last installation ended. Check the computer before anyone installs again." and **Check this computer**. In the progress window, the current step says "Needs a check" and unreported steps say "Not reported". Wait for Bitdefender to confirm or a late result to arrive, answer any open record questions on the computer page, or inspect the computer itself. If Bitdefender is not on it, an active admin or tech types `NOT INSTALLED` and chooses **Record as not installed**. That answer starts nothing and is refused for one hour after link delivery while an installer may still run. If Milepost can no longer read the original company, the page asks for `I CHECKED THE COMPUTER` instead. It is still refused while the present company lists a computer with that name or cannot be read; a client with no Bitdefender company is no obstacle. If an earlier client still lists that name after a move, check that record in Bitdefender first. |
| Receipt succeeded but protection needs review | Treat current evidence as authoritative; troubleshoot policy, modules, updates and licensing in GravityZone. If a computer has two Bitdefender records of its own, Protection shows what the one in contact last says. If the confirming record was not this computer, change **It is this computer** to **It is an old record** to put the installation back to `pending_verification` (`record_rejected`); refused while a paid order is open. |
| "Bitdefender doesn't let Milepost read this client's threats" | On **Threats** for one client: "Bitdefender doesn't let Milepost read this client's threats. Its Bitdefender plan may not include threat detection (EDR). Check the plan in GravityZone. Last asked …." On **All clients**: "Bitdefender doesn't let Milepost read the threats of: …". On one threat page: "Bitdefender doesn't let Milepost read this client's threats." **Technician:** Check the client's plan and EDR entitlement in GravityZone (and review the incident there if needed). Once the plan or access is fixed, open the client's **Threats** tab and press **Check now** (or wait up to 6 hours for the next background check). **Operator:** Confirm the Security Gateway's Bitdefender API key has permission to read incidents for that client's company. Milepost saves a refusal as an answer and rechecks it after 6 hours (or after 10 minutes until the company list names the client's company). |
| "This client's threats have not been read yet" / "Not read yet" | On **Threats** for one client: "This client's threats have not been read yet. Milepost checks every client in the background." On **All clients**: "Not read yet: …". On **Needs attention** (after 3 failed tries): "Bitdefender threats of 1 client could not be checked yet." (or "Bitdefender threats of N clients could not be checked yet."). **Technician:** Wait for the background job, or open that client's **Threats** tab and press **Check now** (if it says "This check takes a while, so it runs in the background. Look again in 5 to 10 minutes.", check again later). **Operator:** Check `/etc/cron.d/milepost-bitdefender-status-refresh` and syslog tag `milepost-bitdefender-status-refresh` for `incidents=`, `left=` and `failed=`. Each run checks at most 8 clients for incidents, longest overdue first, so more than 8 connected clients rotate across runs. Confirm `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` is on at the Security Gateway and the Gateway can reach Bitdefender. |
| "Milepost could not read the details from Bitdefender just now" | On one threat page: "Milepost could not read the details from Bitdefender just now (… UTC)." (with **Try again**) or "Milepost could not read the details from Bitdefender just now. Open this page again in a moment." Saved facts and the GravityZone incident notice ("This is incident N in GravityZone. To change its status, isolate a computer or stop a program, open it there. Milepost only shows it." while isolation is off, or "This is incident N in GravityZone. To change its status or stop a program, open it there." while isolation is on) stay visible when the threat was in the last saved list. **Technician:** Press **Try again** or reload after a moment, or open that incident number directly in GravityZone if you need the details right away. **Operator:** Live detail reads are never cached and time out after 50 seconds at the portal. Check Security Gateway logs and reachability, confirm `GATEWAY_CUSTOMER_INCIDENTS_ENABLED` is on, and check for Bitdefender timeouts or rate limits. |
| "Bitdefender no longer lists this threat for this client." | On one threat page: "Bitdefender no longer lists this threat for this client. It may have been closed or removed in GravityZone. Go back to Threats to see what is open now." Appears when Bitdefender no longer returns that incident under the client's GravityZone company (for example, the incident was closed or removed in GravityZone, or the client's company connection changed). **Technician:** Go back to **Threats** and press **Check now** for that client to refresh the saved list, and check GravityZone for the incident number if history is needed. If an alert for that incident is still open on **Alerts**, close it once confirmed (a current, uncut list refresh from the same GravityZone company also closes it). **Operator:** If this happens for active incidents, verify the client's GravityZone company connection on **Client setup**. |
| "No matching computer known in Milepost" / "open threat has no alert" | On **Threats** and one threat page: "No matching computer known in Milepost" (under Bitdefender's computer name or "A computer without a name"), "Bitdefender does not name the computer", or on one threat page "N computers. GravityZone names them under incident N." (or "Several computers. GravityZone names them under incident N." / "1 computer. GravityZone names it under incident N."). When narrowed to an unlinked computer: "Milepost doesn't know which Bitdefender record belongs to …, so it can't say which threats are on it." On **Needs attention**: "1 open threat has no alert, because its computer isn't linked in Milepost or it is on several computers." (or "N open threats have no alert, because their computers aren't linked in Milepost or they are on several computers."), or when the client's computers could not be read: "1 open threat has no alert yet, because Milepost could not read its client's computers from Bitdefender. Milepost keeps trying." (or "N open threats have no alert yet, because Milepost could not read their clients' computers from Bitdefender. Milepost keeps trying."). **Technician:** Open the threat from **Protection → Threats** (or **Show threats** on **Needs attention**) to review it right away. For a single managed computer, open the client in **Protection → Computers** and answer **Is this the same computer?** with **It is this computer** (or **Link this computer** on the computer page) so Milepost links its record; a shared name alone never links a threat or opens an alert. Handle unmanaged or multi-computer threats in GravityZone. **Operator:** Confirm the client's `computers` list is refreshing in syslog tag `milepost-bitdefender-status-refresh`, because linking uses the saved computer list alongside `incidents` (and while Milepost cannot read staff match answers, no threat is placed on a computer). |
| "The alert of 1 open threat is on the wrong computer." | On **Needs attention**: "The alert of 1 open threat is on the wrong computer. Its Bitdefender record is an old one or belongs to another computer now. The alert does not move by itself." (or "The alerts of N open threats are on the wrong computers. Their Bitdefender records are old ones or belong to other computers now. The alerts do not move by themselves."). Appears when staff answered **It is an old record** for that Bitdefender record or that record belongs to another computer, and stays on **Needs attention** until the threat is dealt with, even after the wrong alert is closed. **Technician:** Look at the threat with **Show threats**, handle it for the right computer (an administrator can cut the computer off in Milepost when isolation is switched on, or use GravityZone to isolate a computer, stop a program or change the incident), and close the wrong alert on **Alerts**. No second alert opens for this incident. |
| "Milepost does not know which record at Bitdefender is this computer. Link it on its page first, or use GravityZone." / "Bitdefender has more than one record of this computer, and Milepost can not tell which one is current. Use GravityZone." / "Milepost has no current list of this client's computers at Bitdefender. It asks every few minutes. Until then, use GravityZone." | **Administrator / Technician:** Milepost acts only on one proven Bitdefender record from a current saved computer list. Link the computer on its page (or answer **Is this the same computer?** in **Protection → Computers**), wait a few minutes for the list refresh, or handle the computer in GravityZone. If the page says "By now Milepost links this computer to another record at Bitdefender. Look at it again before you do this.", "By now Milepost links this computer to another record at Bitdefender. Nothing was sent. Look at it again before you do this.", "By now this computer belongs to another client. Nothing was sent. Look at it again before you do this." or "The computer has another name at Bitdefender by now. Open the page again and check that it is the right one.", reload the page and verify the computer before submitting again. **Operator:** Check syslog tag `milepost-bitdefender-status-refresh` to confirm that client's `computers` list is refreshing. |
| "Can't tell" / "It does not say whether this computer is cut off. Look in GravityZone." / "Bitdefender doesn't say whether this computer is cut off." | **Administrator / Technician:** Bitdefender did not report whether the computer is isolated, so Milepost does not call it **Not cut off**. Check the computer in GravityZone before deciding whether to cut it off or reconnect it. |
| "Being cut off" / "The computer has not picked it up yet. It may be turned off or offline." / "Cut off from the network: it is not known yet whether this was done. Milepost keeps asking, and doesn't send it again." | **Administrator / Technician:** Wait while Milepost checks the receipt; an offline computer may take the cut-off when it comes back on. While a computer is **Being cut off**, an administrator can use **Reconnect** under "Changed your mind?" if needed. If the page says "Milepost can't get news about it right now.", wait and reload; if it settles with "Cut off from the network: Milepost could not find out whether this was done." (followed by "Bitdefender did not confirm it in time." or "Look in GravityZone."), check the computer in GravityZone. **Operator:** Check syslog tag `milepost-bitdefender-status-refresh` for `changes_checked=`, `changes_settled=` and `changes_mailed=`, and check Security Gateway reachability and receipt logs. |
| "Bitdefender says that it failed on the computer." / "Someone stopped it in GravityZone." / "Another change of this computer is still open at Bitdefender, or may still be carried out. Try again later." | **Administrator / Technician:** On failure or cancellation in GravityZone, check the computer in GravityZone before trying again. When another change is already open on the computer, wait for it to finish and reload the page. If the page says "Bitdefender says it is so already.", reload to see the current state. |
| "Bitdefender doesn't allow it. Milepost's key at Bitdefender may not do this, or the client's plan doesn't include it." / "It is switched off at the Security Gateway for your company." / "Changing modules is switched off at the Security Gateway for your company." | **Administrator:** Handle the computer or exclusion in GravityZone until access is fixed. **Operator:** Confirm the matching isolation, exclusions, modules, logs or uninstall switch is on at the Security Gateway for the tenant, confirm `customer_actions_key_id` and `customer_actions_hmac_secret` match the Gateway's dedicated actions identity, and check the Gateway's Bitdefender API key permissions and the client's GravityZone plan. |
| "Milepost could not read this from Bitdefender just now. Try again in a moment." / "Milepost could not read the exclusions from Bitdefender just now. This does not mean that there are none." | **Administrator / Technician:** Press **Try again** (or reload after "Milepost could not read this from Bitdefender just now. Reload the page to try again."). The same applies to "Milepost could not read from Bitdefender whether this computer is cut off. Nothing was sent. Try again.", "Milepost could not read from Bitdefender how this computer is now. Nothing was sent. Try again.", "Milepost could not read this threat from Bitdefender just now. Nothing was changed. Open this page again in a moment." and "Milepost could not read the exclusions from Bitdefender. Nothing was changed. Try again.". A failed read of **Excluded alerts** never means there are no exclusions. Use GravityZone if you need to act right away. **Operator:** Check Security Gateway reachability, timeouts (up to 50 seconds for one computer, 85 seconds for exclusions, 90 seconds for a change) and Bitdefender rate limits. |
| "Exclude an alert: not done. Bitdefender refused it. The exclusion may already be there: look at the list again in a few minutes." / "The exclusion does not show in the list at Bitdefender." / "The exclusion is still in the list at Bitdefender." | **Administrator:** Open **Excluded alerts** again after a few minutes to check Bitdefender's live list, or verify the rule in GravityZone. Bitdefender accepts a rule name only once, so a newly created rule that had not appeared yet can cause a refusal; Milepost stops polling an unsettled exclusion after 15 minutes without resending it. |
| "Milepost's own Agent did not start a program that set off an alert here, as far as Bitdefender says. Milepost can exclude only alerts from programs that its Agent started. For anything else, use GravityZone." / "Milepost's own Agent set off an alert here, but Milepost can't exclude it: Bitdefender gives its name cut short, or with characters that a rule can't have. Use GravityZone for it." (or "may have set off") / "A program named EightWestAgent.exe, like Milepost's own Agent, runs here from another folder. Treat this threat as a real one." (or with "Milepost excludes nothing here.") / "Bitdefender doesn't give the folder of every program named EightWestAgent.exe here. One may be another program with that name. If so, treat this threat as a real one: an exclusion would not stop that program's alerts, but it would hide this alert whenever Milepost's own Agent sets it off, for every client you choose." / "Milepost can't tell whether its own Agent started a program that set off an alert here: Bitdefender's answer about this threat doesn't say everything. Look in GravityZone." | **Administrator:** Milepost excludes only complete, valid alert names on programs started by `C:\Program Files\8 West IT\Agent\EightWestAgent.exe`. If `EightWestAgent.exe` runs from another folder, or Bitdefender does not give the folder of every program named `EightWestAgent.exe` in the threat and one was another program, treat the threat as a real one and do not exclude it (the rule would not stop that program's alerts, but would hide the alert whenever Milepost's own Agent sets it off for the chosen clients). If Milepost can't tell (because parts of Bitdefender's answer are missing or it does not say what started a program), look in GravityZone. Review other alerts and unusable alert names in GravityZone. |
| "It is also for a client that is not in Milepost. Remove it in GravityZone." / "This exclusion was not made in the way Milepost makes them. Remove it in GravityZone." | **Administrator:** Milepost removes only rules under **Alerts from Milepost's own Agent** whose clients are all in this Milepost tenant (a refused removal shows "This exclusion is also for a client that is not in Milepost. Nothing was changed. Remove it in GravityZone."). Change or remove other rules in GravityZone. |
| "Bitdefender isn't set up to send everything this page shows." / "Milepost can't tell whether Bitdefender is still sending detections." | On **Detections**: "Bitdefender isn't set up to send everything this page shows. Some detections may be missing. Ask 8 West IT to check it." or "Milepost can't tell whether Bitdefender is still sending detections. New ones may be missing here." (and when empty, "No detections are listed here. That doesn't mean that Bitdefender found nothing."). **Technician:** Do not treat an empty list as clean. Check GravityZone for recent malware, phishing or ransomware events and report this to the operator. **Operator:** Check Bitdefender Event Push setup and confirm the Security Gateway's event receiver (`GATEWAY_EVENT_PUSH_ENABLED`) is on and counting events. The Gateway checks Bitdefender hourly and Milepost treats a delivery check older than 3 hours as unknown, so also confirm the Gateway's hourly check and `/etc/cron.d/milepost-bitdefender-status-refresh` are running. |
| "New detections don't reach Milepost for this client." / "Milepost can't tell right now whether Bitdefender still sends detections for this client." | On **Detections** for one client: "New detections don't reach Milepost for this client. Its Bitdefender company is not available right now." (with **Open Client setup**) or "Milepost can't tell right now whether Bitdefender still sends detections for this client." On **All clients**: "No new detections, Bitdefender company not available: …" or "Milepost can't tell right now whether Bitdefender still sends detections for every client." **Technician:** Earlier saved detections stay visible, but new ones are not arriving or cannot be confirmed. Check GravityZone and open **Client setup** to verify the client's company status. **Operator:** Confirm the client's GravityZone company is still available and mapped, and check that the saved company list is refreshing in syslog tag `milepost-bitdefender-status-refresh`. |
| "This client's detections have not been read yet." / "Milepost couldn't refresh the detections." | On **Detections** for one client: "This client's detections have not been read yet. Milepost checks every client in the background." On **All clients**: "Not read yet: …". After a failed refresh or **Check now**: "The last try, …, failed: Milepost's link to Bitdefender …" (`was busy`, `took too long to answer` or `gave no usable answer`, or "The last try, …, failed: the connection changed during the check."), "Milepost couldn't refresh the detections. The results below are from the last check." or "Milepost couldn't refresh the detections. See the note below." **Technician:** Wait for the background job, or open that client's **Detections** tab and press **Check now**. Do not reconnect the client for a temporary failure. **Operator:** Check `/etc/cron.d/milepost-bitdefender-status-refresh` and `/etc/cron.d/milepost-bitdefender-events`, inspect syslog tags `milepost-bitdefender-status-refresh` and `milepost-bitdefender-events`, and confirm `GATEWAY_EVENT_PUSH_ENABLED` is on and the Security Gateway database is healthy. |
| "Milepost can't match … to a computer in Bitdefender, so it can't show its detections." | On **Detections** narrowed to one computer: "Milepost can't match … to a computer in Bitdefender, so it can't show its detections." (with **Show all detections for this client**), or "No matching computer known in Milepost" in the **Computer** column. **Technician:** Choose **Show all detections for this client** to see all detections for that client. To link a managed computer, open the client in **Protection → Computers** and answer **Is this the same computer?** with **It is this computer** (or **Link this computer** on the computer page); a shared name alone never links detections, and two Bitdefender references pointing to different computers match neither. **Operator:** Confirm the client's `computers` list is refreshing in syslog tag `milepost-bitdefender-status-refresh` and that staff match answers are readable. |
| "Bitdefender events: the Security Gateway did not say what changed." / "Bitdefender events failed." | In logs under `milepost-bitdefender-events` or PHP error log: "Bitdefender events: the Security Gateway did not say what changed." (logged on the first failed `event_marks` read in a run; `unread=` > 0 with `marks=0` exits 1), "Bitdefender events failed." (exits 1), or "Bitdefender events: the previous run is still working." (lock held, exits 0). **Operator:** Check Security Gateway reachability, `GATEWAY_EVENT_PUSH_ENABLED` and Gateway logs when marks are unread, and check database reachability if "Bitdefender events failed." appears. If lock warnings repeat or `left=` stays non-zero across runs, check Gateway response times and Bitdefender incident-list pacing; missed clients are still refreshed by the five-minute status refresh job. Re-run `cron_heartbeat_check.php` once fixed. |
| "Bitdefender status: old detections could not be deleted." | In PHP error log (followed by the exception class); causes `bitdefender_status_refresh.php` to exit 1 even when checks are off and syslog shows "Bitdefender status checks disabled.". **Operator:** Check MySQL reachability, table locks and permissions on `bitdefender_saved_status` and `tenants`. The five-minute job deletes saved detections older than 2 days at the start of every run and keeps exiting 1 (triggering the heartbeat check) until the cleanup succeeds. |
| "Milepost does not know yet whether the change above was done. You can change a module again when it does." / "Another change of this computer is still open at Bitdefender, or an earlier change of a module may still be carried out. If Milepost could not find out what came of that one, ask for the same change again. If that is not accepted either, it is still waiting for the computer: try again later, or stop it in GravityZone." | **Administrator:** While the earlier module change is still open, wait for Milepost to settle it (up to 25 hours). Once settled as unknown, look at the live module list. If the earlier change is not shown and the page still offers it, ask for the **same** module change again (shown above the refusal). If even the same change is refused, the task is still waiting for the computer: try again later, or stop it in GravityZone. If the page would now refuse that module as unsafe, it does not ask you to repeat it; use **Reconfigure agent** in GravityZone instead. |
| "Changed too, although nobody asked for it:" / "Other modules changed too. Compare what was on before and after." | **Administrator:** Compare the before-and-after module states shown on the page. If the extra change is not wanted, change it back in GravityZone (using **Reconfigure agent**). |
| "Milepost can't change this safely: it can't tell which modules are installed on this computer, so changing one could remove another. To change a module, use Reconfigure agent in GravityZone: it can add or remove single modules." / "Here you can only switch … on. It is off, and changing any other module from here could remove it. To change another module, use Reconfigure agent in GravityZone: it can add or remove single modules." / "Can't be changed here now. Change it in GravityZone." | **Administrator:** This is expected on nearly every computer. Bitdefender reports **Off** both for a module off in policy and for one not installed, and changing a module here sends the whole list, which can uninstall any off module. Milepost offers a switch only while every other standard module is **On** (and the Security Gateway can prove the rest of the computer's setup). Use **Reconfigure agent** in GravityZone to add or remove single modules. |
| "Modules are not changed on a server here, because Bitdefender may ask for a restart. Change them in GravityZone." / "By now the modules at Bitdefender are not as you saw them. Nothing was sent. Look at them again before you change one." | **Administrator:** Use **Reconfigure agent** in GravityZone to change modules on a server during a maintenance window. If modules changed while the page was open, review the refreshed list before submitting again. |
| "Milepost doesn't know the client's Bitdefender plan, so it can't tell whether EDR is included." / "EDR can only be switched on here with the Secure Plus, Secure Extra or Secure Unified plan. This client has another plan." | **Administrator:** Check the client's Bitdefender plan in GravityZone (upgrade the plan there if EDR is needed). **Operator:** Confirm `security_gateway.customer_provisioning_enabled` and its credentials are configured for the tenant and that the Security Gateway serves the client subscription route. |
| "File transfer is switched off in Milepost. Without that Milepost can't get the logs." / "File transfer is switched off in Milepost. The file can't be downloaded until it is on again." / "Milepost's Agent on this computer is too old to send files. Without that Milepost can't get the logs." / "Milepost's Agent has not said yet that it can send files. Without that Milepost can't get the logs." | **Administrator:** Update the computer's Milepost Agent (and wait for it to check in) if the Agent is too old or has not reported file transfer yet. **Operator:** Check `file_transfer.enabled` and `file_transfer.storage_dir` in `config.php` (private directory outside the application and document roots). |
| "The file with the logs is too big for Milepost to copy. The limit is 100 MB." / "Milepost did not get the logs. The file did not arrive completely." / "Milepost did not get the logs. It was not done within 7 days." / "A copy is still on the computer, because it could not be deleted:" | **Administrator:** When the page names a file under `C:\Program Files\8 West IT\BitdefenderLogs`, copy it in a remote session **before** pressing **Collect the logs again** (a new collection empties that folder). If the copy on the computer could not be deleted, delete it on the computer or run another collection to empty the folder. For 7-day timeouts or repeated transfer failures, verify the computer is online and check **Activity** / **Recent commands** on the computer's page. **Operator:** Check syslog tag `milepost-bitdefender-status-refresh` for `work_moved=`, `work_ended=`, `work_failed=` and `work_left=`, and check file-transfer storage space and active transfer slots. |
| "Milepost did not get the logs. The folder for the logs leads to another place, so Milepost does not use it. Look at it on the computer." / "Milepost did not get the logs. Other people can use the folder for the logs, so Milepost does not use it. Look at it on the computer." / "Milepost did not get the logs. The computer has less than 1 GB of free space, and logs could fill it." | **Administrator:** Inspect `C:\Program Files\8 West IT\BitdefenderLogs` on the computer itself: remove any link/junction or unexpected folder permissions — only `SYSTEM` and `Administrators` may own or have allow rights on it, and it must not inherit any. The simplest way is to delete the folder when nothing in it is needed, because Milepost makes it again. Otherwise free up at least 1 GB on drive `C:`, then collect the logs again. |
| "Milepost had the logs and deleted them after 24 hours. Collect them again if you still need them." / "Only … can download it, until …. Ask … for the file, or collect the logs again yourself." | **Administrator:** Collected log files are kept for 24 hours and can be downloaded only by the administrator who asked for them. Press **Collect the logs again** (or ask the named administrator while the 24-hour window is still open). |
| "This computer has a paid Secure Plus order. The client may go on paying for it after an uninstall, and Milepost can't end the order. Ask 8 West before you remove the protection." / "Milepost can't uninstall Bitdefender from a server yet. Ask 8 West if it has to be removed." / "Milepost doesn't know yet whether this computer runs Windows for desktops or for servers. Keep it online until its Windows version shows on its page. Then open this page again." | **Administrator:** Do not remove protection on a paid-order computer without coordinating order cancellation with 8 West. Remove Bitdefender on a server in GravityZone if approved. For an unknown Windows edition, keep the computer online until its full Windows edition appears on its page, then reload. |
| "This computer has the client's included protection, and it can't get it back after an uninstall. First record which computer takes its place: open the installation page of the new computer and press Record replacement. Then open this page again. If you can't record it there, ask 8 West." / "This computer has the client's included protection. Remove Bitdefender on the computer itself. The protection can move to another computer only while Bitdefender still has its record of this one, and an uninstall from here could delete that record. The installation page of the new computer shows the next steps." / "This computer has the client's included protection, but Bitdefender has not confirmed it yet. Without that, the protection could never move to another computer. Milepost checks by itself. Open this page again in an hour. If it still says this, ask 8 West." / "Milepost can't tell for certain whether this computer has the client's included protection. If someone asked for it in the last 15 minutes, wait and open this page again. Otherwise ask 8 West to check it before you remove anything." | **Administrator:** Follow the message: record the replacement computer first when uninstall moves are on, remove Bitdefender by hand on the old computer when `customer_uninstall_moves_enabled` is off, wait an hour for included-protection confirmation (or 15 minutes for a recent request), or ask 8 West if the message persists. If the page says "What Milepost knows about paid orders and included protection has changed since you opened this page. Read it again before you uninstall Bitdefender. Nothing was sent.", reload and review again before confirming. |
| "Removal not confirmed" / "Neither Bitdefender nor Milepost's Agent could confirm that Bitdefender is gone." / "Not confirmed. It was not done within 7 days. Look on the computer itself." / "Milepost already asked Bitdefender to uninstall it, and never asks twice. Look in GravityZone." | **Administrator:** **Removal not confirmed** is final; Milepost is no longer checking, and sends no second uninstall after one that was sent or may have been sent. Look on the computer itself to see whether Bitdefender is still installed, check GravityZone, and remove it there or on the computer if needed. **Operator:** Check syslog tag `milepost-bitdefender-status-refresh` for `checks_begun=`, `checks_refused=`, `checks_failed=` and `work_*`, and confirm `bitdefender_agent_work` exists. |
| "Was removed" / "Bitdefender has seen a computer with this name since. If Bitdefender was installed here again, link that record on the page of this computer." / "Milepost has no current list of this client's computers at Bitdefender, so it can't tell whether Bitdefender was installed again since." | **Administrator:** Milepost's Agent confirmed removal earlier, but either a computer with this name appeared in Bitdefender afterward (link that record on the computer's page if Bitdefender was reinstalled) or the client's saved computer list is not current right now (wait for the next status refresh or press **Check now** in **Protection → Computers**). |
| "Westy isn't available for this client now. Check Westy settings." / "Westy isn't available now. Check Westy settings, then try again." / "Westy is turned off or can't work on this computer." / "Westy was asked a lot in a short time. Try again in a few minutes." | **Technician:** For the rate-limit notice, wait a few minutes and try again. Otherwise ask an administrator to check Westy settings. **Operator / Administrator:** Confirm AI is enabled and approved in **Automation Approvals**, computer checks are allowed in Westy settings, `ai_staff.enabled` is not `false`, and the client is not stopped or set to Off for read-only checks. |
| "This client has no Windows computer that Westy can look at." / "None of this client's Windows computers is online now. Westy needs the computer online." / "That computer is offline now. Westy needs it online. Try again when it is back." / "Bitdefender says this threat is on another computer. Ask Westy again for that one." / "The computer was moved to another client or removed." | **Technician:** Westy investigates one online Windows computer whose Milepost Agent can run PowerShell jobs (not a computer cut off from the network, Mac, Linux or an archived entry). Wait until the computer is back online (or reconnect it if it is cut off), then reload and ask again. If Bitdefender named another computer, pick that one on the threat page; if the computer is not linked yet, link it in **Protection → Computers**. The same applies to "Westy can't look at that computer for this threat. Check the computer below and try again." |
| "Westy did not finish within 2 hours." / "A check waited 2 hours for approval." / "The computer was offline for too long." / "The computer was busy with other work for 2 hours." | **Technician:** An investigation has 2 hours from start to finish, including waiting. Make sure the computer is online and no Westy alert queue is tying up the tenant, then press **Ask Westy again**. When **Ask first** applies or the computer has an older Milepost Agent, keep the threat page open (or come back to it) so the requester or an administrator can answer **Review and answer the check**. **Operator:** Confirm `cron/westy_workflow.php` is running every minute and check its output and heartbeat. |
| "Bitdefender did not answer, so Westy could not read the threat." / "Bitdefender doesn't let Milepost read this client's threats. Check the client's plan and Milepost's access in GravityZone." / "Bitdefender no longer has this threat." / "This client is not connected to a Bitdefender company. Connect it, then ask Westy again." | **Technician:** If Bitdefender did not answer, wait a minute and press **Ask Westy again** (or open the incident in GravityZone). If Bitdefender no longer has the threat, return to **Threats** and press **Check now**. For a refused or unconnected client, check the client's plan in GravityZone and its company connection on **Client setup**. **Operator:** Check Security Gateway reachability, timeouts and Bitdefender API permissions for client incidents. |
| "Westy needs your OK for its next check." / "Westy was not stopped. It may be done already, or someone else asked for it." / "This check is no longer allowed for the threat. No command was sent. Open the threat to see where it stands." | **Technician:** Open **Review and answer the check** to approve or deny the waiting check (only the requester or a tenant administrator can answer checks or press **Stop**). If the check is no longer allowed, return to the threat page to see whether the run timed out, stopped, was switched off, or its computer moved. To avoid answering every check, check your Westy permission, the client's Westy settings or whether the computer needs a newer Milepost Agent. |
| "Westy could not finish its work." / "Something went wrong in Milepost." / "Investigating threats was turned off." / "The person who started it can no longer use Milepost." | **Technician:** Press **Ask Westy again** if offered (and open **See the checks** to read any checks already done), or investigate the threat directly using GravityZone and the computer's page. **Operator:** Check PHP error logs for `[milepost] Westy threat` entries, check `cron/westy_workflow.php` and AI provider or AI staff holds, and confirm `security_gateway.threat_diagnosis_enabled` and `customer_incidents_enabled` are both `true`. |
| "Not sent: no alert address is set." / "It could not be sent." / "Milepost can't tell if it was sent." | **Technician:** The full report is already on the threat page under **Westy's diagnosis**. **Operator:** Check that alert email recipients are configured for the tenant and verify mail delivery settings. Milepost retries clear pre-send failures up to 3 times; when the outcome is unknown, Milepost never resends so the same diagnosis is not emailed twice. |
| "Milepost can't check how far Westy is just now. Reload the page to see it." / "Milepost can't update this part just now. Reload the page before you ask Westy." | **Technician:** Reload the threat page; an open investigation keeps running in the background while live updates are unavailable. **Operator:** If reloads also fail, check portal availability, session health and PHP error logs. |
| "Not run: the script file was blocked, changed or removed before it could start. Security software on this computer probably did that, so the Agent did not try another way." / "[The script file was removed before Windows PowerShell could read it. Security software on this computer probably did that.]" | **Technician:** The script did not run (or stopped before Windows PowerShell could read its file); the Agent intentionally did not fall back to `-EncodedCommand` because security software probably blocked, removed or changed the file in `C:\ProgramData\8WestIT\Agent\scripts\`. Check **Protection → Detections**, **Protection → Threats** and GravityZone for an alert or block on that computer at the same time (and check whether another security product is installed). If it was your own script or task, review what in it triggered the block before running it again, or switch the task off if it repeats. **Operator:** Check the Agent log for `Script file refused:` to see whether writing, opening or verifying the file failed, and inspect `C:\ProgramData\8WestIT\Agent\scripts\` if every script fails on that computer. |
| "Started as an encoded command because Group Policy on this computer blocks script files. Bitdefender may flag this. That is expected." / "Started as an encoded command because the Agent could not lock down its folder for script files. Bitdefender may flag this. That is expected." / "Started as an encoded command because this computer's disk was full. Bitdefender may flag this. That is expected." | **Technician:** The script still ran as `-EncodedCommand`, and Westy still compares encoded runs by their script text, but Bitdefender may flag encoded PowerShell commands more often while this fallback is active. (If a script is also over 24,000 base64 characters, it does not run and fails with "Not run: Group Policy on this computer blocks script files. This script is too long to start without a file.", "Not run: The Agent's folder for script files could not be made safe. This script is too long to start without a file." or "Not run: The disk is full, so the script file could not be written. This script is too long to start without a file.".) Check the reason shown: for Group Policy, review the PowerShell policy under `SOFTWARE\Policies\Microsoft\Windows\PowerShell` (`EnableScripts` and `ExecutionPolicy`; Group Policy overrides `-ExecutionPolicy Bypass`, and `0`, `Restricted`, `AllSigned` or an unknown value blocks unsigned local script files); for a full disk, free space on the system drive; for the folder, inspect `C:\ProgramData\8WestIT`, `C:\ProgramData\8WestIT\Agent` and `C:\ProgramData\8WestIT\Agent\scripts` for links or permissions outside `SYSTEM` and `Administrators` (inheritance must be off). **Operator:** Check the Agent log for `Script not started from a file:` to see why the Agent fell back. |

Common states and reasons for interrupted or unclear installations:

| State or reason code | Message in Milepost | What happened |
| --- | --- | --- |
| `pending_verification` | Milepost needs to check this computer | Installation is not confirmed; computer stays reserved until Bitdefender confirms, a late result arrives, or staff settle it. |
| `not_started` (`failed`) | The installation never reached the installer, so nothing was installed. You can start it again. | The job ended before any installer link left Milepost. |
| `result_missing` (`pending_verification`) | Milepost sent the installer link, but the computer never said what happened. | The link was delivered, and the job ended or reached the 60-minute limit with no outcome. |
| `delivery_unconfirmed` (`pending_verification`) | Milepost sent the installer link, but the computer says it never arrived. | The link was sent, then the computer reported `link_unavailable`. |
| `report_conflict` (`pending_verification`) | The computer sent reports about this installation that contradict each other. | A later report disagreed with what the computer already reported after link delivery. |
| `installer_timeout` (`pending_verification`) | The installer did not finish within the time limit. | The installer timed out after link delivery; Bitdefender may still be installing or installed. |
| `canceled` (`pending_verification`) | The computer reported that the installation was canceled. | Reported after link delivery; does not prove the installer stopped. |
| `unknown_error` (`pending_verification`) | The computer reported an unidentified installation error. | Reported after link delivery; outcome is not proven. |
| `already_installed` (`pending_verification`) | The computer reported that Bitdefender was already on it. | Computer reported an existing Bitdefender installation; needs provider verification or staff check. |
| `enrollment_overdue` (`pending_verification`) | The installer finished, but Bitdefender has not confirmed this computer for a day. It may still need a restart. | Still in `awaiting_enrollment` or `reboot_required` after 24 hours. |
| `record_gone` (`pending_verification`) | Bitdefender no longer lists this computer. | Older installation without a client connection whose record disappeared after partial confirmation. |
| `record_rejected` (`pending_verification`) | Your team said the Bitdefender record that confirmed this installation is not this computer. | Staff changed **It is this computer** to **It is an old record** on a confirmed installation. |
| `staff_not_installed` (`failed`) | Your team checked this computer: Bitdefender is not installed. | Staff inspected the computer and recorded it as not installed; a new installation can now be reviewed. |

The installation code needs the three tables and three triggers in
`portal/db/migrations/2026-12-22_bitdefender_install_recovery.sql`. `deploy.sh --migrate` applies
that file before the new code goes live. Without them, Bitdefender jobs stay queued and no installer
link is requested.

Rollback new portal code through the protected release workflow and Gateway code with its retained
previous container/image and unchanged runtime environment. Before a Gateway rollback, turn off
`security_gateway.staff_install_workflow`. An installation interrupted while it asked with the
`workflow` field ends when the older Gateway refuses it, and a new installation starts without the
field.

To stop staff installations, included protection and replacements without a rollback, switch off
`security_gateway.deploy_enabled`. No new installation can start then, and one that has no installer
link yet ends without one when its computer asks. Paid customer orders have their own switch,
`customer_security_orders.enabled`; see [Customer security orders](CUSTOMER_SECURITY_ORDERS.md).

To stop threat alerts without a rollback, empty `security_gateway.incident_alerts_since` (close
already-open threat alerts on the **Alerts** page, because nothing closes them while the setting is
empty). To stop **Threats** too, set `security_gateway.customer_incidents_enabled` to `false`; the
tab, its links and its addresses disappear and Bitdefender is no longer asked for incidents. See
[Switching threats and threat alerts on and off](#switching-threats-and-threat-alerts-on-and-off) for
the full switch-on and switch-off order.

To stop **Detections** and the one-minute job without a rollback, set
`security_gateway.customer_events_enabled` to `false`. See
[Switching detections and the one-minute job on and off](#switching-detections-and-the-one-minute-job-on-and-off)
for the switch-on, switch-off and hand clean-up rollback steps.

To stop cutting computers off or excluding alerts without a rollback, set
`security_gateway.customer_isolation_enabled` and/or
`security_gateway.customer_exclusions_enabled` to `false`. Already-open requests are still followed
up and settled by the status refresh job as long as the reader stays on. See
[Switching cutting off and excluding alerts on and off](#switching-cutting-off-and-excluding-alerts-on-and-off).

To stop changing modules, collecting logs or uninstalling without a rollback, set
`security_gateway.customer_modules_enabled`, `security_gateway.customer_logs_enabled`,
`security_gateway.customer_uninstall_enabled` and/or
`security_gateway.customer_uninstall_moves_enabled` to `false`. Already-open requests and Agent
removal checks still finish as long as the reader stays on. See
[Switching modules, logs and uninstall on and off](#switching-modules-logs-and-uninstall-on-and-off).

To roll back the portal by hand:

1. Switch off `security_gateway.customer_companies_enabled` and `security_gateway.deploy_enabled`.
2. Stop the SNMP network monitoring if it is on. `deploy.sh` refuses to start, for a rollback too,
   while it is running or stopping. Record the active choices first and stop it the way
   [deploy/README.md](../deploy/README.md) describes for an SNMP release.
3. Remove `/etc/cron.d/milepost-bitdefender-events` and `/etc/cron.d/milepost-bitdefender-status-refresh`,
   and wait until neither job is running, because an older version without those files would fail on
   each run.
4. Run `deploy.sh --rollback`.
5. Delete any saved `detections` rows from `bitdefender_saved_status` (`kind = 'detections'`) if
   rolling back to a version without detections, and delete the `bitdefender_events` row from
   `cron_heartbeats` when the older version does not have that job so `cron_heartbeat_check.php`
   does not flag it as stale. Leave the three tables and three triggers from
   `portal/db/migrations/2026-12-22_bitdefender_install_recovery.sql` and the tables
   `bitdefender_saved_status`, `bitdefender_saved_software`, `bitdefender_actions` and
   `bitdefender_agent_work` in place.
6. Put `/etc/cron.d/milepost-bitdefender-status-refresh` back if the target version includes
   `cron/bitdefender_status_refresh.php`, and turn SNMP network monitoring on again with the choices
   recorded before.

Computers in `pending_verification` stay reserved until the newer version is back. A computer that
got its link and then ends without proof joins them. If those switches stay on during a rollback,
the older background check can stop for a tenant when it meets a record that staff called old; it
links nothing.

Preserve receipts and additive migrations. Code rollback neither uninstalls BEST nor reverses a
package's competing-product removal. Database restoration and AV uninstall require a separately
reviewed operation; they are not release rollback steps.

## Accepted endpoint and explicit limits

One selected computer in tenant `8west` reached `succeeded` at **2026-09-14 04:30:04 UTC**. That
client's GravityZone company and Secure Plus workstation package were verified. BEST 8.26.9.664
was licensed, product/signatures current, AV/EDR enabled and the MDR recommended workstation policy
applied. GravityZone independently showed **Active — MDR Foundations for MSP**.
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
requester's current database authority. That computer remained `succeeded`, licensed and
`agent_current`, BEST 8.26.9.664, applied policy and enabled AV/EDR. The five historical
installation jobs remained unchanged in count; latest job is still 4353. That client's package and
two verified client mappings remained readable. Configuration fingerprints were unchanged:
Gateway environment `ca2e40b862297dd1d7dc2907752caaad2f23019f8da97fd8cedf24a97f4a956b`,
portal config `85e524f822c7efc6e57d11207e37f3df36ae394998309d57d0a9793eb51a6ec1`.

Actual-view synthetic admin/tech/unauthorized-role previews passed on desktop and at 390px,
including module/removal review and exact confirmation, with no browser warnings/errors.
Signed-in production acceptance confirmed that client's current report, receipt and reinstall refusal.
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

The signed-in baseline for that client showed four managed computers, one provider report with
unknown protection, and one active license. The existing overview warned about the provider report
but did not call out the three managed computers without linked evidence. At 390px, the computer
table required horizontal scrolling (480px content in 339px). Client selection and Review
computers navigation worked; no console warnings/errors were captured.

`php portal/tests/bitdefender_workspace_test.php` now also checks exact-link coverage,
other-computer links, empty/unavailable provider evidence and the rendered missing-report warning.
These tests do not establish current endpoint protection. The paragraph above records the
pre-release baseline. After the protected release, signed-in Chrome desktop and 390px checks
confirmed that client's new missing-report warning and labelled computer rows, without horizontal
page overflow or captured application console errors. The earlier rejected synthetic preview
was not retried. The release changes no licensing, provider configuration, company
assignments, installation permissions or endpoint jobs.
