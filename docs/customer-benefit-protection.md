# Benefit-backed Windows protection (T04 P6) — default off

Included protection under a trial or funded ID benefit conserves ONE monthly protection unit per
physical PC, under the same verified original customer, supplier company mapping and
subscription/product. A replacement closes only on fresh positive evidence that the old PC's
protection was removed and the new PC is installed, licensed and current (see "Replacing a
computer"). No internal ID is a supplier-issued license, and none is called one.

## Configuration
Milepost loads only `config/config.php` (copied from `config/config.sample.php`). Its
`customer_protection` block has three parts, each default off:
- `enabled` governs only NEW admission: new benefit requests at the reviewed install and the
  Gateway bridge `start`. Turning it off hides, frees and deletes nothing.
- `bridge_key` is the dedicated key with which the Security Gateway resolves and reads requests
  that were already recorded, by their original key. It stays in use while `enabled` is false, so
  begun or unknown work can still be reconciled. Empty makes the bridge unavailable.
- `gateway` is Milepost's own Security Gateway `customer-allocations` identity, used while
  `enabled` is true and to finish an already started replacement.
- `replacement_enabled` (default `false`) separately admits NEW replacement preparation: recording
  a replacement, its INSTALL and the replacement's first-link check. It also needs `enabled`.
- `request_notify_email` (default `''`, optional) is one staff address emailed once per NEW customer
  protection request (owner/admin or employee), after it is committed, through the alerts mailer. It
  names the client and computer and links to the staff review; it carries no reference, member,
  customer ID or secret. Empty or invalid sends nothing, and a failed email never fails the request.
  Waiting requests are also listed on Bitdefender → Deployments.
Real values are protected runtime configuration and never reuse another channel's secret.

A separate `customer_member_selection` block (`enabled`, `origin`, `hmac_secret`) is the private ID
member-selection reader used only by the SBE employee actions below. It is off by default, its key is
shared with ID only (never with Safeharbor), and it may not reuse the customer portal, protection
bridge/Gateway, Security Gateway or customer-order material.

## What starts an installation

An **ordinary** install applies when included protection is disabled, the provider is outside 8west
or the client has no 8 West ID binding. Otherwise, a **staff_direct** install with no current customer
request for this computer uses an ordinary seat and leaves the customer's included protection unused.
A current request always selects **included** protection and requires the checks below.

1. The customer's own signed-in ID owner or administrator asks, in the customer portal, for one
   computer's included protection and states which computer it is: a different computer from the
   ones listed, or the same computer as one of them. That request is the member attribution and
   the physical resolution basis. It installs nothing and grants nothing.
2. A current tenant admin or technician opens the computer's live review panel (**Install** in
   **Protection → Computers**, or **Install Bitdefender** on the computer's page; computers named
   by a current request for included protection or an open replacement are reviewed one at a time),
   checks the package (the client's standard package is chosen already when there is one) and
   presses **Install on** followed by the computer's name (the form sends `INSTALL BITDEFENDER`,
   which the server checks).
   For an included installation, that records an immutable
   intent (customer, ID tenant, member, the owner request, original allocation key, request
   digest, physical binding and its alias revision, requester and role, company mapping, package
   facts, review expiry and confirmation reference). It creates no job.
3. Milepost asks the Gateway once for the original allocation. Only the Gateway's typed bridge
   `start` for that intent creates the one canonical job, after the Gateway rechecks the current
   benefit and its lease and Milepost rechecks the lease, intent, physical alias, review window,
   requester, owner, package and admission. If the Gateway reports that the protection is already
   allocated or already shared in the household, Milepost returns to the client's **Computers**
   list and shows "No new installation started." with the computer's name and the reason: "This
   computer already has its included protection. Nothing new was started." or "This computer
   already uses its household's included protection. Nothing new was started."
Signup, mapping, enrollment, page loads, reconciliation and bridge `resolve`/`read` never create a job.

The start's review-window and lease checks use the clock read after it holds the intent row and the physical alias
row. If the start waited on either lock until the review expired, or until the lease was within its 2-second margin,
it creates no deployment, job, customer receipt or event. Existing Milepost writers of those rows take the tenant row
lock first, and the start takes the same lock before it reads any clock. The guarantee does not depend on that order,
though: the disposable real-MySQL order suite holds each row from a separate connection to test it. These are source
tests, not evidence about any running installation.

## Who is the member
The verified signed-in ID principal of the customer's own identity tenant (owner or administrator)
whose current request names the computer. Its session is rechecked against the suite revocation
feed at the install; ID rechecks the member and tenant versions when the Gateway reads the benefit.
The staff installer is a separate recorded requester and is never the member. Device-access
invitations are not used. A shared PC is one unit. No customer Milepost login or new role exists.
For an SBE employee request (next section) the member is instead the ID-verified selected employee;
both that employee's and the requesting owner's sessions are rechecked at the install.

## SBE employee attribution (source only, default off)
Small Business Essentials covers one PC per employee. The customer's owner or administrator picks the
employee in the customer portal; Safeharbor relays three closed actions over its existing signed
channel, and only Milepost talks to ID:
- `employee_protection_choices` (`device_reference`, `cursor`: null first, then ID's opaque cursor)
  returns exactly `employees`, `next_cursor`, `issued_at`, `expires_at`. Each employee is exactly
  `display_name` and an opaque `employee_reference`. Pages hold at most 20; every current member is
  reachable through the cursor. There is no first-member default.
- `employee_protection_request` takes the Family request's four inputs plus `employee_reference`.
  Before any lock, Milepost checks the actual owner/admin and its current, owned Windows computer and
  asks ID to resolve the reference. After the existing tenant, customer, computer and request locks it
  reads a fresh clock, and a resolution that already ended records nothing. Otherwise it writes ONE
  owner request (unchanged columns: the requester stays the actor) and ONE immutable
  `customer_benefit_employee_attributions` row that keeps the actor and the selected employee (subject,
  member and tenant versions) apart. After every write that could wait on a lock, immediately before the
  commit, it reads the clock again. A resolution that ended meanwhile rolls back the new owner request,
  the supersession, the attribution and the audit row. Result: exactly `reference`, `computer`, `state`
  (`recorded`/`superseded`).
- `employee_protection_status` takes the same five facts and returns the matching receipt,
  `{reference: null, computer, state: absent}`, or 409 when a fact changed. It takes the same locks,
  so it waits for an in-flight first write's commit or rollback. It needs no ID call and works while
  the reader is off.

Employee request keys live in their own namespace, so a Family `protection_request` key never
replays an employee request or the reverse; the Family request's four inputs, three-key result and
request hash are unchanged. An exact replay returns the original receipt without asking ID, even
after the reference expired. A changed fact under an existing key is 409, never absence.

The table's `created_at < selection_expires_at` check only orders the timestamps Milepost provides
(`created_at` is the clock read after the initial locks). The database does not read the wall clock at
commit, so that check alone cannot prove the resolution was still open when the row committed. The
application's pre-commit clock check is what enforces that. In the disposable real-MySQL suite, a separate
connection holds the existing current owner request so the new request waits past a short resolution;
the suite checks that this case writes nothing, and that a still-open control records exactly once. On
MySQL 8.0.46, the owner ran this case against the earlier source, which had no pre-commit check: an
expired resolution committed there, and the still-open control recorded once. These are source tests,
not evidence about any running installation.

A same-computer statement cannot move an employee's unit to another person (`beneficiary_changed`, 409,
nothing written):
- an employee request naming another member for a binding that already has a unit for an earlier
  member;
- a Family `protection_request` naming a binding whose recorded intent belongs to an SBE-attributed
  employee, made by anyone other than that employee. Its matching replay still returns the original
  receipt;
- the staff INSTALL of a computer whose resolved binding already has an intent for an SBE-attributed
  employee other than this install's member. This covers a Family same-computer request recorded before
  that employee's intent existed, and a newer request for another person on a computer already bound to
  that unit. The request stays readable and replays as history, but its INSTALL is refused inside the
  install transaction, after the existing locks. The alias, observation and intent are rolled
  back, and Milepost makes no Gateway call, job or audit row. The same review of an intent that already
  exists still reads it back.
Bindings without an employee attribution keep the household behavior: a Family same-computer statement
stays one shared unit, whoever in the household makes it.

ID's references and cursors are signed, not encrypted; Milepost relays and hashes them and never
decodes one. Milepost authenticates every ID response (status, timestamp, nonce and exact bytes) and
accepts only ID's closed list/resolve shapes (no role field). The selection grants no role, login,
device, install or account. INSTALL stays the current tenant admin/tech on the selected Windows PC
after package review; the Gateway's unchanged benefit-v2 read, one PC per employee and capacity rules
apply to the selected employee. The SH picker, live ID availability, keys and the migration are
separate releases.

## Physical identity
A permanent server-owned binding (random ID; device identity = SHA-256 of
`milepost-physical-binding-v1` LF ID, no final LF), mutable enrollment aliases, and UNTRUSTED
inventory observations. An unbound computer is bound or attached only on the owner's statement,
made against the customer's current computers; a later change to that list voids the statement.
Inventory only refuses a contradiction: the same hardware as another current computer, or, for
"same computer", two different usable serials or an earlier enrollment that is still checking in.
A new agent UID, a GUID change, serial shape/match/hash, endpoint disappearance or the staff
`INSTALL` confirmation is never continuity, removal or distinctness proof. The statement is an
attestation, not hardware proof. A computer whose binding already carries a live Secure Plus
commercial order is refused (`commercial_protection_exists`); nothing is written.

## Replacing a computer (source only, default off)
One protection unit keeps its ROOT (the original intent, its original allocation key and allocation)
for life. Its CURRENT leaf is the intent and Gateway allocation holding it now. A replacement moves the
unit from that leaf to a new computer in three named staff actions. The protection unit, and so the
capacity it uses, is conserved: no second unit, license or purchase is created. The Gateway does record
a successor allocation for the same unit when the move finishes, and the old allocation is retained as
replaced. The three actions are shown by the live review (`bitdefender_review.php`) that the new
computer's installation panel loads, and their forms are sent to `bitdefender.php` (admin or
technician, CSRF-checked; reloading the page does none of them). The replacement section shows only
what was recorded for the client (and company connection) the computer belongs to now. As long as
no replacement was recorded for this computer with its present client and company, **Record
replacement** is under **Details, and replacing an old computer**, if the client has another
computer whose included protection can move. A recorded replacement stands above it, names the old
computer ("Recorded: … replaces …. Nothing is installed yet. Next is step 3.", "Old computer: …",
or "Recorded last time: …" after a failed installation), and can be recorded again until its
installation has started, once its installation failed or was canceled for certain, or after
another replacement has withdrawn it. After a finished replacement the panel shows only that
result:
1. **Record replacement** (`replacement_propose`). The customer's owner or administrator has stated
   that the new computer is a different computer. A review lasts 15 minutes, so removing Bitdefender
   from the old computer first saves recording the replacement twice. Before a replacement is
   recorded here, open **Details, and replacing an old computer**; under **Old computer**, choose
   the computer it replaces (the choice starts blank), choose the package (when the client has only
   its standard package, it is shown as text and chosen already) and press **Record replacement**
   (the form sends `INSTALL BITDEFENDER`, which the server checks). Milepost records the new
   computer's intent with the unchanged install seam and one immutable step
   (`customer_protection_replacement_steps`) together in one transaction, or neither (an intent
   without its step would be sent to the Gateway as an ordinary request by the five-minute job). It
   creates no job and calls nothing.
2. **Install replacement on** followed by the computer's name (`replacement_install`; pressing it
   sends `INSTALL BITDEFENDER` again). The button is shown only while any other installation could
   start, never beside an open question, and its form names the package it will install ("Package
   for the moved protection: …", with its modules and antivirus-removal behavior). A recorded
   replacement that cannot be installed says so on the page at once and has no button then: somebody
   else recorded it ("Only the staff member who recorded this replacement can install it. Nothing
   was sent."), its review is more than 15 minutes old ("The review of this replacement is more than
   15 minutes old, so it can no longer be installed. Nothing was sent."), the recorded package
   changed or is gone ("The Bitdefender packages of this client changed, or two of them have the
   same name. Check them in GravityZone."), or something the review rested on changed, such as the
   computer's name or an answer about it ("The client connection, the package, the name of this
   computer or an answer about it changed. Review the installation again."). The page then offers
   **Record replacement** again ("Record it again to go on. That replaces the earlier record.").
   Whoever chose the wrong old computer or package opens **Choose another old computer or package**
   below the button and records it again, until the installation has started.
   Only the staff member who recorded this replacement can perform this step; another operator does
   not inherit that staff member's installation authority. Outside every lock, Milepost first reads
   this client's packages and computers from Bitdefender again and refuses the installation for the
   same reasons as an ordinary installation, or when the client's connection or the recorded package
   changed. Only then does Milepost read back the current leaf's allocation revision (`/reconcile`)
   and ask the Gateway
   to prepare (`/replacement-prepare`). The Gateway reads the OLD computer's CURRENT supplier state and
   answers only when it shows explicit `managedWithBest=false`, explicit `licensed=6` and no installed
   product, read within 30 seconds. Milepost verifies the grant's MAC under the existing bridge key
   (`milepost-protection-replacement-prepare-v1`) and binds it to the step. Then, under the unit's
   root-intent lock, it creates the new computer's one canonical job for the CURRENT leaf's
   allocation and the ROOT resource. The job's lease is the grant's expiry, and the existing start
   checks run after their locks. While the installation is underway (including when it is not
   certain that it ended, or while a succeeded installation waits to be finished), nothing else can
   be recorded for that computer before **Finish replacement**.
3. **Finish replacement** (`replacement_finalize`). The Gateway finalizes (`/replacements`) from a
   fresh OLD-computer read and the new computer's installed, licensed and current protection. Milepost
   verifies the signed result (`milepost-protection-replacement-commit-v1`) and records the completion.
   A new head revision then names the new computer as the current leaf. **Finish replacement** is
   not offered for an installation that failed or was canceled for certain and cannot complete one;
   until a move finishes, the unit stays with the computer that had it.

Before the job's first installation link, `bd_install.php` asks for one more fresh grant for the same
step, outside every lock, and rechecks the step and the grant under the handoff locks. A refusal
delivers nothing and the job stays retryable.

- One pending step per unit, and the replacement recorded last for a computer counts, also when it
  names another old computer. A step with its job blocks other proposals for that unit or that
  computer only while its installation is underway (including while it is not certain that the
  installation ended, or while a succeeded installation waits for **Finish replacement**). A newer
  proposal for the same unit withdraws a pending step that has no job yet or whose installation
  failed or was canceled for certain, and the unit stays with the computer that had it.
- Repeated replacements (A to B to C) move the same unit from its current leaf. The root and every
  step, event and head revision are retained.
- A unit with a legacy `customer_protection_replacements` relationship is not adopted
  (`replacement_legacy_history`). That table stays readable over `replacement-read`, and the earlier
  immediate path is removed: a direct replacement request is refused.
- Admission off, `replacement_enabled` off, another provider tenant or a customer without an ID
  tenant binding refuses a replacement request; it is never silently treated as an ordinary install.

The Gateway reads steps back over the bridge (`replacement-prepare-read` and `replacement-read-v2`:
the ROOT original key plus the step reference, read-only, available with admission off). Anything
missing, filtered, refused, stale or conflicting leaves the unit where it is. A supplier read time is
not an uninstall time.

None of this is live acceptance. Whether the supplier returns that combination for a real uninstalled
endpoint is unverified.

## Admission off and unknown results
With admission off, the Gateway can still resolve and read every recorded request by its original
key; every `start` is refused. A lost or uncertain Gateway or bridge response is recorded as
unknown. The same review retries the same original key; nothing is replayed. After the lease, a
bridge read closes a never-started intent so its absence is definitive. While `enabled` is true,
the five-minute reconcile job (`cron/bitdefender_reconcile.php`) repeats a request without an
installation whose outcome stayed open (`pending` or `unknown`) with the same original key once its
15-minute review is over, so it settles at the Gateway. Because the review is over, Milepost refuses
any `start` for it, so nothing can start from it. The same job also asks the Gateway to confirm
succeeded included-protection installations (that had an installer link of their own) so a later
replacement can move them.

## Commercial orders: physical sidecar and association (default off)
`customer_security_orders.physical_binding` (see `config/customer_security_orders.sample.php`) is
off by default; while it is off nothing below is sent and every order request is unchanged. When
it is explicitly enabled with its own dedicated key:
- immediately before `fulfill`, `installation-link` and an approved recovery successor's
  `authorize-existing`, Milepost sends the order's
  `milepost-commercial-physical-sidecar-v1` statement on its own authenticated channel, then
  re-runs the existing current checks (actor, device, review expiry, online state, work hold) and
  uses that fresh row for the request;
- after a durable Gateway stage, Milepost relays the Gateway-signed legacy claim assertion to
  Coastmark under ONE association request key per original order (the root order's key for a
  recovery successor). Each relayed envelope is retained before it is sent, and only Coastmark's
  first accepted, retained assertion is ever recorded. An unknown or refused answer stays pending
  under the same key.
A sidecar or association is historical correlation only: never payment, fulfilment, physical,
provider, installed or licensed proof.

## Migrations
These schemas ship as plain SQL, one file at a time and in this order, each applied with
`bash deploy/deploy.sh --migrate <file>` (the script backs up the database first):
- `portal/db/migrations/2026-10-15_customer_benefit_protection.sql`;
- `portal/db/migrations/2026-10-18_customer_security_order_associations.sql`. It needs the original
  order ledger (or its customer-subject-access successor with `customer_access_json` and its
  immutable-context trigger);
- `portal/db/migrations/2026-10-19_customer_protection_replacements.sql`. It needs the benefit schema;
- `portal/db/migrations/2026-10-20_customer_benefit_employee_attributions.sql`. It needs the benefit
  schema;
- `portal/db/migrations/2026-10-21_customer_protection_replacement_prepares.sql`. It needs the benefit
  schema and the deployment ledger.
If a run stops part way, check which tables and triggers exist, and that the new tables are empty,
before running anything again; never replay over a partial or changed schema. Applying any of them is a
separate production decision; none enables anything.

## Rollback
Turn admission off. Rows are retained (triggers refuse deletes and rewrites); turning off is
containment, not license cancellation or software removal. Turning `replacement_enabled` off stops
new replacement steps, INSTALLs and first-link checks; started steps can still be finished and read
back, and every step, event and head revision is retained. For SBE attribution, stop the Safeharbor
employee actions first, then turn `customer_member_selection` off: no new selection or attribution
is made, and recorded attributions stay readable through `employee_protection_status`.
