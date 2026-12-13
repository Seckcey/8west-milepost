# Westy desktop v1 integration contract

Status: implementation in progress, no live activation. Owner: desktop worker
01a106e7-14e7-7bb2-b784-6f1b72ea2120. Integration/release owner is the existing
8 West IT 365 coordinator. This contract does not grant permission to install,
control a real endpoint, call a paid provider, or apply a production migration.

## One conversation, one task, either interface

The shell-specific authenticated response clock, conservative monotonic expiry,
and bounded pre-start refusal protocol are defined in
[General computer tools](WESTY_GENERAL_TOOLS.md#shell-timing-and-validation-refusals).
Its compatible backend must deploy before the updated companion. Screen grants,
ordinary-user permissions, exact approvals and uncertain-execution fences retain
their existing contracts.

The authenticated server creates `session_id`, `task_id`, `conversation_id`,
`origin_channel` (`portal` or `companion`) and `epoch`. IDs are random 32-character
lowercase hexadecimal strings. The native process never supplies a customer,
tenant, subject, or model authority. The server intersects the current customer
binding, canonical MSP/client, enrolled device, subject/session version, Windows
logon SID/session, installed capability policy and current local consent.

Native authentication uses the closed tenancy resolver registry: the SHA-256
digest of its random capability resolves at most one unexpired, unrevoked
session. Duplicate matches refuse. The supplied pairing ID must match that row
before tenant binding; current device/customer and actor checks still run before
input authority. Ordinary desktop table access uses the existing tenant query
wrapper with explicit predicates, including each joined or cleanup table.
Cleanup must run inside its matching tenant scope; no generic SQL exemption or
caller-supplied tenant can replace credential resolution.

The cloud orchestrator is the sole provider loop. A portal request can use the
connected native executor with its response staying in the portal. A companion
request gets the same server conversation and response in the companion. A
request is not copied into a second conversation or rerun after reconnect. The
origin is routing metadata, not authority to read another user's conversation.
Both Stop controls stop the same task. Stopping input does not claim that a
previously dispatched privileged repair was cancelled or rolled back.

## Provider adapter seam

The AI adapter must report `typed_functions_with_images=true` for the selected
provider/model before this tool set is offered. Native API computer-tool support
is a distinct capability and is not required by this function-tool integration.
No model/provider upgrade or credential fallback is implicit. `needs_setup` or
`computer_use_unavailable` leaves ordinary support available.

The orchestrator exposes these functions only in a currently authorized task:

* `desktop_observe`: empty object. Returns one fresh observation of the locally
  consented window. Does not activate capture or control by itself.
* `desktop_action`: `kind`, `observation_id`, `x`, `y`, `amount`, `text`, `key`,
  `url`, `effect`. Every key is required; fields unused by that kind are null.
  `kind` is click, double_click, type, key, scroll, focus, or navigate.
  `effect` describes the intended result but is **not** an authorization or risk
  classification. Coordinates are physical pixels relative to the observation's
  window image. The server validates the exact field set and parameters before
  adding transport metadata. Unknown effects require human review; model text
  cannot grant approval. No script, shell, clipboard, raw HTTP, file-read, or
  generic process-execution tool exists.
* `desktop_stop`: empty object. Revokes further local observation/input for the
  task and records stopped/unknown status honestly.

The server adds the envelope: `contract=westy-desktop-v1`, `action_id`,
`session_id`, `task_id`, `epoch`, `expires_at`, `window`, `process_id`, and an
approval fingerprint only when the appropriate human approval has occurred.
The native gate independently checks consent and actual UI target. The model
never creates these identity/session/approval values. `action_id` is durably
claimed before OS input; an uncertain result is never grounds to repeat it.

Tool-to-wire conversion is explicit: unused numeric `x`, `y`, `amount` nulls
become integer zero in the native transport DTO; unused `text`, `key`, `url`
remain null. Used numeric fields must be JSON integers in range. The server
rejects extraneous keys, nonnull unused tool fields, floats and numeric strings.
The wire parser also rejects nonzero unused numeric fields and nonnull unused
text fields. The tool adapter must not rely on a serializer silently coercing
null into zero. `effect` is always a bounded description, never null.

Approval fingerprint canonicalization: SHA-256 of UTF-8 `wd1|` followed by
length-framed fields, in this exact order: contract, action_id, session_id,
task_id, epoch, observation_id, expires_at, kind, window, process_id, x, y,
amount, text, key, url, effect. Each null is `-1:`. Each nonnull is its UTF-8
**byte** length as invariant decimal, a colon, then its exact value. Integers
are invariant base-10 strings; no Unicode normalization; malformed Unicode
is rejected. Empty string is `0:` and differs from null. `approval_fingerprint`
itself is excluded. Approval includes the exact action ID and expiry, so it
cannot migrate to a newly issued action or a longer validity window.

Key allowlist: TAB, SHIFT+TAB, ENTER, ESC, UP, DOWN, LEFT, RIGHT, HOME, END,
PAGEUP, PAGEDOWN, BACKSPACE, CTRL+A. ENTER receives human review when its actual
effect cannot be established. Browser navigation uses a dedicated validated
HTTPS URL operation; general address-bar typing, shell shortcuts and clipboard
paste are excluded. Selected origins are exact HTTPS origins, never suffix
matches, regular expressions, wildcard domains, or model-provided scope.

An observation has `observation_id`, `observed_at` (UTC Unix seconds), `window`
(opaque native handle string), `process_id`, `application`, physical-pixel
`left`, `top`, `width`, `height`, `dpi`, `browser_origin` (null for native apps),
`available`, `reason`, `sensitive`, `elements`, and optional `image_png` (base64
PNG). Element fields are `reference`, `role`, `name`, `password`, `left`, `top`,
`width`, `height`; element rectangles are relative to the observation window.
Unavailable observations carry no screenshot or UI text. The native process
returns `browser_origin_unavailable` rather than guessing an address from a
window title. Browser compatibility is subject to real Windows acceptance.

The current native correction gives one completely read, visible top-level
document priority over unfocused browser address fields. An actual controller
document or a focused controller-valued address remains excluded; incomplete
reads do not establish document authority. The native `browser-address.log`
records fixed source classifications and target identifiers without page content
or URLs. This acquisition rule does not change the legacy v1 permission scope.

The provider receives the image through its typed image-input facility, not as
ordinary base64 text. The adapter owns provider-specific continuation/call IDs;
the desktop transport does not receive provider replay state or credentials.

An action result has `contract`, `session_id`, `task_id`, `epoch`, `action_id`, `state`
(`executed`, `refused`, `unknown`), `reason`, `finished_at` and a fresh
`observation` when capture remains permitted. `executed` means Windows accepted
input, **not** that the requested task succeeded. The orchestrator verifies the
post-action state before telling the user it succeeded. `unknown` is never
automatically retried. Tool-call/result correlation stays in the server ledger.

The native 1.26.14 candidate qualifies text delivery with local editor readback.
`executed` with no reason confirms the requested text in the available readback;
`executed` with `text_not_confirmed` means all input was sent but readback was
unavailable, and `text_mismatch` means input was sent but the expected text was
not confirmed. These receipts do not establish completion of the whole task.
Partial insertion remains `unknown` with `input_not_confirmed`; an explicit Stop
during delivery remains unknown. Neither result causes automatic retyping.
Editor content remains on the device; only the verification outcome is reported.

Before claiming input, a newly launched process can be given a bounded readiness
wait of at most two seconds within the action's existing validity period.
`target_not_ready` refuses input when that wait expires. Read-slot contention
gets one bounded wait within the same total 2.5-second read budget. The owning
read alone releases its slot; timed-out reads are not replaced by overlapping
captures. `observation_busy`, `observation_timeout` and `observation_cancelled`
can describe unavailable observations or refused preflight actions. A fresh
unavailable view preserves its actual reason. Failed post-action capture is
reported as absent observation with `post_observation_unavailable`.

Safeharbor's paired consumer preserves an optional `action_reason` separately
from observation and fallback context. Deploy that compatible consumer before
the candidate native producer. See candidate review and limits.

## Native grant and consent

The reviewed 1.26.14 `windows` response also accepts exactly
`{available:false, reason, observed_at}` when the reason is `observation_busy`,
`observation_timeout` or `observation_cancelled`. Its timestamp has the same
15-second past / 5-second future bound as a successful inventory. The current
task, epoch, unanswered request and authority checks remain required. The server
consumes that request without storing an inventory, records only the reason
token, and the consumer receives `observation_unavailable`. This is neither an
observed result nor a successful empty list. Successful responses retain exactly
`inventory_id`, `observed_at` and `windows`, including genuine zero-window lists.
An older backend can refuse the new unavailable form once without logging the
Companion out or replaying the request. A later targeted observation must be
routed as an observation, regardless of an earlier failed inventory request;
that final backend correction is implemented in the reviewed W9 request-creation
hunk and its focused MySQL fixture passes 344 desktop-control assertions. Normal
GitHub integration and installed-device acceptance remain separate.

A server grant contains the contract/session/task/conversation/origin/epoch,
authenticated `subject`, display-only `display_name`, `device_name`, `intent`,
`expires_at`, and `allowed_origins`. A grant alone cannot start observation or
input. A native human-only control chooses the target window and starts the
session. Westy cannot click its own consent/approval/Stop controls. Current v1
limits are 15 minutes, 120 actions, 15-second observation freshness, 30-second
action delivery validity, 2,000 text characters and 2 MiB PNG bytes. A longer
task must explicitly renew local consent; reconnect cannot renew it silently.

Input is serialized with a local epoch check before every injected event. Explicit
Take control/Stop, lock/logout, lost authorization or network failure stop further
input. Ordinary mouse/keyboard activity does not revoke the task. A changed target
requires fresh selection/observation rather than reinterpreting old coordinates.
Pausing for human review also pauses capture. Password/MFA,
elevated and secure desktops hand control to the user; the package does not set
UIAccess, weaken UAC, inject into SYSTEM applications, or impersonate the agent.
The background lease carries the exact task and consent epoch; a replacement
task cannot keep an older local grant alive merely by reporting an active state.

## Service and server seams

* `api/desktop_pair.php`: authenticated existing agent only. A minimal service
  broker supplies OS-verified caller/logon/session facts and asks for one-use
  pairing material. No script/action execution method on the local pipe.
* `api/desktop_native.php`: expiring interactive capability only. This grants
  access to one paired native session, never agent enrollment/poll/jobs/routes.
* `api/svc/desktop_sessions.php`: dedicated signed customer-service contract;
  exact path/context/body/timestamp/nonce authentication plus existing current
  customer authorization helpers. It must not broaden the generic service API.
  Only `preview` and `bind` may return `seat`, a server-only, 64-character lowercase
  hex digest identifying a Windows account on one installation within its tenant
  and client. If absent, use ordinary sign-in.
  Its `sign_out` action is how the person bound to a pairing ends it when they
  sign out of the Companion window: work stops and the native capability stops
  resolving. A new sign-in needs a new pairing.
* `desktop_interactive_sessions`, `desktop_interactive_actions`,
  `desktop_interactive_events`: separate additive storage. Pairing/capability
  secrets are hashed at rest, never emitted in logs. No foreign user's history
  becomes visible through shared device access.

Fresh `westy_policy_read(PDO, lock)` must be nonnull and permit `screen_read`
and `computer_use` for the relevant operation. Pre-migration null is unavailable,
not implicit permission. Tenant policy flags supplement the binding, consent,
runtime and execution checks. Existing privileged repair policy remains owned
by the device-policy module; desktop UI tools cannot click around its approvals.

8 West ID's existing confidential portal client remains server-side. Native
pairing is a one-use handoff after genuine portal OIDC; no client secret, agent
token, enrollment key, provider key, browser-cookie copying or local LLM.

## Privacy, lifecycle and release gates

Conversation, action descriptions, approval fingerprints and outcome receipts
are recorded once in 8 West IT 365 with tenant/client/device/user/origin/task
context and existing private-chat visibility/retention. Screen pixels are
transient tool observations, not default audit attachments, recordings or
keystroke logs. Sensitive values are not copied into operational logs or error
tickets. Provider retention follows the configured provider/account policy and
must be disclosed accurately; this contract does not promise zero retention.

Dispatch text, screenshots and UIA observations use a dedicated bounded private
tmpfs mounted at `/run/8west-westy-<instance>`. The runtime verifies that exact
mount's `rw,nosuid,nodev,noexec,noswap` flags, explicit size between 4 and 64 MiB,
directory mode 0700, and ownership by the PHP effective user. It fails
closed when absent, full, disk-backed or swappable. Do not remount global
`/dev/shm`, alter host swap, or fall back to disk. Payload files are mode 0600,
expire after 30 seconds, and are consumed once or removed by Stop. An app-user
one-minute `portal/cron/desktop_transient_prune.php` job removes abandoned bytes;
the cleanup interval permits up to 90 seconds physical retention after a crash.
SQL stores opaque payload references and minimal observation dimensions/IDs;
it never stores raw typing, screenshot bytes or accessibility labels. Failed
cleanup cannot prevent Stop; its safe audit event requires operator attention.

Stop erases the duplicated intent, display name, target and observation metadata
immediately. The minute cleanup also closes abandoned tasks at their 15-minute
expiry and deletes expired/revoked pairing rows, including the capability digest
and Windows identity. A stopped but unexpired pair may report readiness for a new
separately consented task; its maximum lifetime remains 30 minutes. This is not
permission to revive a previous task or action. The same cleanup visits inactive
tenants as well as active tenants and processes at most 100 session rows per
tenant per run.

The new desktop action/event metadata has a fixed 90-day retention default chosen
for this feature. This is not a statement about Milepost's legacy audit policy.
Only terminal actions with erased pairing authority and events without live
authority or unresolved actions are eligible. Each metadata table is purged in
batches of at most 100 per tenant; a full batch or cleanup failure returns a
nonzero cron status so an operator can resolve backlog. Legacy agent and repair
ledgers are unaffected. Cleanup must be installed and its exit status monitored
before enabling desktop control; an overdue sweep is not successful erasure.

The [local cleanup runbook](WESTY_DESKTOP_CLEANUP_OPERATIONS.md) owns the fixed
app-user systemd jobs, persistent exact 16 MiB `noswap` mount and bounded metadata
receipts. Both applications refuse new desktop activity unless both jobs have
two consecutive successful completions and receipts at most 90 seconds old from
this boot. Failure, full batches and stale completion evidence close admission;
real successful cleanup restores it. Stop, state and completed execution receipts
remain available under their existing authorization, without fresh observations
during cleanup failure. Source inclusion does not prove these jobs are installed.

Safeharbor adapter return values are deliberately separate: `public_result`
may be persisted and shown, while `private_observation` and `image_png` are
provider-only transient input. Never pass the entire return value to a generic
tool logger. Treat all screen/UIA content as untrusted material. An exact private
`operation_key`, conversation, portal-session hash and origin bind continuation
to the completed original user turn, with a distinct provider-attempt receipt.

Windows x64 first. Same signed MSI/delivery/update chain; separate non-elevated
per-logon companion, profile under LocalAppData, lazy WebView2 initialization.
The companion launch guide covers the ordinary-user
Start menu shortcut, background logon, window reopening, reconnect states and
the remaining signed-package/human acceptance checks.
Core agent health must survive missing WebView2 or a companion crash. Upgrade
preserves agent identity; uninstall removes installer-owned resources. The
current candidate leaves the user's WebView profile for explicit user removal;
it does not delete another user's profile. Server/headless sessions do not start UI.

### Windows application icon

`agent/WestyDesktop/westy.ico` contains the approved
`portal/public/assets/img/westy-avatar.png` mascot at 16, 20, 24, 32, 40, 48,
64, 128 and 256 pixels with 32-bit color and transparency. The 256-pixel frame
preserves the original pixels. The companion embeds this asset both as its
Windows executable icon and as the managed window icon resource; the tray
continues to use the window's icon. The header avatar remains the original PNG.

The existing advertised Start-menu shortcut explicitly selects icon group zero
from the MSI's `WestyDesktop.exe` Icon-table entry, sourced from the built
companion executable. The identifier's `.exe` extension matches the shortcut
target as required by the [WiX shortcut contract](https://docs.firegiant.com/wix/schema/wxs/shortcut/).
Its ordinary-user `--show` launch and background logon behavior are unchanged.

To regenerate the ICO after an approved mascot change, use Python with Pillow
from the repository root; no image generator or build-time image dependency is
needed:

```python
from PIL import Image
with Image.open("portal/public/assets/img/westy-avatar.png") as image:
    image.save("agent/WestyDesktop/westy.ico", format="ICO",
               sizes=[(n, n) for n in (16, 20, 24, 32, 40, 48, 64, 128, 256)])
```

The normal Windows companion CI runs
`agent/installer/tests/Test-InstallerArchitecture.ps1`. Its icon inspection
verifies every actual PE icon frame, the embedded runtime ICO, dimensions and
alpha, preservation of the approved mascot, and the compiled MSI shortcut's
icon reference, index and complete resource payload. It builds unsigned test
packages and does not install them. Explorer, taskbar and tray visual acceptance
on an installed signed update remains a separate Windows acceptance check.
This packaging correction travels in the next signed agent update; it does not
publish a fleet target or change the installed companion by itself.

Release evidence must include pure state/authorization/replay tests, actual
Windows input and screenshot tests in a consented isolated VM, standard-user
and multiuser/lock/UAC cases, source and artifact signature checks, and clean
install/upgrade/rollback/uninstall/reboot. Container fixtures run only on
Coastline under the agreed heavy-test flock; stop and remove owned containers
and volumes before releasing that lock. No real endpoint acceptance is implied
by a successful build or synthetic test.

Desktop input also respects current SYSTEM execution and support ownership.
Typing, arbitrary keys and clicks check the existing read-only execution fence
and current same-device support authority at admission and native claim. The
lease rechecks an already claimed mutation; a new conflict stops it and retains
an unknown receipt rather than replaying it. Queued conflicts produce terminal
refusal and leave the observation session available. Focus, scroll, origin-bound
navigation and screen observation remain readable. Completed execution receipts
and closed support history alone do not block input; current reopened/human-owned
cases do. Support status uncertainty does not clear a previously known hold.
These checks grant no SYSTEM command capability and never retire repair history.

The native executor refuses its own process and the exact browser controller
routes listed in `DesktopContract.IsControllerUrl`. Safeharbor authenticated
portal pages share the same Westy consent/Stop widget, so each is included;
Milepost device console and Westy/automation approval pages are included.
Other paths on those hosts remain eligible. URL/path normalization and browser
chrome ancestry prevent encoded route spelling or page-supplied automation IDs
from bypassing this boundary. A manual action approval cannot override it.
Ordinary navigation currently uses the origin-bound `navigate` primitive; an
unclassified link/button still requires review. Useful routine navigation and
the 15-second observation/30-second action approval timing remain explicit
Windows usability acceptance gates, not a satisfactory released default.

The desktop tables come from one additive file,
`portal/db/migrations/desktop_interactive_sessions_v1.sql`, applied after the
capability policy migration as plain SQL with
`bash deploy/deploy.sh --migrate portal/db/migrations/desktop_interactive_sessions_v1.sql`
(the script backs up the database first). The historical pre-tenancy
`portal/db/schema.sql` remains intact. If a run stops part way, check which
tables exist before running anything again; never complete tables by hand,
backfill or reconcile data. Source rollback keeps additive schema; database
restore is separate disaster recovery because it would discard subsequent writes.

The first capability-to-desktop migration-only window follows the
[affected-writer acceptance procedure](WESTY_MIGRATION_WRITER_BOUNDARY.md).
It proves closure of the six new-table writers while exact old source remains
in place, preserving ordinary polling/results and existing work. S0 alone,
cooperative locks and a successful backup do not prove that boundary. Missing
runtime inventory or scratch-restore evidence holds the migrations without
inventing a full-app outage. This proof ends before any new-source exposure.
