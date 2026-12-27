<?php
/** Automation — Phase 4. Increment 1: the Script library (admin-managed reusable scripts). */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/scripts.php';
require_once __DIR__ . '/../lib/script_library_navigation.php';
require_once __DIR__ . '/../lib/automation.php';
require_once __DIR__ . '/../lib/automation_approval.php';   // Phase 4A.4 — version-bound approval states (display only here)
require_once __DIR__ . '/../lib/automation_rollup.php';     // Phase 4A.7 — read-only approval coverage roll-up
require_once __DIR__ . '/../lib/ai.php';                    // Phase 4A.8/4A.9 — assistant approval state (evidence)
require_once __DIR__ . '/../lib/guide.php';                 // UX sweep 2026-07-29 — the step-by-step setup bar
require_once __DIR__ . '/../lib/script_catalog.php';        // UX sweep — recommended-schedule pre-fill (pure helpers only)
enforce_https();
$user    = require_login();
$csrf    = csrf_token();
/* Turning ON only; turning OFF never asks. The in-page dialog (assets/js/confirm.js) asks. It is an operator
   speed bump, not a security boundary: the server refuses an activation whose master switch is off. */
$enableConfirm = static fn(string $kind): string => ' data-confirm="' . e('Turn this ' . $kind . ' on?') . '"'
    . ' data-confirm-body="It can run a saved script as SYSTEM (full administrator rights) on every computer in its scope, without anyone approving each run. It still cannot run unless its master switch is on."'
    . ' data-confirm-ok="Turn on"';
$isAdmin = ($user['role'] ?? '') === 'admin';
// PRG: read + clear the typed flash from the last POST. ['ok'|'err', msg] or null.
$flash    = $_SESSION['mp_flash'] ?? null; unset($_SESSION['mp_flash']);
$redirect = 'automation.php';   // default post-redirect target (preserves ?edit= for the script editor)
mp_guide_handle_dismiss('automation.php');

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    csrf_check();
    if (!$isAdmin) {
        $_SESSION['mp_flash'] = ['err', 'Only admins can manage scripts.'];
    } else {
        $action = (string)($_POST['action'] ?? '');
        if ($action === 'script_save') {
            $eid = (int)($_POST['id'] ?? 0);
            if ($eid > 0) $redirect = 'automation.php?edit=' . $eid;   // keep the editor open (preserve ?edit= flow)
            $r = script_save($eid, (string)($_POST['name'] ?? ''), (string)($_POST['description'] ?? ''),
                             (string)($_POST['language'] ?? 'powershell'), (string)($_POST['body'] ?? ''),
                             (int)$user['id'], ['risk_level' => $_POST['risk_level'] ?? null]);
            if ($r['ok']) { audit((int)$user['id'], null, 'script_save', 'script#' . $r['id']); $_SESSION['mp_flash'] = ['ok', 'Script saved.'];
                if ($eid === 0) mp_guide_set('script', (int)$r['id']);   // brand-new script — the bar walks approve → schedule
            }
            else { $_SESSION['mp_flash'] = ['err', $r['error']]; }
        } elseif ($action === 'script_delete') {
            $sid = (int)($_POST['id'] ?? 0);
            if ($sid > 0) {
                $r = script_delete_routed($sid);
                if (!empty($r['ok']) && !empty($r['changed'])) {
                    audit((int)$user['id'], null, 'script_delete', "script#$sid");
                    $_SESSION['mp_flash'] = ['ok', 'Script deleted.'];
                } else {
                    $_SESSION['mp_flash'] = ['err', (string)($r['error'] ?? 'Delete failed.')];
                }
            }
        } elseif ($action === 'schedule_save') {
            $r = schedule_save($_POST, (int)$user['id']);
            if ($r['ok']) { audit((int)$user['id'], null, 'schedule_save', 'schedule#' . $r['id']); $_SESSION['mp_flash'] = ['ok', 'Schedule saved.'];
                if ((int)($_POST['id'] ?? 0) === 0) mp_guide_set('schedule', (int)$r['id']);   // new — walk the operator the rest of the way
            }
            else { $_SESSION['mp_flash'] = ['err', $r['error']]; }
        } elseif ($action === 'schedule_delete') {
            $sid = (int)($_POST['id'] ?? 0);
            if ($sid > 0) { schedule_delete($sid); audit((int)$user['id'], null, 'schedule_delete', "schedule#$sid"); $_SESSION['mp_flash'] = ['ok', 'Schedule deleted.']; }
        } elseif ($action === 'schedule_toggle') {
            // Phase 4A.2: the ONLY activation path, and it is master-gated server-side. Audit only a
            // transition that actually happened ($r['changed']); a same-state request is a confirmed no-op —
            // truthful "already" copy, and NO audit entry, so the trail never claims a change that didn't occur.
            $sid = (int)($_POST['id'] ?? 0);
            $on  = !empty($_POST['on']);
            if ($sid > 0) {
                $r = schedule_set_enabled($sid, $on);
                if ($r['ok'] && !empty($r['changed'])) {
                    $source = isset($r['standing_approval']) ? ' approval=standing_policy rev=' . (int)$r['standing_approval']['revision'] : '';
                    audit((int)$user['id'], null, 'schedule_toggle', 'schedule#' . $sid . ($on ? ' enabled' : ' disabled') . $source);
                    $_SESSION['mp_flash'] = ['ok', $on ? 'Schedule turned on.' : 'Schedule turned off.'];
                } elseif ($r['ok']) {
                    $_SESSION['mp_flash'] = ['ok', $on ? 'Schedule was already on. No change was made.' : 'Schedule was already off. No change was made.'];
                } else {
                    $_SESSION['mp_flash'] = ['err', (string)($r['error'] ?? 'Update failed.')];
                }
            }
        } elseif ($action === 'automation_save') {
            $r = automation_save_routed($_POST, (int)$user['id']);
            if ($r['ok']) { audit((int)$user['id'], null, 'automation_save', 'automation#' . $r['id']); $_SESSION['mp_flash'] = ['ok', 'Automation saved.'];
                if ((int)($_POST['id'] ?? 0) === 0) mp_guide_set('automation', (int)$r['id']);   // new — walk the operator the rest of the way
            }
            else { $_SESSION['mp_flash'] = ['err', $r['error']]; }
        } elseif ($action === 'automation_delete') {
            $aid = (int)($_POST['id'] ?? 0);
            if ($aid > 0) {
                $r = automation_delete_routed($aid);
                if (!empty($r['ok']) && !empty($r['changed'])) {
                    audit((int)$user['id'], null, 'automation_delete', "automation#$aid");
                    $_SESSION['mp_flash'] = ['ok', 'Automation deleted.'];
                } else {
                    $_SESSION['mp_flash'] = ['err', (string)($r['error'] ?? 'Delete failed.')];
                }
            }
        } elseif ($action === 'automation_toggle') {
            // Phase 4A.2: the ONLY activation path, and it is master-gated server-side. Audit only a
            // transition that actually happened ($r['changed']); a same-state request is a confirmed no-op —
            // truthful "already" copy, and NO audit entry, so the trail never claims a change that didn't occur.
            $aid = (int)($_POST['id'] ?? 0);
            $on  = !empty($_POST['on']);
            if ($aid > 0) {
                $r = automation_set_enabled($aid, $on);
                if ($r['ok'] && !empty($r['changed'])) {
                    $source = isset($r['standing_approval']) ? ' approval=standing_policy rev=' . (int)$r['standing_approval']['revision'] : '';
                    audit((int)$user['id'], null, 'automation_toggle', 'automation#' . $aid . ($on ? ' enabled' : ' disabled') . $source);
                    $_SESSION['mp_flash'] = ['ok', $on ? 'Alert-triggered fix turned on.' : 'Alert-triggered fix turned off.'];
                } elseif ($r['ok']) {
                    $_SESSION['mp_flash'] = ['ok', $on ? 'Alert-triggered fix was already on. No change was made.' : 'Alert-triggered fix was already off. No change was made.'];
                } else {
                    $_SESSION['mp_flash'] = ['err', (string)($r['error'] ?? 'Update failed.')];
                }
            }
        } elseif ($action === 'playbook_add') {
            $key = (string)($_POST['key'] ?? '');
            $tpl = null;
            foreach (automation_playbook_templates() as $t) { if ($t['key'] === $key) { $tpl = $t; break; } }
            if (!$tpl) { $_SESSION['mp_flash'] = ['err', 'Unknown playbook.']; }
            else {
                // UX sweep 2026-07-29 (field-found: the duplicate-name save error was a dead end):
                // saving a fix you ALREADY saved is not an error — answer with the state it's actually in
                // and the next click; the Setting-up bar picks up whatever is left.
                $existing = null;
                foreach (scripts_list() as $s0) { if (strcasecmp((string)($s0['name'] ?? ''), (string)$tpl['name']) === 0) { $existing = $s0; break; } }
                if ($existing !== null) {
                    $xid = (int)$existing['id'];
                    $xOk = (string)(automation_approval_state('script', $xid)['state'] ?? '') === MP_APPROVAL_APPROVED;
                    $use = null;   // first schedule/alert-triggered fix that uses this script [kindLabel, name, enabled, id]
                    foreach (schedules_list() as $sc0) { if ((int)($sc0['script_id'] ?? 0) === $xid) { $use = ['schedule', (string)($sc0['name'] ?? ''), !empty($sc0['is_enabled']), (int)$sc0['id']]; break; } }
                    if ($use === null) { foreach (automations_list() as $au0) { if ((int)($au0['script_id'] ?? 0) === $xid) { $use = ['alert-triggered fix', (string)($au0['name'] ?? ''), !empty($au0['is_enabled']), (int)$au0['id']]; break; } } }
                    if ($use !== null && $use[2]) {
                        $kind = $use[0] === 'schedule' ? 'schedule' : 'automation';
                        $gate = automation_approval_can_enable($kind, $use[3]);
                        $message = '"' . $tpl['name'] . '" is already saved. The ' . $use[0] . ' that uses it is switched on.';
                        if (!$gate['ok']) {
                            $message .= ' Its approval requirements are not met. Review it on the Approvals page.';
                            mp_guide_set($kind, $use[3]);
                        } elseif (!($kind === 'schedule' ? scheduled_scripts_enabled() : automation_enabled())) {
                            $message .= ' Its server switch is off.';
                        } else {
                            $message .= ' Its current approvals are in place.';
                        }
                        $_SESSION['mp_flash'] = ['ok', $message];
                    } elseif ($use !== null) {
                        $_SESSION['mp_flash'] = ['ok', '"' . $tpl['name'] . '" is already saved. The ' . $use[0] . ' "' . ($use[1] !== '' ? $use[1] : ('#' . $use[3])) . '" that uses it is turned off — the Setting-up bar will walk you to the switch.'];
                        mp_guide_set($use[0] === 'schedule' ? 'schedule' : 'automation', $use[3]);
                    } elseif ($xOk) {
                        $_SESSION['mp_flash'] = ['ok', '"' . $tpl['name'] . '" is already saved and approved. Next: put it on a timer in the Scheduled tasks tile — the Setting-up bar will walk you.'];
                        mp_guide_set('script', $xid);
                    } else {
                        $_SESSION['mp_flash'] = ['ok', '"' . $tpl['name'] . '" is already in your script library. Next: approve it on the Approvals page — the Setting-up bar will walk you.'];
                        mp_guide_set('script', $xid);
                    }
                } else {
                    $playbookRisk = automation_playbook_risk_level((string)$tpl['key']);
                    $r = script_save(0, $tpl['name'], $tpl['desc'], $tpl['language'], $tpl['body'],
                        (int)$user['id'], ['risk_level' => $playbookRisk]);
                    if ($r['ok']) { audit((int)$user['id'], null, 'playbook_add', $tpl['name']); $_SESSION['mp_flash'] = ['ok', 'Added "' . $tpl['name'] . '" to the script library. Next: approve it on the Approvals page (top menu), then set its schedule in the Scheduled tasks tile.'];
                        mp_guide_set('script', (int)$r['id']);   // UX sweep: the bar walks approve → schedule → approve → turn on
                    }
                    else { $_SESSION['mp_flash'] = ['err', $r['error']]; }
                }
            }
        }
    }
    // Post/Redirect/Get — a refresh/Back can't re-run the action.
    header('Location: ' . $redirect);
    exit;
}

$scripts     = scripts_list();
$schedules   = schedules_list();
$automations = automations_list_with_v2();

// Resolve current script rows once. Profiles are safe form metadata; contracts keep the read-only list honest
// for every role when a v2 script body/policy has drifted or the additive storage is unavailable.
$autoProfiles = [];
$autoScriptRows = [];
foreach ($scripts as $scriptSummary) {
    $scriptRow = script_get((int)$scriptSummary['id']);
    if (is_array($scriptRow)) $autoScriptRows[(int)$scriptSummary['id']] = $scriptRow;
    if ($isAdmin) {
        $profile = is_array($scriptRow) ? mp_catalog_self_heal_profile_for_script($scriptRow) : null;
        if (!is_array($profile)) continue;
        $autoProfiles[(string)(int)$scriptSummary['id']] = [
            'triggers' => $profile['triggers'],
            'cooldown_min' => (int)$profile['cooldown_min'],
            'max_per_day' => (int)$profile['max_per_day'],
            'verification_timeout_min' => (int)$profile['verification_timeout_min'],
            'circuit_failure_limit' => (int)$profile['circuit_failure_limit'],
            'circuit_window_min' => (int)$profile['circuit_window_min'],
            'tenant_hourly_cap' => (int)$profile['tenant_hourly_cap'],
            'eligible_seen_within_min' => (int)$profile['eligible_seen_within_min'],
        ];
    }
}
$autoContracts = [];
foreach ($automations as $automationRow) {
    $automationId = (int)$automationRow['id'];
    if (!empty($automationRow['v2_storage_unavailable'])) {
        $autoContracts[$automationId] = ['ok' => false, 'mode' => 'unknown', 'reason' => 'storage_unavailable'];
        continue;
    }
    $autoContracts[$automationId] = automation_v2_contract(
        $automationRow,
        $autoScriptRows[(int)$automationRow['script_id']] ?? []
    );
}
// How many LIVE devices each alert-triggered fix can actually reach. An automation aimed at an archived or
// deleted device is enabled and DEAD: measured 2026-08-08, "Low disk → clear temp" had been On since
// 2026-07-02 pointing at device 1, which is archived, so the runner logged "nothing to do" every 24
// minutes and nobody could tell. "Enabled" has to mean something.
$auTargets = [];
foreach ($automations as $au0) {
    $auTargets[(int)$au0['id']] = count(
        schedule_scope_agents((string)$au0['scope_type'], $au0['scope_id'] !== null ? (int)$au0['scope_id'] : null)
    );
}
$templates   = automation_playbook_templates();
// Read-only Phase 4A readiness view. Reads only the non-secret automation.enabled /
// automation.scheduled_enabled / ai.enabled gates; touches no database, enables nothing, and contacts no AI
// provider (see lib/automation.php). The two master gates also drive the banners below — the display is
// informational, and the SERVER-SIDE gate in schedule_set_enabled()/automation_set_enabled() is what
// actually refuses an activation.
// Phase 4A.7 — read-only approval coverage roll-up for the readiness panel. Reports how much of the library/
// schedules/automations is approved under the version-bound 4A.4 system; data_available=false means approval
// storage is unreachable and everything is treated as unverified. It never implies production readiness.
$coverage    = automation_rollup();
// Phase 4A.9 — computed readiness: the same roll-up + the assistant approval state (both fail-closed) are
// injected as evidence, so the snapshot's production_ready is a truthful computed value, not a constant.
$readiness   = phase4_readiness_snapshot(null, [
    'rollup'          => $coverage,
    'assistant_state' => (string)(ai_assistant_approval_state()['state'] ?? ''),
]);
$eventGateOn = automation_enabled();
$schedGateOn = scheduled_scripts_enabled();
$readyMeta   = [
    'audit_pending'      => ['Audit pending', 'tag-st-acked'],
    'review_available'   => ['Read-only review available', 'tag-st-acked'],
    'gate_off'           => ['Switch off', ''],
    'gate_on_unverified' => ['Switch on · not signed off', 'tag-st-acked'],
];
$editing   = (($eid = (int)($_GET['edit'] ?? 0)) > 0 && $isAdmin) ? script_get($eid) : null;
/* UX sweep 2026-07-29 (founder: "it just jumped to the middle of the page — it needs to open the next
   step with the task already filled out"): the Setting-up bar's "Open Scheduled tasks" step lands here
   as ?guide_schedule=<script id> — the Scheduled tasks tile AND its settings fold render OPEN with that
   script already picked and the name pre-filled, so all that is left is "how often" + Save. Display-only
   prefill: saving still goes through the normal CSRF-protected schedule_save and still saves turned Off. */
$prefillScript = 0;
$prefillName   = '';
if ($isAdmin && ($gs = (int)($_GET['guide_schedule'] ?? 0)) > 0) {
    foreach ($scripts as $gsRow) {
        if ((int)$gsRow['id'] === $gs) { $prefillScript = $gs; $prefillName = (string)$gsRow['name']; break; }
    }
}
/* Recommended cadence (founder: "how often needs to be preloaded with the recommended settings"):
   catalog scripts carry a sensible recommended schedule; anything else keeps the plain defaults.
   Pre-fill only — the operator can change every field, and the schedule still saves turned Off. */
$prefillRec = 'daily'; $prefillAt = '02:00'; $prefillDow = 0; $prefillInt = 60; $prefillRecommended = false;
$prefillCadenceNote = null;
if ($prefillScript > 0) {
    $hint = mp_catalog_schedule_hint_for($prefillName);
    if (is_array($hint)) {
        $prefillRecommended = true;
        $prefillCadenceNote = schedule_print_check_cadence_note((string)($autoScriptRows[$prefillScript]['body'] ?? ''));
        $prefillRec = (string)($hint['recurrence'] ?? 'daily');
        if (isset($hint['at']))           $prefillAt  = (string)$hint['at'];
        if (isset($hint['dow']))          $prefillDow = (int)$hint['dow'];
        if (isset($hint['interval_min'])) $prefillInt = (int)$hint['interval_min'];
    }
}
/* The SAME pre-fill for an alert-triggered fix (founder: "all alert-triggered fixes, while in the tutorial,
   should populate the recommended settings"): ?guide_automation=<script id> opens the tile + fold with
   the script picked, the name filled, and the recommended safety limits in place. Pre-fill only —
   saving is still the normal CSRF-protected automation_save and still saves turned Off. */
$prefillAuto = 0;
$prefillAutoName = '';
if ($isAdmin && ($ga = (int)($_GET['guide_automation'] ?? 0)) > 0) {
    foreach ($scripts as $gaRow) {
        if ((int)$gaRow['id'] === $ga) { $prefillAuto = $ga; $prefillAutoName = (string)$gaRow['name']; break; }
    }
}
$prefillAutoProfile = $prefillAuto > 0 ? ($autoProfiles[(string)$prefillAuto] ?? null) : null;
$prefillAutoMode = is_array($prefillAutoProfile) || ($prefillAuto === 0 && $autoProfiles !== []) ? 'v2' : 'legacy';
$prefillAutoRule = is_array($prefillAutoProfile) && is_array($prefillAutoProfile['triggers'][0] ?? null)
    ? (string)$prefillAutoProfile['triggers'][0]['rule_key'] : '';
$prefillAutoCool = is_array($prefillAutoProfile) ? (int)$prefillAutoProfile['cooldown_min'] : 60;
$prefillAutoMax  = is_array($prefillAutoProfile) ? (int)$prefillAutoProfile['max_per_day'] : 6;
/* The step's button GLOWS (founder: "highlighting the button the step is on"): the guide's turn-on
   link carries ?focus=<kind>-<id> — the hub rings that row's Turn on button SERVER-SIDE, no JS. */
$focusRow = (string)($_GET['focus'] ?? '');
if (preg_match('/^(schedule|automation)-[1-9]\d*$/', $focusRow) !== 1) $focusRow = '';
// T-SR remediation (2026-08-10, executed leak #2): the scope-picker tree disclosed EVERY tenant's
// sites, groups and devices. sites/device_groups reach their tenant through clients (client_id is
// NOT NULL, FK CASCADE — the INNER JOIN drops nothing); agents carries its own tenant_id (R3,
// inheriting table — explicit predicate, the NOC/westy idiom).
$agSt = db()->prepare("SELECT id, COALESCE(NULLIF(display_name,''), hostname) AS name FROM agents WHERE is_archived=0 AND tenant_id=? ORDER BY name");
$agSt->execute([tenant_require()]);
$scopes    = [
    'clients' => tenant_query(db(), 'SELECT id, name FROM clients WHERE tenant_id = ? ORDER BY name', [tenant_require()])->fetchAll(),
    'sites'   => tenant_query(db(), 'SELECT s.id, s.name FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? ORDER BY s.name', [tenant_require()])->fetchAll(),
    'groups'  => tenant_query(db(), 'SELECT g.id, g.name FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? ORDER BY g.name', [tenant_require()])->fetchAll(),
    'agents'  => $agSt->fetchAll(),
];
$DOW = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
// scope_type => [id => name] for resolving a schedule's scope label
$scopeName = [];
foreach (['client' => 'clients', 'site' => 'sites', 'group' => 'groups', 'device' => 'agents'] as $t => $k) {
    foreach ($scopes[$k] as $row) $scopeName[$t][(int)$row['id']] = (string)$row['name'];
}
$fmtScope = static function (array $s) use ($scopeName): string {
    if ($s['scope_type'] === 'global') return 'All computers';
    $nm = $scopeName[$s['scope_type']][(int)$s['scope_id']] ?? ('#' . (int)$s['scope_id']);
    $what = ['client' => 'Client', 'site' => 'Site', 'group' => 'Group', 'device' => 'Computer'][(string)$s['scope_type']] ?? ucfirst((string)$s['scope_type']);
    return $what . ': ' . $nm;
};
$DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
$fmtCadence = static function (array $s) use ($DAYS): string {
    if ($s['recurrence'] === 'interval') return 'Every ' . (int)$s['interval_min'] . ((int)$s['interval_min'] === 1 ? ' minute' : ' minutes');
    $t = substr((string)($s['at_time'] ?? '00:00:00'), 0, 5);
    return $s['recurrence'] === 'weekly' ? ('Every ' . ($DAYS[(int)$s['dow']] ?? 'week') . ' at ' . $t . ' UTC') : ('Every day at ' . $t . ' UTC');
};
// Phase 4A.4 — safe, display-only approval state. For a schedule/automation the badge shows the EFFECTIVE
// prerequisite: its OWN state combined with its referenced-script state, so it can NEVER read "Approved" while
// the referenced script is rejected/unreviewed/stale/AI-blocked/missing/malformed/unavailable. A script reports
// its own state. Only "Approved" is positive; every other state fails closed. It NEVER means "safe", "healthy",
// "activated", or "production-ready".
$approvalBadge = static function (string $kind, int $id) use ($isAdmin): string {
    $info = automation_approval_state($kind, $id);
    $state = $kind === 'script'
        ? (string)$info['state']
        : automation_approval_effective_state((string)$info['state'], (string)$info['script_state']);
    $cls = $state === MP_APPROVAL_APPROVED ? 'tag-st-resolved' : ($state === MP_APPROVAL_REJECTED ? 'tag-st-open' : 'tag-st-acked');
    $badge = '<span class="tag ' . e($cls) . '" title="Approval of the version it is now">' . e(automation_approval_label($state, $info['standing_approval']['item'] ?? null)) . '</span>';
    // UX sweep (founder directive 2026-07-29): a state message is a dead end unless it tells you the next
    // click — anything not Approved links straight to its OWN review panel on the Approvals page (the
    // anchor opens that panel's review fold and rings it), so the next click is visible, not implied.
    if ($state !== MP_APPROVAL_APPROVED && $isAdmin) {
        $href = 'automation_approvals.php' . ($kind !== '' && $id > 0 ? ('?focus=' . $kind . '-' . $id . '#' . $kind . '-' . $id) : '');
        $badge = '<a href="' . e($href) . '" title="It needs approval before it can run. Open its review on the Approvals page." style="text-decoration:none">' . $badge . '</a>';
    }
    if (isset($info['policy_note'])) $badge .= '<br><small>' . e($info['policy_note']) . '</small>';
    return $badge;
};

/* ── One page, four tabs. Every tab is in the page; the server shows the one asked for, and a link to
   a place on the page (#sec-activity, #schedule-3) shows the tab that place is on (script block). ── */
$tab = (string)($_GET['tab'] ?? '');
if (!in_array($tab, ['runs', 'library', 'activity', 'safety'], true)) $tab = 'runs';
/* "New scheduled task", "New alert-triggered fix" and "New script" open their form. Display only: the
   forms post what they always posted, and a saved item still starts Off. */
$new = $isAdmin ? (string)($_GET['new'] ?? '') : '';
if (!in_array($new, ['schedule', 'fix', 'script'], true)) $new = '';
if ($editing || $new === 'script') $tab = 'library';
if ($prefillScript > 0 || $prefillAuto > 0 || $focusRow !== '' || $new === 'schedule' || $new === 'fix') $tab = 'runs';

/* One status per row, worked out from what the page already knows. The order matters: the first thing
   that stops a row from running is the one named, and the words say what the server will really do.
     Cannot run       its safety record is unreadable or no longer matches, or its approval cannot be read
     Rejected         this version was rejected, or its script was (whatever the item's own state)
     Waiting for approval   this version, or its script, has no approval for what it is now
     Off              it is switched off (and nothing above applies)
     Cannot run       it is on and approved but applies to no computer
     Paused by server setting   it is on and approved, and its server switch is off
     On               it is on, approved, and its server switch is on */
$rowStatus = static function (string $kind, int $id, bool $on, bool $gateOn, int $targets, string $hard, string $wayOut = ''): array {
    $info = automation_approval_state($kind, $id);
    $own  = (string)$info['state'];
    $scr  = (string)$info['script_state'];
    $eff  = automation_approval_effective_state($own, $scr);
    $approval = '';
    if (isset($info['standing_approval'])) {
        $sources = $info['standing_approval'];
        $scope = $sources['item'] !== 'standing' ? ' (script only)' : ($sources['script'] !== 'standing' ? ' (fix only)' : '');
        $approval = automation_approval_label(MP_APPROVAL_APPROVED, 'standing') . $scope . '.';
    }
    $st   = static fn (string $key, string $label, string $cls, string $why, bool $review = false): array
        => ['key' => $key, 'label' => $label, 'cls' => $cls, 'why' => trim($why . ' ' . $approval), 'review' => $review];
    $butOn = $on ? ' It is switched on, but it will not run.' : '';
    if ($hard !== '') return $st('cannot', 'Cannot run', 'tag-st-open', $hard . $butOn . ($wayOut !== '' ? ' ' . $wayOut : ''));
    if ($eff !== MP_APPROVAL_APPROVED) {
        $mine = $own !== MP_APPROVAL_APPROVED;          // which side holds it up: this item, or the script it runs
        $side = $mine ? $own : $scr;
        if ($side === MP_APPROVAL_STORAGE)   return $st('cannot', 'Cannot run', 'tag-st-open', 'Its approval record could not be read.' . $butOn);
        if ($side === MP_APPROVAL_MALFORMED) return $st('cannot', 'Cannot run', 'tag-st-open', ($mine ? 'It' : 'Its script') . ' could not be checked against an approval.' . $butOn, true);
        if ($side === MP_APPROVAL_MISSING_REFERENCE) return $st('cannot', 'Cannot run', 'tag-st-open', 'The script it runs no longer exists.' . $butOn);
        // A rejection is said as a rejection, whichever side it is on: an item nobody has reviewed yet whose
        // script was rejected is not "waiting", because approving the item would still not let it run.
        if ($own === MP_APPROVAL_REJECTED)   return $st('rejected', 'Rejected', 'tag-st-open', 'This version was rejected.' . $butOn, true);
        if ($scr === MP_APPROVAL_REJECTED)   return $st('rejected', 'Rejected', 'tag-st-open', 'Its script was rejected.' . $butOn, true);
        if ($side === MP_APPROVAL_STALE)         $why = $mine ? 'It changed after it was approved.' : 'Its script changed after it was approved.';
        elseif ($side === MP_APPROVAL_AI_REVIEW) $why = 'Its script was drafted by the assistant and has not passed its own review yet.';
        else                                     $why = $mine ? 'Nobody has approved this version yet.' : 'Its script is not approved yet.';
        return $st('waiting', 'Waiting for approval', 'tag-st-acked', $info['policy_note'] ?? ($why . ($on ? ' It is switched on, but it will not run until then.' : '')), true);
    }
    if (!$on) return $st('off', 'Off', '', '');
    if ($targets === 0) return $st('cannot', 'Cannot run', 'tag-st-open', 'It applies to no computer: the ones it was aimed at are archived or gone. It is switched on.');
    if (!$gateOn) return $st('paused', 'Paused by server setting', 'tag-st-acked',
        'It is switched on. It starts running when your administrator turns ' . ($kind === 'schedule' ? 'scheduled tasks' : 'alert-triggered fixes') . ' on.');
    return $st('on', 'On', 'tag-st-resolved', '');
};
/* The one list: scheduled tasks and alert-triggered fixes together, by name. */
$runRows = [];
foreach ($schedules as $sc0) {
    $reach = count(schedule_scope_agents((string)$sc0['scope_type'], $sc0['scope_id'] !== null ? (int)$sc0['scope_id'] : null));
    $runRows[] = ['kind' => 'schedule', 'row' => $sc0, 'name' => $sc0['name'] !== '' ? (string)$sc0['name'] : ('#' . (int)$sc0['id']),
        'st' => $rowStatus('schedule', (int)$sc0['id'], !empty($sc0['is_enabled']), $schedGateOn, $reach, '')];
}
$ranBefore = automations_that_ran();
$historyFixes = 0;   // old built-in fixes the list leaves out
foreach ($automations as $au0) {
    $script0 = $autoScriptRows[(int)$au0['script_id']] ?? [];
    if (automation_is_history($au0, $script0, $ranBefore)) { $historyFixes++; continue; }
    $v2Policy0  = is_array($au0['v2_policy'] ?? null) ? $au0['v2_policy'] : null;
    $contract0  = $autoContracts[(int)$au0['id']] ?? ['ok' => false, 'mode' => 'unknown'];
    $hard = $wayOut = '';
    if (!empty($au0['v2_storage_unavailable'])) $hard = 'Its safety record could not be read.';
    elseif ($v2Policy0 !== null && !(!empty($contract0['ok']) && ($contract0['mode'] ?? '') === 'v2'))
        [$hard, $wayOut] = automation_broken_builtin_words($script0, isset($ranBefore[(int)$au0['id']]));
    $runRows[] = ['kind' => 'automation', 'row' => $au0, 'name' => $au0['name'] !== '' ? (string)$au0['name'] : ('#' . (int)$au0['id']),
        'st' => $rowStatus('automation', (int)$au0['id'], !empty($au0['is_enabled']), $eventGateOn, (int)($auTargets[(int)$au0['id']] ?? 0), $hard, $wayOut)];
}
usort($runRows, static fn (array $a, array $b): int => strcasecmp($a['name'], $b['name']) ?: strcmp($a['kind'], $b['kind']) ?: ((int)$a['row']['id'] <=> (int)$b['row']['id']));
$waitingCount = count(array_filter($runRows, static fn (array $r): bool => $r['st']['key'] === 'waiting'));
$statusHtml = static function (array $st): string {
    return '<span class="tag' . ($st['cls'] !== '' ? ' ' . e($st['cls']) : '') . '">' . e($st['label']) . '</span>'
        . ($st['why'] !== '' ? '<span class="fx-sub">' . e($st['why']) . '</span>' : '');
};
$scriptNames = array_map(static fn($s) => strtolower((string)($s['name'] ?? '')), $scripts);
// The row of tabs is Scripts and fixes' own (mp_tab_family 'scripts'): these four parts of this page,
// then Script assistant and, for an administrator, Approvals. It is the same row on every page of the
// group, so it carries no counts here that the others could not show.
$pausedWhat = (!$schedGateOn && !$eventGateOn) ? 'Scheduled tasks and alert-triggered fixes are'
    : (!$schedGateOn ? 'Scheduled tasks are' : (!$eventGateOn ? 'Alert-triggered fixes are' : ''));

layout_header('Scripts and fixes', $user);
$helpLink = mp_help_link($user, 'mp-scripts-and-fixes');
?>
<link rel="stylesheet" href="assets/css/fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5">
<?php mp_page_head('Scripts and fixes', [
    'summary' => 'Fixes Milepost runs for you, on a timer or when an alert opens.',
    'actions' => ($isAdmin || $helpLink !== '') ? static function () use ($isAdmin, $helpLink): void { ?>
    <?php if ($isAdmin): ?>
    <a class="btn-ghost" href="automation.php?new=schedule#sec-sched" data-open="sec-sched" data-new="sc">New scheduled task</a>
    <a class="btn-ghost" href="automation.php?new=fix#sec-auto" data-open="sec-auto" data-new="au">New alert-triggered fix</a>
    <?php endif; ?>
    <?= $helpLink ?>
<?php } : null,
]); ?>
<?php if ($flash): ?><div class="alert<?= $flash[0] === 'ok' ? ' alert-ok' : '' ?>"><?= e($flash[1]) ?></div><?php endif; ?>
<?php if ($pausedWhat !== ''): ?>
<div class="mp-callout mp-callout-caution fx-callout"><div><strong><?= e($pausedWhat) ?> paused on this Milepost server.</strong>
  <p>You can prepare them here. They start running when your administrator turns them on.</p></div>
  <a class="btn-ghost" href="automation.php?tab=safety#sec-switches" data-open="sec-switches">Administrator details</a></div>
<?php endif; ?>
<?php if ($waitingCount > 0): ?>
<div class="mp-callout fx-callout"><div><strong><?= $waitingCount === 1 ? '1 scheduled task or alert-triggered fix is' : ((int)$waitingCount . ' scheduled tasks and alert-triggered fixes are') ?> waiting for approval.</strong>
  <p>Nothing runs by itself until an administrator has approved the exact version.</p></div>
  <?php if ($isAdmin): ?><a class="btn-ghost" href="automation_approvals.php">Review approvals</a><?php endif; ?></div>
<?php endif; ?>
<?= mp_tabs('Scripts and fixes', mp_tab_family('scripts', $user), $tab, 'fx-tabs') ?>

<?php
/* Guided setup bar (UX sweep 2026-07-29 — founder: "it should automatically navigate from step to step").
   The current step is recomputed from live state on every load, so it always tells the truth. */
$mpGuide = $isAdmin ? mp_guide_current() : null;
if ($mpGuide): ?>
<section class="card mp-guide<?= $mpGuide['done'] ? ' is-done' : '' ?>" id="mp-guide" data-target="<?= e((string)($mpGuide['target'] ?? '')) ?>">
  <a class="mp-guide-x" href="?guide_dismiss=1" title="Stop the tutorial" aria-label="Stop the tutorial">✕</a>
  <div class="card-head"><h3><?= $mpGuide['done'] ? 'All set!' : ('Setting up "' . e($mpGuide['name']) . '" — step ' . (int)$mpGuide['step'] . ' of ' . (int)$mpGuide['total']) ?></h3></div>
  <p class="muted small" style="margin:6px 0"><?= e($mpGuide['text']) ?> <span class="muted"><?= e($mpGuide['detail']) ?></span></p>
  <p style="margin:6px 0"><a class="btn-sm btn-primary" href="<?= e($mpGuide['href']) ?>"><?= e($mpGuide['cta']) ?></a>
  <?php if (!$mpGuide['done']): ?><a class="btn-sm btn-ghost" href="?guide_dismiss=1">Stop guiding me</a><?php endif; ?></p>
</section>
<?php endif; ?>

<div class="fx-panel" data-tab-panel="runs"<?= $tab === 'runs' ? '' : ' hidden' ?>>
<section class="card" id="sec-runs">
  <?php if (!$runRows): ?>
    <div class="mp-empty"><b>Nothing runs by itself yet</b><span>Pick a ready-made fix and choose when it should run.</span>
      <a class="btn-primary" href="automation.php?tab=library#sec-playbooks" data-open="sec-playbooks">Browse ready-made fixes</a></div>
  <?php else: ?>
    <table class="grid mini fleet-stack fs-runs">
      <thead><tr><th>Name</th><th>Runs</th><th>Applies&nbsp;to</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($runRows as $rr): $st = $rr['st']; ?>
      <?php if ($rr['kind'] === 'schedule'): $sc = $rr['row']; ?>
        <tr id="schedule-<?= (int)$sc['id'] ?>">
          <td><b><?= e($rr['name']) ?></b><span class="fx-sub">Scheduled task. Runs the script “<?= e($sc['script_name']) ?>”.</span></td>
          <td><?= e($fmtCadence($sc)) ?><?php if ($sc['recurrence'] !== 'interval'): ?> <span class="muted" data-local-time="<?= e(substr((string)($sc['at_time'] ?? '00:00:00'), 0, 5)) ?>"<?= $sc['recurrence'] === 'weekly' ? ' data-local-dow="' . (int)$sc['dow'] . '"' : '' ?>></span><?php endif; ?>
            <span class="fx-sub"><?= $sc['last_run_at'] ? 'Last ran <span data-utc="' . e(substr((string)$sc['last_run_at'], 0, 16)) . '">' . e(time_ago($sc['last_run_at'])) . '</span>' : 'Has not run yet' ?></span></td>
          <td><?= e($fmtScope($sc)) ?></td>
          <td><?= $statusHtml($st) ?></td>
          <td class="fx-actions"><?php if ($isAdmin): ?>
            <?php if ($st['review']): ?><a class="btn-sm btn-ghost" href="automation_approvals.php?focus=schedule-<?= (int)$sc['id'] ?>#schedule-<?= (int)$sc['id'] ?>">Review</a><?php endif; ?>
            <?php if ($sc['is_enabled'] || $st['key'] === 'off'): ?>
            <!-- Turning ON asks for confirmation (it can run scripts as SYSTEM). Turning OFF is immediate.
                 The confirm is a speed bump for the operator, NOT the security boundary — the master-gate
                 check in schedule_set_enabled() is what actually refuses an activation. A row that is off and
                 not approved shows "Review" in place of "Turn on": the server refuses that turn-on anyway. -->
            <form method="post" style="display:inline"<?= $sc['is_enabled'] ? '' : $enableConfirm('scheduled task') ?>>
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="schedule_toggle"><input type="hidden" name="id" value="<?= (int)$sc['id'] ?>"><input type="hidden" name="on" value="<?= $sc['is_enabled'] ? '0' : '1' ?>">
              <button class="btn-sm btn-ghost<?= !$sc['is_enabled'] && $focusRow === ('schedule-' . (int)$sc['id']) ? ' mp-btn-highlight' : '' ?>"><?= $sc['is_enabled'] ? 'Turn off' : 'Turn on' ?></button>
            </form>
            <?php endif; ?>
            <button type="button" class="btn-sm btn-ghost" onclick="editSched(<?= e(json_encode(['id'=>(int)$sc['id'],'script_id'=>(int)$sc['script_id'],'name'=>$sc['name'],'scope_type'=>$sc['scope_type'],'scope_id'=>$sc['scope_id']!==null?(int)$sc['scope_id']:'','recurrence'=>$sc['recurrence'],'at_time'=>substr((string)($sc['at_time']??''),0,5),'dow'=>$sc['dow']!==null?(int)$sc['dow']:0,'interval_min'=>$sc['interval_min']!==null?(int)$sc['interval_min']:60,'is_enabled'=>(int)$sc['is_enabled']], JSON_UNESCAPED_SLASHES)) ?>)">Edit</button>
            <form method="post" style="display:inline" data-confirm="Delete this scheduled task?" data-confirm-body="It will not run again." data-confirm-ok="Delete task" data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="schedule_delete"><input type="hidden" name="id" value="<?= (int)$sc['id'] ?>">
              <button class="btn-sm btn-danger">Delete</button>
            </form>
          <?php endif; ?></td>
        </tr>
      <?php else: $au = $rr['row'];
        $v2Policy = is_array($au['v2_policy'] ?? null) ? $au['v2_policy'] : null;
        $v2StorageUnavailable = !empty($au['v2_storage_unavailable']);
        $trig = $v2Policy !== null
            ? ('When the alert “' . (string)$v2Policy['match_rule_key'] . '” opens')
            : ($au['match_rule'] !== '' ? ('When an alert whose name contains “' . $au['match_rule'] . '” opens') : 'When any alert opens');
        if ($au['match_severity'] !== 'any') $trig .= ' (' . $au['match_severity'] . ' only)';
      ?>
        <tr id="automation-<?= (int)$au['id'] ?>">
          <td><b><?= e($rr['name']) ?></b><span class="fx-sub">Alert-triggered fix. Runs the script “<?= e($au['script_name']) ?>”.</span></td>
          <td><?= e($trig) ?>
            <details class="fx-limits"><summary>Safety limits</summary>
              <?= (int)$au['cooldown_min'] > 0 ? ('At most once every ' . (int)$au['cooldown_min'] . ' minutes on each computer') : 'No wait between runs on a computer' ?><?= (int)$au['max_per_day'] > 0 ? (', and ' . (int)$au['max_per_day'] . ' times a day in total') : '' ?>.
              <?php if ($v2Policy !== null): ?>
              Checks within <?= (int)$v2Policy['verification_timeout_min'] ?> minutes that the alert cleared.
              Stops after <?= (int)$v2Policy['circuit_failure_limit'] ?> failures in <?= (int)$v2Policy['circuit_window_min'] ?> minutes.
              At most <?= (int)$v2Policy['tenant_hourly_cap'] ?> runs an hour across all your computers.
              Only runs on a computer seen in the last <?= (int)$v2Policy['eligible_seen_within_min'] ?> minutes.
              <?php elseif (!$v2StorageUnavailable): ?>
              It does not check afterwards whether the alert cleared.
              <?php endif; ?>
            </details></td>
          <td><?= e($fmtScope($au)) ?></td>
          <td><?= $statusHtml($st) ?></td>
          <td class="fx-actions"><?php if ($isAdmin): ?>
            <?php if ($st['review']): ?><a class="btn-sm btn-ghost" href="automation_approvals.php?focus=automation-<?= (int)$au['id'] ?>#automation-<?= (int)$au['id'] ?>">Review</a><?php endif; ?>
            <?php if ($au['is_enabled'] || $st['key'] === 'off'): ?>
            <!-- Turning ON confirms; turning OFF is immediate. The server-side master gate in
                 automation_set_enabled() is the real boundary — never this confirm. -->
            <form method="post" style="display:inline"<?= $au['is_enabled'] ? '' : $enableConfirm('alert-triggered fix') ?>><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="automation_toggle"><input type="hidden" name="id" value="<?= (int)$au['id'] ?>"><input type="hidden" name="on" value="<?= $au['is_enabled'] ? '0' : '1' ?>"><button class="btn-sm btn-ghost<?= !$au['is_enabled'] && $focusRow === ('automation-' . (int)$au['id']) ? ' mp-btn-highlight' : '' ?>"><?= $au['is_enabled'] ? 'Turn off' : 'Turn on' ?></button></form>
            <?php endif; ?>
            <button type="button" class="btn-sm btn-ghost"<?= $v2StorageUnavailable ? ' disabled title="Its safety record could not be read, so it cannot be edited."' : '' ?> onclick="editAuto(<?= e(json_encode(['id'=>(int)$au['id'],'name'=>$au['name'],'automation_mode'=>$v2Policy !== null ? 'v2' : 'legacy','match_rule'=>$v2Policy !== null ? (string)$v2Policy['match_rule_key'] : $au['match_rule'],'match_severity'=>$au['match_severity'],'scope_type'=>$au['scope_type'],'scope_id'=>$au['scope_id']!==null?(int)$au['scope_id']:'','script_id'=>(int)$au['script_id'],'cooldown_min'=>(int)$au['cooldown_min'],'max_per_day'=>(int)$au['max_per_day']], JSON_UNESCAPED_SLASHES)) ?>)">Edit</button>
            <form method="post" style="display:inline" data-confirm="Delete this alert-triggered fix?" data-confirm-body="Alerts will no longer start it." data-confirm-ok="Delete fix" data-confirm-danger><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="automation_delete"><input type="hidden" name="id" value="<?= (int)$au['id'] ?>"><button class="btn-sm btn-danger">Delete</button></form>
          <?php endif; ?></td>
        </tr>
      <?php endif; ?>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>
  <?php if ($historyFixes > 0): ?><p class="muted small"><?= $historyFixes === 1
      ? '1 old built-in fix is not listed. Milepost no longer runs it by itself, and keeps it only for its run history.'
      : $historyFixes . ' old built-in fixes are not listed. Milepost no longer runs them by itself, and keeps them only for their run history.' ?></p><?php endif; ?>
</section>

<details class="card mp-collapse" id="sec-sched"<?= $prefillScript > 0 || $new === 'schedule' ? ' open' : '' ?>>
  <summary class="card-head mp-collapse-sum"><h3>Scheduled tasks</h3> <span class="muted small mp-tile-sum">Add or change a scheduled task: run a saved fix on a timer.</span></summary>
  <p class="muted small">Milepost runs a saved script on a regular schedule, on the computers you choose. Times are kept in UTC, with your own time beside each one.</p>

  <?php if ($prefillScript > 0): ?><p class="alert alert-ok">The script is already picked below<?= $prefillRecommended ? ' and the <b>recommended settings</b> are pre-filled' : '' ?> — check "How often", then <b>Save schedule</b>. It saves turned Off; the Setting-up bubble on your screen keeps walking you.</p><?php endif; ?>
  <?php if ($isAdmin && $scripts): ?>
  <div id="sched-adv" class="fx-form">
  <form method="post" class="rule-editor" style="margin-top:10px" id="sched-form">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="schedule_save">
    <input type="hidden" name="id" id="sc-id" value="">
    <div class="rule-editor-row">
      <label>Script<select name="script_id" id="sc-script">
        <?php foreach ($scripts as $s): ?><option value="<?= (int)$s['id'] ?>"<?= (int)$s['id'] === $prefillScript ? ' selected' : '' ?>><?= e($s['name']) ?></option><?php endforeach; ?>
      </select></label>
      <label>Name<input name="name" id="sc-name" value="<?= e($prefillName) ?>" placeholder="Nightly cleanup"></label>
      <label>Applies to<select name="scope_type" id="sc-scope-type" onchange="scFillTarget()">
        <option value="global">All computers</option><option value="client">Client</option><option value="site">Site</option><option value="group">Group</option><option value="device">Computer</option>
      </select></label>
      <label id="sc-target-wrap" hidden>Which one<select name="scope_id" id="sc-scope-id"></select></label>
    </div>
    <div class="rule-editor-row">
      <label>How often<select name="recurrence" id="sc-rec" onchange="scToggle()">
        <option value="daily"<?= $prefillRec === 'daily' ? ' selected' : '' ?>>Daily</option><option value="weekly"<?= $prefillRec === 'weekly' ? ' selected' : '' ?>>Weekly</option><option value="interval"<?= $prefillRec === 'interval' ? ' selected' : '' ?>>Interval</option>
      </select><?php if ($prefillRecommended): ?> <span class="tag tag-st-resolved" title="Filled in from the recommended settings">recommended</span><?php endif; ?></label>
      <label id="sc-time-wrap">At (UTC)<input type="time" name="at_time" id="sc-at" value="<?= e($prefillAt) ?>"> <span class="small muted" id="sched-local-hint"></span></label>
      <label id="sc-dow-wrap" hidden>Day<select name="dow" id="sc-dow">
        <?php foreach ($DOW as $i => $d): ?><option value="<?= $i ?>"<?= $i === $prefillDow ? ' selected' : '' ?>><?= $d ?></option><?php endforeach; ?>
      </select></label>
      <label id="sc-int-wrap" hidden>Every (minutes)<input type="number" name="interval_min" id="sc-int" value="<?= (int)$prefillInt ?>" min="1" style="width:90px"></label>
    </div>
    <?php if ($prefillCadenceNote !== null): ?><p class="muted small"><?= e($prefillCadenceNote) ?></p><?php endif; ?>
    <div class="rule-editor-actions mp-sticky-actions">
      <button class="btn-sm btn-primary<?= $prefillScript > 0 ? ' mp-btn-highlight' : '' ?>">Save schedule</button>
      <button type="button" class="btn-sm btn-ghost" onclick="scReset()">Clear</button>
      <span class="muted small">New and edited schedules stay Off. Review the saved schedule, then use the separate Turn on action.</span>
    </div>
  </form>
  </div>
  <?php elseif ($isAdmin): ?>
    <p class="muted small">Save a script in the <a href="automation.php?tab=library" data-open="sec-scripts">Fix library</a> first. Then you can put it on a timer here.</p>
  <?php endif; ?>
</details>

<details class="card mp-collapse" id="sec-auto"<?= $prefillAuto > 0 || $new === 'fix' ? ' open' : '' ?>>
  <summary class="card-head mp-collapse-sum"><h3>Alert-triggered fixes</h3> <span class="muted small mp-tile-sum">Add or change an alert-triggered fix: run a saved fix when an alert opens.</span></summary>
  <p class="muted small">When an alert matches, Milepost runs a saved script on the computer the alert is about. Safety limits keep it from running too often.</p>

  <?php if ($prefillAuto > 0): ?><p class="alert alert-ok">The script and the <b>recommended safety limits</b> are already filled in below — check them, then <b>Save alert-triggered fix</b>. It saves turned Off; the Setting-up bubble on your screen keeps walking you.</p><?php endif; ?>
  <?php if ($isAdmin && $scripts): ?>
  <div id="auto-adv" class="fx-form">
  <form method="post" class="rule-editor" style="margin-top:10px" id="auto-form">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="automation_save">
    <input type="hidden" name="id" id="au-id" value="">
    <div class="rule-editor-row">
      <label>Name<input name="name" id="au-name" value="<?= e($prefillAutoName) ?>" placeholder="Low disk → clear temp"></label>
      <label>Result check<select name="automation_mode" id="au-mode" onchange="auModeChanged()"><option value="v2"<?= $prefillAutoMode === 'v2' ? ' selected' : '' ?>>Checks that the alert cleared (recommended)</option><option value="legacy"<?= $prefillAutoMode === 'legacy' ? ' selected' : '' ?>>Does not check the result</option></select></label>
      <label id="au-v2-rule-wrap">Exact alert<select name="match_rule_key" id="au-v2-rule" onchange="auRuleChanged()"></select></label>
      <label id="au-legacy-rule-wrap">Alert name contains<input name="match_rule" id="au-rule" value="<?= e($prefillAutoRule) ?>" placeholder="e.g. disk_free_gb (blank = any alert)"></label>
      <label>Severity<select name="match_severity" id="au-sev"><option value="any">Any severity</option><option value="warning">Warning</option><option value="critical">Critical</option></select></label>
    </div>
    <div class="rule-editor-row">
      <label>Run script<select name="script_id" id="au-script" onchange="auModeChanged()"><?php foreach ($scripts as $s): ?><option value="<?= (int)$s['id'] ?>" data-v2="<?= isset($autoProfiles[(string)(int)$s['id']]) ? '1' : '0' ?>"<?= (int)$s['id'] === $prefillAuto ? ' selected' : '' ?>><?= e($s['name']) ?><?= isset($autoProfiles[(string)(int)$s['id']]) ? ' · can check its result' : '' ?></option><?php endforeach; ?></select></label>
      <label>Applies to<select name="scope_type" id="au-scope-type" onchange="auFillTarget()"><option value="global">All computers</option><option value="client">Client</option><option value="site">Site</option><option value="group">Group</option><option value="device">Computer</option></select></label>
      <label id="au-target-wrap" hidden>Which one<select name="scope_id" id="au-scope-id"></select></label>
    </div>
    <div class="rule-editor-row">
      <label>Wait between runs (minutes)<input type="number" name="cooldown_min" id="au-cool" value="<?= (int)$prefillAutoCool ?>" min="0" style="width:90px"><?php if ($prefillAuto > 0): ?> <span class="tag tag-st-resolved" title="Filled in from the recommended settings">recommended</span><?php endif; ?></label>
      <label>Max per day<input type="number" name="max_per_day" id="au-max" value="<?= (int)$prefillAutoMax ?>" min="0" style="width:80px"></label>
      <span class="muted small" id="au-v2-safety"></span>
    </div>
    <div class="rule-editor-actions mp-sticky-actions">
      <button id="au-save" class="btn-sm btn-primary<?= $prefillAuto > 0 ? ' mp-btn-highlight' : '' ?>">Save alert-triggered fix</button>
      <button type="button" class="btn-sm btn-ghost" onclick="auReset()">Clear</button>
      <span class="muted small">New alert-triggered fixes stay Off, and an edit never changes On or Off. Review the saved fix, then use the separate Turn on action. A fix that checks its result needs a built-in script and one exact alert.</span>
    </div>
  </form>
  </div>
  <?php elseif ($isAdmin): ?><p class="muted small">Save a script in the <a href="automation.php?tab=library" data-open="sec-scripts">Fix library</a> first. Then you can run it when an alert opens.</p><?php endif; ?>
</details>
</div>

<div class="fx-panel" data-tab-panel="library"<?= $tab === 'library' ? '' : ' hidden' ?>>
<?php if ($isAdmin): ?><div class="fx-panel-head"><span class="muted small">Scripts you have saved, and ready-made fixes you can use.</span>
  <span class="fx-panel-actions"><a class="btn-ghost" href="automation.php?tab=library&amp;new=script#script-form" data-open="script-form">New script</a>
  <a class="btn-ghost" href="script_catalog.php">Import built-in scripts</a></span></div><?php endif; ?>

<details class="card mp-collapse" id="sec-scripts" open>
  <summary class="card-head mp-collapse-sum"><h3>Your scripts</h3> <span class="muted small mp-tile-sum">The fixes you have saved. Add, change or delete them here.</span></summary>
  <?php if ($isAdmin): mp_script_library_source_nav('yours'); endif; ?>
  <div style="display:flex;justify-content:flex-end">
    <!-- Explorer-style view menu (UX sweep #3). Display-only: it toggles data-view / reorders
         existing rows client-side; the persisted choice is localStorage 'mp-lib-view'. -->
    <div class="seg mp-viewmenu" data-viewmenu role="group" aria-label="Library view">
      <button type="button" class="seg-btn" data-view-set="list">List</button>
      <button type="button" class="seg-btn" data-view-set="details">Details</button>
      <button type="button" class="seg-btn" data-view-set="grid">Grid</button>
    </div>
  </div>
  <p class="muted small">Run one from a computer's own page ("Run saved script"), on a timer, or when an alert opens. Only administrators can add or change these.</p>
  <?php if (!$scripts): ?>
    <div class="mp-empty"><b>No saved scripts yet</b><span>Add one below, or use a ready-made fix.</span></div>
  <?php else: ?>
    <table class="grid mini fx-cardrows" data-viewtarget data-sortable>
      <thead><tr><th>Name</th><th>Type</th><th>Risk</th><th class="mp-vl">Description</th><th class="mp-vd">Version</th><th class="mp-vd">Times&nbsp;run</th><th class="mp-vd">Updated</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
      <?php foreach ($scripts as $s): ?>
        <tr>
          <td><b><?= e($s['name']) ?></b> <?= $approvalBadge('script', (int)$s['id']) ?></td>
          <td class="muted small" data-label="Type"><?= e(['powershell' => 'PowerShell', 'cmd' => 'Command Prompt', 'bash' => 'Bash'][(string)$s['language']] ?? (string)$s['language']) ?></td>
          <td class="muted small"><?= e(['low' => 'Low risk', 'medium' => 'Medium risk', 'high' => 'High risk'][(string)($s['risk_level'] ?? '')] ?? 'Risk not set') ?></td>
          <td class="muted small mp-vl"><?= e($s['description']) ?></td>
          <td class="muted small mp-vd" data-label="Version">v<?= (int)$s['version'] ?></td>
          <td class="muted small mp-vd" data-label="Times run"><?= (int)$s['run_count'] ?></td>
          <td class="muted small mp-vd" data-label="Updated" data-sortval="<?= e((string)$s['updated_at']) ?>"><?= e(time_ago($s['updated_at'])) ?></td>
          <?php if ($isAdmin): ?>
          <td class="fx-actions">
            <?php if (in_array($s['language'], ['powershell','cmd'], true)): ?><a class="btn-sm btn-ghost" href="script_run_new.php?script=<?= (int)$s['id'] ?>">Run on several computers</a><?php else: ?><span class="muted small">This script cannot run on Windows computers.</span><?php endif; ?>
            <a class="btn-sm btn-ghost" href="automation.php?guide_schedule=<?= (int)$s['id'] ?>#sec-sched">Schedule</a>
            <a class="btn-sm btn-ghost" href="automation.php?edit=<?= (int)$s['id'] ?>#script-form">Edit</a>
            <?php if (($s['tenant_id'] ?? null) !== null): ?><a class="btn-sm btn-ghost" href="script_library_publish_review.php?script=<?= (int)$s['id'] ?>">Share</a><?php endif; ?>
            <form method="post" style="display:inline" data-confirm="Delete this script?" data-confirm-ok="Delete script" data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="script_delete"><input type="hidden" name="id" value="<?= (int)$s['id'] ?>">
              <button class="btn-sm btn-danger">Delete</button>
            </form>
          </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>

  <?php if ($isAdmin): ?>
  <details class="mp-adv" id="script-form"<?= $editing || $new === 'script' ? ' open' : '' ?>>
  <summary><?= $editing ? 'Change this script' : 'Add a script' ?></summary>
  <form method="post" class="rule-editor" style="margin-top:10px">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="script_save">
    <input type="hidden" name="id" value="<?= $editing ? (int)$editing['id'] : '' ?>">
    <div class="rule-editor-row">
      <label>Name<input name="name" value="<?= $editing ? e($editing['name']) : '' ?>" placeholder="Clear temp files" required></label>
      <label>Language<select name="language">
        <option value="powershell"<?= $editing && $editing['language'] === 'powershell' ? ' selected' : '' ?>>PowerShell</option>
        <option value="cmd"<?= $editing && $editing['language'] === 'cmd' ? ' selected' : '' ?>>Command Prompt</option>
      </select></label>
      <label>Risk<select name="risk_level" required>
        <option value=""<?= !$editing || !in_array($editing['risk_level'] ?? null, ['low', 'medium', 'high'], true) ? ' selected' : '' ?> disabled>Choose risk</option>
        <?php foreach (['low' => 'Low', 'medium' => 'Medium', 'high' => 'High'] as $riskValue => $riskLabel): ?>
          <option value="<?= e($riskValue) ?>"<?= $editing && ($editing['risk_level'] ?? null) === $riskValue ? ' selected' : '' ?>><?= e($riskLabel) ?></option>
        <?php endforeach; ?>
      </select></label>
      <label style="flex:1">Description<input name="description" value="<?= $editing ? e($editing['description']) : '' ?>" placeholder="optional"></label>
    </div>
    <div class="rule-editor-row">
      <label style="flex:1;display:block">Script<textarea name="body" rows="10" style="width:100%;font-family:ui-monospace,Consolas,monospace" placeholder="Write-Output 'hello'"><?= $editing ? e($editing['body']) : '' ?></textarea></label>
    </div>
    <div class="rule-editor-actions mp-sticky-actions">
      <button class="btn-sm btn-primary"><?= $editing ? 'Save changes' : 'Add script' ?></button>
      <?php if ($editing): ?><a class="btn-sm btn-ghost" href="automation.php?tab=library">Cancel</a><?php endif; ?>
      <span class="muted small">Risk is part of the approved version. Changing it requires a new approval. Scripts run with full administrator rights; test on one computer first.</span>
    </div>
  </form>
  </details>
  <?php endif; ?>
</details>

<details class="card mp-collapse" id="sec-playbooks" open>
  <summary class="card-head mp-collapse-sum"><h3>Ready-made fixes</h3> <span class="muted small mp-tile-sum">Fixes we built for common problems.</span></summary>
  <p class="muted small">"Use this fix" saves it to your scripts. Then run it from a computer's page, on a timer, or when an alert opens.</p>
  <?php /* UX sweep 2026-07-29: a fix already in the library shows "In your library" instead of a Save
       button that would just bounce off the duplicate-name check (founder hit this same evening). */ ?>
  <table class="grid mini fx-cardrows">
    <thead><tr><th>Fix</th><th>What it does</th><?php if ($isAdmin): ?><th></th><?php endif; ?></tr></thead>
    <tbody>
    <?php foreach ($templates as $t): ?>
      <tr>
        <td><b><?= e($t['name']) ?></b></td>
        <td class="muted small"><?= e($t['desc']) ?></td>
        <?php if ($isAdmin): ?><td class="fx-actions">
          <?php if (in_array(strtolower((string)$t['name']), $scriptNames, true)): ?>
            <span class="tag tag-st-resolved" title="Already in your scripts, above">In your library ✓</span>
          <?php else: ?>
          <form method="post" style="display:inline"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="playbook_add"><input type="hidden" name="key" value="<?= e($t['key']) ?>"><button class="btn-sm btn-ghost">Use this fix</button></form>
          <?php endif; ?>
        </td><?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>
</div>

<div class="fx-panel" data-tab-panel="activity"<?= $tab === 'activity' ? '' : ' hidden' ?>>
<details class="card mp-collapse" id="sec-activity" open>
  <summary class="card-head mp-collapse-sum"><h3>Recent activity</h3> <span class="muted small mp-tile-sum">What ran, and what happened.</span></summary>
  <p class="muted small">A finished job does not prove the alert cleared. “Fixed” appears only after Milepost has checked that the alert cleared.</p>
  <?php
    $runs = automation_recent_runs(30);
    $runOutcomes = [];
    $runOutcomesAvailable = false;
    if (function_exists('self_healing_v2_recent_outcome_map_by_job')) {
        try { $runOutcomes = self_healing_v2_recent_outcome_map_by_job(db(), array_column($runs, 'job_id')); $runOutcomesAvailable = true; }
        catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable $e) { $runOutcomes = []; $runOutcomesAvailable = false; }
    }
    /* One result tag per run. For a fix that checks its result the tag is what the check found; for one
       that does not, it is only what happened to the job. */
    $outcomeTags = [
        'dispatched' => ['Checking', 'tag-st-acked'], 'job_done' => ['Checking', 'tag-st-acked'],
        'verification_pending' => ['Checking', 'tag-st-acked'], 'healed' => ['Fixed', 'tag-st-resolved'],
        'not_healed' => ['Not fixed', 'tag-st-open'], 'no_fresh_evidence' => ['Result unknown', ''], 'failed' => ['Failed', 'tag-st-open'],
    ];
    $jobTags = [
        'done' => ['Ran, result not checked', ''], 'error' => ['Failed', 'tag-st-open'], 'failed' => ['Failed', 'tag-st-open'],
        'expired' => ['Did not run', 'tag-st-open'], 'queued' => ['Waiting to run', ''], 'running' => ['Running now', 'tag-st-acked'],
    ];
    if (!$runs): ?>
    <div class="mp-empty"><b>No alert-triggered fix has run yet</b><span>Each run appears here with its result.</span></div>
  <?php else: ?>
    <table class="grid mini fleet-stack fs-activity">
      <thead><tr><th>Alert-triggered&nbsp;fix</th><th>When</th><th>Computer</th><th>Triggered&nbsp;by</th><th>Result</th></tr></thead>
      <tbody>
      <?php foreach ($runs as $r): $outcome = $runOutcomes[(int)($r['job_id'] ?? 0)] ?? null;
        $jobNo = !empty($r['job_id']) ? ('Job #' . (int)$r['job_id']) : '';
        $note  = '';
        if ($outcome !== null)                                      [$resLabel, $resCls] = $outcomeTags[(string)$outcome['outcome_state']] ?? ['Result unknown', ''];
        elseif (!empty($r['job_id']) && !$runOutcomesAvailable)   { [$resLabel, $resCls] = ['Result unknown', '']; $note = 'The result could not be read. A finished job does not prove the alert cleared.'; }
        elseif (!empty($r['job_id']))                               [$resLabel, $resCls] = $jobTags[(string)($r['job_status'] ?? '')] ?? [ucfirst((string)($r['job_status'] ?? 'Result unknown')), ''];
        else                                                        [$resLabel, $resCls] = ['No job was sent', ''];
      ?>
        <tr>
          <td><b><?= e(($r['automation_name'] ?? '') !== '' ? $r['automation_name'] : '—') ?></b></td>
          <td class="muted small"><?= $r['created_at'] ? '<span data-utc="' . e(substr((string)$r['created_at'], 0, 16)) . '">' . e(time_ago($r['created_at'])) . '</span>' : e(time_ago($r['created_at'])) ?></td>
          <td class="muted small"><?= e((string)($r['device'] ?? '—')) ?></td>
          <td class="muted small"><?= e((string)($r['rule_key'] ?? ('#' . (int)$r['alert_id']))) ?><?php if (!empty($r['severity'])): ?> · <?= e((string)$r['severity']) ?><?php endif; ?></td>
          <td><span class="tag<?= $resCls !== '' ? ' ' . e($resCls) : '' ?>"><?= e($resLabel) ?></span><?php if ($jobNo !== ''): ?> <span class="muted small"><?= e($jobNo) ?></span><?php endif; ?><?php if ($note !== ''): ?><span class="fx-sub"><?= e($note) ?></span><?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>
</details>
</div>

<div class="fx-panel" data-tab-panel="safety"<?= $tab === 'safety' ? '' : ' hidden' ?>>
<section class="card" id="sec-safety">
  <div class="card-head"><h3>Read-only reports</h3></div>
  <p class="muted small">These pages only show. None of them approves anything or turns anything on.</p>
  <ul class="fx-links">
    <li><a href="automation_review.php">Safety review</a><span>Every scheduled task and alert-triggered fix: what it runs, where, and what still holds it back.</span></li>
    <li><a href="script_audit.php">Script audit</a><span>Every saved script, with the points an approver should look at.</span></li>
    <li><a href="automation_closeout.php">Playbooks &amp; activity</a><span>The ready-made fixes, and a check of what has run recently.</span></li>
  </ul>
</section>

<details class="card mp-collapse" id="sec-switches"<?= $tab === 'safety' ? ' open' : '' ?>>
<summary class="card-head mp-collapse-sum"><h3>The two server switches</h3> <span class="muted small mp-tile-sum">Administrator details: what each switch allows, and what saving and approving do.</span></summary>
<div class="muted small" style="margin-top:8px">
<?php if ($eventGateOn): ?>
  <p><b>Alert-triggered fixes: master switch is ON.</b> When an alert matches a rule below, Milepost can run a saved fix if that rule is on and its current versions have the required approvals. The switch does not approve individual fixes.</p>
<?php else: ?>
  <p><b>Alert-triggered fixes: master switch is OFF.</b> You can save rules, but they cannot run automatically or be turned on while this switch is off. Turning an item off always works. This switch is a server setting that only an administrator can change; turning it on remains a release decision.</p>
<?php endif; ?>
<?php if ($schedGateOn): ?>
  <p><b>Scheduled tasks: master switch is ON.</b> Milepost can run a saved script at its scheduled time if the schedule is on and its current versions have the required approvals. The switch does not approve individual schedules.</p>
<?php else: ?>
  <p><b>Scheduled tasks: master switch is OFF.</b> No schedule can run automatically, including one whose saved setting says On. A schedule cannot be turned on while this switch is off; turning it off always works. This switch is a server setting that only an administrator can change; turning it on remains a release decision.</p>
<?php endif; ?>
  <p><b>Saving never turns anything on.</b> A new scheduled task or alert-triggered fix starts Off. Editing an existing item keeps its on/off setting, and changed versions must be approved again before they can run. Turning something on is a separate action and is refused while its master switch is off.</p>
</div>
</details>

<details class="mp-panel is-info mp-collapse" id="sec-readiness" aria-label="Administrator approval and readiness details"<?= $tab === 'safety' ? ' open' : '' ?>>
  <summary class="mp-collapse-sum"><span class="mp-panel-title">Administrator details: approvals and readiness</span> <span class="muted small mp-tile-sum">Review the evidence behind the controls.</span></summary>
  <p class="mp-panel-sub"><?= e(!empty($readiness['production_ready']) ? 'Approval coverage is complete. Production use remains a separate release decision.' : 'The readiness review has outstanding approval or verification requirements. See the evidence below for the affected areas.') ?></p>
  <div class="mp-panel-sub"><?= e($readiness['summary']) ?></div>
  <?php if (!empty($readiness['readiness_reasons'])): ?>
  <ul class="mp-panel-sub muted small" style="margin:4px 0 0 18px">
    <?php foreach ($readiness['readiness_reasons'] as $rr): ?><li><?= e($rr) ?></li><?php endforeach; ?>
  </ul>
  <?php endif; ?>
  <div class="mp-panel-sub"><?= e('This panel is informational only. It reports the current state and changes nothing: it enables no feature, queues no work, and contacts no AI provider. A switch being on is an operational state — it is not the same as reviewed and approved for production.') ?></div>
  <div class="mp-panel-sub"><?= e('Version-bound approval enforcement is installed in code. Before a scheduled task or alert-triggered fix can be turned on or run on its own, the task or fix and its script must have current approval. The built-in scripts policy can approve an exact built-in script and its matching alert-triggered fix. Scheduled tasks need their own approval. Background dispatchers re-check that approval before every run. Approval is one prerequisite, and the master switches remain separate release controls. Reading this report changes no approvals or switch settings.') ?></div>
  <table class="grid mini fx-cardrows" style="margin-top:10px">
    <thead><tr><th>Automation surface</th><th>Readiness</th><th>What this means</th></tr></thead>
    <tbody>
    <?php foreach ($readiness['items'] as $it):
      [$stLabel, $stClass] = $readyMeta[$it['status']] ?? ['Unknown', ''];
    ?>
      <tr>
        <td><b><?= e($it['label']) ?></b><?php if ($it['gate']): ?> <span class="muted small"><?= e('has its own master switch') ?></span><?php endif; ?></td>
        <td><span class="tag <?= e($stClass) ?>"><?= e($stLabel) ?></span></td>
        <td class="muted small"><?= e($it['detail']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php if ($isAdmin): ?>
  <details class="mp-adv">
    <summary>Technical details: server setting names</summary>
    <ul class="muted small">
      <?php foreach ($readiness['items'] as $it): if (!$it['gate']) continue; ?>
      <li><?= e($it['label']) ?>: <code><?= e($it['gate']) ?></code></li>
      <?php endforeach; ?>
    </ul>
  </details>
  <?php endif; ?>
  <div class="mp-panel-sub" style="margin-top:10px"><b>Approval coverage for current versions</b></div>
  <?php if (!$coverage['data_available']): ?>
    <div class="mp-panel-sub"><?= e('Approval status unavailable — treated as unverified. Coverage cannot be reported while approval storage is unreachable.') ?></div>
  <?php else: ?>
    <table class="grid mini fx-cardrows">
      <thead><tr><th>Automation surface</th><th>Items</th><th>Approval coverage</th></tr></thead>
      <tbody>
      <?php foreach (['script' => 'Script library', 'schedule' => 'Scheduled tasks', 'automation' => 'Alert-triggered fixes'] as $ck => $cLabel):
        $ckData = $coverage['kinds'][$ck];
        $parts  = [];
        foreach ($ckData['labels'] as $lbl => $n) { $parts[] = $lbl . ': ' . (int)$n; }
      ?>
        <tr>
          <td><b><?= e($cLabel) ?></b></td>
          <td class="muted small" data-label="Items"><?= (int)$ckData['total'] ?></td>
          <td class="muted small" data-label="Approval coverage"><?= $parts ? e(implode(' · ', $parts)) : '—' ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <div class="mp-panel-sub"><?= e('Coverage reporting only: "Approved" is one prerequisite among several. It does not mean anything is turned on, runnable, or production-ready.') ?></div>
  <?php endif; ?>
</details>
</div>

<script>
var SCOPES = <?= json_encode($scopes, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
var AUTO_PROFILES = <?= json_encode($autoProfiles, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
/* The four tabs are all in the page. fxTab() shows one; fxShow() shows whatever tab a place on the page
   is on and opens every fold around it. Display-only — no state, no network. */
function fxTab(name){[].forEach.call(document.querySelectorAll('[data-tab-panel]'),function(p){p.hidden=p.getAttribute('data-tab-panel')!==name;});[].forEach.call(document.querySelectorAll('[data-tab]'),function(a){var on=a.getAttribute('data-tab')===name;a.classList.toggle('is-on',on);if(on)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});}
function fxShow(el){var p=el;while(p&&p.getAttribute){if(p.tagName==='DETAILS')p.open=true;if(p.getAttribute('data-tab-panel'))fxTab(p.getAttribute('data-tab-panel'));p=p.parentNode;}}
/* A button or link that names a place on this page (data-open) goes there without a reload: it shows the
   tab, opens the fold and scrolls to it. "New …" also empties the form first, so it never opens holding the
   item that was being edited. Without script the link's own address does the same on the server. */
document.addEventListener('click',function(ev){var t=ev.target;var a=t&&t.closest?t.closest('[data-open]'):null;if(!a)return;var d=document.getElementById(a.getAttribute('data-open'));if(!d)return;ev.preventDefault();var n=a.getAttribute('data-new');if(n==='sc'&&document.getElementById('sc-id'))scReset();if(n==='au'&&document.getElementById('au-id'))auReset();fxShow(d);d.scrollIntoView({behavior:'smooth',block:'start'});});
/* Guided setup (UX sweep 2026-07-29): a #kind-id (or #tile-id) link opens every collapsed tile on the
   path, rings the target, and scrolls it into view. Display-only — no state, no network. */
(function(){if(!location.hash)return;var el=document.getElementById(location.hash.slice(1));if(!el)return;if(el.tagName==='DETAILS')el.open=true;var p=el.parentNode;while(p){if(p.tagName==='DETAILS')p.open=true;p=p.parentNode;}fxShow(el);el.classList.add('mp-focus');setTimeout(function(){el.scrollIntoView({block:'center'});},60);})();
/* Guided setup card (UX sweep 2026-07-29 — "a bubble that pops up next to the next step after the camera
   moves"): when the step's landing spot is on the tab that is showing, the card sits in the page right
   above it, so it is beside its step and never on top of the list. A step that lands on a row sits above
   the list that holds the row. Display-only; with no landing spot on this page, or one on another tab, the
   card stays in the corner — the CSS-only fallback. */
(function(){var g=document.getElementById('mp-guide');if(!g)return;var sel=g.getAttribute('data-target');if(!sel)return;var el=document.querySelector(sel);if(!el)return;var host=el.closest('tr')?el.closest('section,details'):el;if(!host||!host.parentNode||host.closest('[data-tab-panel][hidden]'))return;host.parentNode.insertBefore(g,host);g.classList.add('is-docked');})();
function scOpts(t){return {client:SCOPES.clients,site:SCOPES.sites,group:SCOPES.groups,device:SCOPES.agents}[t]||[];}
function scFillTarget(sel){var t=document.getElementById('sc-scope-type').value,w=document.getElementById('sc-target-wrap'),s=document.getElementById('sc-scope-id');if(t==='global'){w.hidden=true;return;}w.hidden=false;s.innerHTML='';scOpts(t).forEach(function(o){var op=document.createElement('option');op.value=o.id;op.textContent=o.name;s.appendChild(op);});if(sel)s.value=sel;}
function scToggle(){var r=document.getElementById('sc-rec').value;document.getElementById('sc-time-wrap').hidden=(r==='interval');document.getElementById('sc-dow-wrap').hidden=(r!=='weekly');document.getElementById('sc-int-wrap').hidden=(r!=='interval');}
/* Phase 4A.2: enablement is NOT an editor field. The editors never read, set, or submit is_enabled — a
   save cannot turn anything on, and Clear cannot default a new row to enabled. On/off is only ever the
   separate, master-gated Turn on / Turn off action. */
function editSched(s){var _a=document.getElementById('sec-sched');if(_a)_a.open=true;document.getElementById('sc-id').value=s.id;document.getElementById('sc-script').value=s.script_id;document.getElementById('sc-name').value=s.name||'';document.getElementById('sc-scope-type').value=s.scope_type;scFillTarget(s.scope_id||'');document.getElementById('sc-rec').value=s.recurrence;document.getElementById('sc-at').value=s.at_time||'02:00';document.getElementById('sc-dow').value=s.dow||0;document.getElementById('sc-int').value=s.interval_min||60;scToggle();if(window.scLocalHint)scLocalHint();document.getElementById('sched-form').scrollIntoView({behavior:'smooth',block:'nearest'});}
function scReset(){document.getElementById('sc-id').value='';document.getElementById('sc-name').value='';document.getElementById('sc-scope-type').value='global';scFillTarget();document.getElementById('sc-rec').value='daily';document.getElementById('sc-at').value='02:00';scToggle();if(window.scLocalHint)scLocalHint();}
function auFillTarget(sel){var t=document.getElementById('au-scope-type').value,w=document.getElementById('au-target-wrap'),s=document.getElementById('au-scope-id');if(t==='global'){w.hidden=true;return;}w.hidden=false;s.innerHTML='';scOpts(t).forEach(function(o){var op=document.createElement('option');op.value=o.id;op.textContent=o.name;s.appendChild(op);});if(sel)s.value=sel;}
function auModeChanged(selectedRule){var mode=document.getElementById('au-mode'),script=document.getElementById('au-script'),v2=mode.value==='v2',p=AUTO_PROFILES[String(script.value)]||null,v2w=document.getElementById('au-v2-rule-wrap'),legacyw=document.getElementById('au-legacy-rule-wrap'),rule=document.getElementById('au-v2-rule'),legacy=document.getElementById('au-rule'),cool=document.getElementById('au-cool'),max=document.getElementById('au-max'),safety=document.getElementById('au-v2-safety'),save=document.getElementById('au-save'),validRule=true;v2w.hidden=!v2;legacyw.hidden=v2;rule.disabled=!v2;legacy.disabled=v2;if(v2&&p){rule.innerHTML='';p.triggers.forEach(function(t){var o=document.createElement('option');o.value=t.rule_key;o.textContent=t.rule_key;rule.appendChild(o);});if(selectedRule){validRule=p.triggers.some(function(t){return t.rule_key===selectedRule;});rule.value=validRule?selectedRule:'';}cool.value=p.cooldown_min;max.value=p.max_per_day;cool.readOnly=true;max.readOnly=true;safety.textContent=validRule?'Checks within '+p.verification_timeout_min+' minutes that the alert cleared. Stops after '+p.circuit_failure_limit+' failures in '+p.circuit_window_min+' minutes. At most '+p.tenant_hourly_cap+' runs an hour across all your computers. Only runs on a computer seen in the last '+p.eligible_seen_within_min+' minutes.':'The saved trigger no longer matches this profile. Choose an exact alert before saving.';}else{rule.innerHTML='';cool.readOnly=false;max.readOnly=false;safety.textContent=v2?'This script cannot check its result. Choose a script marked "can check its result"; Milepost will not substitute one for you.':'This kind matches part of an alert name. It does not check afterwards whether the alert cleared.';}if(save)save.disabled=v2&&(!p||!validRule);}
function auRuleChanged(){var rule=document.getElementById('au-v2-rule');auModeChanged(rule.value);}
function editAuto(a){var _a=document.getElementById('sec-auto');if(_a)_a.open=true;document.getElementById('au-id').value=a.id;document.getElementById('au-name').value=a.name||'';document.getElementById('au-mode').value=a.automation_mode||'legacy';document.getElementById('au-script').value=a.script_id;document.getElementById('au-rule').value=a.match_rule||'';document.getElementById('au-sev').value=a.match_severity||'any';document.getElementById('au-scope-type').value=a.scope_type;auFillTarget(a.scope_id||'');document.getElementById('au-cool').value=a.cooldown_min;document.getElementById('au-max').value=a.max_per_day;auModeChanged(a.match_rule||'');document.getElementById('auto-form').scrollIntoView({behavior:'smooth',block:'nearest'});}
function auReset(){document.getElementById('au-id').value='';document.getElementById('au-name').value='';document.getElementById('au-mode').value=Object.keys(AUTO_PROFILES).length?'v2':'legacy';document.getElementById('au-rule').value='';document.getElementById('au-sev').value='any';document.getElementById('au-scope-type').value='global';auFillTarget();document.getElementById('au-cool').value=60;document.getElementById('au-max').value=10;auModeChanged();}
if(document.getElementById('sc-rec'))scToggle();
if(document.getElementById('au-mode'))auModeChanged(<?= json_encode($prefillAutoRule, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
/* Display-only helper: live local-time equivalent of the UTC schedule time. Never touches the submitted
   at_time value (which stays UTC) — it only writes text into the #sched-local-hint span. */
(function(){
  var at=document.getElementById('sc-at'),hint=document.getElementById('sched-local-hint');
  if(!at||!hint)return;
  function updHint(){
    var m=/^(\d{1,2}):(\d{2})/.exec(at.value||'');
    if(!m){hint.textContent='';return;}
    var d=new Date();d.setUTCHours(parseInt(m[1],10),parseInt(m[2],10),0,0);
    hint.textContent='= '+d.toLocaleTimeString(undefined,{hour:'numeric',minute:'2-digit'})+' your local time';
  }
  at.addEventListener('input',updHint);
  at.addEventListener('change',updHint);
  window.scLocalHint=updHint;
  updHint();
})();
/* Display-only: beside each saved schedule's UTC time, the same moment on the viewer's own clock. For a
   weekly schedule the day is worked out too, because 02:00 UTC on Sunday is still Saturday evening in
   the Americas. Nothing stored or submitted changes. */
(function(){
  var days=['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
  [].forEach.call(document.querySelectorAll('[data-local-time]'),function(el){
    var m=/^(\d{1,2}):(\d{2})$/.exec(el.getAttribute('data-local-time')||'');
    if(!m)return;
    var d=new Date();d.setUTCHours(parseInt(m[1],10),parseInt(m[2],10),0,0);
    var dow=el.getAttribute('data-local-dow'),day='';
    if(dow!==null&&/^[0-6]$/.test(dow)){
      d.setUTCDate(d.getUTCDate()+((parseInt(dow,10)-d.getUTCDay()+7)%7));
      day=days[d.getDay()]+' ';
    }
    el.textContent='('+day+d.toLocaleTimeString(undefined,{hour:'numeric',minute:'2-digit'})+' your time)';
  });
})();
</script>
<?php layout_footer();
