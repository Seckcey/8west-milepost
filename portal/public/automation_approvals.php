<?php
/**
 * Milepost — Phase 4A.4: Automation Approvals (ADMIN-ONLY, version-bound production approval).
 *
 * An administrator reviews the EXACT current revision of a script, schedule, or automation and records an
 * append-only approve/reject decision bound to that revision's canonical fingerprint. This page approves a
 * revision; it NEVER turns anything on, creates a job, runs a script, invokes AI, contacts an endpoint, or
 * changes production_ready. Enablement stays the separate, master-gated + approval-gated toggle on the
 * Automatic Fixes page; autonomous dispatch independently reconfirms approval before every job.
 *
 * Contract: existing HTTPS + session boundary, admin-only; GET renders posture + append-only history; POST
 * supports a revision-bound personal decision or an admin's built-in policy change, CSRF-protected, Post/Redirect/Get, no
 * JavaScript at all, no master-switch/enable/execution/delete/edit/AI/job control. Approve is an explicit
 * form submit. Reject is two deliberate steps without a browser dialog: open "Reject", give the required
 * reason, then "Confirm reject".
 * The fingerprint is recomputed SERVER-SIDE (a browser-submitted fingerprint
 * is never trusted); a decision is read back and confirmed before success is reported and before it is
 * audited. The script body may be shown ESCAPED and read-only for review but never enters approval history,
 * audit text, logs, or query parameters.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/scripts.php';
require_once __DIR__ . '/../lib/automation.php';
require_once __DIR__ . '/../lib/automation_approval.php';
require_once __DIR__ . '/../lib/ai.php';   // Phase 4A.8 — the Automation Assistant subject ('assistant', id 1)
require_once __DIR__ . '/../lib/guide.php';   // UX sweep 2026-07-29 — the step-by-step setup bar

enforce_https();
$user = require_admin();                 // admin-only; techs get 403, same boundary as the rest of the portal
mp_guide_handle_dismiss('automation_approvals.php');
$csrf = csrf_token();
$flash = $_SESSION['mp_flash'] ?? null; unset($_SESSION['mp_flash']);

/* ── Server-bound review tokens (bind a decision to the exact revision the administrator reviewed). Each GET
   mints an opaque, single-use token per reviewable subject, storing SERVER-SIDE the subject type + id, the
   expected canonical fingerprint (recomputed server-side — the browser never supplies one), the issuing admin,
   and a short expiry. The POST submits only the opaque token; its server-stored expected fingerprint is passed
   to automation_approval_record(), which recomputes the fingerprint from the locked rows and refuses if it
   changed since review. The store is pruned of expired tokens every request and capped, so it cannot grow
   without bound. */
$MP_REVIEW_TTL = 1800;   // review tokens live 30 minutes
$MP_REVIEW_CAP = 200;    // most-recent review tokens retained (bounded session storage)
$nowTs = time();
if (!isset($_SESSION['mp_review_tokens']) || !is_array($_SESSION['mp_review_tokens'])) $_SESSION['mp_review_tokens'] = [];
foreach ($_SESSION['mp_review_tokens'] as $tk => $meta) {
    if (!is_array($meta) || (int)($meta['exp'] ?? 0) <= $nowTs) unset($_SESSION['mp_review_tokens'][$tk]);   // expire
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    csrf_check();
    $action = (string)($_POST['action'] ?? '');
    if ($action === 'save_builtin_policy') {
        $revision = filter_var($_POST['policy_revision'] ?? null, FILTER_VALIDATE_INT);
        $choice = is_string($_POST['coverage'] ?? null) ? $_POST['coverage'] : '';
        $renderedIds = $_POST['running_ids'][$choice] ?? '';
        $result = automation_standing_set_by_admin(db(), $choice, $revision === false ? -1 : $revision,
            ($_POST['confirm_running'][$choice] ?? null) === '1', is_string($renderedIds) ? $renderedIds : null);
        $_SESSION['mp_flash'] = $result['ok'] ? ['ok', 'Built-in scripts policy saved.'] : ['err', $result['error']];
        header('Location: automation_approvals.php');
        exit;
    }
    $kind   = (string)($_POST['subject_type'] ?? '');
    $id     = (int)($_POST['subject_id'] ?? 0);
    $note   = (string)($_POST['note'] ?? '');   // bounded + trimmed inside automation_approval_record()

    // Consume the opaque review token FIRST (single-use after any decision attempt): look it up and remove it,
    // so a token can authorize at most one attempt. It binds this decision to the exact revision that was
    // rendered for review; the expected fingerprint is server-stored and never supplied by the browser.
    $token = (string)($_POST['review_token'] ?? '');
    $tmeta = is_array($_SESSION['mp_review_tokens'] ?? null) ? ($_SESSION['mp_review_tokens'][$token] ?? null) : null;
    if ($token !== '') unset($_SESSION['mp_review_tokens'][$token]);

    if (!in_array($kind, ['script', 'schedule', 'automation', 'assistant'], true) || $id <= 0
        || ($kind === 'assistant' && $id !== MP_ASSISTANT_SUBJECT_ID)) {
        $_SESSION['mp_flash'] = ['err', 'Unknown item.'];
    } elseif ($action === 'approve' || $action === 'reject') {
        $want   = $action === 'approve' ? 'approved' : 'rejected';
        $tokenOk = is_array($tmeta)
            && (string)($tmeta['t'] ?? '') === $kind
            && (int)($tmeta['id'] ?? 0) === $id
            && (int)($tmeta['uid'] ?? -1) === (int)$user['id']
            && (int)($tmeta['exp'] ?? 0) > time()
            && preg_match('/^[0-9a-f]{64}$/', (string)($tmeta['fp'] ?? '')) === 1;   // stored fingerprint must be well-formed
        // Approve is the explicit submit; Reject is opened, given its required reason, then confirmed.
        // Both retain server-side CSRF + single-use review token + recomputed fingerprint.
        if (!$tokenOk) {
            // No valid review token for THIS admin + item, or it expired / was already used: the administrator
            // must reload and consciously review the current revision before a decision is bound to it.
            $_SESSION['mp_flash'] = ['err', 'Please reload this page and review the current revision before deciding — your review session expired, did not match this item, or was already used.'];
        } elseif ($want === 'approved' && !empty($tmeta['reject_only'])) {
            // The card this token came from could not show the AI staff roles' models, so it offered no
            // approval: an approval covers those models. A rejection from it is still allowed.
            $_SESSION['mp_flash'] = ['err', 'This set-up was shown without the models used by AI staff roles, so it cannot be approved from that page. Reload this page and review it before you approve it.'];
        } else {
            // The inserted fingerprint is recomputed server-side inside the recorder (the assistant's from
            // its current non-secret material — it has no DB row to lock); the token's server-stored expected
            // fingerprint is passed in so a revision changed since review is refused. The insert is read back
            // and confirmed before we report success or audit.
            $r = $kind === 'assistant'
                ? ai_assistant_record_decision($want, $note, (int)$user['id'], (string)($tmeta['fp'] ?? ''))
                : automation_approval_record($kind, $id, $want, $note, (int)$user['id'], (string)($tmeta['fp'] ?? ''));
            if (!empty($r['ok'])) {
                // Audit ONLY a confirmed inserted decision, and only subject type + id + decision — never the
                // script body, fingerprint, note contents, effective state, token, or any other material.
                audit((int)$user['id'], null, 'automation_approval', $kind . '#' . $id . ' ' . $want);
                // Truthful success copy: the recorded decision + the ACTUAL effective state + that nothing was
                // turned on. A schedule/automation whose OWN decision is approved but whose referenced script is
                // not is reported as blocked by that script. The assistant has no referenced script.
                $eff    = (string)($r['effective_state'] ?? $r['state'] ?? '');
                $subjSt = (string)($r['subject_state'] ?? '');
                $blockedByScript = !in_array($kind, ['script', 'assistant'], true) && $eff !== MP_APPROVAL_APPROVED && $subjSt === MP_APPROVAL_APPROVED;
                $msg = mp_approval_success_flash($want, mp_approval_effective_label($eff, $blockedByScript));
                if ($action === 'approve' && $kind !== 'assistant') {
                    // Approving is a door too (founder 2026-07-29: "I approved the script and then
                    // nothing happened. It should take me to whatever page is next"): the Setting-up
                    // bar picks up right here and points at the exact next click on the next page load.
                    mp_guide_set($kind, $id);
                    $msg .= ' The Setting-up bar below shows your next step.';
                }
                $_SESSION['mp_flash'] = ['ok', $msg];
            } else {
                $_SESSION['mp_flash'] = ['err', (string)($r['error'] ?? 'The decision was not recorded.')];
            }
        }
    }
    header('Location: automation_approvals.php');
    exit;
}

/* ── Read the current posture (GET). Approval state is fail-closed; only "Approved" satisfies the gate. ── */
$scripts     = scripts_list();
$schedules   = schedules_list();
$automations = automations_list();
$aCtx        = ai_assistant_review_context();
$standing = automation_approval_display_policy();
$policyChoice = automation_standing_ceiling($standing) ?? 'off';
$policyOwner = '';
if ($standing !== null) {
    $policyOwner = 'User #' . (int)$standing['set_by_user_id'];
    try {
        $username = tenant_query(db(), 'SELECT username FROM users WHERE tenant_id=? AND id=?',
            [tenant_require(), (int)$standing['set_by_user_id']])->fetchColumn();
        if (is_string($username) && $username !== '') $policyOwner = $username;
    } catch (PDOException $error) { /* The stored user id still identifies the setter. */ }
}
$coverageCounts = ['off' => 0, 'low' => 0, 'medium' => 0];
$widerChoices = automation_standing_wider_choices($standing);
try {
    $startingItems = automation_standing_starting_items(db(), $standing, $widerChoices);
} catch (PDOException $error) {
    // A failed read cannot be presented as an empty list. Off and narrower choices cannot start items.
    $startingItems = array_fill_keys($widerChoices, null);
}

/* Server-side focus (this page runs NO JavaScript — the 4A.4 contract forbids any script tag here): a link
   from another page or from a row here carries ?focus=kind-id; the matching item is shown as a full card
   with a ring, in whichever tab it belongs to, while the #kind-id fragment scrolls it into view natively.
   Strict whitelist. */
$focus = (string)($_GET['focus'] ?? '');
if ($focus !== 'assistant' && preg_match('/^(script|schedule|automation)-[1-9]\d*$/', $focus) !== 1) $focus = '';

/** Badge [label, css-class] for a state — only existing tag classes; approved is the ONLY positive one. */
$badge = static function (string $state, ?string $source = null): array {
    $label = automation_approval_label($state, $source);
    if ($state === MP_APPROVAL_APPROVED) return [$label, 'tag-st-resolved'];
    if ($state === MP_APPROVAL_REJECTED) return [$label, 'tag-st-open'];
    return [$label === 'Not reviewed' ? 'Waiting' : $label, 'tag-st-acked'];
};

/* Every item, once. Each one has ONE internally-consistent review context: every field shown, the status,
   the history and the review token's expected fingerprint come from that fetched revision. The list rows
   ($s, $sc, $au) give the iteration order and the subject id ONLY.
   Where an item is shown:
     approved  both it and (for a task or a fix) the script it runs are approved for their current versions;
     rejected  its own current version was rejected;
     waiting   everything else: it needs a decision, or it is held up by something that does. */
$whereShown = static function (string $own, string $eff): string {
    if ($eff === MP_APPROVAL_APPROVED) return 'approved';
    return $own === MP_APPROVAL_REJECTED ? 'rejected' : 'waiting';
};
$items = [];
$aState = (string)($aCtx['effective_state'] ?? '');
$items[] = ['anchor' => 'assistant', 'kind' => 'assistant', 'ctx' => $aCtx, 'own' => $aState, 'eff' => $aState, 'tab' => $whereShown($aState, $aState)];
foreach ($scripts as $s) {
    $sid = (int)$s['id'];
    $ctx = automation_approval_review_context('script', $sid);
    $st  = (string)$ctx['script_state'];
    if (is_array($ctx['script']) && in_array($st, [MP_APPROVAL_APPROVED, MP_APPROVAL_UNREVIEWED, MP_APPROVAL_STALE], true)) {
        foreach (['low', 'medium'] as $ceiling) {
            $preview = ['tenant_id' => $user['tenant_id'], 'revision' => max(1, (int)($standing['revision'] ?? 0)),
                'enabled' => 1, 'max_risk' => $ceiling];
            // Count eligible library copies even when they already have a personal approval.
            if (automation_standing_approval_source(MP_APPROVAL_UNREVIEWED, 'script', null, $ctx['script'], $preview, $ctx['history']) === 'standing') ++$coverageCounts[$ceiling];
        }
    }
    $items[] = ['anchor' => 'script-' . $sid, 'kind' => 'script', 'ctx' => $ctx, 'own' => $st, 'eff' => $st, 'tab' => $whereShown($st, $st)];
}
foreach ($schedules as $sc) {
    $scid = (int)$sc['id'];
    $ctx  = automation_approval_review_context('schedule', $scid);
    // The EFFECTIVE prerequisite — approved ONLY when BOTH the task and the script it runs are approved — so
    // an item can never read "Approved" while its script is not.
    $eff  = automation_approval_effective_state((string)$ctx['subject_state'], (string)$ctx['script_state']);
    $items[] = ['anchor' => 'schedule-' . $scid, 'kind' => 'schedule', 'ctx' => $ctx, 'own' => (string)$ctx['subject_state'], 'eff' => $eff, 'tab' => $whereShown((string)$ctx['subject_state'], $eff)];
}
$ranBefore = automations_that_ran();
foreach ($automations as $au) {
    $auid = (int)$au['id'];
    $ctx  = automation_approval_review_context('automation', $auid);
    if (automation_is_history($ctx['subject'] ?? [], $ctx['script'] ?? [], $ranBefore)) continue;   // nobody can decide it
    $eff  = automation_approval_effective_state((string)$ctx['subject_state'], (string)$ctx['script_state']);
    $items[] = ['anchor' => 'automation-' . $auid, 'kind' => 'automation', 'ctx' => $ctx, 'own' => (string)$ctx['subject_state'], 'eff' => $eff, 'tab' => $whereShown((string)$ctx['subject_state'], $eff)];
}

/* What uses each script, read from the same contexts (never from a list row). */
$usedBy = [];
foreach ($items as $it) {
    if ($it['kind'] !== 'schedule' && $it['kind'] !== 'automation') continue;
    $row = is_array($it['ctx']['subject'] ?? null) ? $it['ctx']['subject'] : null;
    if ($row === null) continue;
    $usedId = (int)($row['script_id'] ?? 0);
    $usedBy[$usedId] ??= ['schedule' => 0, 'automation' => 0, 'on' => 0];
    $usedBy[$usedId][$it['kind']]++;
    if (!empty($row['is_enabled'])) $usedBy[$usedId]['on']++;
}

$counts = ['waiting' => 0, 'approved' => 0, 'rejected' => 0];
foreach ($items as $it) $counts[$it['tab']]++;
/* The tab: the one that holds the focused item, whatever ?tab= says (a link to an item must always land
   on it); else the one asked for; else "Waiting for you". */
$tab = (string)($_GET['tab'] ?? '');
if (!isset($counts[$tab])) $tab = 'waiting';
foreach ($items as $it) if ($focus !== '' && $it['anchor'] === $focus) $tab = $it['tab'];
$shown = array_values(array_filter($items, static fn (array $it): bool => $it['tab'] === $tab));
/* The focused item comes first. It is then always inside the number of cards the page may render, so it
   always gets its forms and its token, however many others are waiting. */
if ($focus !== '') usort($shown, static fn (array $a, array $b): int => ($b['anchor'] === $focus) <=> ($a['anchor'] === $focus));
/* A full card carries the decision forms and one review token. Cards are rendered only in "Waiting for you"
   and for the one focused item, and never more of them than the token store holds, so a token minted for
   this page can never be pushed out of the store by a later card on the same page. */
$isCard = static fn (array $it): bool => $tab === 'waiting' || ($focus !== '' && $it['anchor'] === $focus);
$cardsLeft = $MP_REVIEW_CAP;

$KIND_LABEL = ['assistant' => 'Script assistant (AI)', 'script' => 'Script', 'schedule' => 'Scheduled task', 'automation' => 'Alert-triggered fix'];
$TAB_LABEL  = ['waiting' => 'Waiting for you', 'approved' => 'Approved', 'rejected' => 'Rejected'];
$LANGUAGE   = ['powershell' => 'PowerShell', 'cmd' => 'Command Prompt', 'bash' => 'Bash', 'python' => 'Python', 'zsh' => 'Zsh', 'sh' => 'Shell'];
$DAYS       = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
$plural     = static fn (int $n, string $one, string $many): string => $n . ' ' . ($n === 1 ? $one : $many);

/** Where a task or a fix applies, in the same words as the "Applies to" column on Scripts and fixes. */
$fmtScope = static function (array $row): string {
    $id = (int)($row['scope_id'] ?? 0);
    switch ((string)($row['scope_type'] ?? 'global')) {
        case 'global': return 'All computers';
        case 'client': return 'Client #' . $id;
        case 'site':   return 'Site #' . $id;
        case 'group':  return 'Group #' . $id;
        case 'device': return 'Computer #' . $id;
    }
    return 'a scope Milepost does not recognise';
};
/** "every day at 02:00 UTC": when a task runs. Times are stored and shown in UTC; this page has no script
    to convert them to the reader's own time. */
$fmtCadence = static function (array $row) use ($DAYS, $plural): string {
    if (($row['recurrence'] ?? '') === 'interval') return 'every ' . $plural((int)($row['interval_min'] ?? 0), 'minute', 'minutes');
    $t = substr((string)($row['at_time'] ?? '00:00:00'), 0, 5);
    return ($row['recurrence'] ?? '') === 'weekly' ? ('every ' . ($DAYS[(int)($row['dow'] ?? 0)] ?? 'week') . ' at ' . $t . ' UTC') : ('every day at ' . $t . ' UTC');
};
/** The newest decision in an item's history of the kind asked for, or null. */
$lastDecision = static function (?array $rows, string $decision): ?array {
    foreach ((array)$rows as $d) if (is_array($d) && (string)($d['decision'] ?? '') === $decision) return $d;
    return null;
};
/** What happened to this exact version, in one sentence, from the item's own state and history. */
$whatChanged = static function (string $own, ?array $rows, string $thing, ?string $source) use ($lastDecision): string {
    if ($source === 'standing') return automation_approval_label($own, $source) . '.';
    switch ($own) {
        case MP_APPROVAL_APPROVED:
            $d = $lastDecision($rows, 'approved');
            return 'This version was approved' . ($d !== null ? ' ' . time_ago((string)($d['decided_at'] ?? '')) : '') . '.';
        case MP_APPROVAL_REJECTED:
            $d = $lastDecision($rows, 'rejected');
            return 'This version was rejected' . ($d !== null ? ' ' . time_ago((string)($d['decided_at'] ?? '')) : '') . '.'
                 . ($d !== null && trim((string)($d['note'] ?? '')) !== '' ? ' Reason: ' . trim((string)$d['note']) : '');
        case MP_APPROVAL_UNREVIEWED:
            return 'No one has approved ' . $thing . ' yet.';
        case MP_APPROVAL_STALE:
            $d = $lastDecision($rows, 'approved');
            return $d !== null
                ? 'It changed after it was approved ' . time_ago((string)($d['decided_at'] ?? '')) . ', so that approval no longer counts.'
                : 'It changed after its last decision, so that decision no longer counts.';
        case MP_APPROVAL_AI_REVIEW:
            return 'The script assistant wrote this script, and its own review of it has not passed yet. An approval here does not count until it has.';
        case MP_APPROVAL_STORAGE:
            return 'Approvals cannot be read right now, so nothing that needs one can run. Try again in a moment.';
        case MP_APPROVAL_MISSING_REFERENCE:
            return 'Something it depends on is missing, so it cannot be approved.';
        case MP_APPROVAL_MALFORMED:
            return 'Its saved settings could not be checked, so it cannot be approved. Open it on Scripts and fixes, save it again, then reload this page.';
    }
    return 'Its approval could not be worked out, so it is treated as not approved.';
};

/** The append-only decision history of one item, from its review context. */
$historyUi = static function (array $ctx) use ($badge): string {
    $rows  = $ctx['history'] ?? null;                 // decision history from the SAME context
    $curFp = (string)($ctx['fingerprint'] ?? '');     // the reviewed version (no separate fetch)
    ob_start(); ?>
    <details class="ap-history">
      <summary>View history</summary>
      <?php if ($rows === null): ?>
        <p class="muted small">The history of decisions cannot be read right now.</p>
      <?php elseif (!$rows): ?>
        <p class="muted small">No decision has been recorded yet.</p>
      <?php else: ?>
        <p class="muted small">Decisions are kept as they were made. None is ever edited or deleted.</p>
        <table class="grid mini">
          <thead><tr><th>When</th><th>Decision</th><th>For</th><th>Note</th></tr></thead>
          <tbody>
          <?php
            // $curFp is the reviewed version from THIS context, so "this version" is consistent with the
            // status, the fields shown and the review token.
            foreach ($rows as $d):
              $matches = $curFp !== '' && hash_equals($curFp, (string)($d['fingerprint'] ?? ''));
              [$dl, $dc] = $badge($d['decision'] === 'approved' ? MP_APPROVAL_APPROVED : MP_APPROVAL_REJECTED);
          ?>
            <tr>
              <td class="muted small"><?= e(time_ago((string)($d['decided_at'] ?? ''))) ?></td>
              <td><span class="tag <?= e($dc) ?>"><?= e($dl) ?></span></td>
              <td class="muted small"><?= $matches ? 'this version' : 'an earlier version' ?></td>
              <td class="muted small"><?= e((string)($d['note'] ?? '')) ?></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      <?php endif; ?>
    </details>
    <?php
    return (string)ob_get_clean();
};

/** The approve and reject forms and the decision history for one item, ALL from the one review context $ctx
    (its 'history' + 'fingerprint' — never a separate fetch), so the status, the history, the fields shown and
    the token are built from the same fetched data. $token is the opaque, single-use review token bound
    server-side to the exact version shown here; it is submitted with each decision so the POST can prove the
    administrator reviewed this version. When '' the item cannot be reviewed right now (its current version did
    not validate), so no decision form is offered. */
$decisionUi = static function (array $ctx, string $token, bool $open = false) use ($csrf, $historyUi): string {
    $kind = (string)$ctx['kind'];
    $id   = (int)$ctx['id'];
    // An assistant whose AI staff role models could not be read can be rejected, never approved: an
    // approval covers those models. Its token is marked the same way, and the POST refuses an approval.
    $rejectOnly = $kind === 'assistant' && !empty($ctx['roles_unavailable']);
    ob_start(); ?>
    <?php if ($token === ''): ?>
    <p class="ap-note">This item cannot be decided right now: its current version could not be checked. Correct it, then reload this page.</p>
    <?php else: ?>
    <div class="ap-decide">
      <?php if ($rejectOnly): ?>
      <p class="ap-note">This set-up cannot be approved until the models used by AI staff roles can be read. Reload this page to approve it.</p>
      <?php else: ?>
      <form method="post" class="ap-approve">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="review_token" value="<?= e($token) ?>">
        <input type="hidden" name="action" value="approve">
        <input type="hidden" name="subject_type" value="<?= e($kind) ?>">
        <input type="hidden" name="subject_id" value="<?= (int)$id ?>">
        <label>Note (optional)<input name="note" maxlength="500" placeholder="Anything the next reviewer should know"></label>
        <button class="btn-sm btn-primary<?= $open ? ' mp-btn-highlight' : '' ?>">Approve this version</button>
      </form>
      <?php endif; ?>
      <details class="ap-reject">
        <summary class="btn-sm btn-danger">Reject</summary>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
          <input type="hidden" name="review_token" value="<?= e($token) ?>">
          <input type="hidden" name="action" value="reject">
          <input type="hidden" name="subject_type" value="<?= e($kind) ?>">
          <input type="hidden" name="subject_id" value="<?= (int)$id ?>">
          <label>Why are you rejecting this version? (required)<input name="note" maxlength="500" required></label>
          <p class="muted small">Rejecting this exact version stops anything that is switched on and depends on it from running.</p>
          <button class="btn-sm btn-danger">Confirm reject</button>
        </form>
      </details>
    </div>
    <?php endif; ?>
    <?= $historyUi($ctx) ?>
    <?php
    return (string)ob_get_clean();
};

/** Mint one opaque, single-use review token for a review context, storing the expected fingerprint SERVER-side
    (bound to this admin + subject + a short expiry). Returns '' when the context is not reviewable (no valid
    fingerprint), so no usable token — and no decision form — is offered for an unreviewable item. The store is
    capped: when full the oldest tokens are dropped so it stays bounded. */
$issueReviewToken = static function (array $ctx) use ($user, $nowTs, $MP_REVIEW_TTL, $MP_REVIEW_CAP): string {
    $fp = (string)($ctx['fingerprint'] ?? '');
    if (empty($ctx['ok']) || !preg_match('/^[0-9a-f]{64}$/', $fp)) return '';
    if (count($_SESSION['mp_review_tokens']) >= $MP_REVIEW_CAP) {
        $_SESSION['mp_review_tokens'] = array_slice($_SESSION['mp_review_tokens'], -($MP_REVIEW_CAP - 1), null, true);
    }
    $tok = bin2hex(random_bytes(32));
    $_SESSION['mp_review_tokens'][$tok] = ['t' => (string)$ctx['kind'], 'id' => (int)$ctx['id'], 'fp' => $fp,
                                           'uid' => (int)$user['id'], 'exp' => $nowTs + $MP_REVIEW_TTL]
        // A card that could not show the AI staff roles' models offers only a rejection (see $decisionUi).
        + ((string)$ctx['kind'] === 'assistant' && !empty($ctx['roles_unavailable']) ? ['reject_only' => true] : []);
    return $tok;
};

// Each card carries a one-time review_token that approves or rejects exactly what was shown, so the
// page draws the secret-page shell: a self-only policy (no Westy script beside the tokens), no
// search, nothing cached. Its forms post back to this page and it has no script of its own.
layout_header('Automation Approvals', $user, false, true);
?>
<link rel="stylesheet" href="assets/css/approvals.css?v=<?= e(MP_ASSET_VER) ?>-approvals4">
<?php $pageHead = [
    'crumbs' => [['Scripts and fixes', 'automation.php']],
    'actions' => mp_help_link_action(mp_help_link($user, 'mp-approvals')),
    'summary' => 'Nothing runs by itself until someone approves the exact version shown here. Approving does not turn anything on.',
];
if ($policyChoice !== 'off') $pageHead['summary'] = 'Review your scripts and fixes. You can turn an approved fix on from Scripts and fixes.';
mp_page_head('Automation Approvals', $pageHead); ?>
<?= mp_tabs('Scripts and fixes', mp_tab_family('scripts', $user), 'automation_approvals.php') ?>
<?php if ($flash): ?><div class="alert<?= $flash[0] === 'ok' ? ' alert-ok' : '' ?>"><?= e($flash[1]) ?></div><?php endif; ?>

<section class="card">
  <div class="card-head"><h3>Built-in scripts</h3></div>
  <p>This policy applies to alert-triggered fixes and Westy’s built-in repairs that use built-in scripts exactly as shipped. An alert-triggered fix that matches a built-in script’s own profile is covered whether it applies to every device or to one client. Choose the risk levels it covers for your team.</p>
  <p>A scheduled task needs its own approval from a person. Once it has that approval, this policy can cover its script. Run on computers, high-risk scripts, changed copies and anything a person or Westy wrote still need a person’s approval here. A rejection always applies. Turning this policy off stops it applying at once.</p>
  <form method="post">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="save_builtin_policy">
    <input type="hidden" name="policy_revision" value="<?= (int)($standing['revision'] ?? 0) ?>">
    <fieldset><legend>Approval policy</legend>
    <?php foreach (['off' => 'Off', 'low' => 'Low risk only', 'medium' => 'Low and medium risk'] as $value => $label):
        $starts = array_key_exists($value, $startingItems) ? $startingItems[$value] : [];
    ?>
      <div><label><input type="radio" name="coverage" value="<?= e($value) ?>"<?= $value === $policyChoice ? ' checked' : '' ?> aria-describedby="policy-impact-<?= e($value) ?>">
        <?= e($label) ?><br><small><?= e($plural($coverageCounts[$value], 'script', 'scripts')) ?> covered in your library</small></label><br>
        <input type="hidden" name="running_ids[<?= e($value) ?>]" value="<?= e(implode(',', array_keys($starts ?? []))) ?>">
        <?php if ($starts === null): ?>
          <small id="policy-impact-<?= e($value) ?>">The list of items that would start is unavailable. Reload the page to check it.</small>
        <?php elseif (!$starts): ?>
          <small id="policy-impact-<?= e($value) ?>">No item that is switched on would start running.</small>
        <?php else: $count = count($starts); ?>
          <div id="policy-impact-<?= e($value) ?>">
            <ul id="policy-starts-<?= e($value) ?>">
              <?php foreach (array_slice($starts, 0, 10, true) as $key => $name): ?>
                <li><?= $key[0] === 'a' ? 'Fix: ' : 'Scheduled task: ' ?><?= e($name) ?></li>
              <?php endforeach; ?>
              <?php if ($count > 10): ?><li>and <?= $count - 10 ?> more</li><?php endif; ?>
            </ul>
            <label><input type="checkbox" aria-describedby="policy-starts-<?= e($value) ?>" name="confirm_running[<?= e($value) ?>]" value="1">
              I understand that <?= e($plural($count, 'item that is switched on', 'items that are switched on')) ?> will start running.</label>
          </div>
        <?php endif; ?></div>
    <?php endforeach; ?>
    </fieldset>
    <?php if ($standing !== null): ?><p class="muted small">Last set by <?= e($policyOwner) ?> on <?= e((string)$standing['set_at']) ?> UTC.</p><?php endif; ?>
    <button class="btn-primary" type="submit">Save policy</button>
  </form>
</section>

<?php
/* Guided setup bar — it follows the operator here from the Scripts and fixes hub and keeps pointing at the
   next click. Recomputed from live state every load; it never approves or changes anything itself. */
$mpGuide = mp_guide_current();
if ($mpGuide): ?>
<section class="card mp-guide<?= $mpGuide['done'] ? ' is-done' : '' ?>" id="mp-guide" data-target="<?= e((string)($mpGuide['target'] ?? '')) ?>">
  <a class="mp-guide-x" href="?guide_dismiss=1" title="Stop the tutorial" aria-label="Stop the tutorial">✕</a>
  <div class="card-head"><h3><?= $mpGuide['done'] ? 'All set!' : ('Setting up "' . e($mpGuide['name']) . '" — step ' . (int)$mpGuide['step'] . ' of ' . (int)$mpGuide['total']) ?></h3></div>
  <p class="muted small" style="margin:6px 0"><?= e($mpGuide['text']) ?> <span class="muted"><?= e($mpGuide['detail']) ?></span></p>
  <p style="margin:6px 0"><a class="btn-sm btn-primary" href="<?= e($mpGuide['href']) ?>"><?= e($mpGuide['cta']) ?></a>
  <?php if (!$mpGuide['done']): ?><a class="btn-sm btn-ghost" href="?guide_dismiss=1">Stop guiding me</a><?php endif; ?></p>
</section>
<?php endif; ?>

<?php /* A filter of this page's list, under the Scripts and fixes row of tabs: its own "Show" label says so. */ ?>
<div class="ap-filter">
<span class="ap-filter-label" aria-hidden="true">Show</span>
<nav class="seg ap-tabs" aria-label="Approvals by decision">
  <?php foreach ($TAB_LABEL as $key => $label): ?>
  <a class="seg-btn<?= $key === $tab ? ' is-on' : '' ?>" href="?tab=<?= e($key) ?>"<?= $key === $tab ? ' aria-current="page"' : '' ?>><?= e($label) ?> <small><?= (int)$counts[$key] ?></small></a>
  <?php endforeach; ?>
</nav>
</div>

<?php if (!$shown): ?>
  <?php if ($tab === 'waiting'): ?>
  <div class="mp-empty ap-empty"><span class="mp-empty-ico" aria-hidden="true"><?= mp_nav_icon('fixes') ?></span><b>Nothing is waiting for approval</b><span>New and changed scripts, scheduled tasks and alert-triggered fixes appear here.</span><a class="btn-ghost" href="automation.php">Back to Scripts and fixes</a></div>
  <?php else: ?>
  <div class="mp-empty ap-empty"><span class="mp-empty-ico" aria-hidden="true"><?= mp_nav_icon('fixes') ?></span><b><?= $tab === 'approved' ? 'Nothing is approved yet' : 'Nothing has been rejected' ?></b><span><?= $tab === 'approved' ? 'An item appears here once it and the script it runs are approved for their current versions.' : 'An item appears here when its current version has been rejected.' ?></span></div>
  <?php endif; ?>
<?php endif; ?>

<?php if ($shown && $tab === 'waiting'): ?>
<p class="muted small ap-tabnote">Read what each one would do, then approve or reject it. If something changes after you approve it, that approval ends by itself and the item comes back here.</p>
<?php elseif ($shown): ?>
<p class="muted small ap-tabnote"><?= $tab === 'approved'
    ? ($policyChoice === 'off' ? 'Approved for the version each one has now. If one changes, it comes back to “Waiting for you”. To withdraw an approval, open the item and reject it.'
        : 'These items have current approval. A change is checked against personal approvals and the built-in scripts policy. To withdraw approval, open the item and reject its current version.')
    : 'Each of these was rejected in the version it has now, so it cannot run. If one changes, it comes back to “Waiting for you”. To approve one after all, open it.' ?></p>
<?php endif; ?>

<div class="ap-list">
<?php foreach ($shown as $it):
  $sub = null; $scr = null;           // nothing carries over from the item before
  $ctx    = $it['ctx'];
  $kind   = $it['kind'];
  $anchor = $it['anchor'];
  $own    = $it['own'];
  $eff    = $it['eff'];
  $itemSource = $ctx['standing_approval']['item'] ?? null;
  $scriptSource = $ctx['standing_approval']['script'] ?? null;
  [$lbl, $cls] = $badge($eff, $itemSource);
  $card   = $isCard($it) && $cardsLeft > 0;
  if ($isCard($it) && !$card) continue;   // more waiting than one page can carry tokens for; said below the list

  /* ── The item's own facts: what it is, what it would do and where. ── */
  $name = ''; $facts = []; $warn = []; $after = ''; $body = null; $tech = []; $missing = false; $broken = false;
  if ($kind === 'assistant') {
      $aMat = is_array($ctx['subject'] ?? null) ? $ctx['subject'] : [];
      $aCat = ai_provider_catalog();
      $aProv = (string)($aMat['provider'] ?? '');
      $aSnapshot = !empty($ctx['routing_snapshot_available']);
      $name = 'Script assistant';
      $facts[] = 'It uses ' . ((string)($aCat[$aProv]['label'] ?? $aProv) !== '' ? (string)($aCat[$aProv]['label'] ?? $aProv) : 'no provider yet')
               . (((string)($aMat['model'] ?? '')) !== '' ? ', model ' . (string)$aMat['model'] : '')
               . ($aSnapshot && ($aMat['tenant_ai_effort'] ?? '') !== '' ? ' at ' . $aMat['tenant_ai_effort'] . ' effort' : '')
               . '. It is ' . (ai_enabled() ? 'switched on' : 'switched off') . '.';
      $facts[] = $aSnapshot
          ? 'This approval covers the provider, model and effort shown, the instructions the Assistant is given and the kinds of script it may write. '
            . 'After you approve, a model or effort change stays covered when the new model and effort are both reviewed and the connection type stays the same. '
            . 'A subscription must also stay with the same provider. Any other change to what this approval covers needs a new approval. '
            . 'Keys and addresses are not part of it and are never shown here.'
          : 'This approval covers the provider, the model, the instructions the assistant is given and the kinds of script it may write. If any of them changes, a new approval is needed. Keys and addresses are not part of it and are never shown here.';
      // Only a connection that says how its model is reached (an API key or a subscription) has this fact.
      if (isset($aMat['tenant_ai_auth'])) $facts[] = 'The model is reached with ' . ($aMat['tenant_ai_auth'] === 'subscription' ? 'a subscription' : 'an API key') . '. This approval covers that too: a switch between an API key and a subscription needs a new approval.';
      // Each AI staff role that has its own model: an approval given here covers these models too.
      $aRoles = is_array($ctx['roles'] ?? null) ? $ctx['roles'] : [];
      foreach ($aRoles as $aRole) {
          if (!is_array($aRole)) continue;
          $aModel = (string)($aRole['model'] ?? '');
          $aLabel = ((string)($aRole['model_label'] ?? '')) !== '' ? (string)$aRole['model_label'] : $aModel;
          $facts[] = 'The ' . (string)($aRole['role_label'] ?? '') . ' role uses its own model: ' . (string)($aRole['provider_label'] ?? '') . ', model ' . $aLabel
                   . ($aLabel !== $aModel ? ' (' . $aModel . ')' : '') . ($aSnapshot && ($aRole['effort'] ?? '') !== '' ? ' at ' . $aRole['effort'] . ' effort' : '')
                   . ', reached with ' . (($aRole['auth'] ?? '') === 'subscription' ? 'a subscription' : 'an API key') . '.'
                   . (($aRole['reviewed'] ?? null) === true ? '' : ' This model has not been reviewed for this assistant.');
      }
      if ($aRoles || $aSnapshot) $facts[] = $aSnapshot ? 'Adding or removing a role override needs a new approval.'
          : 'This approval covers the role models listed here too. While a role has its own model, any change to the AI connection needs a new approval.';
      if (!empty($ctx['roles_unavailable'])) $warn[] = 'One or more roles use their own model, but those models could not be read just now, so they are not listed here. Reload this page before you approve it.';
      // Why this version is approved without a decision, or why it cannot be: said once, by the review context.
      $aWhy = is_string($ctx['explanation'] ?? null) ? trim($ctx['explanation']) : '';
      if ($aWhy !== '') { if (!empty($ctx['review_holds'])) $warn[] = $aWhy; else $facts[] = $aWhy; }
      $after = 'The assistant still needs its own master switch, and it checks this approval every time it is asked something.';
      $tech[] = ['Instructions (first characters of their SHA-256)', substr(hash('sha256', (string)($aMat['system_prompt'] ?? '')), 0, 12) . '…'];
      $tech[] = ['Kinds of script', implode(', ', array_map('strval', (array)($aMat['script_types'] ?? [])))];
      $tech[] = ['Master switch, server setting', 'ai.enabled'];
  } elseif ($kind === 'script') {
      $sid = (int)$ctx['id'];
      $sub = $ctx['script'];            // the fetched script revision (== subject) — all fields + body
      $missing = $sub === null;
      if ($sub !== null) {
          $name = (string)($sub['name'] ?? '');
          $lang = (string)($sub['language'] ?? '');
          $line = ($LANGUAGE[strtolower($lang)] ?? ($lang !== '' ? ucfirst($lang) : 'Script'));
          if (!empty($sub['platform']) && $sub['platform'] !== ($sub['language'] ?? '')) $line .= ' for ' . ucfirst((string)$sub['platform']);
          $line .= !empty($sub['risk_level']) ? ', ' . strtolower((string)$sub['risk_level']) . ' risk' : ', risk not set';
          $line .= '. Version ' . (int)($sub['version'] ?? 0) . '.';
          $u = $usedBy[$sid] ?? ['schedule' => 0, 'automation' => 0, 'on' => 0];
          $uses = array_filter([$u['schedule'] > 0 ? $plural($u['schedule'], 'scheduled task', 'scheduled tasks') : '', $u['automation'] > 0 ? $plural($u['automation'], 'alert-triggered fix', 'alert-triggered fixes') : '']);
          $line .= $uses ? ' Used by ' . implode(' and ', $uses) . '.' : ' Nothing uses it yet.';
          $facts[] = $line;
          if (!empty($sub['generated_by_ai'])) $facts[] = 'Written with the script assistant. Its own review of the script: ' . str_replace('_', ' ', (string)($sub['ai_review_status'] ?? 'none')) . '.';
          if ($u['on'] > 0 && ($own !== MP_APPROVAL_APPROVED || $itemSource === 'standing')) $warn[] = 'Something that uses this script is switched on. Turn it off on Scripts and fixes first: an approval is refused while it is on.';
          $after = 'The scheduled tasks and alert-triggered fixes that use this script can then be approved and turned on.';
          if (isset($sub['body'])) $body = (string)$sub['body'];
      }
  } else {
      $sub = $ctx['subject'];           // fetched task or fix row
      $scr = $ctx['script'];            // fetched script row it runs (null if missing)
      $missing = $sub === null;
      if ($sub !== null) {
          $sid = (int)($sub['script_id'] ?? 0);
          $name = ((string)($sub['name'] ?? '')) !== '' ? (string)$sub['name'] : ('#' . (int)$ctx['id']);
          $scrName = $scr !== null ? '“' . (string)($scr['name'] ?? '') . '”' : 'a script that no longer exists';
          $isOn = !empty($sub['is_enabled']);
          if ($kind === 'schedule') {
              $facts[] = 'Runs ' . $scrName . ' ' . $fmtCadence($sub) . '. Applies to: ' . $fmtScope($sub) . '. It is switched ' . ($isOn ? 'on' : 'off') . '.';
          } else {
              $v2Policy = is_array($sub['v2_policy'] ?? null) ? $sub['v2_policy'] : null;
              $validV2  = $v2Policy !== null && $scr !== null
                  && automation_approval_v2_contract_valid('automation', $sub, $scr);
              $broken   = $v2Policy !== null && !$validV2;   // no approval can make it run
              $trig = $v2Policy !== null
                  ? 'the alert “' . (string)$v2Policy['match_rule_key'] . '” opens'
                  : (((string)($sub['match_rule'] ?? '')) !== '' ? 'an alert whose name contains “' . (string)$sub['match_rule'] . '” opens' : 'any alert opens');
              if (((string)($sub['match_severity'] ?? 'any')) !== 'any') $trig .= ' at ' . (string)$sub['match_severity'] . ' level';
              $facts[] = 'Runs ' . $scrName . ' when ' . $trig . '. Applies to: ' . $fmtScope($sub) . '. It is switched ' . ($isOn ? 'on' : 'off') . '.';
              $facts[] = 'It waits at least ' . $plural((int)($sub['cooldown_min'] ?? 0), 'minute', 'minutes') . ' before running again on the same computer'
                       . ((int)($sub['max_per_day'] ?? 0) > 0 ? ', and runs at most ' . $plural((int)$sub['max_per_day'], 'time', 'times') . ' a day in total.' : ', with no limit on runs a day.');
              if ($validV2) {
                  $facts[] = 'It checks the result: the alert must clear within ' . $plural((int)$v2Policy['verification_timeout_min'], 'minute', 'minutes')
                           . '. It stops itself after ' . $plural((int)$v2Policy['circuit_failure_limit'], 'failure', 'failures') . ' in ' . $plural((int)$v2Policy['circuit_window_min'], 'minute', 'minutes')
                           . ', runs at most ' . $plural((int)$v2Policy['tenant_hourly_cap'], 'time', 'times') . ' an hour across your whole workspace, and only on a computer seen in the last '
                           . $plural((int)$v2Policy['eligible_seen_within_min'], 'minute', 'minutes') . '.';
              } elseif ($broken) {
                  [$lbl, $cls] = ['Cannot run', 'tag-st-open'];
                  $warn[] = implode(' ', automation_broken_builtin_words($scr ?? [], isset($ranBefore[(int)$ctx['id']])));
              } else {
                  $facts[] = 'It does not check afterwards whether the alert cleared.';
              }
          }
          [$slbl, $scls] = $badge((string)$ctx['script_state'], $scriptSource);
          if ($scr === null) {
              $warn[] = 'Its script no longer exists, so it cannot run.';
          } elseif ((string)$ctx['script_state'] === MP_APPROVAL_APPROVED) {
              $facts[] = $scriptSource === 'standing' ? $slbl . ' (script).' : 'Its script is approved.';
          } elseif (!$broken) {
              $warn[] = 'Its script is not approved yet (' . strtolower($slbl) . '). Decide the script first.';
          }
          if ($isOn && !$broken && $eff !== MP_APPROVAL_APPROVED) {
              $warn[] = $ctx['policy_note'] ?? ('It is switched on, but it will not run until ' . ($own !== MP_APPROVAL_APPROVED ? 'this version is approved' : 'its script is approved') . '.');
          }
          if ($isOn && !$broken && !isset($ctx['policy_note']) && ($own !== MP_APPROVAL_APPROVED || $itemSource === 'standing')) $warn[] = 'Turn it off on Scripts and fixes before you approve it: an approval is refused while it is switched on.';
          $after = 'You can then turn it on from Scripts and fixes.';
      }
  }
  $thing = $kind === 'assistant' ? 'this set-up' : 'this version';
?>
  <?php if ($missing): ?>
  <article class="ap-card<?= $focus === $anchor ? ' mp-focus' : '' ?>" id="<?= e($anchor) ?>">
    <header class="ap-head"><span class="ap-kind"><?= e($KIND_LABEL[$kind]) ?></span><h3>#<?= (int)$ctx['id'] ?></h3><span class="tag tag-st-acked">Current revision unavailable</span></header>
    <p class="ap-note">Its current version could not be read, so no decision can be recorded for it. Reload this page.</p>
  </article>
  <?php elseif ($card): $cardsLeft--; $token = $issueReviewToken($ctx); ?>
  <article class="ap-card<?= $focus === $anchor ? ' mp-focus' : '' ?>" id="<?= e($anchor) ?>">
    <header class="ap-head"><span class="ap-kind"><?= e($KIND_LABEL[$kind]) ?></span><h3><?= e($name) ?></h3><span class="tag <?= e($cls) ?>"><?= e($lbl) ?></span></header>
    <?php foreach ($facts as $f): ?><p class="ap-fact"><?= e($f) ?></p><?php endforeach; ?>
    <?php if (!$broken && ($kind === 'schedule' || $kind === 'automation') && $scr !== null && (string)$ctx['script_state'] !== MP_APPROVAL_APPROVED): ?>
    <p class="ap-fact"><a href="?focus=script-<?= (int)($sub['script_id'] ?? 0) ?>#script-<?= (int)($sub['script_id'] ?? 0) ?>">Open its script</a></p>
    <?php endif; ?>
    <?php if (!$broken): ?>
    <p class="ap-fact ap-changed"><?= e($ctx['rejection_note'] ?? $whatChanged($own, $ctx['history'] ?? null, $thing, $itemSource)) ?></p>
    <?php endif; ?>
    <?php foreach ($warn as $w): ?><p class="ap-warn"><?= e($w) ?></p><?php endforeach; ?>
    <?php if ($broken): ?><p class="ap-fact"><a href="automation.php#automation-<?= (int)$ctx['id'] ?>">Open it on Scripts and fixes</a></p><?php endif; ?>
    <?php if ($body !== null):
      $lines = preg_split('/\r\n|\n|\r/', rtrim($body, "\r\n"));
      $total = count($lines); ?>
      <?php /* The whole script, always: an approver must never decide on a part of it. A long one scrolls
               inside its box (about 24 lines tall), and the caption says how long it is. */ ?>
      <div class="ap-script"><div class="ap-script-cap">Script, <?= e($plural($total, 'line', 'lines')) ?><?= $total > 24 ? ' (scroll to read all of it)' : '' ?></div>
        <pre class="mp-code ap-code" tabindex="0"><?= e((string)$sub['body']) ?></pre></div>
    <?php endif; ?>
    <?php if ($tech): ?>
    <details class="mp-adv ap-tech"><summary>Technical details</summary>
      <dl><?php foreach ($tech as [$tk, $tv]): ?><dt><?= e($tk) ?></dt><dd><code><?= e($tv) ?></code></dd><?php endforeach; ?></dl>
    </details>
    <?php endif; ?>
    <?php if ($own === MP_APPROVAL_APPROVED): ?>
    <p class="ap-after">To withdraw this approval, reject this version below.<?= $itemSource === 'standing' ? '' : ' Approving it again changes nothing.' ?></p>
    <?php elseif (!$broken): ?>
    <p class="ap-after"><b>After you approve:</b> nothing turns on. <?= e($after) ?></p>
    <?php endif; ?>
    <?= $broken ? $historyUi($ctx) : $decisionUi($ctx, $token, $focus === $anchor) ?>
  </article>
  <?php else: ?>
  <div class="ap-row" id="<?= e($anchor) ?>">
    <div class="ap-row-main"><span class="ap-kind"><?= e($KIND_LABEL[$kind]) ?></span><b><?= e($name) ?></b><span class="tag <?= e($cls) ?>"><?= e($lbl) ?></span>
      <span class="muted small"><?= e($whatChanged($own, $ctx['history'] ?? null, $thing, $itemSource)) ?></span>
      <?php if ($scriptSource === 'standing' && $itemSource !== 'standing'): ?><span class="muted small"><?= e(automation_approval_label(MP_APPROVAL_APPROVED, $scriptSource)) ?> (script).</span><?php endif; ?></div>
    <a class="btn-sm btn-ghost" href="?tab=<?= e($tab) ?>&amp;focus=<?= e($anchor) ?>#<?= e($anchor) ?>">Open</a>
    <?= $historyUi($ctx) ?>
  </div>
  <?php endif; ?>
<?php endforeach; ?>
</div>
<?php if ($tab === 'waiting' && $counts['waiting'] > $MP_REVIEW_CAP): ?>
<p class="muted small ap-tabnote"><?= (int)($counts['waiting'] - $MP_REVIEW_CAP) ?> more are waiting. Decide these first, then reload this page.</p>
<?php endif; ?>
<?php layout_footer(true);
