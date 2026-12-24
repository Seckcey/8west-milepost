<?php
/**
 * Milepost — Technician Work Queue with durable operator ignore decisions.
 *
 * A cross-fleet "what needs attention now" page for daily MSP work: open alerts, offline devices,
 * pending/critical updates, and recently-failed jobs, in one prioritized, filterable list with fast
 * navigation to the existing device / alert / update / remote pages.
 *
 * It GATHERS via the existing read helpers (alerts_list, patch_fleet, the fleet agents query, and the
 * bounded failed-jobs reader) and hands the data to the PURE work_queue_snapshot().
 * CSRF-protected ignore forms post to attention_action.php; the inline script only filters rows.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/work_queue.php';
require_once __DIR__ . '/../lib/freshness.php';
require_once __DIR__ . '/../lib/alert_ignore.php';
require_once __DIR__ . '/../lib/westy_workflow.php';
require_once __DIR__ . '/../lib/westy_alert_queue.php';
require_once __DIR__ . '/../lib/westy_desk_findings.php';
require_once __DIR__ . '/../lib/westy_intake_notice.php';
require_once __DIR__ . '/../lib/ai.php';

enforce_https();
$user = require_login();

// --- Gather (same single-tenant, non-archived fleet the Dashboard reads; no per-client scoping added). ---
$agents = [];
try {
    $agents = tenant_query(db(),
        'SELECT a.*, c.name AS client_name
           FROM agents a LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
          WHERE a.is_archived = 0 AND a.tenant_id = ?
          ORDER BY c.name IS NULL, c.name, a.hostname',
        [tenant_require(), tenant_require()]
    )->fetchAll();
} catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no devices"
catch (Throwable $e) { $agents = []; }

$ids  = array_map(static fn ($r) => (int)$r['id'], $agents);
$live = rt_enabled() ? rt_presence($ids, tenant_effective()) : [];
foreach ($agents as $i => $r) {
    $agents[$i]['_online'] = agent_is_online_with_presence($r, $live);
}

$patchOn     = patch_enabled();
$patchFleet  = $patchOn ? patch_fleet() : [];
$alerts      = alerts_list('active', 200, true);
// Bitdefender's threats have a page of their own, and Westy's queue refuses them.
$threats = [];
foreach ($alerts as $i => $alert) {
    if (($alert['metric_key'] ?? '') !== 'bitdefender_threat') continue;
    $threats[(int)$alert['id']] = true;
    if (in_array($user['role'] ?? '', ['admin','tech'],true)) $alerts[$i]['page'] = mp_operator_alert_page($alert);
}
$failedJobs  = work_queue_recent_failed_jobs(40);
$agents = alert_ignore_queue_agents(db(),tenant_require(),$agents,$alerts);
$canIgnore = in_array($user['role'] ?? '', ['admin','tech'],true) && alert_ignore_available(db());
$ignoredRules = alert_ignore_rules(db(),tenant_require());
$ignoredView = (string)($_GET['view'] ?? '') === 'ignored';
$notice = $_SESSION['attention_notice'] ?? null;
unset($_SESSION['attention_notice']);

$snap = work_queue_snapshot($alerts, $patchFleet, $agents, $failedJobs, $patchOn);
$historyView = (string)($_GET['view'] ?? '') === 'history';
$items = $historyView ? $snap['history_items'] : $snap['items'];
$deskNotes=($historyView || $ignoredView)?[]:westy_desk_page_notes(db(),tenant_require(),$items,$alerts,$agents);
$queueReady = false; $queueNotice = ''; $activeQueue = null; $queueReadiness = []; $automaticStatus=null;
if (in_array($user['role'] ?? '', ['admin','tech'],true)) {
    try {
        $policy=westy_policy_read(db());
        if($policy!==null)$automaticStatus=westy_intake_state(db())['stopped']?'stopped':
            ($policy['capabilities']['diagnostics']&&$policy['capabilities']['automatic_diagnostics']&&$policy['capabilities']['alert_automation']?'enabled':'restricted');
        if($automaticStatus==='enabled'&&(!function_exists('ai_tenant_readiness')||(ai_tenant_readiness(tenant_require())['ready']??false)!==true))$automaticStatus='waiting for AI setup';
        $queueReady = westy_queue_enabled() && westy_queue_installed(db());
        $activeQueue = westy_queue_installed(db()) ? westy_queue_active(db()) : null;
        $clientByAlert=array_column($alerts,'client_id','id');
        $clientReasons=[];
        if ($queueReady) foreach ($items as $item) {
            if ($item['kind'] !== 'alert') continue;
            $alertId=(int)$item['alert_id'];
            $alert=westy_workflow_alert(db(),$alertId);
            $queueReadiness[$alertId]=$alert?westy_workflow_current_readiness(db(),$alert):['device_unavailable'];
            $clientId=(int)($clientByAlert[$alertId]??0);
            if($alert&&$clientId>0){
                try{
                    $clientReasons[$clientId]??=westy_queue_client_paused(db(),$clientId)?['client_stopped']:[];
                }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
                catch(PDOException){$clientReasons[$clientId]=['storage_unavailable'];}
                $queueReadiness[$alertId]=array_merge($queueReadiness[$alertId],$clientReasons[$clientId]);
            }
        }
    } catch (WestyQueueRefused $e) { $queueNotice = $e->getMessage(); }
}
$t = $historyView ? array_merge($snap['totals'], ['items' => count($items), 'alerts' => 0, 'offline' => 0, 'patches' => 0, 'jobs' => count($items), 'critical' => 0, 'warning' => count($items)]) : $snap['totals'];

// Presentation maps. CSS classes keep the raw severity; people read plain words.
$sevClass = ['critical' => 'tag-sev-critical', 'warning' => 'tag-sev-warning', 'info' => 'tag-sev-info'];
$sevLabel = ['critical' => 'Urgent', 'warning' => 'Can wait', 'info' => 'For information'];
$kindLabel = ['alert' => 'Alert', 'offline' => 'Computer check-in', 'patch' => 'Updates', 'job' => 'Command'];
$currentView = !$historyView && !$ignoredView;
$canSelect = $queueReady && $currentView && !$activeQueue;   // tick alerts for a Westy queue
$columns = $canSelect ? 6 : 5;
$gateway = cfg('security_gateway', []);
$threatNotes = [];
if ($currentView && in_array($user['role'] ?? '', ['admin','tech'],true) && !empty($gateway['incident_alerts_since'])) {
    require_once __DIR__ . '/../lib/bitdefender_threat_alerts.php';
    try { $threatNotes = mp_bd_threat_alert_notes(db(), $gateway); }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { error_log('Needs attention: Bitdefender threats unavailable: ' . get_class($e)); }
}
// The headline and the view links count everything that needs a look; the list below shows at most
// the cap. totals.items is counted after the cap, so it is the number of rows, not the amount of work.
$openCount = (int)$snap['total_before_cap'];
$historyCount = (int)$snap['history_total_before_cap'];
$urgentCount = (int)$snap['totals']['critical'];
$truncated = $historyView ? $snap['history_truncated'] : $snap['truncated'];
// When every row shown is urgent and more work was cut off, the urgent count is a floor, and says so.
$urgentIsFloor = $snap['truncated'] && $urgentCount >= (int)$snap['cap'];
// Home's total also counts open network alerts. They are about network equipment, not a computer, and
// are handled on the Alerts page, so the headline names them: the two numbers then visibly add up.
// The same two workspace-scoped counters Home uses; a count that cannot be read is left out.
$networkAlerts = 0;
try {
    $networkAlerts = (function_exists('snmp_network_alerts_open_count') ? snmp_network_alerts_open_count() : 0)
        + (function_exists('snmp_network_rule_alerts_open_count') ? snmp_network_rule_alerts_open_count() : 0);
} catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no network alerts"
catch (Throwable $e) { $networkAlerts = 0; }
$networkAlerts = max(0, $networkAlerts);
$networkLine = $networkAlerts > 0 && $currentView
    ? ' <a href="alerts.php">' . $networkAlerts . ' network ' . ($networkAlerts === 1 ? 'alert is' : 'alerts are') . ' open</a>.' : '';

// The three views of this page. Current work lists them under the list (they are rare destinations);
// History and Ignored show them first, because there they are the way back.
$renderViews = static function (bool $first) use ($openCount, $historyCount, $ignoredRules, $historyView, $ignoredView, $currentView): void { ?>
<nav class="attention-view-tabs<?= $first ? ' is-first' : '' ?>" aria-label="Work queue view">
  <a href="work_queue.php"<?= $currentView ? ' aria-current="page"' : '' ?>>Current work <span><?= $openCount ?></span></a>
  <a href="work_queue.php?view=history"<?= $historyView ? ' aria-current="page"' : '' ?>>Older command history <span><?= $historyCount ?></span></a>
  <a href="work_queue.php?view=ignored"<?= $ignoredView ? ' aria-current="page"' : '' ?>>Manage ignored alerts <span><?= count($ignoredRules) ?></span></a>
</nav>
<?php };

layout_header('Needs attention', $user);
?>
<link rel="stylesheet" href="assets/css/attention.css?v=<?= e(MP_ASSET_VER) ?>-workfirst5">
<link rel="stylesheet" href="assets/css/westy_queue.css?v=20261002">
<div class="attention-page">
<div class="page-head attention-head">
  <div class="attention-head-copy">
    <h2>Needs attention</h2>
    <p class="attention-summary-line"><?php if ($ignoredView): ?>Ignoring an alert for a computer or client closes matching alerts and stops new ones until you restore the rule. Ignore once hides one alert until it clears.<?php
      elseif ($historyView): ?>Command failures more than <?= (int)$snap['recent_failure_days'] ?> days old. This is history, not a sign that a computer still has a problem.<?php
      elseif ($openCount === 0 && $networkLine !== ''): ?>Nothing on a computer needs a look right now.<?= $networkLine ?><?php
      elseif ($openCount === 0): ?>Open alerts, missed check-ins, waiting updates and failed commands, most urgent first.<?php
      elseif ($networkLine !== ''): ?><?= $openCount ?> <?= $openCount === 1 ? 'thing on a computer needs' : 'things on computers need' ?> a look.<?php if ($urgentCount > 0): ?> <?= $urgentIsFloor ? 'At least ' : '' ?><?= $urgentCount ?> <?= $urgentCount === 1 ? 'is' : 'are' ?> urgent.<?php endif; ?><?= $networkLine ?><?php
      else: ?><?= $openCount ?> <?= $openCount === 1 ? 'thing needs' : 'things need' ?> a look.<?php if ($urgentCount > 0): ?> <?= $urgentIsFloor ? 'At least ' : '' ?><?= $urgentCount ?> <?= $urgentCount === 1 ? 'is' : 'are' ?> urgent.<?php endif; ?><?php endif; ?></p>
  </div>
  <div class="attention-head-actions">
    <?php // What this page is based on, said once, beside its Refresh button. The time is when the page read
          // its reports, on the signed-in person's own clock (lib/freshness.php). ?>
    <?php $queueReadAt = time(); ?>
    <span class="attention-updated" data-fresh-line>Based on reports received by <time datetime="<?= e(gmdate('Y-m-d\TH:i:s\Z', $queueReadAt)) ?>" data-fresh-time><?= e(mp_fresh_clock($queueReadAt)) ?></time>.</span>
    <button type="button" id="wq-refresh" class="btn-sm btn-ghost">Refresh</button>
    <a class="btn-sm btn-ghost" href="alerts.php">View all alerts</a>
  </div>
</div>
<?php if (is_array($notice) && ($notice['tenant_id'] ?? null) === tenant_require()): ?><p class="alert alert-ok" role="status"><?= e($notice['message']) ?></p><?php endif; ?>
<?php if ($queueNotice !== ''): ?><p class="alert" role="status"><?= e($queueNotice) ?></p><?php endif; ?>
<?php westy_render_intake_notices(db(),$user); ?>
<?php foreach ($threatNotes as $threatNote): ?>
<div class="alert alert-warning" role="status"><p><?= e($threatNote['text']) ?></p><div class="row-actions"><a class="btn-sm btn-ghost" href="<?= e($threatNote['href']) ?>">Show threats</a></div></div>
<?php endforeach; ?>
<?php if ($automaticStatus !== null): ?>
<div class="attention-callout" role="status">
  <div class="attention-callout-copy"><b>Automatic alert investigation is <?= e($automaticStatus) ?>.</b>
    <?php if ($automaticStatus === 'waiting for AI setup'): ?><a href="https://id.8westit.com/ai-settings.php">Set up your team's AI connection</a><?php endif; ?>
    <details class="attention-more"><summary>How this works</summary>
      <p>Supported Windows alerts enter a bounded queue when access, connectivity and service setup are ready. Updated computers can run ordinary maintenance after an independent review; dangerous or disruptive actions wait for exact approval. Older computers retain their reviewed-check restrictions.</p>
    </details>
  </div>
  <?php if (($user['role'] ?? '') === 'admin'): ?><a class="btn-sm btn-ghost" href="westy_settings.php">Manage Westy settings</a><?php endif; ?>
</div>
<?php endif; ?>
<?php if ($activeQueue): ?><p class="alert alert-info" role="status">A Westy queue is <?= e($activeQueue['status']) ?> and reserves this team. <a href="westy_queue.php?id=<?= e($activeQueue['id']) ?>">Open queue to review, resume, or stop it</a>.</p><?php endif; ?>
<?php if (!$currentView) $renderViews(true); ?>

<?php if ($ignoredView): ?>
  <section class="attention-list attention-ignored" aria-label="Ignored alerts">
    <div class="attention-ignored-head">
      <h3>Ignored alerts</h3>
      <p>Decisions apply to everyone on your team. Alerts that need a person to resolve them stay open while hidden.</p>
    </div>
    <?php if (!$ignoredRules): ?><p class="attention-ignored-empty">No ignored alerts.</p><?php endif; ?>
    <?php foreach ($ignoredRules as $rule):
        $target = $rule['scope'] === 'client' ? 'Client #' . (int)$rule['client_id'] : 'Computer #' . (int)$rule['agent_id'];
        foreach ($agents as $agent) {
            if ($rule['scope'] === 'client' && (int)($agent['client_id'] ?? 0) === (int)$rule['client_id']) $target = (string)$agent['client_name'];
            elseif ($rule['scope'] !== 'client' && (int)$agent['id'] === (int)$rule['agent_id']) $target = (string)(($agent['display_name'] ?? '') ?: $agent['hostname']);
        }
        // Plain name for the alert type where one exists; the stored rule key stays one hover away.
        $plain = mp_operator_alert_language(['rule_key' => (string)$rule['rule_key']])['title'];
        if ($plain === 'A monitoring rule needs review') $plain = (string)$rule['rule_key'];
    ?>
    <div class="attention-ignored-rule">
      <div class="attention-ignored-copy"><strong title="Rule: <?= e($rule['rule_key']) ?>"><?= e($plain) ?></strong>
        <span><?= e($target) ?>, <?= e(['once' => 'this occurrence only', 'device' => 'this computer', 'client' => 'every computer of this client'][$rule['scope']] ?? '') ?></span></div>
      <span class="attention-ignored-when">Ignored <span data-utc="<?= e($rule['created_at']) ?>"><?= e($rule['created_at']) ?> UTC</span></span>
      <?php if ($canIgnore): ?><form method="post" action="attention_action.php"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="restore"><input type="hidden" name="id" value="<?= (int)$rule['id'] ?>"><button class="btn-sm btn-ghost" type="submit">Restore</button></form><?php endif; ?>
    </div>
    <?php endforeach; ?>
  </section>
<?php elseif ($items === []): ?>
  <div class="attention-empty">
    <span class="attention-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4a5.5 5.5 0 0 0-5.5 5.5c0 4.2-1.6 5.6-2.3 6.5h15.6c-.7-.9-2.3-2.3-2.3-6.5A5.5 5.5 0 0 0 12 4z"/><path d="M10 19a2 2 0 0 0 4 0"/></svg></span>
    <h3><?= $historyView ? 'No older command failures' : ($networkLine !== '' ? 'Nothing on a computer needs a look right now' : 'Nothing needs a look right now') ?></h3>
    <p><?= $historyView ? 'Open a computer’s Activity to review what ran on it earlier.' : 'If you are expecting an issue, check the computer or the Alerts page: a report may not have arrived yet.' ?></p>
    <a class="btn-sm btn-ghost" href="<?= $historyView ? 'work_queue.php' : 'clients.php' ?>"><?= $historyView ? 'Back to current work' : 'View clients &amp; computers' ?></a>
  </div>
<?php else: ?>
  <?php if ($truncated): ?>
  <div class="mp-next attention-next">
    <div class="mp-next-body">
      <span class="mp-next-label">Showing the <?= (int)$snap['cap'] ?> <?= $historyView ? 'most recent' : 'most urgent' ?> of <?= $historyView ? $historyCount : $openCount ?></span>
      <span class="mp-next-text">Use the filters below to narrow the list.</span>
    </div>
  </div>
  <?php endif; ?>

  <div class="attention-filter-row">
    <div class="seg" role="group" aria-label="Filter work items by type">
      <button type="button" class="seg-btn is-on" data-filter="all" aria-pressed="true">All <small><?= (int)$t['items'] ?></small></button>
      <?php if (!$historyView): ?>
      <button type="button" class="seg-btn" data-filter="alert" aria-pressed="false">Alerts <small><?= (int)$t['alerts'] ?></small></button>
      <button type="button" class="seg-btn" data-filter="offline" aria-pressed="false">Offline <small><?= (int)$t['offline'] ?></small></button>
      <button type="button" class="seg-btn" data-filter="patch" aria-pressed="false">Updates <small><?= (int)$t['patches'] ?></small></button>
      <button type="button" class="seg-btn" data-filter="job" aria-pressed="false">Commands <small><?= (int)$t['jobs'] ?></small></button>
      <?php endif; ?>
    </div>
    <div class="attention-search">
      <span id="wq-count" class="attention-count" role="status" aria-live="polite"></span>
      <label class="attention-search-field"><span class="attention-sr">Filter work items by text</span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/></svg>
        <input type="search" id="wq-search" placeholder="Filter by computer, client or issue" autocomplete="off" class="attention-search-input"></label>
    </div>
  </div>

  <?php if ($canSelect): ?>
  <section class="attention-westy westy-selection" id="westy-selection" data-csrf="<?= e(csrf_token()) ?>" data-scope="<?= tenant_require() ?>:<?= (int)$user['id'] ?>" aria-labelledby="westy-selection-title">
    <div class="attention-westy-bar">
      <div class="attention-westy-copy"><h3 id="westy-selection-title">Let Westy work through your alerts</h3>
        <p>Tick alerts in the list, then start.</p>
        <details class="attention-more"><summary>How a Westy queue works</summary>
          <p>Choose one or more alerts to start a manual queue, up to 50. Westy follows the order you tick them in. The Start button becomes available after you select an alert. When one computer waits for approval or its runtime, work on other available computers can continue. Review each exact action before approving it.</p>
          <p>Offline or unconfigured items will be deferred with a reason. Existing sessions must finish first. Automatic refresh pauses while you have alerts selected.</p>
        </details></div>
      <div class="westy-selection-controls"><button class="btn-sm btn-ghost" type="button" id="westy-select-visible">Select visible alerts</button><button class="btn-sm btn-ghost" type="button" id="westy-clear-selection">Clear selection</button><span id="westy-selected-count" role="status" aria-live="polite">0 selected</span>
        <button class="btn-sm btn-primary" type="button" id="westy-start-queue" disabled>Start Westy</button></div>
    </div>
    <ol id="westy-selection-list" class="westy-selection-list" aria-label="Selected alerts in execution order"></ol>
    <p id="westy-selection-error" class="alert" role="alert" hidden></p>
  </section>
  <?php endif; ?>

  <section class="attention-list" aria-label="<?= $historyView ? 'Older command history' : 'Current work items' ?>">
    <table class="grid<?= $canSelect ? ' has-select' : '' ?>" id="wq-table">
      <thead><tr><?php if ($canSelect): ?><th scope="col" class="attention-c-select"><span class="attention-sr">Select for Westy</span></th><?php endif; ?><th scope="col" class="attention-c-priority">Priority</th><th scope="col">What needs a look</th><th scope="col" class="attention-c-computer">Computer and client</th><th scope="col" class="attention-c-when">When</th><th scope="col" class="attention-c-action"><span class="attention-sr">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($items as $index => $it):
        $sc = $sevClass[$it['severity']] ?? 'tag';
        $kl = $kindLabel[$it['kind']] ?? $it['kind'];
        $aid = (int)$it['agent_id'];
        $alertId = $it['kind'] === 'alert' ? (int)($it['alert_id'] ?? 0) : 0;
        $deskNote=$deskNotes[$alertId]??''; ?>
        <tr data-kind="<?= e($it['kind']) ?>" data-search="<?= e($it['search']) ?>">
          <?php if ($canSelect): ?><td class="attention-c-select"><?php if ($alertId > 0 && !isset($threats[$alertId])): ?><label class="westy-select-label"><input type="checkbox" class="westy-alert-select" value="<?= $alertId ?>" data-summary="<?= e(($it['client'] ?: 'No client assigned').' · '.$it['device'].' (computer #'.$aid.') · '.$it['title']) ?>"><span class="attention-sr">Select alert <?= $alertId ?></span></label><?php endif; ?></td><?php endif; ?>
          <td class="attention-c-priority" data-label="Priority"><span class="tag <?= e($historyView ? 'tag-sev-info' : $sc) ?>"><?= $historyView ? 'History' : e($sevLabel[$it['severity']] ?? ucfirst($it['severity'])) ?></span></td>
          <td class="attention-item-copy" data-label="Issue"><a class="attention-item-title" href="<?= e($it['href']) ?>"><?= e($it['title']) ?></a><p class="attention-item-detail"><?= e($it['detail']) ?></p>
            <div class="attention-item-meta"><span class="attention-kind"><?= e($kl) ?></span><?php if ($it['kind'] === 'alert'): ?><span class="tag tag-st-<?= e($it['status_label']) ?>"><?= $it['status_label'] === 'acked' ? 'Being reviewed' : 'Open' ?></span><?php endif; ?>
              <?php if ($it['technical_detail'] !== ''): ?><details class="attention-technical"><summary>Technical details</summary><p><?= nl2br(e($it['technical_detail'])) ?></p></details><?php endif; ?></div>
            <?php if ($deskNote !== ''): ?><p class="attention-item-note"><?= e($deskNote) ?></p><?php endif; ?>
            <?php if ($canSelect && $alertId > 0): foreach ($queueReadiness[$alertId] ?? [] as $queueReason): ?><p class="attention-item-note"><?= e(westy_queue_reason($queueReason)) ?></p><?php endforeach; endif; ?></td>
          <td class="attention-c-computer" data-label="Computer and client"><?php if ($aid > 0): ?><a href="agent.php?id=<?= $aid ?>"><?= e($it['device']) ?></a><?php else: ?><?= e($it['device']) ?><?php endif; ?><span class="attention-client"><?= e($it['client'] !== '' ? $it['client'] : 'No client assigned') ?></span></td>
          <td class="attention-age" data-label="When"><span><?= e($it['age_context']) ?></span><time title="<?= e($it['at'] !== '' ? $it['at'] . ' UTC' : 'Time unavailable') ?>"><?= e($it['age_label']) ?></time></td>
          <td class="attention-action"><div class="attention-action-main"><a class="btn-sm <?= $index === 0 && !$historyView ? 'btn-primary' : 'btn-ghost' ?>" href="<?= e($it['href']) ?>" aria-label="<?= e($it['review_label'] . ($it['device'] !== '' ? ': ' . $it['device'] : '')) ?>">Review</a><?php if ($alertId > 0 && $canIgnore): ?>
            <details class="attention-menu attention-ignore"><summary aria-label="More actions for <?= e($it['device'] !== '' ? $it['device'] : $it['title']) ?>"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg></summary>
              <div class="attention-menu-panel">
                <form method="post" action="attention_action.php">
                  <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="ignore"><input type="hidden" name="id" value="<?= $alertId ?>">
                  <button type="submit" name="scope" value="once">Ignore once</button><button type="submit" name="scope" value="device">Ignore for this computer</button>
                  <?php if (($user['role'] ?? '') === 'admin'): ?>
                  <button type="submit" name="scope" value="client"<?= $it['client'] === '' ? ' disabled title="Assign this computer to a client first"' : '' ?>>Ignore for this client</button>
                  <?php endif; ?>
                  <p class="attention-menu-note">Ignoring hides this type of alert here. Monitoring continues.</p>
                </form>
              </div>
            </details><?php endif; ?></div><?php if ($alertId > 0): ?>
            <a class="btn-sm btn-ghost attention-westy-link" href="westy_diag.php?alert_id=<?= $alertId ?>">Troubleshoot with Westy<span class="attention-sr">: <?= e($it['device'] !== '' ? $it['device'] : $it['title']) ?></span></a><?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      <tr id="wq-nomatch" style="display:none"><td colspan="<?= $columns ?>" class="attention-nomatch"><?= e('No items match. Try another computer, client, or issue.') ?></td></tr>
      </tbody>
    </table>
  </section>

<?php endif; ?>
<?php if ($currentView) $renderViews(false); ?>
<?php if (!$ignoredView): ?>
<details class="attention-more attention-scope"><summary>What is shown here</summary>
  <p><?php if ($historyView): ?>Command failures more than <?= (int)$snap['recent_failure_days'] ?> days old, from the latest 40 recorded failures. Each computer’s Activity keeps its earlier history.<?php else: ?>Open computer alerts, missing check-ins, outstanding updates, and commands that failed in the last <?= (int)$snap['recent_failure_days'] ?> days. Unresolved alerts stay here regardless of age. <a href="alerts.php">Network incidents are in All alerts.</a><?php endif; ?></p>
  <p>This view refreshes every minute while you are not reading details or using a control. Opening an item only shows its details.</p>
</details>
<?php endif; ?>
<?php if (!$patchOn): ?><p class="attention-note">Update reporting is off, so this page cannot show outstanding updates.</p><?php endif; ?>
</div>
<script>
  (function () {
    var search = document.getElementById('wq-search');   // absent when the queue is empty

    /* Restore (then clear) the scroll position saved just before the last timed reload, so the
       automatic refresh does not jump the technician back to the top of the list. */
    try {
      var savedScroll = sessionStorage.getItem('wq-scroll');
      if (savedScroll !== null) {
        sessionStorage.removeItem('wq-scroll');
        window.scrollTo(0, parseInt(savedScroll, 10) || 0);
      }
    } catch (e) {}

    /* Lightweight refresh (mirrors the dashboard's periodic-refresh habit without a new endpoint):
       full server re-render every 60 s, only while this tab is visible and the technician is not
       mid-typing in the filter box. Runs on the empty state too — new work appears on its own. */
    var refreshBtn = document.getElementById('wq-refresh');
    if (refreshBtn) refreshBtn.addEventListener('click', function () { window.location.reload(); });
    setInterval(function () {
      if (document.visibilityState === 'visible' && (search === null || document.activeElement !== search)
          && !document.querySelector('.westy-alert-select:checked')
          && !document.querySelector('.attention-page details[open]')
          && !(document.activeElement && document.activeElement.closest('.attention-page a, .attention-page button, .attention-page input'))) {
        try { sessionStorage.setItem('wq-scroll', String(window.scrollY)); } catch (e) {}
        window.location.reload();
      }
    }, 60000);

    var table = document.getElementById('wq-table');
    if (!table) return;
    var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr')).filter(function (r) { return r.id !== 'wq-nomatch'; });
    var nomatch = document.getElementById('wq-nomatch');
    var count = document.getElementById('wq-count');
    var buttons = Array.prototype.slice.call(document.querySelectorAll('.seg-btn[data-filter]'));
    var kind = 'all';

    /* Filter state persists in the URL hash (#k=<type>&q=<text>) so the timed reload below — and a
       bookmarked/shared link — restores it. Values only ever land in input.value / comparisons. */
    function setHash() {
      var q = (search && search.value ? search.value : '').trim();
      var h = '';
      if (kind !== 'all') h += 'k=' + encodeURIComponent(kind);
      if (q !== '') h += (h ? '&' : '') + 'q=' + encodeURIComponent(q);
      try {
        history.replaceState(null, '', h ? ('#' + h) : window.location.pathname + window.location.search);
      } catch (e) {}
    }

    function apply() {
      var q = (search && search.value ? search.value : '').toLowerCase().trim();
      var shown = 0;
      rows.forEach(function (r) {
        var okKind = (kind === 'all') || (r.getAttribute('data-kind') === kind);
        var okText = (q === '') || ((r.getAttribute('data-search') || '').indexOf(q) !== -1);
        var show = okKind && okText;
        r.style.display = show ? '' : 'none';
        if (show) shown++;
      });
      if (nomatch) nomatch.style.display = shown === 0 ? '' : 'none';
      if (count) count.textContent = (kind !== 'all' || q !== '') && shown > 0 ? (shown + ' of ' + rows.length + ' shown') : '';
      setHash();
    }

    function selectKind(k) {
      kind = k || 'all';
      buttons.forEach(function (x) {
        x.classList.toggle('is-on', (x.getAttribute('data-filter') || 'all') === kind);
        x.setAttribute('aria-pressed', (x.getAttribute('data-filter') || 'all') === kind ? 'true' : 'false');
      });
    }

    buttons.forEach(function (b) {
      b.addEventListener('click', function () { selectKind(b.getAttribute('data-filter')); apply(); });
    });
    if (search) search.addEventListener('input', apply);

    /* Restore any saved filter state from the hash before the first apply(). */
    (function restore() {
      var h = window.location.hash.replace(/^#/, '');
      if (!h) return;
      var k = null, q = null;
      h.split('&').forEach(function (pair) {
        var kv = pair.split('=');
        try {
          if (kv[0] === 'k') k = decodeURIComponent(kv[1] || '');
          if (kv[0] === 'q') q = decodeURIComponent(kv[1] || '');
        } catch (e) {}
      });
      if (k) selectKind(k);
      if (q !== null && search) search.value = q;
    })();
    apply();

    /* Row menus: one open at a time. A click elsewhere, Escape, or focus moving out closes it, so an
       open panel never sits over the next row's controls while someone tabs on. */
    var menus = Array.prototype.slice.call(document.querySelectorAll('.attention-menu'));
    menus.forEach(function (menu) {
      menu.addEventListener('toggle', function () {
        menu.classList.remove('opens-up');
        if (!menu.open) return;
        menus.forEach(function (other) { if (other !== menu) other.open = false; });
        // The menu opens under its button. Where that would run past the bottom of the list (the last
        // rows) and there is room above the button inside the list, it opens upward instead.
        var panel = menu.lastElementChild, card = menu.closest('.attention-list');   // the panel is the element after the button
        if (!panel || !card) return;
        var box = panel.getBoundingClientRect(), frame = card.getBoundingClientRect(), opener = menu.getBoundingClientRect();
        if (box.bottom > frame.bottom && opener.top - box.height - 6 >= frame.top) menu.classList.add('opens-up');
      });
      menu.addEventListener('focusout', function (ev) {
        // relatedTarget is where focus went; null means it left the page or a plain click, which the
        // click handler below deals with.
        if (menu.open && ev.relatedTarget && !menu.contains(ev.relatedTarget)) menu.open = false;
      });
    });
    document.addEventListener('click', function (ev) {
      menus.forEach(function (menu) { if (menu.open && !menu.contains(ev.target)) menu.open = false; });
    });
    document.addEventListener('keydown', function (ev) {
      if (ev.key !== 'Escape') return;
      menus.forEach(function (menu) {
        if (!menu.open) return;
        // Focus goes back to the menu's own button only when it was inside this menu; if the person
        // has already moved on, Escape must not pull them back.
        var inside = menu.contains(document.activeElement);
        menu.open = false;
        var opener = menu.querySelector('summary');
        if (inside && opener) opener.focus();
      });
    });
  })();
</script>
<script src="assets/js/westy_queue_selection.js?v=20261002" defer></script>
<?php layout_footer();
