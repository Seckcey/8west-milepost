<?php
/** Milepost managed endpoint-security view (internal, tenant-scoped). */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';
require_once __DIR__ . '/../lib/security_gateway.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_incidents.php';
require_once __DIR__ . '/../lib/bitdefender_events.php';

enforce_https();
$user = require_login();
$method = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');

/** Neutral unavailable response for an off, invalid, unauthorized, or unallowlisted integration. */
function mp_security_page_unavailable(array $user, int $status = 404): never
{
    http_response_code($status);
    layout_header('Endpoint security unavailable', $user, false);
    echo '<div class="mp-panel is-info"><div class="mp-panel-title">Endpoint security is unavailable.</div>'
        . '<div class="mp-panel-sub muted">Return to the Milepost dashboard or ask an administrator to check the integration.</div></div>';
    layout_footer();
    exit;
}

function mp_security_page_audit(
    int $tenantId, int $userId, string $action, string $detail, bool $required = false
): bool {
    try {
        mp_audit_write(db(), $tenantId, $userId > 0 ? $userId : null, null, $action, $detail,
            client_ip(), $required);
        return true;
    } catch (Throwable $e) {
        return false;
    }
}

function mp_security_page_utc(?string $value): string
{
    if ($value === null || strtotime($value) === false) return 'Not reported';
    return gmdate('Y-m-d H:i:s', strtotime($value)) . ' UTC';
}

$role = (string)($user['role'] ?? '');
$uid = (int)($user['id'] ?? 0);
if (!in_array($role, ['admin', 'tech'], true)) {
    if ($method === 'POST') {
        try { audit($uid > 0 ? $uid : null, null, 'security_action_denied', 'reason=unauthorized_role'); }
        catch (Throwable $e) { /* The action remains denied. */ }
    }
    mp_security_page_unavailable($user, 403);
}
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    mp_security_page_unavailable($user, 405);
}

// DEFAULT-OFF read gate and complete server-side config validation precede provider reads.
$rawConfig = cfg('security_gateway', []);
if (!is_array($rawConfig) || mp_security_gateway_config($rawConfig) === null) {
    if ($method === 'POST') {
        try { audit($uid, null, 'security_action_denied', 'reason=integration_unavailable'); }
        catch (Throwable $e) { /* The action remains denied. */ }
    }
    mp_security_page_unavailable($user);
}

// The tenant is always derived from the authenticated session. No browser tenant value is read.
$tenantId = tenant_require();
$tenantSlug = null;
$providerName = '';   // whose own Bitdefender account these reports cover; empty when no name is on record
try {
    if (!mp_tenant_registry_exists(db()) && tenant_mode() === 'single' && $tenantId === MP_SINGLE_TENANT_ID) {
        $tenantSlug = '8west';
    } else {
        $st = db()->prepare('SELECT slug, name FROM tenants WHERE id = ? AND status = ?');
        $st->execute([$tenantId, 'active']);
        $tenantRow = $st->fetch(PDO::FETCH_ASSOC) ?: [];
        $value = $tenantRow['slug'] ?? null;
        $providerName = trim((string)($tenantRow['name'] ?? ''));
        if (is_string($value) && mp_security_gateway_tenant_valid($value)) $tenantSlug = $value;
    }
} catch (TenantScopeMissing|TenantNotScoped $e) {
    throw $e;
} catch (Throwable $e) {
    $tenantSlug = null;
}
$gatewayConfig = mp_security_gateway_config($rawConfig);
if ($tenantSlug === null || $gatewayConfig === null
    || !mp_security_gateway_tenant_allowed($tenantSlug, $gatewayConfig)) {
    if ($method === 'POST') {
        mp_security_page_audit($tenantId, $uid, 'security_action_denied', 'reason=tenant_not_allowed');
    }
    mp_security_page_unavailable($user);
}

if ($method === 'POST') {
    // Refuse forged POSTs before even a read transport; no browser action fields are inspected first.
    session_start_secure();
    $sentCsrf = $_POST['csrf'] ?? '';
    $issuedCsrf = $_SESSION['csrf'] ?? '';
    // The same refusals as csrf_check() below, so every refused POST is audited: a token that is not one
    // string, a session that was never issued a token, or a token that does not match.
    if (!is_string($sentCsrf) || !is_string($issuedCsrf) || $issuedCsrf === '' || !hash_equals($issuedCsrf, $sentCsrf)) {
        mp_security_page_audit($tenantId, $uid, 'security_action_denied', 'reason=csrf');
    }
    csrf_check();
}

$summaryResult = mp_security_gateway_read_summary($tenantSlug, $rawConfig);
$endpointResult = $summaryResult['ok']
    ? mp_security_gateway_read_endpoints($tenantSlug, $rawConfig)
    : ['ok' => false, 'error' => 'summary_unavailable'];
$syncResult = $summaryResult['ok']
    ? mp_security_gateway_read_sync_runs($tenantSlug, $rawConfig)
    : ['ok' => false, 'error' => 'summary_unavailable'];
$summary = $summaryResult['ok'] ? $summaryResult['data'] : null;
$endpoints = $endpointResult['ok'] ? $endpointResult['data'] : null;
if ($method === 'GET' && is_array($endpoints)) {
    try {
        $endpoints = mp_bd_workspace_links($endpoints, bd_deploy_ledger_links(db()),
            mp_bd_workspace_agents(db()), $tenantId);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        // Preserve provider evidence when the deployment ledger cannot be read.
        // A local read failure must not manufacture a link or change an action's authorization.
    }
}
$syncRuns = $syncResult['ok'] ? $syncResult['data'] : null;
$endpointIndex = [];
if (is_array($endpoints)) {
    foreach ($endpoints as $endpoint) $endpointIndex[$endpoint['endpoint_ref']] = $endpoint;
}

if ($method === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $endpointRef = (string)($_POST['endpoint_ref'] ?? '');
    $confirmation = (string)($_POST['confirmation'] ?? '');
    $idempotencyKey = (string)($_POST['idempotency_key'] ?? '');
    $correlationId = (string)($_POST['correlation_id'] ?? '');
    $now = time();
    $redirect = 'security.php';
    if (mp_security_gateway_reference_valid($endpointRef, 'endpoint')) {
        $redirect .= '?endpoint=' . rawurlencode($endpointRef);
    }

    $deny = static function (string $reason, string $message) use (
        $tenantId, $uid, $endpointRef, $redirect
    ): never {
        $detail = 'action=quick_scan reason=' . $reason;
        if (mp_security_gateway_reference_valid($endpointRef, 'endpoint')) $detail .= ' endpoint_ref=' . $endpointRef;
        mp_security_page_audit($tenantId, $uid, 'security_action_denied', $detail);
        $_SESSION['mp_flash'] = ['err', $message];
        header('Location: ' . $redirect);
        exit;
    };

    if ($action !== 'quick_scan') $deny('unknown_action', 'That security action is not available.');
    if (!mp_security_gateway_reference_valid($endpointRef, 'endpoint') || !isset($endpointIndex[$endpointRef])) {
        $deny('unknown_endpoint', 'The endpoint is unavailable in this tenant. No scan was requested.');
    }
    if (!mp_security_gateway_action_allowed($user, 'quick_scan', $rawConfig)) {
        $deny('action_gate', 'Provider actions are not enabled for this Milepost session.');
    }
    $actionDetailResult = mp_security_gateway_read_endpoint($tenantSlug, $endpointRef, $rawConfig);
    if (!$actionDetailResult['ok'] || !is_array($summary)
        || !mp_security_gateway_endpoint_actionable($summary, $actionDetailResult['data'], $now)) {
        $deny('endpoint_evidence_stale', 'Current, complete, online endpoint evidence with a scan-eligible license state is required. No scan was requested.');
    }
    if (!hash_equals('QUICK SCAN', $confirmation)) {
        $deny('confirmation', 'Type QUICK SCAN exactly to confirm. No scan was requested.');
    }
    $intent = mp_security_gateway_pending_intent($_SESSION, $tenantSlug, $endpointRef, $now);
    if (!mp_security_gateway_intent_id_valid($idempotencyKey, 16)
        || !mp_security_gateway_intent_id_valid($correlationId, 8)
        || !mp_security_gateway_pending_intent_matches($intent, $idempotencyKey, $correlationId)) {
        $deny('intent_mismatch', 'This scan request is stale or was changed. Reload the endpoint and try again.');
    }

    // History is the cross-session idempotency floor. A lost browser session must not permit a new
    // scan while the gateway still has a requested, running, or unknown action for this endpoint.
    $historyCheck = mp_security_gateway_read_actions($tenantSlug, $rawConfig);
    if (!$historyCheck['ok']) {
        $deny('action_history_unavailable', 'Current provider action history is unavailable. No new scan was requested.');
    }
    $unresolved = mp_security_gateway_unresolved_action($historyCheck['data'], $endpointRef);
    if (is_array($unresolved)) {
        $sameIntent = hash_equals($correlationId, (string)$unresolved['correlation_id']);
        if ($unresolved['state'] !== 'unknown' || !$sameIntent) {
            $deny('unresolved_action', 'This endpoint already has an unresolved Quick Scan. No additional scan was requested.');
        }
    }

    $auditDetail = 'action=quick_scan endpoint_ref=' . $endpointRef . ' correlation_id=' . $correlationId;
    if (!mp_security_page_audit($tenantId, $uid, 'security_action_request', $auditDetail, true)) {
        $_SESSION['mp_flash'] = ['err', 'Milepost could not create the required tenant audit record. No scan was requested.'];
        header('Location: ' . $redirect);
        exit;
    }

    // From here forward, a timeout is an unknown provider outcome. Never auto-expire this identity.
    mp_security_gateway_pending_intent_mark_submitted($_SESSION, $tenantSlug, $endpointRef, $now);

    $result = mp_security_gateway_quick_scan(
        $tenantSlug, $endpointRef, $user, $idempotencyKey, $correlationId, $confirmation, $rawConfig
    );
    if ($result['ok']) {
        $actionRecord = $result['data']['action'];
        mp_security_gateway_pending_intent_attach(
            $_SESSION, $tenantSlug, $endpointRef, (string)$actionRecord['action_ref'], $now
        );
        $acceptedAuditRecorded = mp_security_page_audit(
            $tenantId, $uid, 'security_action_accepted',
            $auditDetail . ' action_ref=' . $actionRecord['action_ref']
                . ' duplicate=' . ($result['data']['duplicate'] ? '1' : '0'),
            true
        );
        if (!$acceptedAuditRecorded) {
            // The gateway action and its authoritative audit already exist. Preserve the attached
            // request identity and warn instead of pretending refusal or inviting a duplicate.
            $_SESSION['mp_flash'] = ['warn', 'The Security Gateway accepted this Quick Scan request, but Milepost could not record its local acceptance audit. Do not submit another scan; use the action status shown below.'];
        } else {
            $_SESSION['mp_flash'] = ['ok', $result['data']['duplicate']
                ? 'This exact Quick Scan request was already recorded. Its existing status is shown below.'
                : 'The Security Gateway accepted the Quick Scan request. This is not a success result; refresh until the provider task reaches a terminal state.'];
        }
        header('Location: ' . $redirect);
        exit;
    }

    $error = (string)($result['error'] ?? 'gateway_unavailable');
    $uncertain = in_array($error, [
        'transport_error', 'transport_unavailable', 'response_too_large', 'gateway_unavailable',
        'rate_limited', 'invalid_response',
    ], true);
    mp_security_page_audit($tenantId, $uid, 'security_action_denied',
        $auditDetail . ' reason=' . ($uncertain ? 'outcome_unknown' : $error));
    if (!$uncertain) mp_security_gateway_pending_intent_clear($_SESSION, $tenantSlug, $endpointRef);
    $_SESSION['mp_flash'] = ['err', $uncertain
        ? 'The gateway response was inconclusive. Milepost did not assume failure or success. Retry from this endpoint to reuse the exact same request identity.'
        : 'The gateway refused the Quick Scan request. No successful scan is being claimed.'];
    header('Location: ' . $redirect);
    exit;
}

$flash = $_SESSION['mp_flash'] ?? null;
unset($_SESSION['mp_flash']);
$query = mb_substr(trim((string)($_GET['q'] ?? '')), 0, 100);
$filterOptions = ['all', 'current', 'attention', 'not_enrolled', 'stale', 'unknown', 'linked', 'unlinked', 'outdated'];
$filter = (string)($_GET['filter'] ?? 'all');
if (!in_array($filter, $filterOptions, true)) $filter = 'all';
$filteredEndpoints = is_array($endpoints)
    ? mp_security_gateway_filter_endpoints($endpoints, $query, $filter) : null;

$selectedRef = (string)($_GET['endpoint'] ?? '');
if (!mp_security_gateway_reference_valid($selectedRef, 'endpoint') || !isset($endpointIndex[$selectedRef])) {
    $selectedRef = '';
}
$selectedResult = $selectedRef !== ''
    ? mp_security_gateway_read_endpoint($tenantSlug, $selectedRef, $rawConfig)
    : ['ok' => false, 'error' => 'not_selected'];
$selected = $selectedResult['ok'] ? $selectedResult['data'] : null;
$selectedActionable = is_array($summary) && is_array($selected)
    && mp_security_gateway_endpoint_actionable($summary, $selected, time());

$actionsOn = mp_security_gateway_actions_enabled($rawConfig);
$actionHistoryConfigured = mp_security_gateway_action_reader_config($rawConfig) !== null;
$actionsResult = $actionHistoryConfigured
    ? mp_security_gateway_read_actions($tenantSlug, $rawConfig)
    : ['ok' => false, 'error' => 'action_unavailable'];
$actions = $actionsResult['ok'] ? $actionsResult['data'] : null;
$pendingIntent = null;
$pendingAction = null;
$unknownRetryAllowed = false;
if ($actionsOn && $selectedRef !== '') {
    $now = time();
    $pendingIntent = mp_security_gateway_pending_intent($_SESSION, $tenantSlug, $selectedRef, $now);
    if (is_array($actions)) {
        // This check is intentionally independent of session correlation: it survives lost cookies.
        $pendingAction = mp_security_gateway_unresolved_action($actions, $selectedRef);
        if ($pendingAction === null) {
            foreach ($actions as $actionRecord) {
                if ($actionRecord['endpoint_ref'] === $selectedRef
                    && hash_equals($pendingIntent['correlation_id'], $actionRecord['correlation_id'])) {
                    $pendingAction = $actionRecord;
                    break;
                }
            }
        }
        if (is_array($pendingAction)
            && hash_equals($pendingIntent['correlation_id'], $pendingAction['correlation_id'])
            && $pendingIntent['action_ref'] === null) {
            mp_security_gateway_pending_intent_attach(
                $_SESSION, $tenantSlug, $selectedRef, $pendingAction['action_ref'], $now
            );
            $pendingIntent['action_ref'] = $pendingAction['action_ref'];
        }
    }
    if ($pendingAction === null && is_string($pendingIntent['action_ref'])) {
        $pendingResult = mp_security_gateway_read_action($tenantSlug, $pendingIntent['action_ref'], $rawConfig);
        if ($pendingResult['ok'] && $pendingResult['data']['endpoint_ref'] === $selectedRef
            && hash_equals($pendingIntent['correlation_id'], $pendingResult['data']['correlation_id'])) {
            $pendingAction = $pendingResult['data'];
        }
    }
    if (is_array($pendingAction) && in_array($pendingAction['state'], ['succeeded', 'failed'], true)) {
        mp_security_gateway_pending_intent_clear($_SESSION, $tenantSlug, $selectedRef);
        $pendingIntent = mp_security_gateway_pending_intent($_SESSION, $tenantSlug, $selectedRef, $now);
    }
    $unknownRetryAllowed = is_array($pendingAction) && $pendingAction['state'] === 'unknown'
        && hash_equals($pendingIntent['correlation_id'], $pendingAction['correlation_id']);
}

$componentClass = static fn (string $state): string => in_array($state, ['complete', 'current'], true)
    ? 'tag-done' : ($state === 'stale' ? 'tag-sev-warning' : '');
$protectionClass = static fn (string $state): string => match ($state) {
    'agent_current' => 'tag-done', 'attention_required', 'stale' => 'tag-sev-warning',
    'not_enrolled' => 'tag-sev-critical', default => '',
};
$actionClass = static fn (string $state): string => match ($state) {
    'succeeded' => 'tag-done', 'requested' => 'tag-queued', 'running' => 'tag-running',
    'failed' => 'tag-error', default => 'tag-sev-warning',
};

layout_header('Detailed reports', $user, false);
?>
<link rel="stylesheet" href="assets/css/security.css?v=<?= e(MP_ASSET_VER) ?>-sec4">
<link rel="stylesheet" href="assets/css/fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5">
<div class="security-page">
<?php /* Protection's detailed reports: named as its tab is, under Protection, which is the way back. */
      mp_page_head($providerName === '' ? 'Detailed reports' : "Detailed reports: {$providerName}'s own account", [
    'crumbs' => [['Protection', 'bitdefender.php']],
    'note' => static function () use ($providerName): void { ?><p class="page-sub">These reports cover only the computers in <?= e(($providerName === '' ? 'your company' : $providerName) . "'s") ?> own Bitdefender account. For client computers, open <a href="bitdefender.php">Computers</a>. Select a computer to see what needs a closer look.</p><?php },
]); ?>
<?= mp_tabs('Protection sections', mp_tab_family('protection', $user, [], ['provider' => $providerName, 'threats' => mp_bd_incidents_config($tenantSlug, $rawConfig) !== null, 'detections' => mp_bd_events_config($tenantSlug, $rawConfig) !== null]), 'security.php') ?>
<p class="security-scope">Current software does not confirm a computer is threat-free. Opening this page does not run a scan or change protection.
  <a href="#security-provider-details">What Milepost can show and do</a></p>
<?php if (is_array($summary)):
    $inventoryKnown = $summary['endpoint_status']['state'] === 'complete';
    $incidentsKnown = $summary['incident_status']['state'] === 'complete';
    $inventoryState = 'Computer inventory report: ' . mp_security_gateway_component_label((string)$summary['endpoint_status']['state']);
    $filterUrl = static fn (string $value): string => 'security.php?' . http_build_query(['filter' => $value], '', '&', PHP_QUERY_RFC3986) . '#security-computers';
    // A tile that opens a list shows that list's own count. The list is what the page holds, capped by the
    // gateway at MP_SECURITY_GATEWAY_MAX_ENDPOINTS computers; the summary counts every computer, so past the
    // cap the two differ. When the list is full the total reads "500+" and the other two say they count the
    // listed computers. Only when the list could not be read do the summary's figures stand in, with no link.
    $listed = is_array($endpoints);
    $listTotal = $listed ? count(mp_security_gateway_filter_endpoints($endpoints, '', 'all')) : null;
    $listCapped = $listed && count($endpoints) >= MP_SECURITY_GATEWAY_MAX_ENDPOINTS;
    $tileCount = static fn (string $value, string $summaryKey): int => $listed
        ? count(mp_security_gateway_filter_endpoints($endpoints, '', $value)) : (int)$summary[$summaryKey];
    $tileTotal = $listed ? (int)$listTotal : (int)$summary['endpoint_count'];
    $tileOf = $listCapped ? 'of the first ' . MP_SECURITY_GATEWAY_MAX_ENDPOINTS : 'of ' . $tileTotal;
    $tileFrom = $listed ? '' : 'From the report summary; the list could not be read.';
?>
<div class="mp-cards sec-tiles">
  <div class="mp-stat"><span class="mp-stat-label">Computers reported</span>
    <?php if ($inventoryKnown): ?><span class="mp-stat-val"><?= $listCapped ? MP_SECURITY_GATEWAY_MAX_ENDPOINTS . '+' : $tileTotal ?></span><span class="sec-tile-note"><?= $listCapped ? 'the list below holds the first ' . MP_SECURITY_GATEWAY_MAX_ENDPOINTS : ($tileFrom !== '' ? e($tileFrom) : 'in the latest report from Bitdefender') ?></span>
    <?php else: ?><span class="mp-stat-val sec-na">Not available</span><span class="sec-tile-note"><?= e($inventoryState) ?></span><?php endif; ?></div>
  <div class="mp-stat"><span class="mp-stat-label">Security software current</span>
    <?php if ($inventoryKnown): $currentCount = $tileCount('current', 'agent_current_count'); ?><span class="mp-stat-val"><?php if ($listed): ?><a href="<?= e($filterUrl('current')) ?>"><?= $currentCount ?></a><?php else: ?><?= $currentCount ?><?php endif; ?> <small><?= e($tileOf) ?></small></span>
      <progress class="sec-meter" max="<?= max(1, $tileTotal) ?>" value="<?= min($currentCount, max(1, $tileTotal)) ?>" aria-hidden="true"></progress><?php if ($tileFrom !== ''): ?><span class="sec-tile-note"><?= e($tileFrom) ?></span><?php endif; ?>
    <?php else: ?><span class="mp-stat-val sec-na">Not available</span><span class="sec-tile-note"><?= e($inventoryState) ?></span><?php endif; ?></div>
  <div class="mp-stat"><span class="mp-stat-label">Need attention</span>
    <?php if ($inventoryKnown): $attentionCount = $tileCount('attention', 'attention_count'); ?><span class="mp-stat-val"><?php if ($listed): ?><a href="<?= e($filterUrl('attention')) ?>"><?= $attentionCount ?></a><?php else: ?><?= $attentionCount ?><?php endif; ?><?php if ($listCapped): ?> <small><?= e($tileOf) ?></small><?php endif; ?></span><span class="sec-tile-note"><?= $tileFrom !== '' ? e($tileFrom) : 'Bitdefender asks for a review' ?></span>
    <?php else: ?><span class="mp-stat-val sec-na">Not available</span><span class="sec-tile-note"><?= e($inventoryState) ?></span><?php endif; ?></div>
  <div class="mp-stat"><span class="mp-stat-label">Active incidents</span>
    <?php if ($incidentsKnown): ?><span class="mp-stat-val"><?= (int)$summary['active_incident_count'] ?></span><span class="sec-tile-note">reported by Bitdefender</span>
    <?php else: ?><span class="mp-stat-val sec-na">Not available</span><span class="sec-tile-note">Threat incident report: <?= e(mp_security_gateway_component_label((string)$summary['incident_status']['state'])) ?></span><?php endif; ?></div>
</div>
<?php endif; ?>

<?php if (is_array($flash) && isset($flash[0], $flash[1])): ?>
  <?php $flashClass = $flash[0] === 'ok' ? 'alert-ok' : ($flash[0] === 'warn' ? 'alert-warning' : ''); ?>
  <div class="alert <?= $flashClass ?>"><?= e((string)$flash[1]) ?></div>
<?php endif; ?>

<?php if ($summary === null): ?>
  <div class="mp-panel is-info">
    <div class="mp-panel-title">Protection reports could not be read.</div>
    <div class="mp-panel-sub muted">Nothing is assumed about your computers' protection. The connection to the security
      provider may be down, may not have synced yet, or may not be allowed for this workspace. The rest of Milepost keeps working.</div>
  </div>
<?php else: ?>
  <?php $health = $summary['sync_health']; $license = $summary['license_evidence']; ?>
  <?php if ($summary['last_source_mode'] === 'mock'): ?>
    <div class="alert">Test data only — this snapshot came from mock mode and is not production evidence.</div>
  <?php endif; ?>
  <div class="security-report-status" aria-label="Report availability">
  <p class="muted">Last successful report refresh: <?= e(mp_security_page_utc($health['last_success_at'])) ?>.</p>
  <?php foreach ([
      'endpoint_status' => 'Computer inventory', 'incident_status' => 'Threat incident', 'usage_status' => 'License usage',
  ] as $componentKey => $componentLabel): ?>
    <?php if ($summary[$componentKey]['state'] !== 'complete'): ?>
      <p><?= e($componentLabel) ?> report:
        <?= e(mp_security_gateway_component_label((string)$summary[$componentKey]['state'])) ?><?php if ($summary[$componentKey]['reason'] !== ''): ?>
          <span class="muted">(<?= e(str_replace('_', ' ', (string)$summary[$componentKey]['reason'])) ?>)</span><?php endif; ?>.
        <span class="muted">A zero count does not confirm there is no provider activity.</span></p>
    <?php endif; ?>
  <?php endforeach; ?>
  <?php if (!$summary['configured'] || !$summary['enabled']): ?>
    <p>The provider account is not active in the Security Gateway. Previous reports remain visible; provider actions are unavailable.</p>
  <?php endif; ?>
  <?php if (!$health['scheduler_enabled']): ?>
    <p>Automatic report updates are off. Inventory may reflect only manual updates. <a href="#security-sync-details">View connection details</a></p>
  <?php elseif ((int)$health['consecutive_failures'] > 0): ?>
    <p>Report updates are retrying after a failure. The last accepted reports remain visible. <a href="#security-sync-details">View connection details</a></p>
  <?php endif; ?>
  <?php if ($license['state'] !== 'current'): ?>
    <p>Licensing report: <?= $license['state'] === 'stale' ? 'Out of date' : e(ucfirst((string)$license['state'])) ?>.
      Current coverage cannot be confirmed from this report. <a href="#security-license-details">View licensing details</a></p>
  <?php endif; ?>
  <?php if ($license['mdr_company_enrollment_state'] !== 'active'): ?>
    <p>Managed detection enrollment: <?= e(mp_security_gateway_fact_label((string)$license['mdr_company_enrollment_state'])) ?>. Ask the security team to review coverage.</p>
  <?php endif; ?>
  <?php if ((int)$summary['endpoint_count'] > 0 && ($license['used_slots'] === 0 || $license['total_slots'] === 0)): ?>
    <p>Computers are listed, but the provider reports zero license slots. Coverage needs provider review.</p>
  <?php endif; ?>
  </div>

  <section class="card security-computers" id="security-computers">
    <h3>Computers and security status</h3>
    <form method="get" class="inline-form" action="security.php">
      <label>Search
        <input type="search" name="q" value="<?= e($query) ?>" maxlength="100" placeholder="Computer name or operating system">
      </label>
      <?php if ($filter !== 'all'): ?><input type="hidden" name="filter" value="<?= e($filter) ?>"><?php endif; ?>
      <button class="btn-ghost" type="submit">Search</button>
    </form>
    <?php
      // The same nine filter values as before, by what they ask: a protection state, or another way to cut
      // the list. One is on at a time. Each choice keeps the search and shows how many computers it holds.
      $filterGroups = [
          'Show computers by protection' => [
              'all' => 'All computers', 'attention' => 'Needs attention', 'not_enrolled' => 'Not enrolled',
              'stale' => 'Report is out of date', 'unknown' => 'Status unknown', 'current' => 'Security software current',
          ],
          'Or show only' => [
              'linked' => 'Managed by Milepost', 'unlinked' => 'Not managed by Milepost', 'outdated' => 'Product outdated',
          ],
      ];
    ?>
    <?php if (is_array($endpoints)): ?>
    <div class="sec-filters">
      <?php foreach ($filterGroups as $groupLabel => $choices): ?>
      <div class="seg" role="group" aria-label="<?= e($groupLabel) ?>">
        <?php foreach ($choices as $value => $label):
          $params = array_filter(['filter' => $value === 'all' ? '' : $value, 'q' => $query], static fn (string $v): bool => $v !== '');
          $href = 'security.php' . ($params ? '?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986) : '') . '#security-computers'; ?>
          <a class="seg-btn<?= $filter === $value ? ' is-on' : '' ?>" href="<?= e($href) ?>"<?= $filter === $value ? ' aria-current="true"' : '' ?>><?= e($label) ?> <small><?= count(mp_security_gateway_filter_endpoints($endpoints, $query, $value)) ?></small></a>
        <?php endforeach; ?>
      </div>
      <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <?php if ($filteredEndpoints === null): ?>
      <p class="muted small">Endpoint details are unavailable. The component summary remains the last accepted evidence.</p>
    <?php elseif ($filteredEndpoints === []): ?>
      <p class="muted small">No computers match this view. That does not mean every computer is protected.</p>
    <?php else: ?>
      <div class="security-table-wrap" tabindex="0" role="region" aria-label="Computer security reports">
      <table class="grid mini fleet-stack fs-sec" style="margin-top:14px">
        <thead><tr><th>Computer</th><th>Operating system</th><th>Protection</th><th>Managed by Milepost</th><th>Last report</th></tr></thead>
        <tbody><?php foreach ($filteredEndpoints as $endpoint): ?>
          <?php $detailQuery = http_build_query(['endpoint' => $endpoint['endpoint_ref'], 'q' => $query, 'filter' => $filter], '', '&', PHP_QUERY_RFC3986); ?>
          <tr>
            <td><a href="security.php?<?= e($detailQuery) ?>#security-computer-detail"><?= e((string)$endpoint['name']) ?></a>
              <?php if ($endpoint['fqdn'] !== ''): ?><div class="muted small"><?= e((string)$endpoint['fqdn']) ?></div><?php endif; ?></td>
            <td class="muted small"><?= $endpoint['operating_system'] !== '' ? e((string)$endpoint['operating_system']) : 'Not reported' ?></td>
            <td><span class="tag <?= e($protectionClass((string)$endpoint['protection_state'])) ?>"><?= e(mp_security_gateway_protection_label((string)$endpoint['protection_state'])) ?></span>
              <?php if ($endpoint['product_outdated']): ?><div class="muted small">Product reported outdated</div><?php endif; ?></td>
            <td><?= $endpoint['milepost_linked'] ? 'Yes' : 'No' ?></td>
            <td class="muted small"><?= e(mp_security_page_utc((string)$endpoint['observed_at'])) ?></td>
          </tr>
        <?php endforeach; ?></tbody>
      </table>
      </div>
    <?php endif; ?>
  </section>

  <?php if ($selectedRef !== ''): ?>
    <section class="card" id="security-computer-detail">
      <h3>Computer details</h3>
      <?php if ($selected === null): ?>
        <p class="muted small">This endpoint’s detailed evidence is unavailable. Inventory data above remains visible; no missing value is treated as healthy.</p>
      <?php else: ?>
        <div class="page-head" style="margin-bottom:14px">
          <div><strong><?= e((string)$selected['name']) ?></strong>
            <?php if ($selected['fqdn'] !== ''): ?><div class="muted small"><?= e((string)$selected['fqdn']) ?></div><?php endif; ?></div>
          <span class="tag <?= e($componentClass((string)$selected['detail_state'])) ?>"><?= e(ucfirst((string)$selected['detail_state'])) ?></span>
        </div>
        <?php if ($selected['detail_state'] !== 'complete'): ?>
          <div class="alert">Detailed evidence is <?= e((string)$selected['detail_state']) ?><?php if ($selected['detail_reason'] !== null): ?>
            (<?= e(str_replace('_', ' ', (string)$selected['detail_reason'])) ?>)<?php endif; ?>.
            Unknown values below remain “Not reported.”</div>
        <?php endif; ?>
        <?php if ($selected['license_state'] !== 'active'): ?>
          <div class="alert">Endpoint license state is <?= e(mp_security_gateway_fact_label((string)$selected['license_state'])) ?>.
            This does not confirm current endpoint coverage and needs provider review.</div>
        <?php endif; ?>
          <dl class="kv">
            <dt>Online</dt><dd><?= e(mp_security_gateway_fact_label((string)$selected['online_state'])) ?></dd>
            <dt>Policy</dt><dd><?= $selected['policy']['name'] === null ? 'Not reported' : e((string)$selected['policy']['name']) ?>
              (<?= e(mp_security_gateway_fact_label((string)$selected['policy']['state'])) ?>)</dd>
            <dt>Endpoint license</dt><dd><?= e(mp_security_gateway_fact_label((string)$selected['license_state'])) ?></dd>
            <dt>Last seen</dt><dd><?= e(mp_security_page_utc($selected['last_seen_at'])) ?></dd>
          </dl>
        <p>Malware detected in the last 24 hours: <?= e(mp_security_gateway_fact_label((string)$selected['malware']['detected_last_24h'])) ?>.
          Endpoint currently reported infected: <?= e(mp_security_gateway_fact_label((string)$selected['malware']['infected'])) ?>.</p>
        <p class="muted small">A recent detection is not labeled as an active infection unless the provider reports both facts.</p>
        <details class="mp-adv security-technical">
          <summary>Technical details: software versions and protection modules</summary>
          <dl class="kv">
            <dt>Bitdefender app version</dt><dd><?= $selected['security_agent']['product_version'] === null ? 'Not reported' : e((string)$selected['security_agent']['product_version']) ?></dd>
            <dt>Engine version</dt><dd><?= $selected['security_agent']['engine_version'] === null ? 'Not reported' : e((string)$selected['security_agent']['engine_version']) ?></dd>
            <dt>Last product update</dt><dd><?= e(mp_security_page_utc($selected['security_agent']['last_update_at'])) ?></dd>
            <dt>Signatures outdated</dt><dd><?= e(mp_security_gateway_fact_label((string)$selected['security_agent']['signatures_outdated'])) ?></dd>
          </dl>
        <h4>Protection modules</h4>
        <table class="grid mini">
          <thead><tr><th>Module</th><th>Evidence</th></tr></thead>
          <tbody><?php foreach ([
              'antimalware' => 'Antimalware', 'advanced_threat_control' => 'Advanced Threat Control',
              'advanced_anti_exploit' => 'Advanced Anti-Exploit', 'network_attack_defense' => 'Network Attack Defense',
              'firewall' => 'Firewall', 'content_control' => 'Content Control', 'device_control' => 'Device Control',
              'edr_sensor' => 'EDR Sensor',
          ] as $key => $label): ?>
            <tr><td><?= e($label) ?></td><td><?= e(mp_security_gateway_fact_label((string)$selected['modules'][$key])) ?></td></tr>
          <?php endforeach; ?></tbody>
        </table>
        </details>
      <?php endif; ?>
    </section>

    <section class="card">
      <h3>Request a security scan</h3>
      <?php if (!$actionsOn): ?>
        <p>Quick Scan is unavailable for your current access and configuration. You can still review the reports above. Ask an administrator if a scan is needed.</p>
        <details class="mp-adv security-technical">
          <summary>Administrator details: scan requirements</summary>
          <p class="muted small">Provider actions require a separate action identity, the explicit runtime gate, and an allowed staff role. Opening this page changes none of these settings.</p>
        </details>
      <?php elseif ($selected === null || !is_array($pendingIntent)): ?>
        <p class="muted small">A scan cannot be requested while endpoint details or the action intent are unavailable.</p>
      <?php elseif ($actions === null): ?>
        <p class="muted small">Current action history is unavailable. Milepost will not risk creating a duplicate provider scan.</p>
      <?php elseif (!$selectedActionable): ?>
        <p class="muted small">Quick Scan requires complete, fresh, online endpoint evidence and an Active or Pending authentication license state. Pending authentication remains an unresolved license warning; scan eligibility does not confirm coverage. Stale, unavailable, offline, expired, none, or unknown evidence fails closed.</p>
      <?php elseif (is_array($pendingAction) && in_array($pendingAction['state'], ['requested', 'running'], true)): ?>
        <div class="mp-panel is-info"><div class="mp-panel-title">Quick Scan <?= e(strtolower(mp_security_gateway_action_label((string)$pendingAction['state']))) ?>.</div>
          <div class="mp-panel-sub">Refresh for the gateway-owned provider result. Another scan is not created while this request is open.</div></div>
      <?php elseif (is_array($pendingAction) && $pendingAction['state'] === 'unknown' && !$unknownRetryAllowed): ?>
        <div class="mp-panel is-warn"><div class="mp-panel-title">An earlier Quick Scan has an unknown outcome.</div>
          <div class="mp-panel-sub">Milepost cannot safely match the original request, so another scan cannot be submitted here. Ask an administrator to review the existing request with the security provider.</div></div>
      <?php else: ?>
        <?php if ($unknownRetryAllowed): ?>
          <div class="alert">The current request outcome is unknown. Retrying below reuses the exact same idempotency identity; it does not intentionally create another scan.</div>
        <?php endif; ?>
        <form method="post" action="security.php" autocomplete="off">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="action" value="quick_scan">
          <input type="hidden" name="endpoint_ref" value="<?= e($selectedRef) ?>">
          <input type="hidden" name="idempotency_key" value="<?= e((string)$pendingIntent['idempotency_key']) ?>">
          <input type="hidden" name="correlation_id" value="<?= e((string)$pendingIntent['correlation_id']) ?>">
          <label>Type <strong>QUICK SCAN</strong> to request a provider scan of <?= e((string)$endpointIndex[$selectedRef]['name']) ?>.
            <input type="text" name="confirmation" required maxlength="10" pattern="QUICK SCAN" spellcheck="false" placeholder="QUICK SCAN">
          </label>
          <button class="btn-primary" type="submit"><?= $unknownRetryAllowed ? 'Retry same request' : 'Request Quick Scan' ?></button>
        </form>
      <?php endif; ?>
    </section>
  <?php endif; ?>

  <section class="card">
    <h3>Provider action history</h3>
    <?php if (!$actionHistoryConfigured): ?>
      <p class="muted small">Action history is unavailable because no valid separate action-history identity is configured.</p>
    <?php elseif ($actions === null): ?>
      <p class="muted small">Action status could not be read. No request is labeled successful or failed from this absence.</p>
    <?php elseif ($actions === []): ?>
      <p class="muted small">No provider actions have been recorded for this tenant.</p>
    <?php else: ?>
      <table class="grid mini">
        <thead><tr><th>Endpoint</th><th>Action</th><th>State</th><th>Requested</th><th>Provider receipt</th></tr></thead>
        <tbody><?php foreach (array_slice($actions, 0, 20) as $actionRecord): ?>
          <tr>
            <td><?= isset($endpointIndex[$actionRecord['endpoint_ref']]) ? e((string)$endpointIndex[$actionRecord['endpoint_ref']]['name']) : 'Endpoint unavailable' ?></td>
            <td>Quick Scan<div class="muted small"><?= e((string)$actionRecord['actor']['role']) ?> request</div></td>
            <td><span class="tag <?= e($actionClass((string)$actionRecord['state'])) ?>"><?= e(mp_security_gateway_action_label((string)$actionRecord['state'])) ?></span>
              <?php if ($actionRecord['error_code'] !== null): ?><div class="muted small"><?= e((string)$actionRecord['error_code']) ?></div><?php endif; ?></td>
            <td><?= e(mp_security_page_utc((string)$actionRecord['requested_at'])) ?></td>
            <td><?= $actionRecord['provider_receipt']['accepted'] ? 'Accepted' : 'Not confirmed' ?></td>
          </tr>
        <?php endforeach; ?></tbody>
      </table>
    <?php endif; ?>
  </section>
  <details class="card mp-adv security-technical" id="security-sync-details">
    <summary>Provider connection and report update history</summary>
    <h3>Synchronization health</h3>
    <dl class="kv">
      <dt>Automatic synchronization</dt><dd><?= $health['scheduler_enabled'] ? 'Enabled' : 'Disabled' ?></dd>
      <dt>Current cycle</dt><dd><?= $health['in_progress'] ? 'In progress' : 'Idle' ?></dd>
      <dt>Last attempt</dt><dd><?= e(mp_security_page_utc($health['last_attempt_at'])) ?></dd>
      <dt>Last successful cycle</dt><dd><?= e(mp_security_page_utc($health['last_success_at'])) ?></dd>
      <dt>Next attempt</dt><dd><?= e(mp_security_page_utc($health['next_attempt_at'])) ?></dd>
      <dt>Consecutive failures</dt><dd><?= (int)$health['consecutive_failures'] ?></dd>
      <dt>Last safe error code</dt><dd><?= $health['last_error_code'] === null ? 'None reported' : e((string)$health['last_error_code']) ?></dd>
    </dl>
    <?php if (!$health['scheduler_enabled']): ?>
      <div class="alert">Automatic synchronization is off. Inventory may reflect only manual cycles.</div>
    <?php elseif ((int)$health['consecutive_failures'] > 0): ?>
      <div class="alert">Automatic synchronization is retrying after a failure. Last accepted evidence remains visible.</div>
    <?php endif; ?>

    <details class="mp-adv" style="margin-top:14px">
      <summary>Recent synchronization history</summary>
      <?php if ($syncRuns === null): ?>
        <p class="muted small">Synchronization history is unavailable; no cycle outcome is inferred.</p>
      <?php elseif ($syncRuns === []): ?>
        <p class="muted small">No synchronization cycles have been recorded.</p>
      <?php else: ?>
        <table class="grid mini">
          <thead><tr><th>Started</th><th>Kind</th><th>Source</th><th>Result</th><th>Completed</th></tr></thead>
          <tbody><?php foreach (array_slice($syncRuns, 0, 10) as $run): ?>
            <tr>
              <td><?= e(mp_security_page_utc($run['started_at'])) ?></td>
              <td><?= $run['kind'] === 'scheduled' ? 'Automatic' : 'Full/manual' ?></td>
              <td><?= e(ucfirst((string)$run['source_mode'])) ?></td>
              <td><span class="tag <?= $run['status'] === 'succeeded' ? 'tag-done' : ($run['status'] === 'running' ? 'tag-running' : 'tag-error') ?>"><?= e(ucfirst((string)$run['status'])) ?></span>
                <?php if ($run['error_code'] !== null): ?><div class="muted small"><?= e((string)$run['error_code']) ?></div><?php endif; ?></td>
              <td><?= e(mp_security_page_utc($run['completed_at'])) ?></td>
            </tr>
          <?php endforeach; ?></tbody>
        </table>
      <?php endif; ?>
    </details>
  </details>

  <details class="card mp-adv security-technical" id="security-license-details">
    <summary>Licensing and managed detection details</summary>
    <h3>License, EDR, and MDR evidence</h3>
    <dl class="kv">
      <dt>Evidence freshness</dt><dd><?= e(ucfirst((string)$license['state'])) ?></dd>
      <dt>EDR entitlement</dt><dd><?= e(mp_security_gateway_fact_label((string)$license['edr_available'])) ?></dd>
      <dt>MDR service</dt><dd><?= e(mp_security_gateway_fact_label((string)$license['mdr_service_state'])) ?></dd>
      <dt>Company MDR enrollment</dt><dd><?= e(mp_security_gateway_fact_label((string)$license['mdr_company_enrollment_state'])) ?></dd>
      <dt>Used / total slots</dt><dd><?= $license['used_slots'] === null ? 'Not reported' : (int)$license['used_slots'] ?> /
        <?= $license['total_slots'] === null ? 'Not reported' : (int)$license['total_slots'] ?></dd>
      <dt>Observed</dt><dd><?= e(mp_security_page_utc($license['observed_at'])) ?></dd>
    </dl>
    <p class="muted small">This is company/account licensing evidence only. Even an Active state does not establish endpoint MDR telemetry or MDR dashboard monitoring.</p>
    <?php if ($license['mdr_company_enrollment_state'] !== 'active'): ?>
      <div class="alert">Current company MDR enrollment evidence is
        <?= e(mp_security_gateway_fact_label((string)$license['mdr_company_enrollment_state'])) ?>; transitional, inactive, or unknown evidence needs review.</div>
    <?php endif; ?>
    <?php if ((int)$summary['endpoint_count'] > 0
        && ($license['used_slots'] === 0 || $license['total_slots'] === 0)): ?>
      <div class="alert">GravityZone reports visible endpoint inventory alongside zero license-slot evidence. Milepost does not infer coverage or billing from this discrepancy; it needs provider review.</div>
    <?php endif; ?>
  </details>

<?php endif; ?>

<details class="card mp-adv security-technical" id="security-provider-details">
  <summary>What Milepost can show and do</summary>
  <h3>GravityZone and MDR remain the security systems of record.</h3>
  <p>Milepost displays provider evidence and can request a separately gated Quick Scan.
    Administrators can also install BEST from a supported managed Windows computer's Actions tab when deployment is enabled.
    Through this connection Milepost cannot uninstall BEST, change policy, quarantine files, isolate devices, approve MDR responses, or alter licensing.
    What administrators can change on one computer is on that computer's own page, where it is switched on.
    A requested scan is not reported as successful until the gateway records a terminal provider result.</p>
  <p>BEST is Bitdefender's endpoint security software. EDR is endpoint detection and response; MDR is the provider's managed detection and response service.</p>
  <h3>Current approved API boundary</h3>
  <p>Endpoint inventory and detail, applied-policy evidence, licensing/EDR/MDR evidence,
    synchronization health, and Quick Scan task status are supported. Installation packages use a separate deployment connection.
    Policy catalog, quarantine, incidents/MDR findings, and Event Push are not exposed by this reader.
    Milepost does not present those unavailable read families as empty, and an endpoint's applied-policy evidence
    is not a browsable policy catalog.</p>
</details>
</div>
<?php layout_footer();
