<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_protection_store.php';
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/bitdefender_customer_view.php';
require_once __DIR__ . '/bitdefender_customer_install_view.php';
require_once __DIR__ . '/bitdefender_auto_provision.php';

/** The setup panel accepts only the client ID and closed queue labels. It never renders a gateway receipt. */
function mp_bd_auto_render_queue(?array $requests, int $clientId, bool $canRetry, bool $offerCompanySetup = false, ?string $edrMode = null): void
{
    if ($clientId <= 0) return;
    if ($requests === null) {
        echo '<p class="bd-notice">Automatic Bitdefender setup status is unavailable.</p>';
        return;
    }
    $hasCompany = false;
    foreach ($requests as $request) {
        if (($request['kind'] ?? null) === 'company') { $hasCompany = true; break; }
    }
    $items = $requests;
    if ($offerCompanySetup && !$hasCompany) {
        array_unshift($items, [
            'kind' => 'company', 'state' => 'needs_admin', 'reason_code' => 'admin_required', 'discovered' => true,
        ]);
    }
    if ($items === []) return;
    $states = ['queued' => 'Queued', 'submitted' => 'Checking result', 'done' => 'Ready', 'needs_admin' => 'Needs an administrator'];
    ?>
    <section class="bd-provision-history" aria-label="Automatic Bitdefender setup">
      <h2>Automatic Bitdefender setup</h2>
      <?php foreach ($items as $request):
          $kind = $request['kind'] ?? ''; $state = $request['state'] ?? '';
          if (!in_array($kind, ['company','package'], true) || !isset($states[$state])) continue;
          $template = $request['template_reason'] ?? null;
          if ($kind === 'package' && $edrMode !== null) $template = $edrMode === 'off' ? 'edr_off_admin' : null;
          $templateNotice = match ($template) {
              'edr_off_admin' => MP_BD_EDR_OFF_NOTICE,
              'edr_off_essentials' => 'The package request leaves EDR off for Secure Essentials.',
              'edr_off_license' => "Created without EDR: Bitdefender rejected the EDR setting for this client's license.",
              default => null,
          };
          $discovered = ($request['discovered'] ?? false) === true; ?>
        <div class="bd-provision-result">
          <strong><?= $kind === 'company' ? 'GravityZone company' : 'Windows package' ?></strong>
          <span><?= e($states[$state]) ?>. <?= e(mp_bd_auto_reason_text((string)($request['reason_code'] ?? ''))) ?></span>
          <?php if ($templateNotice !== null): ?><span><?= e($templateNotice) ?></span><?php endif; ?>
          <?php if ($canRetry && $state === 'needs_admin'): ?>
            <form method="post" action="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">
              <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
              <input type="hidden" name="action" value="<?= $discovered ? 'setup_provision' : 'retry_provision' ?>">
              <input type="hidden" name="kind" value="<?= e($kind) ?>">
              <button class="btn-ghost" type="submit"><?= $discovered ? 'Set up now' : 'Retry now' ?></button>
            </form>
          <?php endif; ?>
        </div>
      <?php endforeach; ?>
    </section>
    <?php
}

function mp_bd_workspace_protection_text(array $endpoint): string
{
    return match ($endpoint['detail_state'] ?? '') {
        'complete' => mp_security_gateway_protection_label($endpoint['protection_state'] ?? 'unknown'),
        'stale' => 'Report is out of date',
        default => 'Protection evidence unavailable',
    };
}

/** Pending is deliberately outside the four verdict buckets. */
function mp_bd_workspace_computer_list(array $m, array $byAgent): array
{
    $counts = array_fill_keys(array_keys(MP_BD_COMPUTER_STATES), 0);
    $noAv = 0;
    $rows = [];
    $order = array_flip(array_keys($counts));
    foreach ($m['visibleAgents'] as $agent) {
        $id = (int)$agent['id'];
        $state = isset($byAgent[$id]['key']) ? $byAgent[$id] : null;
        if ($state !== null) $counts[$state['key']]++;
        $warning = ($state['av_status'] ?? null) === 'none_seen';
        if ($warning) $noAv++;
        $name = (string)($agent['display_name'] ?: $agent['hostname']);
        $rows[] = ['agent' => $agent, 'state' => $state, 'next' => mp_bd_protection_next($agent, $state),
            'sort' => [$order[$state['key'] ?? 'pending'] ?? count($order),
                !$warning, strtolower($name), $id]];
    }
    usort($rows, static fn(array $a, array $b): int => $a['sort'] <=> $b['sort']);
    return compact('rows', 'counts', 'noAv');
}

/** A selected client's report must never inherit account-wide totals. */
function mp_bd_workspace_client_overview(array $m): array
{
    $client = $m['client'] ?? null;
    if (!is_array($client)) return [];
    $directory = mp_bd_customer_directory([$client], $m['customerCatalogue'] ?? null);
    $connection = $directory['rows'][0] ?? ['state' => 'unavailable', 'label' => 'Connection unavailable'];
    $inventory = ($m['customerInventory'] ?? false) === true && ($m['summary']['last_source_mode'] ?? '') !== 'mock'
        ? ($m['visibleEndpoints'] ?? null) : null;
    $reported = is_array($inventory) ? count($inventory) : null;
    $needsReview = 0; $activeLicenses = 0; $linkedAgents = [];
    foreach ($inventory ?? [] as $endpoint) {
        if (($endpoint['mapping_state'] ?? '') === 'linked' && ($endpoint['milepost_linked'] ?? false)
            && (int)($endpoint['milepost_agent_id'] ?? 0) > 0) $linkedAgents[(int)$endpoint['milepost_agent_id']] = true;
        if (($endpoint['detail_state'] ?? '') === 'complete' && ($endpoint['license_state'] ?? '') === 'active') $activeLicenses++;
        if (($endpoint['detail_state'] ?? '') !== 'complete' || ($endpoint['mapping_state'] ?? '') !== 'linked'
            || ($endpoint['protection_state'] ?? '') !== 'agent_current') $needsReview++;
    }
    return ['connection' => $connection, 'reported' => $reported, 'active_licenses' => $reported === null ? null : $activeLicenses,
        'needs_review' => $reported === null ? null : $needsReview, 'managed' => count($m['visibleAgents'] ?? []),
        'without_report' => $reported === null ? null : count(array_filter($m['visibleAgents'] ?? [],
            static fn(array $agent): bool => !isset($linkedAgents[(int)$agent['id']])))];
}

/** The production view also accepts synthetic models for isolated rendering tests. */
function mp_bd_workspace_render(array $m): void
{
    $tab = $m['query']['tab'];
    $clientId = $m['clientId'];
    $summary = $m['summary'];
    $modules = mp_bd_workspace_module_labels();
    ?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=13">
<div class="bd-workspace">
  <?php /* For one client, the client's crumb and row of tabs (client_dashboard_lead(), the route's), above
           Protection's own head and row; for all clients, nothing. */ ?>
  <?= is_string($m['clientLead'] ?? null) ? $m['clientLead'] : '' ?>
  <div class="bd-heading">
    <div><h1>Protection</h1>
      <p class="bd-subtitle">Antivirus installs, coverage and licenses for your clients.</p>
      <p class="bd-provider">Provided by <img class="bd-vendor-logo" src="assets/img/bitdefender-logo.png" alt="Bitdefender" width="192" height="30"></p></div>
    <form method="get" action="bitdefender.php" class="bd-client-picker">
      <input type="hidden" name="tab" value="<?= e($tab) ?>">
      <label for="bd-client">Client</label>
      <div><select id="bd-client" name="client_id">
        <option value="0">All clients</option>
        <?php foreach (array_slice($m['clients'], 0, 1000) as $item): ?>
          <option value="<?= (int)$item['id'] ?>"<?= (int)$item['id'] === $clientId ? ' selected' : '' ?>><?= e((string)$item['name']) ?></option>
        <?php endforeach; ?>
      </select><button class="btn-ghost" type="submit">View</button></div>
    </form>
  </div>
  <p class="bd-connection">Account report: <?= e(mp_bd_workspace_connection($summary)) ?>
    <?php if ($summary !== null): ?> · Last account refresh <?= e(mp_bd_workspace_time($summary['sync_health']['last_success_at'] ?? null)) ?><?php endif; ?>
  </p>
  <?php /* Protection's four parts (MP_BD_WORKSPACE_TABS) and its detailed reports, in the row of tabs
           security.php shows too; the page has already refused anyone else. */ ?>
  <?= mp_tabs('Protection sections', mp_tab_family('protection', (array)($m['user'] ?? []), [], ['client' => (int)$clientId]), $tab) ?>
  <?php if (($m['customerVisible'] ?? false) === true && $clientId === 0 && $tab !== 'computers'): ?>
    <p class="bd-setup-link"><a class="btn-primary" href="<?= e(mp_bd_workspace_url('computers')) ?>#client-connections">Map clients to Bitdefender</a></p>
  <?php endif; ?>
  <?php if (!$m['connected'] || $summary === null): ?>
    <div class="bd-notice"><strong>Bitdefender reports are unavailable.</strong>
      <p>An administrator needs to check this workspace's connection and access. Computer inventory remains available below.</p></div>
  <?php elseif (($summary['last_source_mode'] ?? '') === 'mock'): ?>
    <div class="bd-notice"><strong>Test evidence</strong><p>This connection is returning mock data. It is not production protection or billing evidence.</p></div>
  <?php endif; ?>
  <?php if ($clientId > 0): ?>
    <p class="bd-scope">Viewing <?= e((string)$m['client']['name']) ?></p>
    <?php $overview = mp_bd_workspace_client_overview($m); ?>
    <?php if ($tab !== 'computers'): ?>
    <section class="bd-client-overview" aria-label="Client protection overview">
      <div class="bd-section-head"><h2><?= e((string)$m['client']['name']) ?> at a glance</h2><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>#client-computers">Review computers</a></div>
      <div class="bd-client-metrics">
        <div><span>Company connection</span><strong><?= e($overview['connection']['label']) ?></strong><small>Client assignment, not protection proof</small></div>
        <div><span>Provider computers</span><strong><?= $overview['reported'] === null ? 'Unavailable' : (int)$overview['reported'] ?></strong><small><?= $overview['reported'] === null ? 'Client report could not be verified' : 'Reported for this client' ?></small></div>
        <div><span>Active licenses reported</span><strong><?= $overview['active_licenses'] === null ? 'Unavailable' : (int)$overview['active_licenses'] ?></strong><small>A license does not confirm active protection</small></div>
        <div><span>Managed computers</span><strong><?= (int)$overview['managed'] ?></strong><small><?= $overview['without_report'] === null ? 'Provider links could not be checked' : (int)$overview['without_report'] . ' without a linked provider report' ?></small></div>
      </div>
      <?php if ($overview['reported'] === null): ?><p class="bd-overview-attention">Client provider evidence is unavailable. Review the company connection and refresh this page before judging protection.</p>
      <?php elseif ($overview['needs_review'] > 0 || $overview['without_report'] > 0): ?><div class="bd-overview-attention"><strong>Protection evidence needs review</strong><ul>
        <?php if ($overview['needs_review'] > 0): ?><li><?= (int)$overview['needs_review'] ?> provider computer<?= $overview['needs_review'] === 1 ? ' needs' : 's need' ?> a protection, detail, or link review.</li><?php endif; ?>
        <?php if ($overview['without_report'] > 0): ?><li><?= (int)$overview['without_report'] ?> managed computer<?= $overview['without_report'] === 1 ? ' has' : 's have' ?> no linked provider report. Protection is unknown; check existing installations before deploying again.</li><?php endif; ?>
        </ul><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>#client-computers">Review computers and evidence</a></div>
      <?php elseif ($overview['reported'] === 0): ?><p class="bd-help">No provider computers were returned for this client. This is not confirmation of protection.</p>
      <?php endif; ?>
    </section>
    <?php endif; ?>
  <?php endif; ?>

  <?php if (is_string($m['provisionNotice'] ?? null)): ?><p class="bd-notice" role="status"><?= e($m['provisionNotice']) ?></p><?php endif; ?>
  <?php if (array_key_exists('autoRequests', $m)) mp_bd_auto_render_queue($m['autoRequests'], $clientId, ($m['user']['role'] ?? '') === 'admin',
      ($m['autoOfferCompanySetup'] ?? false) === true, $m['edrChoice']['edr_mode'] ?? null); ?>
  <?php /* The review of one computer reads neither the plan nor the creation history, so it shows neither. */ ?>
  <?php if (!isset($m['query']['agent_id'])) mp_bd_edr_choice_render($m); ?>
  <?php if (($m['canProvision'] ?? false)===true && !isset($m['query']['agent_id'])): ?>
    <?php if (($m['provisionOperations'] ?? null)===null): ?><p class="bd-notice">Creation status could not be refreshed. Check again before submitting another creation.</p>
    <?php elseif ($m['provisionOperations']!==[]): ?>
    <details class="bd-provision-history" open><summary>Creation results</summary>
      <?php foreach($m['provisionOperations'] as $op): ?><div class="bd-provision-result"><strong><?= e($op['name']) ?></strong><span><?= e(mp_bd_provision_status($op['state'],$op['error_code'] ?? '')) ?></span>
      <?php if ($op['kind']==='package' && $op['state']==='unknown'): ?><a class="btn-ghost" href="bitdefender_provision_review.php?client_id=<?= $clientId ?>&amp;operation_ref=<?= e($op['operation_ref']) ?>">Review existing package</a><?php endif; ?>
      <?php if ($op['state']!=='succeeded'): ?><form method="post" action="bitdefender_provision.php"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="client_id" value="<?= $clientId ?>"><input type="hidden" name="kind" value="<?= e($op['kind']) ?>"><input type="hidden" name="operation_ref" value="<?= e($op['operation_ref']) ?>"><button class="btn-ghost" type="submit">Check result</button></form><?php endif; ?></div><?php endforeach; ?>
    </details>
    <?php endif; ?>
  <?php endif; ?>
  <?php if ($tab === 'products'): ?>
    <?php /* Package creation is always scoped to a mapped client. */ ?>
    <?php if (function_exists('mp_bd_provision_render') && isset($m['customerCatalogue']['bindings'][$m['client']['suite_customer_id'] ?? ''])) mp_bd_provision_render($m,'package'); ?>
    <div class="bd-section-head"><h2>Packages and add-ons</h2><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">View computers</a></div>
    <div class="bd-products">
      <section><h3>Endpoint protection</h3><p>Antimalware and the protection modules included in your approved package.</p><span>Choose from the available packages below.</span></section>
      <section><h3>Detection & response</h3><p>EDR adds endpoint detection and response. The EDR sensor must be included and active.</p><span>Check the package's reported modules.</span></section>
      <section><h3>Managed response</h3><p>MDR adds a managed response service. Its entitlement and monitoring are verified separately.</p><a href="<?= e(mp_bd_workspace_url('billing', $clientId)) ?>">Review licensing</a></section>
    </div>
    <div class="bd-notice"><strong>Product changes need licensing and package configuration.</strong>
      <p>Selecting a module filter below finds existing packages. It does not purchase an add-on or change a client's protection.</p></div>
    <div class="bd-section-head"><h2>Available installation packages</h2><span>Windows · Managed Milepost computers</span></div>
    <?php if ($clientId > 0 && $m['packages'] === null && $m['deployEnabled'] && array_key_exists('clientBound', $m) && $m['clientBound'] !== false): ?>
      <div class="bd-empty"><strong>Client packages could not be read just now.</strong>
        <p><a href="<?= e(mp_bd_workspace_url('products', $clientId)) ?>">Try again.</a></p></div>
    <?php elseif ($clientId > 0 && $m['packages'] === null): ?>
      <div class="bd-empty"><strong>Client installation packages are not connected yet.</strong>
        <p>Verify this client's company connection, then refresh its packages. <a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>#client-connection">Review client connection</a>.</p></div>
    <?php elseif ($m['packages'] === null): ?>
      <div class="bd-empty"><strong><?= $m['deployEnabled'] ? 'Packages could not be read.' : 'Deployment connection is not enabled.' ?></strong>
        <p>An administrator can check the separate deployment connection. Existing protection reports remain available in Computers.</p></div>
    <?php elseif ($m['packages'] === []): ?>
      <div class="bd-empty"><strong>No eligible Windows packages were reported.</strong><p><?= ($m['canProvision'] ?? false) ? 'Select a connected client and use Create Package to prepare its installation package.' : 'An administrator can enable package creation and check this client’s deployment connection.' ?></p></div>
    <?php else: ?>
      <fieldset class="bd-module-filters"><legend>Find packages with these included modules</legend>
        <?php foreach ($modules as $key => $label): ?><label><input type="checkbox" data-bd-filter="<?= e($key) ?>"> <?= e($label) ?></label><?php endforeach; ?>
      </fieldset>
      <p class="bd-filter-count" data-bd-filter-count aria-live="polite"><?= count($m['packages']) ?> packages</p>
      <div class="bd-package-list">
        <?php foreach ($m['packages'] as $package): ?>
          <details class="bd-package" data-bd-modules="<?= e(implode(' ', array_keys(array_filter($package['modules'], static fn(string $value): bool => $value === 'enabled')))) ?>">
            <summary><strong><?= e($package['name']) ?></strong><span>View modules and installation requirements</span></summary>
            <?php if ($package['description'] !== ''): ?><p><?= e($package['description']) ?></p><?php endif; ?>
            <dl class="bd-facts">
              <?php foreach ($modules as $key => $label): ?><div><dt><?= e($label) ?></dt><dd><?= e(ucfirst($package['modules'][$key])) ?></dd></div><?php endforeach; ?>
              <div><dt>Removes other antivirus</dt><dd><?= e(mp_security_gateway_fact_label($package['removes_competitors'])) ?></dd></div>
              <div><dt>Reported</dt><dd><?= e(mp_bd_workspace_time($package['observed_at'])) ?></dd></div>
            </dl>
            <p><a class="btn-primary" href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">Choose a computer</a></p>
            <p class="bd-help">Choose one computer to review this package and confirm installation. An administrator and a compatible agent are required.</p>
          </details>
        <?php endforeach; ?>
      </div>
      <p class="bd-empty" data-bd-no-packages hidden>No packages report every selected module as enabled.</p>
    <?php endif; ?>
  <?php elseif ($tab === 'computers'): ?>
    <?php /* The job in hand comes first: a computer chosen for installation. */ ?>
    <?php bd_customer_install_render($m); ?>
    <div class="bd-section-head"><h2 id="client-computers">Computers<?= $clientId > 0 ? ' for ' . e((string)$m['client']['name']) : '' ?></h2></div>
    <?php if (!$m['ledgerAvailable']): ?><p class="bd-notice">Deployment links could not be read. Provider evidence is shown without assuming a new link.</p><?php endif; ?>
    <?php if ($m['agentLimitReached']): ?><p class="bd-notice">This view is limited to the first 1,000 computers. Counts below cover the displayed records.</p><?php endif; ?>
    <?php if ($m['visibleAgents'] === []): ?>
      <div class="bd-empty"><strong>No managed computers in this view.</strong><p>Computers appear here once they are added to Milepost<?= $clientId > 0 ? ' for this client' : '' ?>.</p></div>
    <?php else:
      $list = mp_bd_workspace_computer_list($m, $m['protection'] ?? []);
      $counts = $list['counts']; $total = count($list['rows']);
      $pending = array_sum($counts) < $total;
      $reportState = $m['reportState'] ?? null;
      $tiles = $reportState === 'unavailable' ? array_fill_keys(array_keys($counts), 0) : $counts;
      $checked = array_sum($tiles); ?>
    <?php if ($pending): ?>
    <p class="bd-help" data-bd-progress aria-live="polite" hidden
       data-bd-tags="<?= e(json_encode(MP_BD_STATE_TAGS)) ?>"
       data-bd-warning="<?= e(MP_BD_NO_AV) ?>"
       data-bd-failure="<?= e(mp_bd_protection_unavailable('{time}')) ?>"></p>
    <div class="bd-retries" data-bd-retries></div>
    <?php endif; ?>
    <div class="mp-cards bd-tiles" data-bd-state-tiles>
      <div class="mp-stat" data-bd-state-tile="protected"><span class="mp-stat-label">Protected</span>
        <span class="mp-stat-val"><?= $pending ? '—' : (int)$tiles['protected'] ?><?php if (!$pending): ?> <small>of <?= $checked ?> checked</small><?php endif; ?></span>
        <progress class="bd-meter" max="<?= max(1, $checked) ?>" value="<?= (int)$tiles['protected'] ?>" aria-hidden="true"<?= $pending ? ' hidden' : '' ?>></progress></div>
      <div class="mp-stat" data-bd-state-tile="look"><span class="mp-stat-label">Needs a look</span>
        <span class="mp-stat-val"><?= $pending ? '—' : (int)$tiles['look'] ?></span><span class="bd-tile-note">out of date, or the report needs a review</span></div>
      <div class="mp-stat" data-bd-state-tile="unprotected"><span class="mp-stat-label">No managed Bitdefender</span>
        <span class="mp-stat-val"><?= $pending ? '—' : (int)$tiles['unprotected'] ?></span><span class="bd-tile-note" data-bd-no-av><?php if (!$pending): ?><?= $list['noAv'] ?> with no antivirus seen<?php endif; ?></span></div>
      <div class="mp-stat" data-bd-state-tile="unknown"><span class="mp-stat-label">Cannot tell</span>
        <span class="mp-stat-val"><?= $pending ? '—' : (int)$tiles['unknown'] ?></span><span class="bd-tile-note"><?= $reportState === 'unavailable' ? $total . ' not read' : 'not enough evidence to decide' ?></span></div>
    </div>
    <p class="bd-help bd-caution">Protected means Bitdefender reports its software is current. It does not prove a computer is free of threats.</p>
    <?php if ($clientId > 0 && isset($overview)): ?>
      <p class="bd-help bd-client-facts">Company connection: <strong><?= e($overview['connection']['label']) ?></strong> · Computers in Bitdefender: <strong><?= $overview['reported'] === null ? 'Unavailable' : (int)$overview['reported'] ?></strong> · Active licenses reported: <strong><?= $overview['active_licenses'] === null ? 'Unavailable' : (int)$overview['active_licenses'] ?></strong></p>
      <?php if ($overview['reported'] === null && $reportState !== 'not_connected'): ?><p class="bd-overview-attention">Client provider evidence is unavailable. Review the company connection and refresh this page before judging protection.</p><?php endif; ?>
    <?php endif; ?>
    <div class="bd-computer-tools" data-bd-computer-tools hidden>
      <div class="seg" role="group" aria-label="Show computers">
        <button type="button" class="seg-btn is-on" data-bd-state-filter="all" aria-pressed="true">All <small><?= $total ?></small></button>
        <?php foreach (MP_BD_COMPUTER_STATES as $key => $label): if (!$pending && $counts[$key] === 0 && $key === 'unknown') continue; ?>
          <button type="button" class="seg-btn" data-bd-state-filter="<?= e($key) ?>" aria-pressed="false"><?= e($label) ?> <small><?= (int)$counts[$key] ?></small></button>
        <?php endforeach; ?>
      </div>
      <label class="bd-computer-search"><span class="sr-only">Search computers</span><input type="search" autocomplete="off" placeholder="Search computers" data-bd-computer-search></label>
    </div>
    <p class="bd-help" data-bd-computer-count aria-live="polite"><?= $total ?> <?= $total === 1 ? 'computer' : 'computers' ?></p>
    <div class="bd-table-scroll bd-computer-directory"><table><caption class="sr-only">Managed computers, their protection and the next step</caption><thead><tr><th scope="col">Computer</th><th scope="col">Client</th><th scope="col">Protection</th><th scope="col">Last seen</th><th scope="col">Next step</th></tr></thead><tbody>
      <?php foreach ($list['rows'] as $row): $agent = $row['agent']; $state = $row['state']; $next = $row['next'];
        $name = (string)($agent['display_name'] ?: $agent['hostname']);
        $clientName = (string)($m['clientNames'][(int)$agent['client_id']] ?? 'Unassigned'); ?>
        <tr data-bd-computer-row data-bd-state="<?= e($state['key'] ?? 'pending') ?>" data-bd-client="<?= (int)$agent['client_id'] ?>" data-bd-agent="<?= (int)$agent['id'] ?>"
            data-bd-search="<?= e($name . ' ' . (string)$agent['hostname'] . ' ' . $clientName) ?>">
          <td><a class="bd-device-name" href="agent.php?id=<?= (int)$agent['id'] ?><?= mp_agent_platform($agent) === 'windows' ? '&amp;tab=actions#bitdefender-deploy' : '' ?>"><?= e($name) ?></a><small><?= e((string)$agent['os_name']) ?> · Agent <?= e((string)$agent['agent_version']) ?></small></td>
          <td><?= e($clientName) ?></td>
          <td data-bd-verdict>
            <?php if ($state === null): ?>
              <noscript>Not checked yet</noscript>
              <span class="tag" hidden>Checking…</span><small hidden>Reading this client's Bitdefender report.</small>
            <?php else: ?>
              <span class="<?= e(trim('tag ' . MP_BD_STATE_TAGS[$state['key']])) ?>"><?= e($state['label']) ?></span><small><?= e($state['why']) ?></small>
              <?php if ($state['av_status'] === 'none_seen'): ?><strong class="tag tag-st-open"><?= e(MP_BD_NO_AV) ?></strong><?php endif; ?>
              <?php foreach ($state['notes'] as $note): ?><small><?= e($note) ?></small><?php endforeach; ?>
            <?php endif; ?>
          </td>
          <td><?= e(mp_bd_workspace_time($agent['last_seen_at'] ?? null)) ?></td>
          <td data-bd-next><a<?= $next['text'] === 'Install protection' ? ' class="btn-ghost btn-sm"' : '' ?> href="<?= e($next['href']) ?>"><?= e($next['text']) ?></a></td></tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <p class="bd-empty" data-bd-no-computers hidden>No computers match this filter and search.</p>
    <?php endif; ?>
    <?php $unlinked = array_filter($m['visibleEndpoints'] ?? [], static fn(array $e): bool => !$e['milepost_linked']); ?>
    <?php if (($clientId === 0 || !empty($m['customerInventory'])) && $unlinked !== []): $unlinkedCount = count($unlinked); ?>
      <details class="bd-unlinked" id="provider-unlinked">
        <summary><span><strong><?= $unlinkedCount ?> <?= $unlinkedCount === 1 ? 'computer in Bitdefender is' : 'computers in Bitdefender are' ?> not linked to a computer in Milepost.</strong>
          Check the existing installation before installing again.</span><span class="btn-ghost btn-sm">Review</span></summary>
        <div class="bd-table-scroll"><table><thead><tr><th>Computer in Bitdefender</th><th>Link</th><th>Report</th></tr></thead><tbody>
          <?php foreach ($unlinked as $endpoint): ?><tr><td><?= e($endpoint['name']) ?></td><td><?= $endpoint['mapping_state'] === 'needs_review' ? 'Two links disagree. Review needed' : 'Not linked' ?></td><td><?php if (!empty($m['customerInventory'])): ?><?= e(mp_bd_workspace_protection_text($endpoint)) ?> · License: <?= e(mp_bd_workspace_license($endpoint)) ?><?php else: ?><a href="security.php?endpoint=<?= e($endpoint['endpoint_ref']) ?>#security-computer-detail">Review the report</a><?php endif; ?></td></tr><?php endforeach; ?>
        </tbody></table></div>
      </details>
    <?php endif; ?>
    <?php /* Linking clients to their Bitdefender company is set-up work: it sits under the answer. */ ?>
    <?php mp_bd_customer_render($m); ?>
  <?php elseif ($tab === 'deployments'): ?>
    <?php if (($m['waitingRequests'] ?? null) !== null): ?>
      <div class="bd-section-head"><h2>Waiting protection requests</h2></div>
      <p class="bd-help">Customers asked for included protection on these computers. Open a computer to review and install it.</p>
      <?php if ($m['waitingRequests'] === false): ?><div class="bd-empty">Waiting requests are unavailable.</div>
      <?php else: ?><?php if (count($m['waitingRequests']) > 100): ?><p class="bd-help">Showing the oldest 100 waiting requests.</p><?php endif; ?><?php mp_cbrn_render_open($m['waitingRequests']); ?><?php endif; ?>
    <?php endif; ?>
    <div class="bd-section-head"><h2>Install history</h2><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">Choose a computer</a></div>
    <p class="bd-help">Installation receipts and current protection are separate. Open an in-progress computer to reconcile its latest provider evidence.</p>
    <?php if ($m['deployments'] === null): ?><div class="bd-empty">Deployment history is unavailable.</div>
    <?php else: ?>
      <?php if (count($m['deployments']) > 100): ?><p class="bd-help">Showing the latest 100 deployments.</p><?php endif; ?>
      <div class="bd-table-scroll"><table><thead><tr><th>Computer</th><th>Package</th><th>Installation receipt</th><th>Last update</th></tr></thead><tbody>
        <?php foreach (array_slice($m['deployments'], 0, 100) as $deployment): ?>
          <tr><td><a href="agent.php?id=<?= (int)$deployment['agent_id'] ?>&amp;tab=actions#bitdefender-deploy"><?= e((string)($deployment['display_name'] ?: $deployment['hostname'])) ?></a></td><td><?= e($deployment['package_name']) ?></td><td><?= e(bd_deploy_state_text($deployment['state'])) ?><?php if (($reason = mp_bd_workspace_receipt_reason($deployment['state_reason'])) !== ''): ?><small><?= e($reason) ?></small><?php endif; ?></td><td><?= e(mp_bd_workspace_time($deployment['updated_at'])) ?></td></tr>
        <?php endforeach; ?>
        <?php if ($m['deployments'] === []): ?><tr><td colspan="4">No deployment receipts in this view.</td></tr><?php endif; ?>
      </tbody></table></div>
    <?php endif; ?>
  <?php elseif ($tab === 'billing'): $usage = mp_bd_workspace_usage($summary); ?>
    <div class="bd-section-head"><h2>Licenses & billing</h2><span><?= e($usage['month'] ?: 'Period unavailable') ?></span></div>
    <?php if ($clientId > 0): ?><div class="bd-notice"><strong>Client-level license usage is not connected yet.</strong><p>The connected account's totals cannot be assigned to this client. <a href="<?= e(mp_bd_workspace_url('billing')) ?>">Review account-level evidence</a>.</p></div>
    <?php elseif ($summary !== null): $license = $summary['license_evidence']; ?>
      <div class="bd-metrics"><section><span>Reported license slots used</span><strong><?= $license['used_slots'] === null ? 'Not reported' : (int)$license['used_slots'] ?></strong><small>Account evidence · <?= e(ucfirst($license['state'])) ?></small></section>
        <section><span>Reported slot allocation</span><strong><?= $license['total_slots'] === null ? 'Not reported' : (int)$license['total_slots'] ?></strong><small>Not a device inventory count</small></section>
        <section><span>Monthly usage evidence</span><strong><?= $usage['source'] === 'test' ? 'Test data' : ($usage['available'] ? 'Available' : 'Needs review') ?></strong><small><?= e(mp_bd_workspace_time($license['observed_at'])) ?></small></section></div>
      <dl class="bd-facts"><div><dt>EDR entitlement</dt><dd><?= e(mp_security_gateway_fact_label($license['edr_available'])) ?></dd></div><div><dt>MDR service</dt><dd><?= e(mp_security_gateway_fact_label($license['mdr_service_state'])) ?></dd></div><div><dt>Company MDR enrollment</dt><dd><?= e(mp_security_gateway_fact_label($license['mdr_company_enrollment_state'])) ?></dd></div></dl>
      <p class="bd-help">Account entitlement does not confirm that each computer is licensed or monitored by MDR. Individual license evidence is available in the computer's protection report.</p>
      <h2 class="bd-secondary-heading">Reported product usage</h2>
      <?php if (!$usage['available']): ?><p class="bd-notice">Current production usage is unavailable or incomplete. Any retained quantities below require review and cannot be used as current billable usage.</p><?php endif; ?>
      <div class="bd-table-scroll"><table><thead><tr><th>Provider product</th><th>Reported quantity</th><th>Billing treatment</th></tr></thead><tbody>
        <?php foreach ($usage['rows'] as $row): ?><tr><td><?= e($row['label']) ?></td><td><?= (int)$row['quantity'] ?><?= !$row['current'] ? ' (last reported)' : '' ?></td><td><?= $row['control_total'] ? 'Control total — do not add to product charges' : 'Approved SKU and agreement mapping required' ?></td></tr><?php endforeach; ?>
        <?php if ($usage['rows'] === []): ?><tr><td colspan="3"><?= $usage['available'] ? 'No product usage reported for this period.' : 'Product usage unavailable.' ?></td></tr><?php endif; ?>
      </tbody></table></div>
    <?php endif; ?>
    <h2 class="bd-secondary-heading">Pricing and invoice readiness</h2>
    <dl class="bd-facts"><div><dt>Supplier cost and product mapping</dt><dd>Current rate card verification required</dd></div><div><dt>Client price</dt><dd>Customer agreement in Coastmark</dd></div><div><dt>Automatic security usage billing</dt><dd>Not connected</dd></div></dl>
    <p class="bd-help">Managed Milepost computers are not MDR consumption. Included bundle components and the aggregate endpoint count must not become duplicate charges. Removing a computer does not erase earlier usage in the billing period.</p>
  <?php endif; ?>
</div>
<script src="assets/js/bitdefender.js?v=7" defer></script>
<?php
}
