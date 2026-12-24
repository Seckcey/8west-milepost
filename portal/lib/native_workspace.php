<?php
declare(strict_types=1);
require_once __DIR__ . '/endpoint_view.php';
require_once __DIR__ . '/native_view.php';
require_once __DIR__ . '/inventory_view.php';
require_once __DIR__ . '/update_policy_view.php';
require_once __DIR__ . '/computer_confirm.php';
require_once __DIR__ . '/computer_head.php';
require_once __DIR__ . '/computer_activity.php';
require_once __DIR__ . '/terminal_grant.php';
require_once __DIR__ . '/rt_hello.php';
require_once __DIR__ . '/realtime.php';

function mp_native_workspace(array $ctx): void
{
    extract($ctx, EXTR_SKIP);
    $id = (int)$agent['id'];
    $name = (string)($agent['display_name'] ?: $agent['hostname']);
    $platform = mp_agent_platform($agent);
    $isAdmin = ($user['role'] ?? '') === 'admin';
    $deviceWord = $platform === 'linux' ? 'server' : 'Mac';
    // The same five sections as the Windows page (P16 slice 3). Services is part of Run and Performance part of
    // Details; an old ?tab=services or ?tab=performance link lands on that part of its section.
    $tabs = ['overview' => 'Overview', 'software' => 'Updates and software', 'run' => 'Run', 'activity' => 'Activity', 'details' => 'Details'];
    $tab = ['services' => 'run', 'performance' => 'details'][(string)($tab ?? '')] ?? (string)($tab ?? '');
    $tab = isset($tabs[$tab]) ? $tab : 'overview';
    // Its address is agent.php, as for every computer (P16 slice 5); its forms post to native_device.php.
    $url = 'agent.php?id=' . $id;
    $post = 'native_device.php?id=' . $id;
    $data = $snapshot['data'] ?? [];
    $fresh = $snapshot && (time() - (strtotime($snapshot['received_at'] . ' UTC') ?: 0)) <= 180;
    $online = agent_is_online($agent);
    $canTerminal = $isAdmin && $online && mp_term_linux_ready($agent) && rt_enabled() && mp_term_ws_url() !== '';
    $terminalWhy = $isAdmin && $platform === 'linux' && !$canTerminal
        ? mp_term_linux_status_text($agent, $online) : '';
    $system = $inventory['system'] ?? [];
    $os = is_string($system['os'] ?? null) ? $system['os'] : trim(($agent['os_name'] ?? '') . ' ' . ($agent['os_version'] ?? ''));
    $config = mp_native_config();
    $decisions = [];
    foreach (array_keys(mp_native_operations()) as $op) $decisions[$op] = mp_native_operation_decision($agent, $op, (string)$user['role'], $config);
    $formStart = static function (string $op) use ($csrf, $post): void { ?>
      <form method="post" action="<?= e($post) ?>" data-ep-operation="<?= e($op) ?>"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="operation" value="<?= e($op) ?>"><input type="hidden" name="request_key" value="<?= bin2hex(random_bytes(16)) ?>">
    <?php };
    $checkButton = static function (string $op, string $label, bool $primary = false) use ($formStart, $decisions): void {
        $decision = $decisions[$op]; $formStart($op); ?>
        <button class="ep-button<?= $primary ? ' ep-button-primary' : '' ?>"<?= $decision['ok'] ? '' : ' disabled' ?>><?= $primary ? mp_endpoint_icon('health') : '' ?><?= e($label) ?></button>
        <?php if (!$decision['ok']): ?><p class="ep-muted ep-unavailable"><?= e($decision['reason']) ?></p><?php endif; ?></form><?php
    };
    // A check on Run that asks its question first ("Run…"): the button opens its drawer. When this computer cannot
    // run it, the button is off and the row says why, as $checkButton does for a check that runs at once.
    $askButton = static function (string $op, string $name) use ($decisions): void {
        $decision = $decisions[$op]; ?>
        <div class="ep-run-ask"><button type="button" class="ep-button" data-ep-open="<?= e($op) ?>" aria-label="Run… <?= e($name) ?>"<?= $decision['ok'] ? '' : ' disabled' ?>>Run…</button><?php if (!$decision['ok']): ?><p class="ep-muted ep-unavailable"><?= e($decision['reason']) ?></p><?php endif; ?></div><?php
    };
    // A read-only check as an entry in the head's "Run a tool" menu: its own form, sent as the page always
    // sent it. When this computer cannot run it, the entry is off and says why, once for checks that share
    // the same reason.
    $menuWhySaid = [];
    $menuCheck = static function (string $op, string $label) use ($formStart, $decisions, &$menuWhySaid): void {
        $decision = $decisions[$op]; $formStart($op);
        $why = $decision['ok'] ? '' : (string)$decision['reason'];
        $say = $why !== '' && !isset($menuWhySaid[$why]);
        if ($say) $menuWhySaid[$why] = true; ?>
        <button<?= $decision['ok'] ? '' : ' disabled' ?>><?= e($label) ?></button><?php if ($say): ?><span class="cp-menu-why"><?= e($why) ?></span><?php endif; ?></form><?php
    };
    $last = [];
    foreach ($history as $job) if (!isset($last[$job['operation']])) $last[$job['operation']] = $job;
    $softwareResult = isset($last['package_scan']) ? mp_endpoint_result($last['package_scan']) : null;
    $newScan = $platform === 'linux' && version_compare((string)$agent['agent_version'], '0.2.3', '>=');
    $updates = $fresh ? ($data['updates']['available'] ?? null) : null;
    $reboot = $fresh ? ($data['updates']['reboot_required'] ?? null) : null;
    $healthReceived = !empty($snapshot['received_at']) ? 'Health report received ' . mp_endpoint_time($snapshot['received_at']) . '.' : 'Health readings have not been reported yet.';
    $inventoryReceived = !empty($inventoryAt) ? 'Inventory received ' . mp_endpoint_time($inventoryAt) . '.' : 'Inventory has not been reported yet.';
    // The question before a change, the same dialog as on the Windows page; before any form on the page.
    mp_computer_confirm_dialog($agent);
    ?>
    <div class="ep-workspace" data-ep-workspace data-agent-id="<?= $id ?>">
      <?php // The one computer head, as on the Windows page: the way back up, the name, the actions and the facts.
      mp_computer_head(['page' => 'native', 'agent' => $agent, 'platform' => $platform, 'online' => $online, 'isAdmin' => $isAdmin,
          'canTerminal' => $canTerminal, 'terminalWhy' => $terminalWhy,
          'remoteDecision' => $remoteDecision ?? [], 'liveUser' => $agent['last_user'] ?? null,
          'liveUptime' => $fresh ? ($data['uptime_seconds'] ?? null) : null, 'curVer' => (string)($agent['agent_version'] ?? ''),
          'system' => $os ?: ($platform === 'linux' ? 'Linux' : 'macOS'),
          'native' => ['url' => $url, 'check' => $menuCheck, 'softwareCheck' => ($newScan || $platform === 'macos') ? 'Check for updates' : 'Collect software details']]); ?>
      <?php if ($flash): ?><div class="ep-notice<?= $flash[0] === 'ok' ? ' ep-notice-ok' : '' ?>" role="status"><?= e($flash[1]) ?></div><?php endif; ?>
      <?php require_once __DIR__.'/execution_review.php'; execution_review_bar(db(), $id, $isAdmin); ?>
      <?php if ($unavailable): ?><div class="ep-notice" role="status">Some records could not be loaded. Refresh the page to try again.</div><?php endif; ?>
      <?php // The suite's one row of tabs (mp_tabs(), render.php); each tab is a page load, so Back and a bookmark work. ?>
      <?= mp_tabs('Computer sections', array_map(static fn(string $key): array => [$tabs[$key], $url . '&tab=' . $key, null, $key], array_keys($tabs)), $tab, 'cp-tabs') ?>
      <?php if ($tab === 'overview'): ?>
        <?php // As on the Windows page: no table of recent activity here. The status tile shows what is still waiting
              // or running, and the whole history is one link away. ?>
        <section class="ep-section"><div class="ep-section-head"><h2>Needs attention</h2><a href="<?= e($url . '&tab=activity') ?>">View all activity</a></div><div class="ep-attention">
          <?php if (!$fresh): mp_endpoint_attention('warning', $snapshot ? 'Health readings are out of date' : 'Waiting for health readings', $decisions['diagnostics']['ok'] ? 'Current health is unknown. Run a health check or review the agent connection.' : $decisions['diagnostics']['reason'], 'View computer details', $url . '&tab=details'); endif; ?>
          <?php if ($reboot === true): mp_endpoint_attention('restart', 'Restart needed', ($platform === 'linux' ? 'Linux' : 'macOS') . ' reports that this ' . $deviceWord . ' needs a restart.', 'Review restart', 'reboot', true); endif; ?>
          <?php if (is_numeric($updates) && $updates > 0): mp_endpoint_attention('updates', $updates . ((int)$updates === 1 ? ' update available' : ' updates available'), 'Review the available updates before choosing what to install.', 'Review updates', $url . '&tab=software'); endif; ?>
          <?php if ($openAlerts): mp_endpoint_attention('alerts', count($openAlerts) . (count($openAlerts)===20?'+':'') . (count($openAlerts) === 1 ? ' monitoring alert' : ' monitoring alerts'), 'Review the affected readings and the rules that raised these alerts.', 'View alerts', $url . '&tab=activity#device-alerts'); endif; ?>
          <?php if ($fresh && !$openAlerts && $reboot !== true && !($updates > 0)): ?><p class="ep-quiet"><?= mp_endpoint_icon('check') ?>No open alerts in the available records.</p><?php endif; ?>
        </div></section>
        <section class="ep-section"><h2>Current usage</h2><?php mp_native_workspace_usage($data, (bool)$fresh, $platform); ?><p class="ep-muted"><?= $healthReceived ?></p></section>
      <?php elseif ($tab === 'software'): ?>
        <section class="ep-section"><div class="ep-section-head"><div><h2>Updates and software</h2><p class="ep-muted"><?= $updates === null ? 'The available update count has not been reported recently.' : e((string)$updates) . ' updates reported by this computer.' ?></p></div><?php $checkButton('package_scan', ($newScan || $platform === 'macos') ? 'Check for updates' : 'Collect software details'); ?></div>
          <?php if ($platform === 'linux' && !$newScan): ?><div class="ep-notice">This agent can report an update count, but its software check only lists installed packages. <button type="button" class="ep-link" data-ep-open="agent_update">Review the Milepost agent update</button> to collect selectable updates.</div><?php endif; ?>
          <?php if ($softwareResult && $softwareResult['kind'] === 'updates'): ?><p class="ep-muted">Checked <?= mp_endpoint_time($last['package_scan']['created_at']) ?>. <?= e($softwareResult['description']) ?></p>
            <?php if ($softwareResult['rows']): ?>
              <div class="ep-table-scroll"><table class="ep-table"><thead><tr><?php foreach ($softwareResult['columns'] as $column): ?><th scope="col"><?= e($column) ?></th><?php endforeach; ?><th scope="col">Action</th></tr></thead><tbody>
              <?php foreach ($softwareResult['rows'] as $package): ?><tr><td><?= e($package[0]) ?></td><td><?= e($package[1]) ?></td><td><?= e($package[2]) ?></td><td><?php if ($isAdmin && preg_match($platform==='linux'?'/^[a-z0-9][a-z0-9+.-]{0,127}$/D':'/^[A-Za-z0-9][A-Za-z0-9 ._()+,-]{0,255}$/D', $package[0])): ?><button type="button" class="ep-link" data-ep-open="package_install" data-ep-package="<?= e($package[0]) ?>">Review update</button><?php else: ?><span class="ep-muted">Administrator review required</span><?php endif; ?></td></tr><?php endforeach; ?>
              </tbody></table></div><p class="ep-muted">Only packages permitted by this computer's administrator can be installed. The computer checks that permission again before making changes.</p>
            <?php else: ?><p>No updates were found in this check.</p><?php endif; ?>
          <?php elseif ($platform === 'macos'): ?><p>Run a check to see the updates Apple offers for this Mac. Some updates require someone at the Mac to authorize them.</p><?php if (isset($last['package_scan'])): ?><a href="<?= e($url . '&tab=activity&job=' . (int)$last['package_scan']['id']) ?>#result-<?= (int)$last['package_scan']['id'] ?>">View the latest software check</a><?php endif; ?><p><button type="button" class="ep-button" data-ep-open="package_install">Review a Mac update</button></p>
          <?php elseif (isset($last['package_scan']) && $softwareResult['kind'] !== 'installed'): ?><p class="ep-muted">Latest software check: <?= e(mp_endpoint_status($last['package_scan'])[0]) ?>. <a href="<?= e($url . '&tab=activity&job=' . (int)$last['package_scan']['id']) ?>#result-<?= (int)$last['package_scan']['id'] ?>">View the check result</a> before trying again.</p><?php else: ?><p class="ep-muted">An available-update list has not been collected yet. Installed packages are shown below.</p><?php endif; ?>
          <?php if ($reboot === true): ?><div class="ep-inline-note"><?= mp_endpoint_icon('restart') ?><span>A restart is needed.</span><button type="button" class="ep-link" data-ep-open="reboot">Review restart</button></div><?php endif; ?>
        </section>
        <section class="ep-section"><div class="ep-section-head"><h2>Installed software</h2><span class="ep-muted"><?= mp_endpoint_time($inventoryAt ?? null) ?></span></div><?php $rows=[]; foreach ($inventory['software'] ?? [] as $software) $rows[] = [$software['name'] ?? '', $software['version'] ?? '', $software['publisher'] ?? '']; mp_endpoint_table(['Name','Version','Publisher'], $rows, 'No software inventory has been reported.', true); ?></section>
      <?php elseif ($tab === 'run'): ?>
        <?php // Run, as on the Windows page: the checks, one row each with its button in view (a check that opens a
              // question first says "Run…"), then Services, then a script for administrators. Updates are installed
              // from Updates and software, beside the list they are chosen from. ?>
        <section class="ep-section" id="checks"><h2>Checks</h2><p class="ep-muted">A check reads this computer and changes nothing on it. Its result appears in Activity.</p>
          <div class="ep-run-list">
            <div class="tool-row"><div class="tool-copy"><strong class="tool-name">Health check</strong><span class="tool-desc">Reads processor, memory, disk and service health now.</span></div><?php $checkButton('diagnostics', 'Run'); ?></div>
            <div class="tool-row"><div class="tool-copy"><strong class="tool-name">Running processes</strong><span class="tool-desc">Collects a list of running processes and their processor and memory use.</span></div><?php $askButton('processes', 'Running processes'); ?></div>
            <div class="tool-row"><div class="tool-copy"><strong class="tool-name">Recent logs</strong><span class="tool-desc">Collects up to 100 recent log lines that the agent is allowed to read.</span></div><?php $askButton('logs', 'Recent logs'); ?></div>
          </div>
        </section>
        <section class="ep-section" id="services"><div class="ep-section-head"><div><h2>Services</h2><p class="ep-muted">See which background services are running before making changes.</p></div><?php $checkButton('services', 'Refresh service list'); ?></div>
          <?php if (isset($last['services'])): $servicesResult=mp_endpoint_result($last['services']); ?><p class="ep-muted">Last requested <?= mp_endpoint_time($last['services']['created_at']) ?> · <?= e(mp_endpoint_status($last['services'])[0]) ?></p><?php if ($servicesResult['rows']): mp_endpoint_table($servicesResult['columns'],$servicesResult['rows'],'No services reported.',true); else: ?><a href="<?= e($url . '&tab=activity&job=' . (int)$last['services']['id']) ?>#result-<?= (int)$last['services']['id'] ?>">View service-check result</a><?php endif; ?>
          <?php else: ?><p class="ep-muted">Refresh the service list to see the services this computer reports.</p><?php endif; ?>
          <?php if ($isAdmin): ?><p><button type="button" class="ep-button" data-ep-open="service_control">Review a service action</button></p><p class="ep-muted">Starting, stopping or restarting a service requires permission set on the computer.</p><?php endif; ?>
        </section>
        <?php if ($isAdmin): ?>
        <section class="ep-section" id="run-script"><div class="ep-section-head"><div><h2>Run a script</h2><p class="ep-muted">Runs with a restricted account on this computer. You review the whole script before it runs.</p></div><button type="button" class="ep-button" data-ep-open="command">Run a script…</button></div></section>
        <?php endif; ?>
      <?php elseif ($tab === 'activity'): ?>
        <?php // Open alerts on this computer: the same block, words and actions as on the Windows computer page
              // (assets/js/computer_alerts.js). Not shown while there is none.
              $bootNote = false; foreach ($openAlerts as $alert) if (($alert['metric_key'] ?? '') === 'disk_free_gb' && in_array($alert['instance'] ?? '', ['/boot','/boot/efi'], true)) $bootNote = true; ?>
        <section class="ep-section oa-block" id="device-alerts" data-open-alerts data-oa-auto data-agent-id="<?= $id ?>" data-csrf="<?= e($csrf) ?>" hidden><h2>Open alerts on this computer</h2>
          <ol class="oa-list" data-oa-list></ol>
          <p class="oa-problem" data-oa-problem hidden>Open alerts could not be read just now. <a href="alerts.php">View alerts</a></p>
          <p class="oa-problem" data-oa-more hidden>Not every open alert could be listed. <a href="alerts.php">View alerts</a></p>
          <?php if ($bootNote): ?><p class="ep-muted">Boot partitions are small by design. Review their percentage used and the monitoring rule before treating low free space as a capacity problem.</p><?php endif; ?>
          <p class="oa-note">Resolving closes the alert after you have checked the computer. It does not change the computer.</p>
        </section>
        <?php // The same history as on the Windows page (lib/computer_activity.php). It names this page's recent
              // checks and actions and links each to its result below; one still waiting or running follows itself. ?>
        <section class="ep-section"><div class="ep-section-head"><h2 data-oa-after tabindex="-1">Activity</h2><button type="button" class="ep-button" data-tl-refresh>Refresh</button></div><p class="ep-muted">Checks, updates, alerts, repairs, and administrator actions for this computer. A check or action that is waiting or running updates by itself while this page is open.</p>
          <?php mp_computer_activity_feed($id, ['platform' => $platform, 'jobs' => mp_native_activity_jobs($history, $url)]); ?></section>
        <?php $selected = (int)($selectedJob ?? 0); foreach ($history as $job): if ((int)$job['id'] !== $selected) continue; $result=mp_endpoint_result($job); $state=mp_endpoint_status($job); ?>
          <?php // a result still to come follows itself (assets/js/endpoint.js reads [data-ep-job] once the page loads) ?>
          <section class="ep-section ep-result" id="result-<?= (int)$job['id'] ?>"<?= $state[1] === 'pending' ? ' data-ep-job="' . (int)$job['id'] . '"' : '' ?>><div class="ep-section-head"><h2><?= e($result['title']) ?></h2><span class="ep-status ep-status-<?= e($state[1]) ?>" data-ep-job-status><?= e($state[0]) ?></span></div><p class="ep-muted">Requested <?= mp_endpoint_time($job['created_at']) ?> · Reference #<?= (int)$job['id'] ?></p>
            <?php if ($result['description']): ?><p><?= e($result['description']) ?></p><?php endif; ?>
            <?php if ($result['columns']): mp_endpoint_table($result['columns'],$result['rows'],'No results reported.',count($result['rows'])>12); endif; ?>
            <?php if ($state[1] === 'pending'): ?><p data-ep-pending-result="<?= (int)$job['id'] ?>" role="status">Waiting for the computer to return its result. You can leave this page and come back.</p><?php endif; ?>
            <?php if ($state[1] === 'error'): ?><p>The action did not complete successfully. Review the computer's message below before trying again.</p><?php endif; ?>
            <details class="ep-disclosure"<?= (!$result['columns'] && $state[1] !== 'pending') ? ' open' : '' ?>><summary><?= $result['columns'] ? 'Technical output' : 'Computer response' ?></summary><pre class="ep-output"><?= e(trim((string)($job['output'] ?? '')) ?: ($state[1] === 'pending' ? 'Waiting for a result.' : 'The computer returned no additional output.')) ?></pre><p class="ep-muted">Exit code: <?= e(mp_native_display($job['exit_code'])) ?></p></details>
          </section>
        <?php endforeach; ?>
      <?php else: ?>
        <section class="ep-section" id="agent-update"><h2>Agent updates</h2><?php agent_update_policy_render($agent, ($user['role'] ?? '') === 'admin', $csrf); ?></section>
        <section class="ep-section"><h2>Computer details</h2><dl class="ep-facts"><?php foreach (['Name'=>$name,'Client'=>$agent['client_name'],'Operating system'=>$os,'Milepost agent'=>$agent['agent_version'],'Model'=>$system['model']??null,'Processor'=>$inventory['cpu']['name']??null,'Last signed-in user'=>$agent['last_user']??null] as $label=>$value): ?><div><dt><?= e($label) ?></dt><dd><?= e(is_scalar($value) && $value !== '' ? (string)$value : 'Not reported') ?></dd></div><?php endforeach; ?></dl><p class="ep-muted"><?= $inventoryReceived ?> <?= $healthReceived ?></p></section>
        <?php if ($platform==='macos'): $macHealth=$inventory['macos_health']??[]; ?><section class="ep-section"><h2>Mac security settings</h2><p class="ep-muted">Reported with inventory <?= mp_endpoint_time($inventoryAt??null) ?>. These settings do not prove the Mac is fully protected.</p><dl class="ep-facts"><?php foreach(['filevault_enabled'=>'FileVault disk encryption','sip_enabled'=>'System Integrity Protection','application_firewall_enabled'=>'Application firewall'] as $key=>$label): ?><div><dt><?= e($label) ?></dt><dd><?= ($macHealth[$key]??null)===true?'On':(($macHealth[$key]??null)===false?'Off':'Not reported') ?></dd></div><?php endforeach; ?></dl></section><?php endif; ?>
        <?php // Performance, part of Details as on the Windows page (it was a tab of its own; ?tab=performance lands here). ?>
        <section class="ep-section" id="performance"><h2>Performance</h2><?php mp_native_workspace_usage($data, (bool)$fresh, $platform); ?><p class="ep-muted"><?= $healthReceived ?><?= $snapshot && !$fresh ? ' These readings are out of date.' : '' ?></p></section>
        <section class="ep-section"><h2>Over the last 24 hours</h2><div class="ep-trends"><?php mp_native_render_trend($trends, 'cpu', 'Processor use'); mp_native_render_trend($trends, 'mem', 'Memory use'); ?></div></section>
        <section class="ep-section"><h2>Storage</h2><p class="ep-muted">Physical and persistent filesystems. Temporary and system filesystems are under Technical details.</p><?php mp_native_workspace_disks($data['disks'] ?? [], false); ?></section>
        <section class="ep-section"><h2>Technical details</h2><details class="ep-disclosure"><summary>All filesystems</summary><?php mp_native_workspace_disks($data['disks'] ?? [], true); ?></details>
          <details class="ep-disclosure"><summary>Full hardware and network inventory</summary><div class="ep-table-scroll"><?php render_inventory($inventory,$platform); ?></div></details>
          <details class="ep-disclosure"><summary>Network interfaces</summary><?php $rows=[]; foreach($data['network']['interfaces']??[] as $interface) $rows[]=[$interface['name']??'',mp_native_display($interface['up']??null),$interface['rx_bytes']??'Not reported',$interface['tx_bytes']??'Not reported']; mp_endpoint_table(['Interface','Connected','Bytes received','Bytes sent'],$rows,'No interfaces reported.',true); ?></details>
          <details class="ep-disclosure"><summary>Collection details</summary><p>Some details may be unavailable because the Milepost agent cannot read them.</p><pre class="ep-output"><?= e(implode("\n",$data['collection_status']??[]) ?: 'No collection warnings reported.') ?></pre></details>
        </section>
        <section class="ep-section"><h2>Manage this computer</h2><details class="ep-disclosure" id="rename" data-ep-target><summary>Rename computer</summary><form method="post" action="agent.php?id=<?= $id ?>"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="update_agent"><input type="hidden" name="client_id" value="<?= (int)$agent['client_id'] ?>"><label>Display name<input name="display_name" maxlength="120" value="<?= e($name) ?>"></label><button class="ep-button">Save name</button></form></details>
          <?php if ($isAdmin): ?>
          <details class="ep-disclosure" id="remove-computer" data-ep-target><summary>Remove from Milepost</summary><p>This stops showing and monitoring this computer here. Its history is kept.</p><form method="post" action="agent.php?id=<?= $id ?>" data-cp-confirm="Remove this computer from Milepost?" data-cp-confirm-body="Milepost will stop showing and monitoring it here. Its history is kept." data-cp-confirm-ok="Remove computer" data-cp-confirm-danger><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="archive"><button class="ep-button">Remove this computer</button></form></details>
          <?php if ($platform === 'linux'): ?><details class="ep-disclosure" id="revoke-access" data-ep-target><summary>Revoke agent access</summary><p>The agent will stop connecting. A local administrator must enroll it again before monitoring can resume.</p><form method="post" action="agent.php?id=<?= $id ?>" data-cp-confirm="Revoke this Linux agent's access?" data-cp-confirm-body="It stops connecting. A local administrator must enroll it again before monitoring can resume." data-cp-confirm-ok="Revoke access" data-cp-confirm-danger><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="reset_token"><button class="ep-button">Revoke access</button></form></details><?php endif; ?>
          <?php endif; ?>
        </section>
      <?php endif; ?>
      <?php // The status tile, as on the Windows page: the newest check or action still waiting or running, at the
            // foot of the window and raised above the page; its bar folds it to one line, kept per person
            // (assets/js/computer_status_tile.js). Drawn hidden: the script shows it once it is wired. On every tab,
            // since the page's tabs are page loads. It follows ONE job, its own, marked with data-ep-job so
            // assets/js/endpoint.js reads it as it reads the page's rows (GET only); the tile follows those reads.
            // The others still waiting or running are counted here, as the page loads ("· 1 more running"), and are
            // never read for the tile: a tab reads only what it read before, plus this one job.
            // The choice is kept under the signed-in person's id from the page; with none, nothing is kept.
            $tileJobs = array_values(array_filter($history, static fn(array $job): bool => mp_endpoint_status($job)[1] === 'pending'));
            $tileUid = (int)($user['id'] ?? 0);
            if ($tileJobs): $tileJob = $tileJobs[0]; $tileId = (int)$tileJob['id']; ?>
      <section class="card cp-tile ep-tile" id="ep-tile" aria-labelledby="ep-tile-title" data-tile-native data-tile-key="<?= $tileUid > 0 ? 'mp.computerTile.folded.' . $tileUid : '' ?>" data-tile-live="ep-tile-live" data-tile-job="<?= $tileId ?>" data-tile-status="<?= ($tileJob['status'] ?? '') === 'queued' ? 'queued' : 'running' ?>" hidden>
        <div class="cp-tile-bar">
          <h2 class="cp-tile-title"><button type="button" class="cp-tile-fold" aria-expanded="true" aria-controls="ep-tile-body" data-tile-fold><span class="cp-tile-dot" aria-hidden="true"></span><span class="cp-tile-sum"><span class="cp-tile-name" id="ep-tile-title" data-tile-name><?= e(mp_endpoint_result($tileJob)['title']) ?></span><span class="tag" data-tile-state></span><span class="cp-tile-more" data-tile-more hidden></span></span><span class="cp-tile-chev" aria-hidden="true"></span></button></h2>
          <span class="cp-tile-buttons"><button type="button" class="ep-button" data-tile-close>Close</button></span>
        </div>
        <div class="cp-tile-body" id="ep-tile-body" data-tile-body>
          <p class="ep-muted">Requested <?= mp_endpoint_time($tileJob['created_at']) ?> · Reference #<?= $tileId ?></p>
          <p><a href="<?= e($url . '&tab=activity&job=' . $tileId) ?>#result-<?= $tileId ?>">View result<span class="sr-only"> for <?= e(mp_endpoint_result($tileJob)['title']) ?> #<?= $tileId ?></span></a></p>
        </div>
        <span hidden data-ep-job="<?= $tileId ?>"><span data-ep-job-status></span></span>
        <?php foreach (array_slice($tileJobs, 1) as $other): ?><span hidden data-tile-other="<?= (int)$other['id'] ?>" data-tile-state-at-load="<?= ($other['status'] ?? '') === 'queued' ? 'queued' : 'running' ?>"></span><?php endforeach; ?>
      </section>
      <?php // Says a new state once ("Recent logs: Finished"); outside the tile, so it is in the page before it speaks. ?>
      <p class="sr-only" id="ep-tile-live" aria-live="polite"></p>
      <?php endif; ?>
      <footer class="ep-footer"><span>Agent <?= e($agent['agent_version']) ?></span><button type="button" class="ep-link" data-ep-open="westy">Need help? Ask Westy</button></footer>
      <?php if (isset($last['services'])): ?><datalist id="ep-service-names"><?php foreach(mp_endpoint_result($last['services'])['rows'] as $service): ?><option value="<?= e($service[0]) ?>"><?= e($service[2] ?? '') ?></option><?php endforeach; ?></datalist><?php endif; ?>
      <?php mp_native_workspace_dialogs($agent,$user,$decisions,$formStart,$csrf,$healthPreview,$previewKey,$advice,$post); ?>
    </div>
    <script src="assets/js/endpoint.js?v=<?= MP_ASSET_VER ?>-ep3" defer></script>
    <script src="assets/js/computer_alerts.js?v=<?= MP_ASSET_VER ?>-oa4" defer></script>
    <script src="assets/js/computer_activity.js?v=<?= MP_ASSET_VER ?>-ca2" defer></script>
    <script src="assets/js/computer_status_tile.js?v=<?= MP_ASSET_VER ?>-st2" defer></script>
    <?php
}

/**
 * The checks and actions this page names in its Activity history, by job id: what each one was, the link to
 * its result on this page, and its operation (for mp_computer_activity_feed()). The history itself knows them
 * only by their job type. Only the recent ones the page has read ($history) have a result to link to.
 *
 * @return array<int, array{0:string,1:string,2:string}>
 */
function mp_native_activity_jobs(array $history, string $url): array
{
    $jobs = [];
    foreach ($history as $job) {
        $jobId = (int)($job['id'] ?? 0);
        if ($jobId <= 0) continue;
        $jobs[$jobId] = [mp_endpoint_result($job)['title'], $url . '&tab=activity&job=' . $jobId . '#result-' . $jobId, (string)($job['operation'] ?? '')];
    }
    return $jobs;
}

function mp_native_workspace_usage(array $data, bool $fresh, string $platform = 'linux'): void
{
    $cpu=$fresh ? ($data['cpu']['utilization_pct']??null) : null;
    $memory=$fresh ? ($data['memory']??[]) : [];
    $root=[]; if ($fresh) foreach ($data['disks']??[] as $disk) if ($disk['mountpoint']==='/') { $root=$disk; break; }
    $free=$memory['available_bytes']??null; $total=$memory['total_bytes']??null;
    $diskFree=$root['available_bytes']??null; $diskTotal=$root['total_bytes']??null;
    ?><div class="ep-meters"><?php
    mp_endpoint_meter('Processor', is_numeric($cpu)?(float)$cpu:null, $cpu===null?'Not reported':round($cpu,1).'% in use', $fresh?'':'Current reading unavailable');
    mp_endpoint_meter('Memory', $total>0&&$free!==null?100*$free/$total:null, $free===null?'Not reported':mp_endpoint_bytes($free).' available', $total===null?'Current reading unavailable':'of '.mp_endpoint_bytes($total),'ep-meter-memory');
    mp_endpoint_meter('Main disk', $diskTotal>0&&$diskFree!==null?100*(1-$diskFree/$diskTotal):null, $diskFree===null?'Not reported':mp_endpoint_bytes($diskFree).' available', $diskTotal===null?'Current reading unavailable':'of '.mp_endpoint_bytes($diskTotal).', '.round(100*(1-$diskFree/$diskTotal),1).'% used','ep-meter-disk');
    ?></div><?php if ($platform === 'linux'): ?><p class="ep-usage-note">Services: <?= $fresh&&isset($data['services']['failed_count']) ? ((int)$data['services']['failed_count']===0?'no failures reported':(int)$data['services']['failed_count'].' failed'):'not reported' ?> <span>·</span> Container health: <?= $fresh&&isset($data['containers']['unhealthy']) ? ((int)$data['containers']['unhealthy']===0?'no unhealthy containers reported':(int)$data['containers']['unhealthy'].' unhealthy'):'unavailable' ?></p><?php endif;
}

function mp_native_workspace_disks(array $disks, bool $all): void
{
    $rows=[];
    foreach($disks as $disk) {
        if (!$all && !mp_native_capacity_disk($disk)) continue;
        $total=$disk['total_bytes']??null; $free=$disk['available_bytes']??null;
        $rows[]=[$disk['mountpoint'], $disk['fs_type']??'Not reported',mp_endpoint_bytes($total),mp_endpoint_bytes($free),$total>0&&$free!==null?round(100*(1-$free/$total),1).'%':'Not reported'];
    }
    mp_endpoint_table(['Filesystem','Type','Capacity','Available','Used'],$rows,'No storage readings reported.',$all);
}

function mp_native_workspace_dialogs(array $agent,array $user,array $decisions,callable $formStart,string $csrf,array $healthPreview,string $previewKey,?array $advice,string $post): void
{
    $id=(int)$agent['id'];$name=(string)($agent['display_name']?:$agent['hostname']);$platform=mp_agent_platform($agent);
    $actions=[
      'reboot'=>['Restart '.$name,'This will interrupt work on this '.($platform==='linux'?'server.':'Mac.'),'The '.($platform==='linux'?'server':'Mac').' will restart 60 seconds after you confirm. Active connections will disconnect.','Restart in 60 seconds'],
      'command'=>['Run a script','Review the full script before running it.','Runs with a restricted account on this computer. It cannot use administrator privileges or the agent credentials.','Run reviewed script'],
      'service_control'=>['Manage a service','This can interrupt applications using the service.','Only services this computer allows can be changed.','Run service action'],
      'package_install'=>['Review software update','Review the selected software before installing.','Installs the selected update only when this computer allows it. No automatic restart.','Install selected update'],
      'agent_update'=>['Update Milepost agent','Monitoring may pause briefly.','Installs the signed Milepost release offered to this computer. Its identity and local permissions are kept.','Update Milepost agent'],
      'logs'=>['Collect recent logs','','Collects up to 100 recent log lines that the agent is allowed to read.','Collect logs'],
      'processes'=>['Check running processes','','Collects a list of running processes and their processor and memory use.','Collect process list'],
    ];
    foreach($actions as $op=>[$title,$notice,$description,$submit]): $decision=$decisions[$op]; $approval=mp_native_operations()[$op]['permission']!=='read'; ?>
      <dialog class="ep-drawer" id="ep-dialog-<?= e($op) ?>" aria-labelledby="ep-dialog-title-<?= e($op) ?>"><button type="button" class="ep-close" data-ep-close aria-label="Close"><?= mp_endpoint_icon('close') ?></button><h2 id="ep-dialog-title-<?= e($op) ?>"><?= e($title) ?></h2><p><strong><?= e($agent['display_name'] ?: $agent['hostname']) ?></strong><br><?= e($agent['client_name']) ?></p>
      <?php if (!$decision['ok']): ?><p class="ep-notice"><?= e($decision['reason']) ?></p><p><a href="deploy.php?client_id=<?= (int)$agent['client_id'] ?>">View agent setup instructions</a></p><button type="button" class="ep-button" data-ep-close>Close</button>
      <?php else: ?>
        <?php if ($notice): ?><p class="ep-drawer-notice"><?= mp_endpoint_icon('warning') ?><?= e($notice) ?></p><?php endif; ?><h3>What will happen</h3><p><?= e($description) ?></p>
        <?php if ($op==='reboot'): ?><h3>Before you continue</h3><p>Make sure this is a suitable time to interrupt this computer.</p><?php endif; ?>
        <?php $formStart($op); ?>
        <?php if ($op==='command'): ?><label>Shell script<textarea name="script" rows="9" maxlength="32768" required spellcheck="false"><?= e($advice['shell_script']??'') ?></textarea></label><label>Stop after this many seconds<input type="number" name="timeout" min="1" max="300" value="60"></label><?php endif; ?>
        <?php if ($op==='service_control'): ?><label>Service name<input name="service_name" maxlength="128" required placeholder="<?= $platform==='linux'?'example.service':'com.example.service' ?>" list="ep-service-names"></label><p class="ep-muted">Use the exact name from the service list. The computer may refuse services outside its permitted list.</p><label>Action<select name="service_action"><option value="restart">Restart service</option><option value="start">Start service</option><option value="stop">Stop service</option></select></label><?php endif; ?>
        <?php if ($op==='package_install'): ?><label><?= $platform==='linux'?'Selected package':'Update name from the software check' ?><input name="packages" maxlength="2048" required<?= $platform==='linux'?' readonly':'' ?>></label><?php if ($platform==='linux'): ?><p class="ep-muted">Choose an available update from Updates and software. The computer checks its permitted package list before installing.</p><?php else: ?><p class="ep-muted">Apple may require someone at the Mac to authorize this update.</p><?php endif; ?><?php endif; ?>
        <?php if ($op==='logs'&&$platform==='linux'): ?><label>Service name (optional)<input name="unit" maxlength="128" placeholder="Leave empty for general system logs"></label><?php endif; ?>
        <?php if ($approval): ?><div class="ep-approval"><label>To confirm this computer, type <strong>RUN <?= $id ?></strong><input name="confirmation" autocomplete="off" required pattern="RUN <?= $id ?>" placeholder="RUN <?= $id ?>" data-ep-approval="RUN <?= $id ?>"></label></div><?php endif; ?>
        <div class="ep-drawer-actions"><button type="button" class="ep-button" data-ep-close>Cancel</button><button class="ep-button ep-button-primary"<?= $approval?' disabled data-ep-approve-button':'' ?>><?= e($submit) ?></button></div><?php if ($approval): ?><p class="ep-muted">Enter the confirmation above to enable this action.</p><?php endif; ?></form>
      <?php endif; ?></dialog>
    <?php endforeach; ?>
    <dialog class="ep-drawer" id="ep-dialog-westy" aria-labelledby="ep-dialog-title-westy"><button type="button" class="ep-close" data-ep-close aria-label="Close"><?= mp_endpoint_icon('close') ?></button><h2 id="ep-dialog-title-westy">Ask Westy</h2><p>Describe the problem. Westy can suggest a check or draft a script for you to review.</p>
      <form method="post" action="<?= e($post) ?>"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="westy_advice"><input type="hidden" name="preview_key" value="<?= e($previewKey) ?>"><label>What is happening?<textarea name="problem" maxlength="2000" rows="5" required></textarea></label><p class="ep-muted">Your description will be sent to the configured AI provider. Logs and previous action output are not shared automatically.</p>
      <?php if ($healthPreview): ?><details class="ep-disclosure"><summary>Review optional health readings</summary><pre class="ep-output"><?= e(json_encode($healthPreview,JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES)) ?></pre></details><label class="ep-checkbox"><input type="checkbox" name="share_health" value="1">Include these health readings</label><?php endif; ?><button class="ep-button ep-button-primary">Ask Westy</button></form>
      <?php if ($advice): ?><section data-ep-advice><h3>Westy's suggestion</h3><p><?= e($advice['summary']) ?></p><p><?= e($advice['rationale']) ?></p><?php if ($advice['next_check']!=='none'&&isset($decisions[$advice['next_check']])): $next=$advice['next_check'];$formStart($next); ?><button class="ep-button"<?= $decisions[$next]['ok']?'':' disabled' ?>><?= e(mp_endpoint_operation_label($next)) ?></button></form><?php endif; ?><?php if ($advice['shell_script']!==''): ?><p><button type="button" class="ep-button" data-ep-open="command">Review suggested script</button></p><?php endif; ?></section><?php endif; ?>
    </dialog>
    <?php
}
