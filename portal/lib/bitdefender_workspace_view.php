<?php
declare(strict_types=1);
/**
 * The Protection page. It draws saved answers and Milepost's own data, and asks Bitdefender nothing. The live
 * review of one computer comes from its own address (public/bitdefender_review.php) after the page is open.
 */
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_saved_view.php';
require_once __DIR__ . '/bitdefender_customer_view.php';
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
    <section class="bd-package bd-provision-history" aria-label="Automatic Bitdefender setup">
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
          $discovered = ($request['discovered'] ?? false) === true;
          $button = $discovered ? 'Set up now' : 'Retry now';
          $retry = $canRetry && $state === 'needs_admin';
          $reason = (string)($request['reason_code'] ?? ''); ?>
        <div class="bd-provision-result">
          <strong><?= $kind === 'company' ? 'GravityZone company' : 'Windows package' ?></strong>
          <span><?= e($retry && $reason === 'admin_required' ? "Waiting for an administrator. Press $button to take it over." : $states[$state] . '. ' . mp_bd_auto_reason_text($reason)) ?></span>
          <?php if ($templateNotice !== null): ?><span><?= e($templateNotice) ?></span><?php endif; ?>
          <?php if ($retry): ?>
            <form method="post" action="<?= e(mp_bd_workspace_url('setup', $clientId)) ?>">
              <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
              <input type="hidden" name="action" value="<?= $discovered ? 'setup_provision' : 'retry_provision' ?>">
              <input type="hidden" name="kind" value="<?= e($kind) ?>">
              <button class="btn-ghost" type="submit"><?= $button ?></button>
            </form>
          <?php endif; ?>
        </div>
      <?php endforeach; ?>
    </section>
    <?php
}

/** What newer answers can change on a tab. The page draws it, and the page's script asks for it alone. */
function mp_bd_workspace_results(array $m): void
{
    match ($m['query']['tab']) {
        'computers' => mp_bd_saved_render_results($m['list'], $m['view'], $m['clientId'], $m['clientNames'], $m['now'], !isset($m['query']['agent_id'])),
        'threats' => mp_bd_threats_render_results($m['list'], $m['view'], $m['clientId'], $m['clientNames'], $m['now'], $m['detections'] ?? false),
        'detections' => mp_bd_detections_render_results($m['list'], $m['view'], $m['clientId'], $m['clientNames'], $m['now'], $m['threats'] ?? false),
        'products' => mp_bd_workspace_package_results($m),
        'billing' => mp_bd_workspace_license_results($m),
        'setup' => mp_bd_workspace_setup_results($m),
    };
}

function mp_bd_workspace_section(array $m, string $heading): void
{
    $tab = $m['query']['tab'];
    mp_bd_saved_section($tab, $m['clientId'], $heading, mp_bd_workspace_url($tab, $m['clientId']) . '&fragment=' . $tab, $m['csrf'],
        static fn() => mp_bd_workspace_results($m));
}

function mp_bd_workspace_package_results(array $m): void
{
    $clientId = $m['clientId'];
    $answer = $m['packages'];
    $missing = mp_bd_saved_missing($answer);
    $packages = $answer['payload'] ?? [];
    $unconnected = $clientId > 0 && (!$m['customerVisible'] || !mp_bd_customer_uuid_valid($m['client']['suite_customer_id'] ?? null)
        || ($missing === null && $answer['state'] === 'not_connected'));
    $setup = '<a href="' . e(mp_bd_workspace_url('setup', $clientId)) . '">Open Client setup</a>';
    ?>
<div data-bd-saved-results>
<?php mp_bd_saved_render_words(mp_bd_saved_answer_words([$answer], $m['now'])); ?>
    <?php if (!$m['deployEnabled']): ?>
      <div class="bd-empty"><strong>Deployment connection is not enabled.</strong>
        <p>An administrator can check the separate deployment connection. Protection reports remain available in Computers.</p></div>
    <?php elseif ($unconnected): ?>
      <div class="bd-empty"><strong>Client installation packages are not connected yet.</strong>
        <p>Connect this client to its Bitdefender company first. <?= $setup ?></p></div>
    <?php elseif ($missing !== null): ?>
      <div class="bd-empty"><?= e($missing) ?></div>
    <?php elseif ($packages === []): ?>
      <div class="bd-empty"><strong>No eligible Windows packages were reported.</strong><p>An administrator can create one for a connected client. <?= $setup ?></p></div>
    <?php else: ?>
      <fieldset class="bd-module-filters"><legend>Find packages with these included modules</legend>
        <?php foreach (mp_bd_workspace_module_labels() as $key => $label): ?><label><input type="checkbox" data-bd-filter="<?= e($key) ?>"> <?= e($label) ?></label><?php endforeach; ?>
      </fieldset>
      <p class="bd-filter-count" data-bd-filter-count aria-live="polite"><?= count($packages) ?> <?= count($packages) === 1 ? 'package' : 'packages' ?></p>
      <div class="bd-package-list">
        <?php foreach ($packages as $package): ?>
          <details class="bd-package" data-bd-modules="<?= e(implode(' ', array_keys(array_filter($package['modules'], static fn(string $value): bool => $value === 'enabled')))) ?>">
            <summary><strong><?= e($package['name']) ?></strong><span>View modules and installation requirements</span></summary>
            <?php if ($package['description'] !== ''): ?><p><?= e($package['description']) ?></p><?php endif; ?>
            <dl class="bd-facts">
              <?php foreach (mp_bd_workspace_module_labels() as $key => $label): ?><div><dt><?= e($label) ?></dt><dd><?= e(ucfirst($package['modules'][$key])) ?></dd></div><?php endforeach; ?>
              <div><dt>Removes other antivirus</dt><dd><?= e(mp_security_gateway_fact_label($package['removes_competitors'])) ?></dd></div>
              <div><dt>Reported</dt><dd><?= e(mp_bd_workspace_time($package['observed_at'])) ?></dd></div>
            </dl>
            <p><a class="btn-primary" href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">Choose a computer</a></p>
            <p class="bd-help">Choose one computer, or up to <?= BD_GROUP_MAX_COMPUTERS ?> of one client, to review this package and install it. Admins and technicians can do that.</p>
          </details>
        <?php endforeach; ?>
      </div>
      <p class="bd-empty" data-bd-no-packages hidden>No packages report every selected module as enabled.</p>
    <?php endif; ?>
</div>
<?php
}

function mp_bd_workspace_license_results(array $m): void
{
    $missing = mp_bd_saved_missing($m['summary']);
    ?>
<div data-bd-saved-results>
<?php mp_bd_saved_render_words(mp_bd_saved_answer_words([$m['summary']], $m['now'])); ?>
    <?php if ($missing !== null): ?><div class="bd-empty"><?= e($missing) ?></div>
    <?php else: $summary = $m['summary']['payload']; $license = $summary['license_evidence']; $usage = mp_bd_workspace_usage($summary, $m['now']); ?>
<?php mp_bd_saved_render_account($m['summary']); ?>
<?php mp_bd_saved_render_test_notice($m['summary']); ?>
      <p class="bd-help">Usage period: <?= e($usage['month'] ?: 'not reported') ?></p>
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
</div>
<?php
}

/** The company connection, the automatic setup, the EDR choice and what was created. Every change made here is checked live when it is submitted. */
function mp_bd_workspace_setup_results(array $m): void
{
    $clientId = $m['clientId'];
    $companies = $m['companies'];
    $m['catalogueNote'] = mp_bd_saved_missing($companies);
    $m['customerCatalogue'] = $m['catalogueNote'] === null ? $companies['payload'] : null;
    // Only an administrator with access to creations sees what was created, and with automatic setup also the plan.
    $canProvision = $clientId > 0 && $m['canProvision'];
    $plan = $canProvision && $m['autoVisible'] ? $m['plan'] : null;
    $creations = $canProvision ? $m['creations'] : null;
    // The time is about everything shown. What went wrong with the plan is said beside the plan.
    $answers = ['the company list' => $companies, 'the creation results' => $creations];
    $words = mp_bd_saved_answer_words($answers + ['the plan' => $plan], $m['now']);
    $words['failed'] = mp_bd_saved_answer_words($answers, $m['now'])['failed'];
    ?>
<div data-bd-saved-results>
<?php
    mp_bd_saved_render_words($words);
    mp_bd_customer_render($m);
    if ($clientId > 0) {
        $connected = isset($m['customerCatalogue']['bindings'][$m['client']['suite_customer_id'] ?? '']);
        mp_bd_auto_render_queue($m['autoRequests'], $clientId, ($m['user']['role'] ?? '') === 'admin',
            $m['autoVisible'] && $m['customerCatalogue'] !== null && !$connected, $m['edrChoice']['edr_mode'] ?? null);
        $planMissing = mp_bd_saved_missing($plan);
        mp_bd_edr_choice_render(['clientSubscription' => $planMissing === null ? $plan['payload'] : null, 'planNote' => match (true) {
            !$canProvision => null,
            $planMissing !== null => 'Plan: ' . (str_starts_with($planMissing, 'Bitdefender') ? 'not known yet.' : lcfirst($planMissing)) . ' You can save the EDR choice without it.',
            $plan['state'] === 'not_connected' => 'Plan: none, because no company is connected.',
            default => null,
        }, 'planFailed' => mp_bd_saved_answer_words([$plan], $m['now'])['failed']] + $m);
        if ($canProvision) {
            mp_bd_workspace_render_creations(mp_bd_saved_usable($creations) ? $creations['payload'] : null, $clientId);
            if ($connected) {
                echo '<section class="bd-package" aria-label="Create a package">';
                mp_bd_provision_render($m, 'package');
                echo '</section>';
            }
        }
    }
    ?>
</div>
<?php
}

/** @param ?array $creations null: nobody knows */
function mp_bd_workspace_render_creations(?array $creations, int $clientId): void
{
    if ($creations === []) return;
    if ($creations === null) {
        echo '<p class="bd-notice">What was created before is not known yet. Check again before submitting another creation.</p>';
        return;
    }
    ?>
    <details class="bd-package bd-provision-history" open data-bd-open><summary>Creation results</summary>
      <?php foreach ($creations as $op): ?>
        <div class="bd-provision-result"><strong><?= e($op['name']) ?></strong><span><?= e(mp_bd_provision_status($op['state'], $op['error_code'] ?? '')) ?></span>
          <?php if ($op['kind'] === 'package' && $op['state'] === 'unknown'): ?><a class="btn-ghost" href="bitdefender_provision_review.php?client_id=<?= $clientId ?>&amp;operation_ref=<?= e($op['operation_ref']) ?>">Review existing package</a><?php endif; ?>
          <?php if ($op['state'] !== 'succeeded'): ?><form method="post" action="bitdefender_provision.php"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="client_id" value="<?= $clientId ?>"><input type="hidden" name="kind" value="<?= e($op['kind']) ?>"><input type="hidden" name="operation_ref" value="<?= e($op['operation_ref']) ?>"><button class="btn-ghost" type="submit">Check result</button></form><?php endif; ?></div>
      <?php endforeach; ?>
    </details>
    <?php
}

/** A computer someone chose for an installation: what is known already, and the place for its live review. Nothing can be installed from here. */
function mp_bd_workspace_render_choice(array $m): void
{
    $agent = $m['computer'];
    $notice = $m['installNotice'];
    if ($agent === null && $notice === null) return;
    $review = 'bitdefender_review.php?client_id=' . $m['clientId'] . '&agent_id=' . (int)($agent['id'] ?? 0);
    $known = $m['list']['chosen']['state'] ?? null;
    $checkedAt = $m['list']['oldest'];
    ?>
  <?php /* The script replaces the section, so what a screen reader is told about it stands outside. */ ?>
  <?php if ($agent !== null): ?><p class="sr-only" role="status" data-bd-announce="<?= e('The live review of ' . ($agent['display_name'] ?: $agent['hostname']) . ' is ready.') ?>"></p><?php endif; ?>
  <section id="client-installation" class="bd-package"<?php if ($agent !== null): ?> data-bd-panel-src="<?= e($review . '&fragment=1') ?>" data-bd-panel="bitdefender-review" data-bd-failure="<?= e("Milepost could not read this client's Bitdefender report just now ({time} UTC). Nothing can be installed until that works.") ?>"<?php endif; ?>>
    <?php /* The script moves this notice into the live review, so it is not lost with this section. */ ?>
    <?php if ($notice !== null): ?><div data-bd-notice><p <?= $notice[0] === 'err' ? 'role="alert" class="alert"' : 'role="status" class="bd-notice"' ?>><?= e($notice[1]) ?></p></div><?php endif; ?>
    <?php if ($agent !== null): ?>
    <h2>Install Bitdefender on <?= e((string)($agent['display_name'] ?: $agent['hostname'])) ?></h2>
    <p><?= e((string)$m['client']['name']) ?> · <?= e((string)$agent['os_name']) ?></p>
    <p aria-live="polite">Reading this computer's live Bitdefender report…</p>
    <?php if ($known !== null): ?>
    <div class="bd-help" data-bd-last-known><strong>From the last check<?= $checkedAt === null ? '' : ', ' . e(mp_bd_saved_when($checkedAt, $m['now'])) ?>:</strong> <span class="<?= e(trim('tag ' . MP_BD_STATE_TAGS[$known['key']])) ?>"><?= e($known['label']) ?></span>
      <?php /* The verdict gives the same time again. */ ?>
      <?= e($checkedAt === null ? $known['why'] : preg_replace('/( report)? \(checked [^()]+ UTC\)/', '', $known['why'])) ?></div>
    <?php endif; ?>
    <noscript><a class="btn-primary" href="<?= e($review) ?>">Open the live review</a></noscript>
    <?php endif; ?>
  </section>
  <?php if ($agent !== null): ?><script src="assets/js/bitdefender-panel.js?v=<?= e(MP_ASSET_VER) ?>" defer></script><?php endif; ?>
<?php
}

/** What Milepost can and can't do with Bitdefender, for whoever wonders. $parts: what is switched on of the page of one computer (mp_bd_agent_parts()). */
function mp_bd_workspace_render_abilities(bool $threats = false, bool $isolation = false, bool $exclusions = false, array $parts = []): void
{
    ?>
  <details class="bd-abilities"><summary>What Milepost can and can't do with Bitdefender</summary>
    <div>
      <section><h2>Milepost can</h2><ul>
        <li>Show which computers Bitdefender protects, for every client.</li>
        <?php if ($threats): ?><li>Show the threats Bitdefender found and how they unfolded, for every client whose plan includes EDR.</li><?php endif; ?>
        <?php if ($isolation): ?><li>Cut a computer off from the network and reconnect it. An admin does that.</li><?php endif; ?>
        <?php if ($exclusions && $threats): ?><li>Ask Bitdefender's EDR to ignore an alert that Milepost's own Agent sets off. That doesn't cover alerts of its antivirus. An admin does that.</li>
        <?php elseif ($exclusions): ?><li>Show the <a href="bitdefender_exclusions.php">excluded alerts</a>, and where each one is removed.</li><?php endif; ?>
        <?php if (in_array('modules', $parts, true)): ?><li>Show Bitdefender's modules on a Windows computer, and switch some of them when that is safe. An admin does that.</li><?php endif; ?>
        <?php if (in_array('logs', $parts, true)): ?><li>Collect Bitdefender's logs from a Windows computer. An admin does that.</li><?php endif; ?>
        <?php if (in_array('uninstall', $parts, true)): ?><li>Uninstall Bitdefender from a Windows computer. An admin does that.</li><?php endif; ?>
        <li>Connect a client to Bitdefender and create its installation package. An admin does that.</li>
        <li>Install Bitdefender on Windows computers, on up to <?= BD_GROUP_MAX_COMPUTERS ?> of one client at once. Admins and technicians can do that.</li>
        <li>Install on a computer that is offline as soon as it is back, for up to 7 days.</li>
        <li>Show how an installation is going and what stopped it.</li>
        <li>Start a Quick Scan on the computers in your company's own Bitdefender account. That is the last tab on this page.</li>
      </ul></section>
      <section><h2>Milepost can't</h2><ul>
        <li>Install Bitdefender on Macs or Linux computers.</li>
        <li>Promise that it works on a Windows server. That has not been tested yet.</li>
        <li>Promise that another antivirus is removed. That depends on the package and on that product.</li>
        <li>Uninstall Bitdefender<?= in_array('uninstall', $parts, true) ? ' from a Windows server' : '' ?>.</li>
        <?php if (in_array('modules', $parts, true)): ?><li>Switch Bitdefender's modules on a Windows server.</li><?php endif; ?>
        <?php if ($threats): ?><li><?= $isolation ? 'Stop' : 'Isolate a computer, stop' ?> a program or change an incident. Use GravityZone for that.</li>
        <li>Change policies, plans, licenses or existing packages. Use GravityZone for that.</li>
        <?php else: ?><li>Change policies, plans, licenses or existing packages, or show the details of an incident. Use GravityZone for that.</li><?php endif; ?>
      </ul></section>
    </div></details>
<?php
}

function mp_bd_workspace_render(array $m): void
{
    $tab = $m['query']['tab'];
    $clientId = $m['clientId'];
    $name = (string)($m['client']['name'] ?? '');
    ?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=19">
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
<?php mp_bd_workspace_render_abilities($m['threats'] ?? false, $m['isolation'] ?? false, $m['exclusions'] ?? false, $m['parts'] ?? []); ?>
  <?php /* Protection's parts (MP_BD_WORKSPACE_TABS) and its detailed reports, in the row of tabs
           security.php shows too; the page has already refused anyone else. */ ?>
  <?= mp_tabs('Protection sections', mp_tab_family('protection', (array)($m['user'] ?? []), [], ['client' => (int)$clientId, 'provider' => $m['provider'] ?? '', 'threats' => $m['threats'] ?? false, 'detections' => $m['detections'] ?? false]), $tab) ?>
  <?php /* The heading of the list names the client. */ ?>
  <?php if ($clientId > 0 && !in_array($tab, ['computers', 'threats', 'detections'], true)): ?><p class="bd-scope">Viewing <?= e($name) ?></p><?php endif; ?>
  <?php if ($m['notice'] !== null): ?><p class="bd-notice" role="<?= $m['notice']['ok'] ? 'status' : 'alert' ?>"><?= e($m['notice']['message']) ?></p><?php endif; ?>
  <?php foreach ($m['groupResults'] ?? [] as $result) bd_group_result_render($result); ?>
  <?php if (!$m['connected'] && in_array($tab, ['computers', 'billing'], true)): ?>
    <div class="bd-notice"><strong>Bitdefender reports are unavailable.</strong>
      <p>An administrator needs to check this workspace's connection and access.<?= $tab === 'computers' ? ' Your computers are still listed below.' : '' ?></p></div>
  <?php endif; ?>
  <?php if ($tab === 'computers'): ?>
    <?php /* The job in hand comes first: a computer chosen for installation. */ ?>
<?php mp_bd_workspace_render_choice($m); ?>
    <?php if (isset($m['query']['agent_id'])): /* That page may ask only for the live review, so its list waits for the next visit. */ ?>
    <div class="bd-section-head"><h2 id="client-computers"><?= e(mp_bd_saved_list_heading($clientId, $m['clientNames'])) ?></h2></div>
<?php mp_bd_workspace_results($m); ?>
    <?php else: mp_bd_saved_render($m['list'], $m['view'], $clientId, $m['clientNames'], $m['csrf'], $m['now']); endif; ?>
  <?php elseif ($tab === 'threats'): ?>
    <?php if ($m['exclusions'] ?? false): ?><p><a href="bitdefender_exclusions.php">Excluded alerts</a></p><?php endif; ?>
<?php mp_bd_saved_section('threats', $clientId, mp_bd_threats_heading($clientId, $m['clientNames']),
    mp_bd_threats_url($clientId, $m['view'], (int)($m['computer']['id'] ?? 0), true), $m['csrf'], static fn() => mp_bd_workspace_results($m)); ?>
  <?php elseif ($tab === 'detections'): ?>
<?php mp_bd_saved_section('detections', $clientId, mp_bd_detections_heading($clientId, $m['clientNames']),
    mp_bd_detections_url($clientId, $m['view'], (int)($m['computer']['id'] ?? 0), true), $m['csrf'], static fn() => mp_bd_workspace_results($m), $m['clients'] !== []); ?>
  <?php elseif ($tab === 'products'): ?>
    <div class="bd-section-head"><h2>Packages and add-ons</h2><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">View computers</a></div>
    <div class="bd-products">
      <section><h3>Endpoint protection</h3><p>Antimalware and the protection modules included in your approved package.</p><span>Choose from the available packages below.</span></section>
      <section><h3>Detection & response</h3><p>EDR adds endpoint detection and response. The EDR sensor must be included and active.</p><span>Check the package's reported modules.</span></section>
      <section><h3>Managed response</h3><p>MDR adds a managed response service. Its entitlement and monitoring are verified separately.</p><a href="<?= e(mp_bd_workspace_url('billing', $clientId)) ?>">Review licensing</a></section>
    </div>
    <div class="bd-notice"><strong>Product changes need licensing and package configuration.</strong>
      <p>Selecting a module filter below finds existing packages. It does not purchase an add-on or change a client's protection.</p></div>
<?php mp_bd_workspace_section($m, 'Available installation packages'); ?>
  <?php elseif ($tab === 'deployments'): ?>
    <?php if (($m['waitingRequests'] ?? null) !== null): ?>
      <div class="bd-section-head"><h2>Waiting protection requests</h2></div>
      <p class="bd-help">Customers asked for included protection on these computers. Open a computer to review and install it.</p>
      <?php if ($m['waitingRequests'] === false): ?><div class="bd-empty">Waiting requests are unavailable.</div>
      <?php else: ?><?php if (count($m['waitingRequests']) > 100): ?><p class="bd-help">Showing the oldest 100 waiting requests.</p><?php endif; ?><?php mp_cbrn_render_open($m['waitingRequests']); ?><?php endif; ?>
    <?php endif; ?>
    <div class="bd-section-head"><h2>Install history</h2><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">Choose a computer</a></div>
    <p class="bd-help">A finished installation does not prove that the computer is protected now. Open a computer that is still installing to see its latest status.</p>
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
  <?php elseif ($tab === 'billing'): ?>
    <?php if ($clientId > 0): ?>
    <div class="bd-section-head"><h2>Licenses & billing</h2></div>
    <div class="bd-notice"><strong>Client-level license usage is not connected yet.</strong><p>The connected account's totals cannot be assigned to this client. <a href="<?= e(mp_bd_workspace_url('billing')) ?>">Review account-level evidence</a>.</p></div>
    <?php elseif ($m['connected']): mp_bd_workspace_section($m, 'Licenses & billing'); endif; ?>
    <h2 class="bd-secondary-heading">Pricing and invoice readiness</h2>
    <dl class="bd-facts"><div><dt>Supplier cost and product mapping</dt><dd>Current rate card verification required</dd></div><div><dt>Client price</dt><dd>Customer agreement in Coastmark</dd></div><div><dt>Automatic security usage billing</dt><dd>Not connected</dd></div></dl>
    <p class="bd-help">Managed Milepost computers are not MDR consumption. Included bundle components and the aggregate endpoint count must not become duplicate charges. Removing a computer does not erase earlier usage in the billing period.</p>
  <?php elseif (!$m['customerVisible']): ?>
    <p class="bd-notice">Company connections are not enabled.</p>
  <?php else: mp_bd_workspace_section($m, $clientId > 0 ? 'Bitdefender setup for ' . $name : 'Connect clients to Bitdefender'); endif; ?>
</div>
<script src="assets/js/bitdefender.js?v=8" defer></script>
<?php
}
