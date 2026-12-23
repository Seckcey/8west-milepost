<?php
declare(strict_types=1);
/**
 * The review of several computers and what came of it, as HTML. bitdefender_group_install.php decides and creates,
 * public/bitdefender_group.php is the page. It loads lib/render.php first.
 */
require_once __DIR__ . '/bitdefender_group_install.php';
require_once __DIR__ . '/bitdefender_protection_store.php';
require_once __DIR__ . '/bitdefender_workspace.php';

/** The review of these computers. Opening it reads and creates nothing, so it is a plain address. */
function bd_group_url(int $clientId, array $agentIds = []): string
{
    return 'bitdefender_group.php?' . http_build_query(['client_id' => $clientId, 'agent_ids' => $agentIds]);
}

/** What Milepost itself knows about each computer: other antivirus by name, and whether it is online. */
function bd_group_facts(PDO $pdo, int $clientId, array $agentIds): array
{
    $facts = [];
    foreach ($agentIds as $id) {
        $local = mp_bd_protection_local($pdo, $clientId, $id, receiptOnly: true);
        // Windows turns Microsoft Defender off by itself.
        $facts[$id] = ['other_av' => array_values(array_diff(mp_bd_protection_facts($local['evidence'][$id] ?? [], time())['other_av'], ['Microsoft Defender'])),
            'online' => isset($local['agents'][$id]) && agent_is_online($local['agents'][$id])];
    }
    return $facts;
}

/** What a package does, in one line. */
function bd_group_package_text(array $package): string
{
    $on = array_intersect_key(mp_bd_workspace_module_labels(), array_filter($package['modules'], static fn(string $state): bool => $state === 'enabled'));
    return implode(' ', ['Parts that are on: ' . implode(', ', $on) . '.', match ($package['removes_competitors']) {
        'yes' => 'It removes other antivirus.',
        'no' => 'It does not remove other antivirus, which may stop the installation.',
        default => 'Bitdefender has not confirmed whether it removes other antivirus.',
    }, ...array_map(bd_deploy_warning_text(...), $package['warnings'])]);
}

/**
 * One package for all computers. The standard one is chosen already. Without a standard one the person picks, even
 * from a single package. What is chosen stays in sight, so nothing here is folded away.
 */
function bd_group_packages_render(array $packages, ?string $standard): void
{
    if (count($packages) === 1 && $packages[0]['package_ref'] === $standard) { ?>
        <input type="hidden" name="package_ref" value="<?= e($standard) ?>">
        <p>Package: <strong><?= e($packages[0]['name']) ?></strong></p>
        <p class="bd-help"><?= e(bd_group_package_text($packages[0])) ?></p>
        <?php return;
    } ?>
    <fieldset><legend><?= $standard === null ? 'Choose one package for all of them' : 'One package for all of them' ?></legend>
    <?php foreach ($packages as $package): $chosen = $package['package_ref'] === $standard; ?>
      <label><input type="radio" name="package_ref" value="<?= e($package['package_ref']) ?>" required<?= $chosen ? ' checked' : '' ?>>
        <span><strong><?= e($package['name']) ?></strong><?= $chosen ? ' (standard)' : '' ?> <small><?= e(bd_group_package_text($package)) ?></small></span></label>
    <?php endforeach; ?></fieldset>
    <?php
}

/** @param array{clientId:int,client:array,view:array,facts:array,token:?string} $m view: bd_group_review_context(), facts: bd_group_facts() */
function bd_group_review_render(array $m): void
{
    $view = $m['view'];
    $name = static fn(?array $agent): string => $agent === null ? 'Unknown computer' : (string)($agent['display_name'] ?: $agent['hostname']);
    ?>
    <section id="group-installation" class="bd-package">
      <h2>Install Bitdefender on several computers</h2>
      <p><?= e($m['client']['name']) ?></p>
      <?php if ($view['error'] !== null): ?><p role="alert" class="alert"><?= e($view['error']) ?></p><?php endif; ?>
      <?php if ($view['package_preparing']): ?><p class="bd-notice"><?= e(MP_BD_EDR_PREPARING) ?></p><?php endif; ?>
      <?php if ($view['computers'] !== []): ?>
        <form method="post" action="<?= e(bd_group_url($m['clientId'])) ?>">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="review_token" value="<?= e($m['token']) ?>">
          <fieldset><legend>Install on</legend>
          <?php foreach ($view['computers'] as $id => $computer): ['other_av' => $other, 'online' => $online] = $m['facts'][$id]; ?>
            <label><input type="checkbox" name="agent_ids[]" value="<?= $id ?>"<?= $other === [] ? ' checked' : '' ?>>
              <span><strong><?= e($name($computer['agent'])) ?></strong>
              <?php if ($other !== []): ?><small>Already has <?= e(implode(', ', $other)) ?>, so it is not ticked. The package decides what happens to it.</small><?php endif; ?>
              <?php if (!$online): ?><small>Offline. The installation starts when it is back.</small><?php endif; ?></span></label>
          <?php endforeach; ?></fieldset>
          <?php bd_group_packages_render($view['packages'], $view['standard_package']['package_ref'] ?? null); ?>
          <p>Installing takes up to 30 minutes and may need a restart.</p>
          <?php if (in_array('staff_direct', array_column($view['computers'], 'basis'), true)): ?>
            <p class="bd-help">This client uses 8 West ID and has not asked for included protection on these computers. These are staff installations. They do not use the client's included protection.</p>
          <?php endif; ?>
          <button type="submit" class="btn-primary">Install Bitdefender</button>
        </form>
      <?php endif; ?>
      <?php if ($view['refused'] !== []): ?>
        <h3>Not in this installation</h3>
        <ul><?php foreach ($view['refused'] as $id => ['agent' => $agent, 'reason' => $reason, 'message' => $message]): ?>
          <li><strong><?= e($name($agent)) ?></strong>: <?= e($message) ?>
            <?php if (!in_array($reason, ['group_other_client', 'endpoint_archived'], true)): ?><a href="<?= e(bd_customer_install_url($m['clientId'], $id)) ?>">Open this computer</a><?php endif; ?></li>
        <?php endforeach; ?></ul>
      <?php endif; ?>
    </section>
    <?php
}

/** What came of a confirmation waits in the session for the client's Computers list. Two of them can end together. */
function bd_group_keep_result(array &$session, int $tenantId, int $clientId, array $result): void
{
    $session['bd_group_results'] = array_slice([...($session['bd_group_results'] ?? []), ['tenant' => $tenantId, 'client' => $clientId, 'result' => $result]], -5);
}

/** Everything that waits for this client of this tenant. It is shown once. */
function bd_group_take_results(array &$session, int $tenantId, int $clientId): array
{
    $ours = static fn(array $one): bool => $one['tenant'] === $tenantId && $one['client'] === $clientId;
    $waiting = $session['bd_group_results'] ?? [];
    $session['bd_group_results'] = array_values(array_filter($waiting, static fn(array $one): bool => !$ours($one)));
    return array_column(array_filter($waiting, $ours), 'result');
}

/** What came of a confirmation: one line for each computer. $result is what bd_group_handle_request() returned. */
function bd_group_result_render(array $result): void
{
    if ($result['error'] !== null) { ?>
        <p role="alert" class="alert"><?= e($result['error']) ?></p>
        <?php return;
    }
    $all = count($result['computers']);
    $fine = count(array_filter(array_column($result['computers'], 'ok')));
    $recorded = count(array_filter(array_column($result['computers'], 'recorded')));
    $new = $fine - $recorded; ?>
    <section class="bd-notice" role="<?= $fine === $all ? 'status' : 'alert' ?>">
      <p><strong><?= $new === 0 ? 'No new installation started.' : "Installation started on $new of $all computers." ?></strong>
        <?= match ($recorded) { 0 => '', 1 => '1 was already recorded.', default => "$recorded were already recorded." } ?></p>
      <ul><?php foreach ($result['computers'] as $line): ?>
        <li><strong><?= e($line['name'] ?? 'Unknown computer') ?></strong>: <?= e($line['ok'] && !$line['recorded'] ? 'Started.' : $line['message']) ?></li>
      <?php endforeach; ?></ul>
    </section>
    <?php
}
