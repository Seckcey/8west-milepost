<?php
declare(strict_types=1);
/**
 * The review of several computers, and what came of one or several installations, as HTML. bitdefender_group_install.php
 * decides and creates, public/bitdefender_group.php is the page. It loads lib/render.php first.
 */
require_once __DIR__ . '/bitdefender_group_install.php';
require_once __DIR__ . '/bitdefender_customer_install_view.php';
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
          <?php $shown = array_intersect_key($m['facts'], $view['computers']);
          $left = count(array_filter(array_column($shown, 'other_av')));
          if ($left > 0): ?><p class="bd-help"><?= $left === 1 ? 'Milepost left 1 computer unticked because it already has another antivirus. Tick it only if you want to install on it anyway.'
              : "Milepost left $left computers unticked because they already have another antivirus. Tick one only if you want to install on it anyway." ?></p><?php endif; ?>
          <?php foreach ($view['computers'] as $id => $computer): ['other_av' => $other, 'online' => $online] = $m['facts'][$id]; ?>
            <label><input type="checkbox" name="agent_ids[]" value="<?= $id ?>"<?= $other === [] ? ' checked' : '' ?>>
              <span><strong><?= e($name($computer['agent'])) ?></strong>
              <?php if ($other !== []): ?><small>Has <?= e(implode(', ', $other)) ?>.</small><?php endif; ?>
              <?php if (!$online): ?><small>Offline. The installation starts when it is back.</small><?php endif; ?></span></label>
          <?php endforeach; ?></fieldset>
          <?php $standard = $view['standard_package']['package_ref'] ?? null;
          bd_install_packages_render($view['packages'], $standard, $standard, ($standard === null ? 'Choose one package' : 'Package') . ' for all of them'); ?>
          <p><?= e(bd_install_button_text(!in_array(false, array_column($shown, 'online'), true))) ?></p>
          <?php if (in_array('staff_direct', array_column($view['computers'], 'basis'), true)): ?>
            <p class="bd-help">This client uses 8 West ID and has not asked for included protection on these computers. These are staff installations. They do not use the client's included protection.</p>
          <?php endif; ?>
          <button type="submit" class="btn-primary">Install on the ticked computers</button>
        </form>
      <?php endif; ?>
      <?php if ($view['refused'] !== []): ?>
        <h3>Not in this installation</h3>
        <ul><?php foreach ($view['refused'] as $id => ['agent' => $agent, 'reason' => $reason, 'message' => $message]): ?>
          <li><strong><?= e($name($agent)) ?></strong>: <?= e($message) ?>
            <?php if (!in_array($reason, ['group_other_client', 'endpoint_archived'], true)): ?><a href="<?= e(bd_customer_install_url($m['clientId'], $id)) ?>">Review this computer</a><?php endif; ?></li>
        <?php endforeach; ?></ul>
      <?php endif; ?>
    </section>
    <?php
}

/** Back to the client's list, which says what came of a confirmation and follows it. Whoever signed out meanwhile leaves no result behind. */
function bd_group_return(PDO $pdo, array $user, int $tenantId, int $clientId, array $result): never
{
    bd_session_reopen($pdo, $user);
    bd_group_keep_result($_SESSION, $tenantId, $clientId, $result);
    header('Location: ' . mp_bd_workspace_url('computers', $clientId), true, 303);
    exit;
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
    $outcomes = array_column($result['computers'], 'outcome');
    $new = count(array_keys($outcomes, 'started', true));
    $recorded = count(array_keys($outcomes, 'recorded', true));
    $name = static fn(array $line): string => $line['name'] ?? 'Unknown computer';
    $where = $all === 1 ? $name(reset($result['computers'])) : "$new of $all computers"; ?>
    <section class="bd-notice" role="<?= $fine === $all ? 'status' : 'alert' ?>">
      <p><strong><?= $new === 0 ? 'No new installation started.' : e("Installation started on $where.") ?></strong>
        <?= $all === 1 && $new === 1 ? 'It can take up to 30 minutes. This list follows it.' : '' ?>
        <?= match ($recorded) { 0 => '', 1 => '1 was already started by this review.', default => "$recorded were already started by this review." } ?></p>
      <?php if ($all > 1 || $new === 0): ?><ul><?php foreach ($result['computers'] as $line): ?>
        <li><strong><?= e($name($line)) ?></strong>: <?= e($line['outcome'] === 'started' ? 'Started.' : $line['message']) ?></li>
      <?php endforeach; ?></ul><?php endif; ?>
    </section>
    <?php
}
