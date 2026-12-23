<?php
declare(strict_types=1);
require_once __DIR__ . '/help_page.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_install_reason_view.php';
require_once __DIR__ . '/bitdefender_protection_store.php';

function bd_deploy_panel_heading(array $user): string
{
    $help = mp_help_link($user, 'mp-bitdefender-install', newTab: true);
    return '<div class="card-head"><h3>Bitdefender protection</h3>' . $help . '</div>';
}

function bd_deploy_panel_gate_open(PDO $pdo, ?array $rawConfig = null): bool
{
    return bd_deploy_allowed_tenant_slug($pdo, $rawConfig) !== null;
}

function bd_deploy_render_panel(?array $context, string $csrf, array $agent, ?array $flash, array $user): string
{
    if ($context === null) {
        $notice = $flash === null ? '' : '<p role="status" class="alert' . ($flash[0] === 'ok' ? ' alert-ok' : '') . '">' . e($flash[1]) . '</p>';
        return '<section class="card" id="bitdefender-deploy">' . bd_deploy_panel_heading($user)
            . $notice
            . '<p>Deployment is not available for this computer right now. '
            . 'An administrator can review the connection and deployment requirements in '
            . '<a href="bitdefender.php">Protection</a>.</p></section>';
    }
    $deployment = $context['deployment'];
    $status = $context['protection'] ?? mp_bd_protection_status([]);
    $unavailable = !empty($status['report_unavailable']);
    $why = $unavailable ? str_replace('Try again.', 'Reload the page to try again.', $status['why']) : $status['why'];
    $installStep = mp_bd_protection_install_step($agent, $status);
    $action = 'agent.php?id=' . (int)$agent['id'];
    ob_start();
    try {
?>
  <section class="card" id="bitdefender-deploy">
    <div data-bd-protection>
      <?php echo bd_deploy_panel_heading($user); ?>
      <?php if ($flash !== null): ?>
        <p role="status" class="<?= e($flash[0] === 'ok' ? 'alert alert-ok' : 'alert') ?>"><?= e($flash[1]) ?></p>
      <?php endif; ?>
      <span class="<?= e(trim('tag ' . MP_BD_STATE_TAGS[$status['key']])) ?>"><?= e($status['label']) ?></span>
      <p data-bd-why><?= e($why) ?></p>
      <?php if ($status['av_status'] === 'none_seen'): ?><strong class="tag tag-st-open"><?= e(MP_BD_NO_AV) ?></strong><?php endif; ?>
      <?php foreach ($status['notes'] as $note): ?><p class="muted small"><?= e($note) ?></p><?php endforeach; ?>
      <?php if ($status['since'] !== null): ?><p class="muted small">Evidence as of <?= e($status['since']) ?></p><?php endif; ?>
    </div>
    <p class="muted small"><a href="bitdefender.php">Open Protection</a></p>

    <?php if (is_array($deployment)): ?>
      <p>
        <b><?= e(bd_deploy_state_text((string)$deployment['state'])) ?></b>
        <?php if ((string)$deployment['state_reason'] !== ''): ?><br><?= e(bd_deploy_outcome_text((string)$deployment['state_reason'])) ?><?php endif; ?>
        <br><span class="muted small">Package: <?= e((string)$deployment['package_name']) ?> ·
          Started <?= e(mp_bd_workspace_time((string)$deployment['created_at'])) ?></span>
      </p>
      <?php $missing = ($context['missing_parts'] ?? null) === null ? '' : bd_missing_parts_text($context['missing_parts']); ?>
      <?php if ($missing !== ''): ?><p data-bd-missing><?= e($missing) ?></p><?php endif; ?>
      <?php if (bd_deploy_state_in_flight((string)$deployment['state'])): ?>
        <p><a class="btn-ghost" target="mp-bd-progress-<?= e((string)(int)$agent['id']) ?>" rel="noopener"
           href="bitdefender_progress_view.php?id=<?= e((string)(int)$agent['id']) ?>">Watch progress</a></p>
      <?php endif; ?>
      <?php if (in_array((string)$deployment['state'], ['succeeded', 'edr_active', 'policy_applied'], true)): ?>
        <p class="muted small">Current computer license:
          <b><?= e(mp_bd_workspace_license($context['provider_endpoint'] ?? null)) ?></b>.
          Observed <?= e(mp_bd_workspace_time($context['provider_endpoint']['observed_at'] ?? null)) ?>.
          Licensing and current protection are separate from this installation receipt.</p>
      <?php elseif ((string)$deployment['state'] === 'failed'): ?>
        <p class="muted small">Nothing was left running. Fix the cause before anyone installs again.</p>
      <?php elseif ((string)$deployment['state'] === 'pending_verification'): ?>
        <p>Milepost cannot confirm this installation yet, so no new installation can start.
          It keeps checking Bitdefender by itself.</p>
      <?php elseif ((string)$deployment['state'] === 'unknown'): ?>
        <p class="muted small">Milepost could not tell what happened on the computer. Check Bitdefender
          before starting another installation.</p>
      <?php endif; ?>

      <?php if (in_array((string)$deployment['state'], bd_deploy_reconcile_states(), true)):
          // The question below covers the client's list. The account's own list names its records differently,
          // so a choice from there stays visible next to it.
          $asked = ($context['match_question'] ?? []) !== []
              && ($context['match_choices'] === [] || bd_customer_deployment($deployment));
          $several = count($context['match_choices']) > 1; ?>
        <?php if ($asked): ?>
        <?php elseif ($context['may_confirm_match']): ?>
          <form method="post" action="<?= e($action) ?>" class="cp-gap-8">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="bitdefender_confirm_match">
            <p class="muted small">Bitdefender shows <?= $several ? 'more than one computer' : 'a computer' ?> that could be this one.
              Milepost will not guess. <?= $several ? 'Pick the right one' : 'Pick it only if it is this computer' ?>, or leave it until you are sure.</p>
            <?php foreach ($context['match_choices'] as $choice): ?>
              <label class="lbl cp-block">
                <input type="radio" name="endpoint_ref" value="<?= e((string)$choice['endpoint_ref']) ?>" required>
                <?= e((string)$choice['name']) ?>
                <?php if ((string)$choice['fqdn'] !== ''): ?>
                  <span class="muted small">(<?= e((string)$choice['fqdn']) ?>)</span>
                <?php endif; ?>
                <?php if ((string)$choice['basis'] === 'fqdn'): ?>
                  <span class="muted small">(its display name differs from its DNS name)</span>
                <?php endif; ?>
              </label>
            <?php endforeach; ?>
            <button class="btn-ghost" type="submit">Link this computer</button>
          </form>
        <?php elseif ($context['match_choices'] !== []): ?>
          <p class="muted small">Bitdefender shows <?= $several ? 'more than one computer' : 'a computer' ?> that could be this one.
            An admin or technician needs to decide.</p>
        <?php elseif ((string)$deployment['state'] !== 'pending_verification'): ?>
          <p class="muted small">Milepost checks Bitdefender each time this page loads. The installation
            moves forward only when Bitdefender confirms it.</p>
        <?php endif; ?>
      <?php endif; ?>
    <?php endif; ?>

    <?php bd_match_render_question($context['match_question'] ?? [], $agent, $csrf); ?>
    <?php // After the question: the answer below is refused while that one is open.
    if ($context['may_settle'] ?? false): ?>
      <form method="post" action="<?= e($action) ?>" class="cp-gap-8">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="bitdefender_not_installed">
        <input type="hidden" name="deployment_id" value="<?= e((string)$deployment['id']) ?>">
        <label class="lbl" for="bd-not-installed">If you looked at the computer itself and Bitdefender is not on it, type <code><?= e(BD_NOT_INSTALLED_CONFIRMATION) ?></code>. This starts nothing.</label>
        <input id="bd-not-installed" name="confirm" class="mp-confirm-input" autocomplete="off" required>
        <button class="btn-ghost" type="submit">Record as not installed</button>
      </form>
    <?php endif; ?>
    <?php if (!empty($context['package_preparing'])): ?><p class="muted"><?= e(MP_BD_EDR_PREPARING) ?></p><?php endif; ?>
    <?php if (!$context['eligibility']['ok']): ?>
      <?php if (!$unavailable || !in_array($context['eligibility']['reason'], ['customer_gateway_unavailable', 'customer_gateway_busy', 'customer_gateway_slow'], true)): ?>
        <p class="muted"><?php bd_customer_install_render_reason($context, (int)($agent['client_id'] ?? 0)); ?></p>
      <?php endif; ?>
      <?php if ($installStep === 'update_agent'): $next = mp_bd_protection_next($agent, $status); ?>
        <p><a href="<?= e($next['href']) ?>"><?= e($next['text']) ?></a></p>
      <?php endif; ?>
    <?php elseif ($context['catalogue_error'] !== null): ?>
      <p class="muted">Milepost could not read the installation packages right now. Try again shortly.</p>
    <?php elseif (!$context['may_request']): ?>
      <p class="muted">An admin or technician must confirm a Bitdefender installation on this computer.</p>
    <?php elseif (($context['customer'] ?? null) !== null): ?>
      <?php // Milepost asks about a computer's own name only. A shared display name is a hint, and must not end here.
      if ($installStep === 'install' || !empty($status['name_only'])): ?>
      <?php if (($context['current_package_name'] ?? null) !== null): ?><p>Current package for this client: <strong><?= e($context['current_package_name']) ?></strong></p><?php endif; ?>
      <p><a class="btn-ghost" href="<?= e(bd_customer_install_url((int)$agent['client_id'], (int)$agent['id'])) ?>">Review client installation in Protection</a></p>
      <?php endif; ?>
    <?php else: ?>
      <form method="post" action="<?= e($action) ?>" data-bd-install-form="<?= e((string)(int)$agent['id']) ?>" data-bd-since="<?= e((string)time()) ?>" data-cp-confirm="Install Bitdefender on this computer?" data-cp-confirm-body="It installs the package chosen on the page on this one computer." data-cp-confirm-ok="Install Bitdefender">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="bitdefender_deploy">
        <label class="lbl" for="bd-package">Installation package</label>
        <select id="bd-package" name="package_ref" required>
          <?php foreach ($context['packages'] as $package): $current = $package['name'] === ($context['current_package_name'] ?? null); ?>
            <option value="<?= e((string)$package['package_ref']) ?>"<?= $current ? ' selected' : '' ?>>
              <?= e((string)$package['name']) ?><?= $current ? ' (current package for this client)' : '' ?>
            </option>
          <?php endforeach; ?>
        </select>

        <?php foreach ($context['packages'] as $package): ?>
          <?php if (($package['warnings'] ?? []) === []) continue; ?>
          <div class="muted small cp-gap-8">
            <b><?= e((string)$package['name']) ?></b>
            <ul>
              <?php foreach ($package['warnings'] as $warning): ?>
                <li><?= e(bd_deploy_warning_text((string)$warning)) ?></li>
              <?php endforeach; ?>
            </ul>
          </div>
        <?php endforeach; ?>

        <p class="muted small">This downloads Bitdefender from your Bitdefender account and installs it
          on this computer with full system rights. Installing can take up to 30 minutes and may require a
          restart. Milepost does not remove other security software; only the package itself can,
          and any package that does is listed above.</p>

        <label class="lbl" for="bd-confirm">Type <code><?= e(bd_deploy_confirmation()) ?></code> to confirm</label>
        <input id="bd-confirm" name="confirm" class="mp-confirm-input" autocomplete="off" required
               placeholder="<?= e(bd_deploy_confirmation()) ?>">
        <button class="btn-primary" type="submit">Deploy Bitdefender</button>
      </form>
    <?php endif; ?>

    <?php if ($context['history'] !== []): ?>
      <details class="mp-adv cp-gap-16">
        <summary>Installation history</summary>
        <table class="tbl">
          <thead><tr><th>When</th><th>Step</th><th>Reason</th><th>Reported by</th></tr></thead>
          <tbody>
          <?php foreach ($context['history'] as $event): ?>
            <tr>
              <td><?= e(mp_bd_workspace_time((string)$event['occurred_at'])) ?></td>
              <td><?= e(bd_deploy_state_text((string)$event['to_state'])) ?></td>
              <td><?= e($event['reason_code'] ? bd_deploy_outcome_text((string)$event['reason_code']) : '') ?></td>
              <td><?= e((string)$event['source']) ?></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      </details>
    <?php endif; ?>
  </section>
<?php
        return (string)ob_get_contents();
    } finally {
        ob_end_clean();
    }
}

function bd_deploy_render_panel_placeholder(array $agent, ?array $localFacts, array $user): string
{
    $id = (int)$agent['id'];
    $lines = [];
    if (isset($localFacts['evidence'][$id])) {
        $facts = mp_bd_protection_facts(['platform' => mp_agent_platform($agent)] + $localFacts['evidence'][$id], time());
        if ($facts['managed']) $lines[] = 'Its software list (' . $facts['date'] . ') shows ' . $facts['managed'] . ' installed.';
        array_push($lines, ...$facts['notes']);
    }
    $lines[] = 'Last seen by Milepost: ' . mp_bd_workspace_time($agent['last_seen_at'] ?? null);
    $receipt = $localFacts['receipt'] ?? null;
    if ($receipt !== null) {
        $lines[] = 'Installation receipt: ' . bd_deploy_state_text($receipt['state']) . ' · ' . mp_bd_workspace_time($receipt['created_at']);
    }
    return '<section class="card" id="bitdefender-deploy" data-bd-panel-src="agent_bitdefender.php?id=' . $id . '"'
        . ' data-bd-failure="' . e(mp_bd_protection_unavailable('{time}')) . '">'
        . bd_deploy_panel_heading($user) . '<p class="muted" aria-live="polite">Checking this client\'s Bitdefender report…</p>'
        . '<div class="muted small cp-gap-8">' . implode('<br>', array_map('e', $lines)) . '</div>'
        . '<noscript><a href="bitdefender.php">Open Protection</a></noscript></section>';
}

function bd_deploy_render_panel_error(array $user): string
{
    return '<section class="card" id="bitdefender-deploy">' . bd_deploy_panel_heading($user)
        . '<p>Milepost could not check Bitdefender right now. The rest of the page is unaffected. Try again shortly.</p></section>';
}
