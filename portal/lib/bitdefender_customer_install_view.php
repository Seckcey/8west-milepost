<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/bitdefender_install_reason_view.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/capabilities.php';

/** Where every form here goes. The review is also a page of its own, and that page only reads. */
function bd_customer_install_action(array $m): string
{
    return strtok(bd_customer_install_url((int)($m['clientId'] ?? 0), (int)($m['installationAgent']['id'] ?? 0)), '#');
}

/**
 * What a package does, in one line. Every part of it is on, not confirmed or off, and the line says which.
 * $otherAv names the other antivirus on the one computer it is for.
 */
function bd_install_package_text(array $package, array $otherAv = []): string
{
    $in = static fn(string $state): array => array_intersect_key(mp_bd_workspace_module_labels(),
        array_filter($package['modules'], static fn(string $is): bool => $is === $state));
    [$on, $unsure, $off] = [$in('enabled'), $in('unknown'), $in('disabled')];
    $parts = [match (true) {
        $on !== [] => 'Parts that are on: ' . implode(', ', $on) . '.',
        $unsure !== [] => 'Bitdefender has not confirmed which parts are on.',
        default => 'Every part of this package is off.',
    }];
    if ($unsure !== [] && ($on !== [] || $off !== [])) $parts[] = 'Not confirmed: ' . implode(', ', $unsure) . '.';
    if ($off !== [] && ($on !== [] || $unsure !== [])) $parts[] = 'All other parts are off.';
    $other = $otherAv === [] ? 'other antivirus' : implode(' and ', $otherAv);
    return implode(' ', [...$parts, match ($package['removes_competitors']) {
        'yes' => "It removes $other.",
        'no' => "It does not remove $other, which may stop the installation.",
        default => "Bitdefender has not confirmed whether it removes $other.",
    }, ...array_map(bd_deploy_warning_text(...), $package['warnings'])]);
}

/**
 * The package of one installation. The standard one is chosen already. Without a standard one the person picks, even
 * from a single package. What is chosen stays in sight, so nothing here is folded away.
 */
function bd_install_packages_render(array $packages, ?string $standard, string $for = '', array $otherAv = []): void
{
    if (count($packages) === 1 && $packages[0]['package_ref'] === $standard) { ?>
        <input type="hidden" name="package_ref" value="<?= e($standard) ?>">
        <p>Package: <strong><?= e($packages[0]['name']) ?></strong></p>
        <p class="bd-help"><?= e(bd_install_package_text($packages[0], $otherAv)) ?></p>
        <?php return;
    } ?>
    <fieldset><legend><?= e(($standard === null ? 'Choose one package' : 'Package') . $for) ?></legend>
    <?php foreach ($packages as $package): $chosen = $package['package_ref'] === $standard; ?>
      <label><input type="radio" name="package_ref" value="<?= e($package['package_ref']) ?>" required<?= $chosen ? ' checked' : '' ?>>
        <span><strong><?= e($package['name']) ?></strong><?= $chosen ? ' (standard)' : '' ?> <small><?= e(bd_install_package_text($package, $otherAv)) ?></small></span></label>
    <?php endforeach; ?></fieldset>
    <?php
}

/** The other antivirus on this computer. Windows turns Microsoft Defender off by itself, so no package decides about it. */
function bd_install_other_av(array $context): array
{
    return array_values(array_diff($context['protection']['other_av'] ?? [], ['Microsoft Defender']));
}

function bd_install_other_av_render(array $otherAv): void
{
    if ($otherAv === []) return; ?>
            <p role="note" class="bd-notice" data-bd-other-av><strong>This computer already has <?= e(implode(' and ', $otherAv)) ?>.</strong> The package decides what happens to it.</p>
    <?php
}

/** The review of one computer: what is installed, on what, and one button. Everything else is folded or left out. */
function bd_customer_install_render(array $m): void
{
    $agent = $m['installationAgent'] ?? null; $context = $m['installationContext'] ?? null;
    if ($agent === null && !isset($m['installationFlash'])) return;
    ?>
    <section id="client-installation" class="bd-package">
      <?php if (($m['installationFlash'][0] ?? null) === 'err'): ?>
        <p role="alert" class="alert"><?= e($m['installationFlash'][1]) ?></p>
      <?php elseif (isset($m['installationFlash'])): ?>
        <p role="status" class="bd-notice"><?= e($m['installationFlash'][1]) ?></p>
      <?php endif; ?>
      <?php if ($agent === null): ?></section><?php return; endif; ?>
      <h2>Install Bitdefender on <?= e((string)($agent['display_name'] ?: $agent['hostname'])) ?></h2>
      <p><?= e($m['client']['name']) ?> · <?= e($agent['os_name']) ?></p>
      <?php if ($context === null): ?><p>Installing from Milepost is not set up yet.</p>
      <?php else: ?>
        <?php $receipt = $context['deployment'];
        // Only a record that is known to be this computer's. The last installation's can be one that merely shares its name.
        $detail = $context['protection']['record'] ?? null;
        $noReport = match (true) {
            !empty($context['protection']['name_only']) => 'Not linked to this computer yet',
            ($context['customer'] ?? null) !== null => 'No report for this computer',   // the list was read, and it is not on it
            default => 'Not known right now',
        };
        $canInstall = $context['eligibility']['ok'] && $context['may_request'] && !empty($m['installationReview']);
        $moving = ($m['installationReplacement']['step'] ?? null) !== null; ?>
        <?php if ($context['eligibility']['ok'] && mp_os_name_is_server((string)$agent['os_name'])): ?>
          <p role="note" class="bd-notice"><strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.</p>
        <?php endif; ?>
        <?php if (($context['match_question'] ?? []) !== []) bd_match_render_question($context['match_question'], $agent, csrf_token(), true); ?>
        <?php if (!empty($context['package_preparing'])): ?><p class="bd-notice"><?= e(MP_BD_EDR_PREPARING) ?></p><?php endif; ?>
        <?php if (!$context['eligibility']['ok']): ?>
          <p><?php bd_customer_install_render_reason($context, (int)($m['clientId'] ?? 0)); ?></p>
          <?php if ($receipt !== null && bd_deploy_state_in_flight((string)$receipt['state'])): ?>
            <p><a class="btn-ghost" target="mp-bd-progress-<?= (int)$agent['id'] ?>" rel="noopener" href="bitdefender_progress_view.php?id=<?= (int)$agent['id'] ?>">Watch progress</a></p>
          <?php endif; ?>
        <?php elseif (!$context['may_request']): ?>
          <p>An admin or technician must install Bitdefender on this computer.</p>
        <?php elseif ($canInstall): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($agent['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="install_computer">
            <input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">
            <input type="hidden" name="review_token" value="<?= e($m['installationReview']) ?>">
            <?php bd_install_other_av_render(bd_install_other_av($context));
            bd_install_packages_render($context['packages'], $context['standard_package']['package_ref'] ?? null, otherAv: bd_install_other_av($context)); ?>
            <?php if (($m['installationOnline'] ?? true) === false): ?><p>This computer is offline. The installation starts when it is back.</p><?php endif; ?>
            <p>Installing takes up to 30 minutes and may need a restart. This review is valid for 15 minutes.</p>
            <?php if (($m['basis'] ?? null) === 'staff_direct'): ?>
              <p role="note" class="bd-help" data-bd-basis="staff_direct"><?= e("This client uses 8 West ID and has not asked for included protection on this computer. This is a staff installation. It does not use the client's included protection.") ?></p>
            <?php endif; ?>
            <button type="submit" class="btn-primary">Install Bitdefender</button>
          </form>
        <?php endif; ?>
        <?php if ($moving) bd_customer_replacement_render($m, $context); ?>
        <details class="bd-install-details"><summary>Details</summary>
          <dl class="bd-facts">
            <div><dt>License</dt><dd><?= e($detail === null ? $noReport : mp_bd_workspace_license($detail)) ?></dd></div>
            <div><dt>Bitdefender's report</dt><dd><?= e($detail === null ? $noReport : mp_security_gateway_protection_label($detail['protection_state'])) ?></dd></div>
            <div><dt>Last installation from Milepost</dt><dd><?= $receipt === null ? 'None' : e(bd_deploy_state_text((string)$receipt['state'])) ?></dd></div>
          </dl>
          <?php if ($canInstall): ?>
            <p class="bd-help">The installation starts when this computer next checks in, usually within a minute, and runs with full system rights. It counts as finished once Bitdefender reports every part of the package. Choosing a package does not buy a license.</p>
          <?php endif; ?>
          <?php if ($receipt !== null): ?><p><a href="agent.php?id=<?= (int)$agent['id'] ?>&amp;tab=actions#bitdefender-deploy">Open this computer's installation history</a></p><?php endif; ?>
          <?php if (!$moving) bd_customer_replacement_render($m, $context); ?>
        </details>
      <?php endif; ?>
    </section>
    <?php
}

/**
 * The replacement section: move a customer's included protection from another computer to this one.
 * Three named POST forms only (record, install, finish); reloading the page performs none of them.
 */
function bd_customer_replacement_render(array $m, array $context): void
{
    $replacement = $m['installationReplacement'] ?? null;
    if ($replacement === null || ($replacement['step'] === null && (!$replacement['enabled'] || $replacement['candidates'] === []))) return;
    $step = $replacement['step'];
    // A recorded one can be installed only while any other installation could start. What stops only it is said before anyone presses.
    $waits = $replacement['enabled'] && $context['may_request'] && in_array($step['state'] ?? null, ['proposed', 'prepared'], true);
    $refusal = $waits ? $step['refusal'] ?? null : null;
    $mayRecord = ($step === null || ($waits && !empty($replacement['candidates']))) && $context['may_request'] && !empty($m['installationReview']);
    $corrects = $mayRecord && $step !== null && $refusal === null;   // the recorded one can be installed, so recording another comes second
    ?>
    <section id="client-replacement" class="bd-package" aria-labelledby="client-replacement-title">
      <h3 id="client-replacement-title">Replacement computer</h3>
      <p class="bd-help">The customer's included protection moves to this computer only after Bitdefender shows it is no longer installed or licensed on the old computer, and this computer is protected. Nothing moves when the replacement is recorded.</p>
      <?php if ($step !== null): ?>
        <p role="status"><?= e(match ($step['state']) {
            'proposed', 'prepared' => 'Replacement recorded. Not installed yet.',
            'job_created' => 'Installation started for the moved protection. Finish the replacement once this computer is protected.',
            'completed' => 'Replacement finished. The protection belongs to this computer.',
            default => 'This replacement was withdrawn by a newer one. Nothing was installed for it.',
        }) ?></p>
        <?php if (($step['from_name'] ?? '') !== ''): ?><p>Old computer: <strong><?= e($step['from_name']) ?></strong></p><?php endif; ?>
        <?php if ($refusal !== null): ?>
          <p><?= e(mp_cprp_reason_text($refusal)) ?><?= $mayRecord ? ' Record it again to go on. That replaces the earlier record.' : '' ?></p>
        <?php elseif ($waits): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($m['installationAgent']['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="replacement_install">
            <input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">
            <input type="hidden" name="step_ref" value="<?= e($step['step_ref']) ?>">
            <?php // The package was chosen when the replacement was recorded. What is chosen above does not change it.
            if (isset($step['package'])): bd_install_other_av_render(bd_install_other_av($context)); ?>
              <p>Package for the moved protection: <strong><?= e($step['package']['name']) ?></strong></p>
              <p class="bd-help"><?= e(bd_install_package_text($step['package'], bd_install_other_av($context))) ?></p>
            <?php endif; ?>
            <p>Milepost first asks the Security Gateway to confirm the old computer no longer has the protection. Only then is the installation created.</p>
            <button type="submit" class="btn-primary">Install moved protection</button>
          </form>
        <?php elseif ($step['state'] === 'job_created'): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="replacement_finalize">
            <input type="hidden" name="step_ref" value="<?= e($step['step_ref']) ?>">
            <button type="submit" class="btn-primary">Finish replacement</button>
          </form>
        <?php endif; ?>
      <?php endif; ?>
      <?php if ($mayRecord): ?>
        <?php if ($corrects): ?><details class="bd-install-details"><summary>Choose another old computer or package</summary>
        <p class="bd-help">Recording it again replaces this record.</p><?php endif; ?>
        <form method="post" action="<?= e(bd_customer_install_action($m)) ?>">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="action" value="replacement_propose">
          <input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">
          <input type="hidden" name="review_token" value="<?= e($m['installationReview']) ?>">
          <label for="bd-replacement-old">Computer this one replaces</label>
          <select id="bd-replacement-old" name="replaces_agent_id" required>
            <option value="" selected>Choose the computer this one replaces</option>
            <?php foreach ($replacement['candidates'] as $candidate): ?>
              <option value="<?= (int)$candidate['agent_id'] ?>"><?= e($candidate['name']) ?></option>
            <?php endforeach; ?>
          </select>
          <fieldset><legend>Package for the replacement</legend>
          <?php foreach ($context['packages'] as $package): $current = $package['name'] === ($context['current_package_name'] ?? null); ?>
            <label><input type="radio" name="package_ref" value="<?= e($package['package_ref']) ?>" required<?= $current ? ' checked' : '' ?>> <span><?= e($package['name']) ?><?= $current ? ' (current package for this client)' : '' ?></span></label>
          <?php endforeach; ?></fieldset>
          <button type="submit">Record replacement</button>
        </form>
        <?php if ($corrects): ?></details><?php endif; ?>
      <?php endif; ?>
    </section>
    <?php
}
