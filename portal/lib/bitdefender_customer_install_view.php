<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/bitdefender_install_reason_view.php';
require_once __DIR__ . '/bitdefender_computer_status.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/capabilities.php';

/** Where every form here goes. The review is also a page of its own, and that page only reads. */
function bd_customer_install_action(array $m): string
{
    return strtok(bd_customer_install_url((int)($m['clientId'] ?? 0), (int)($m['installationAgent']['id'] ?? 0)), '#');
}

/**
 * What a package does, in one line. Every part of it is on, not confirmed or off, and the line says which.
 * $otherAv names the other antivirus on the one computer it is for. $noticed: the notice above says already what happens to it.
 */
function bd_install_package_text(array $package, array $otherAv = [], bool $noticed = false): string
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
    if (!$noticed) $parts[] = match ($package['removes_competitors']) {
        'yes' => "It removes $other.",
        'no' => "It does not remove $other, which may stop the installation.",
        default => "Bitdefender has not confirmed whether it removes $other.",
    };
    return implode(' ', [...$parts, ...array_map(bd_deploy_warning_text(...), $package['warnings'])]);
}

/**
 * The package of one installation. The $chosen one is ticked already, usually the standard one. Without one the person
 * picks, even from a single package. What is chosen stays in sight, so nothing here is folded away.
 * $noticed: bd_install_other_av_render() stands above it.
 */
function bd_install_packages_render(array $packages, ?string $standard, ?string $chosen, string $legend, array $otherAv = [], bool $noticed = false): void
{
    $noticed = $noticed && $otherAv !== [] && count($packages) === 1;   // with several, each says what it does to the other antivirus
    if (count($packages) === 1 && $packages[0]['package_ref'] === $chosen) { ?>
        <input type="hidden" name="package_ref" value="<?= e($chosen) ?>">
        <p>Package: <strong><?= e($packages[0]['name']) ?></strong></p>
        <p class="bd-help"><?= e(bd_install_package_text($packages[0], $otherAv, $noticed)) ?></p>
        <?php return;
    } ?>
    <fieldset><legend><?= e($legend) ?></legend>
    <?php foreach ($packages as $package): ?>
      <label><input type="radio" name="package_ref" value="<?= e($package['package_ref']) ?>" required<?= $package['package_ref'] === $chosen ? ' checked' : '' ?>>
        <span><strong><?= e($package['name']) ?></strong><?= $package['package_ref'] === $standard ? ' (standard)' : '' ?> <small><?= e(bd_install_package_text($package, $otherAv, $noticed)) ?></small></span></label>
    <?php endforeach; ?></fieldset>
    <?php
}

/** The other antivirus on this computer. Windows turns Microsoft Defender off by itself, so no package decides about it. */
function bd_install_other_av(array $context): array
{
    return array_values(array_diff($context['protection']['other_av'] ?? [], ['Microsoft Defender']));
}

/** It says what the package does to them. With several to choose from, each of them says it. */
function bd_install_other_av_render(array $otherAv, array $packages): void
{
    if ($otherAv === []) return;
    $it = count($otherAv) === 1 ? 'it' : 'them';
    $answer = count($packages) !== 1 ? "Each package below says what happens to $it." : match ($packages[0]['removes_competitors']) {
        'yes' => "This package removes $it.",
        'no' => "This package does not remove $it, and that may stop the installation.",
        default => "Bitdefender has not confirmed whether this package removes $it.",
    }; ?>
            <p role="note" class="bd-notice" data-bd-other-av><strong>This computer already has <?= e(implode(' and ', $otherAv)) ?>.</strong> <?= e($answer) ?></p>
    <?php
}

/** What pressing the button means, right above it. While a computer is offline, nothing starts at that moment. */
function bd_install_button_text(bool $allOnline): string
{
    return $allOnline ? 'Pressing the button starts the installation. Milepost does not ask again. It takes up to 30 minutes and the computer may need a restart. Press within 15 minutes, or open this review again.'
        : 'Installing takes up to 30 minutes and may need a restart. This review is valid for 15 minutes.';
}

/** The review of one computer: what is installed, on what, and one button. Everything else is folded or left out. */
function bd_customer_install_render(array $m): void
{
    $agent = $m['installationAgent'] ?? null; $context = $m['installationContext'] ?? null;
    if ($agent === null && !isset($m['installationFlash'])) return;
    $name = (string)($agent === null ? '' : ($agent['display_name'] ?: $agent['hostname']));
    ?>
    <section id="client-installation" class="bd-package">
      <?php if (($m['installationFlash'][0] ?? null) === 'err'): ?>
        <p role="alert" class="alert"><?= e($m['installationFlash'][1]) ?></p>
      <?php elseif (isset($m['installationFlash'])): ?>
        <p role="status" class="bd-notice"><?= e($m['installationFlash'][1]) ?></p>
      <?php endif; ?>
      <?php if ($agent === null): ?></section><?php return; endif; ?>
      <h2>Install Bitdefender on <?= e($name) ?></h2>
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
        $replacement = $m['installationReplacement'] ?? null;
        $moving = ($replacement['step'] ?? null) !== null;
        // A replacement that can go on now comes first, and its button is the primary one.
        $movesFirst = $canInstall && bd_customer_replacement_next($replacement, $context) !== null;
        $mayReplace = !$moving && bd_customer_replacement_may_record($m, $context); ?>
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
          <?php if ($movesFirst) bd_customer_replacement_render($m, $context); ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($agent['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="install_computer">
            <input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">
            <input type="hidden" name="review_token" value="<?= e($m['installationReview']) ?>">
            <?php $standard = $context['standard_package']['package_ref'] ?? null;
            bd_install_other_av_render(bd_install_other_av($context), $context['packages']);
            bd_install_packages_render($context['packages'], $standard, $standard, $standard === null ? 'Choose one package' : 'Package', bd_install_other_av($context), noticed: true); ?>
            <?php if (($m['installationOnline'] ?? true) === false): ?><p>This computer is offline. The installation starts when it is back.</p><?php endif; ?>
            <p><?= e(bd_install_button_text(($m['installationOnline'] ?? true) !== false)) ?></p>
            <?php if (($m['basis'] ?? null) === 'staff_direct'): ?>
              <p role="note" class="bd-help" data-bd-basis="staff_direct"><?= e("This client uses 8 West ID and has not asked for included protection on this computer. This is a staff installation. It does not use the client's included protection.") ?></p>
            <?php endif; ?>
            <button type="submit" class="<?= $movesFirst ? 'btn-ghost' : 'btn-primary' ?>">Install on <?= e($name) ?></button>
            <a href="<?= e(mp_bd_workspace_url('computers', (int)($m['clientId'] ?? 0))) ?>">Back to the list</a>
          </form>
        <?php endif; ?>
        <?php if ($moving && !$movesFirst) bd_customer_replacement_render($m, $context); ?>
        <details class="bd-install-details"><summary><?= $mayReplace ? 'Details, and replacing an old computer' : 'Details' ?></summary>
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

/** What this person can do now with a recorded replacement: 'install' it, 'finish' it, or nothing. */
function bd_customer_replacement_next(?array $replacement, array $context): ?string
{
    $step = $replacement['step'] ?? null;
    return match ($step['state'] ?? null) {
        'proposed', 'prepared' => $replacement['enabled'] && $context['may_request'] && ($step['refusal'] ?? null) === null ? 'install' : null,
        'job_created' => 'finish',
        default => null,
    };
}

/**
 * Whether a replacement can be recorded on this computer now: the first time, again until its installation has started, once
 * that failed, or after a newer one withdrew it. Then another computer was chosen meanwhile, and it may have been this one after all.
 */
function bd_customer_replacement_may_record(array $m, array $context): bool
{
    $replacement = $m['installationReplacement'] ?? null;
    return ($replacement['enabled'] ?? false) && !empty($replacement['candidates']) && $context['may_request'] && !empty($m['installationReview'])
        && in_array($replacement['step']['state'] ?? null, [null, 'proposed', 'prepared', 'withdrawn', 'failed'], true);
}

/** Can Milepost uninstall Bitdefender from a computer whose included protection moves? Both switches, literally true. */
function bd_customer_replacement_uninstalls(): bool
{
    $raw = (array)cfg('security_gateway', []);
    return ($raw['customer_uninstall_enabled'] ?? false) === true && ($raw['customer_uninstall_moves_enabled'] ?? false) === true;
}

/**
 * The numbered steps. While Milepost can't uninstall from the old computer, that comes first and by hand. When it can, the
 * record comes first, because the uninstall asks for it. $oldId is the old computer while it is recorded and can still be uninstalled.
 */
function bd_customer_replacement_steps_render(string $name, string $from, ?int $oldId): void
{
    // The 15 minutes of a recorded replacement are those of the review it was recorded with (review_expires_at).
    if (!bd_customer_replacement_uninstalls()): ?>
      <ol class="bd-help">
        <li>On the old computer: remove Bitdefender yourself. Milepost can't uninstall it. Wait until Bitdefender no longer shows it installed or licensed there.</li>
        <li>Here: record which computer <?= e($name) ?> replaces. That installs nothing.</li>
        <li>Here: press Install replacement. You have 15 minutes, counted from when you opened the page to record it. Milepost first checks with Bitdefender that the old computer is free, then installs Bitdefender on <?= e($name) ?>.</li>
        <li>Here: when <?= e($name) ?> shows Protected, press Finish replacement. Only then does the included protection belong to <?= e($name) ?>.</li>
      </ol>
    <?php return; endif; ?>
      <ol class="bd-help">
        <li>Here: record which computer <?= e($name) ?> replaces. That installs nothing.</li>
        <li><?php if ($oldId !== null): ?><a href="bitdefender_agent.php?id=<?= $oldId ?>">Uninstall Bitdefender from <?= e($from) ?></a>.<?php else: ?>On the old computer: uninstall Bitdefender. The link to its page appears here once the replacement is recorded.<?php endif; ?> If Milepost can't uninstall it there, remove it on that computer yourself. Wait until Bitdefender no longer shows it installed or licensed there.</li>
        <li>Here: press Install replacement. A record lasts 15 minutes, counted from when you opened the page to record it. When they are over, record the same computer again. Milepost first checks with Bitdefender that the old computer is free, then installs Bitdefender on <?= e($name) ?>.</li>
        <li>Here: when <?= e($name) ?> shows Protected, press Finish replacement. Only then does the included protection belong to <?= e($name) ?>.</li>
      </ol>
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
    $mayRecord = bd_customer_replacement_may_record($m, $context);
    $next = bd_customer_replacement_next($replacement, $context);
    $corrects = $mayRecord && $next === 'install';   // the recorded one can be installed, so recording another comes second
    $name = (string)($m['installationAgent']['display_name'] ?: $m['installationAgent']['hostname']);
    $from = (string)($step['from_name'] ?? '');   // empty when it is not this client's any more
    $otherAv = bd_install_other_av($context);
    $installing = (MP_BD_INSTALLATION_STATUS[$context['deployment']['state'] ?? ''][0] ?? null) === 'installing';
    $again = $mayRecord && in_array($step['from_agent_id'] ?? null, array_column($replacement['candidates'], 'agent_id'), true);   // not once its protection moves elsewhere
    $oldId = $from !== '' && (($step['state'] === 'failed' && $again) || ($replacement['enabled'] && in_array($step['state'], ['proposed', 'prepared'], true)))
        ? (int)$step['from_agent_id'] : null;
    ?>
    <section id="client-replacement" class="bd-package" aria-labelledby="client-replacement-title">
      <h3 id="client-replacement-title">Replacement computer</h3>
      <p class="bd-help">Use this when <?= e($name) ?> takes the place of a computer that has this client's included protection.</p>
      <?php bd_customer_replacement_steps_render($name, $from, $oldId); ?>
      <?php if ($step !== null): ?>
        <?php $named = $next === 'install' && $from !== ''; ?>
        <p role="status"><?= e(match ($step['state']) {
            'proposed', 'prepared' => $named ? "Recorded: $name replaces $from. Nothing is installed yet. Next is step " . (bd_customer_replacement_uninstalls() ? 2 : 3) . '.' : 'Replacement recorded. Not installed yet.',
            'job_created' => $installing ? "Bitdefender is being installed on $name. Next is step 4. Until then the included protection has not moved."
                : 'Installation started for the moved protection. Finish the replacement once this computer is protected.',
            'failed' => "The installation on $name failed or was canceled, so it did not move the included protection." . match (true) {
                $again => ' You can record the replacement again.',
                $mayRecord && $from !== '' => " $from can't be recorded again: its included protection has moved to another computer, or is moving there now. Record another old computer only if $name replaces that one.",
                default => '',
            },
            'completed' => "Replacement finished. The client's included protection now belongs to $name.",
            default => 'This replacement was withdrawn by a newer one. Nothing was installed for it.' . ($again ? ' If this is the right computer after all, record it again.' : ''),
        }) ?></p>
        <?php if ($from !== '' && !$named): ?><p><?= $step['state'] === 'failed' ? 'Recorded last time' : 'Old computer' ?>: <strong><?= e($from) ?></strong></p><?php endif; ?>
        <?php if ($refusal !== null): ?>
          <p><?= e(mp_cprp_reason_text($refusal)) ?><?= $mayRecord ? ' Record it again to go on. That replaces the earlier record.' : '' ?></p>
        <?php elseif ($next === 'install'): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($m['installationAgent']['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="replacement_install">
            <input type="hidden" name="confirm" value="<?= e(bd_deploy_confirmation()) ?>">
            <input type="hidden" name="step_ref" value="<?= e($step['step_ref']) ?>">
            <?php // The package was chosen when the replacement was recorded. What is chosen for the ordinary installation does not change it.
            if (isset($step['package'])): bd_install_other_av_render($otherAv, [$step['package']]); ?>
              <p>Package for the moved protection: <strong><?= e($step['package']['name']) ?></strong></p>
              <p class="bd-help"><?= e(bd_install_package_text($step['package'], $otherAv, $otherAv !== [])) ?></p>
            <?php endif; ?>
            <p>When you press the button, Milepost first checks with Bitdefender that <?= e($from === '' ? 'the old computer' : $from) ?> is free. If it is not, nothing is installed and Milepost says why.</p>
            <button type="submit" class="btn-primary">Install replacement on <?= e($name) ?></button>
          </form>
        <?php elseif ($next === 'finish'): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="replacement_finalize">
            <input type="hidden" name="step_ref" value="<?= e($step['step_ref']) ?>">
            <p>This moves the client's included protection from <?= e($from === '' ? 'the old computer' : $from) ?> to <?= e($name) ?>. Milepost checks first that <?= e($name) ?> is protected.</p>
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
          <label for="bd-replacement-old">Old computer</label>
          <select id="bd-replacement-old" name="replaces_agent_id" required>
            <option value="" selected>Choose the old computer</option>
            <?php foreach ($replacement['candidates'] as $candidate): ?>
              <option value="<?= (int)$candidate['agent_id'] ?>"><?= e($candidate['name']) ?></option>
            <?php endforeach; ?>
          </select>
          <?php // A correction starts from the recorded package, anything else from the current one. The only package there is needs no choice when it is the standard one.
          $offered = array_column($context['packages'], 'package_ref');
          $standard = $context['standard_package']['package_ref'] ?? null;
          $chosen = array_column($context['packages'], 'package_ref', 'name')[$context['current_package_name'] ?? ''] ?? (count($offered) === 1 ? $standard : null);
          if ($corrects && in_array($step['package']['package_ref'] ?? null, $offered, true)) $chosen = $step['package']['package_ref'];
          bd_install_packages_render($context['packages'], $standard, $chosen, "Package to install on $name", $otherAv); ?>
          <button type="submit" class="btn-ghost">Record replacement</button>
        </form>
        <?php if ($corrects): ?></details><?php endif; ?>
      <?php endif; ?>
    </section>
    <?php
}
