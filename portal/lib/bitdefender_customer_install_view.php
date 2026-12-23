<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_install_reason_view.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/capabilities.php';

/** Where every form here goes. The review is also a page of its own, and that page only reads. */
function bd_customer_install_action(array $m): string
{
    return strtok(bd_customer_install_url((int)($m['clientId'] ?? 0), (int)($m['installationAgent']['id'] ?? 0)), '#');
}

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
      <h2>Install on <?= e((string)($agent['display_name'] ?: $agent['hostname'])) ?></h2>
      <p><?= e($m['client']['name']) ?> · One computer · <?= e($agent['os_name']) ?></p>
      <?php if ($context === null): ?><p>Client installation is unavailable. Check the verified client connection and installation setup.</p>
      <?php else: ?>
        <?php $receipt = $context['deployment']; $detail = $context['provider_endpoint'];
        $canChoose = $context['eligibility']['ok'] && $context['may_request'] && !empty($m['installationReview']); ?>
        <dl class="bd-facts">
          <div><dt>Selected</dt><dd><?= $receipt !== null ? e($receipt['package_name']) : ($canChoose ? 'Choose a package below' : 'None yet') ?></dd></div>
          <div><dt>Licensed</dt><dd><?= e(mp_bd_workspace_license($detail)) ?></dd></div>
          <div><dt>Installed</dt><dd><?= $receipt === null ? 'No installation receipt' : e(bd_deploy_state_text($receipt['state'])) ?></dd></div>
          <div><dt>Active protection</dt><dd><?= $detail === null ? 'Provider verification required' : e(mp_security_gateway_protection_label($detail['protection_state'])) ?></dd></div>
        </dl>
        <p class="bd-help">Package selection does not purchase a license. An installation receipt does not prove current protection or MDR monitoring.</p>
        <?php if ($context['eligibility']['ok'] && mp_os_name_is_server((string)$agent['os_name'])): ?>
          <p role="note" class="bd-notice"><strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.</p>
        <?php endif; ?>
        <?php // Windows turns Microsoft Defender off by itself, so no package decides about it.
        $otherAv = array_values(array_diff($context['protection']['other_av'] ?? [], ['Microsoft Defender'])); ?>
        <?php if ($otherAv !== []): ?>
          <p role="note" class="bd-notice" data-bd-other-av><strong>This computer already has <?= e(implode(', ', $otherAv)) ?>.</strong> What happens to it depends on the package you choose.</p>
        <?php endif; ?>
        <?php if (($context['match_question'] ?? []) !== []) bd_match_render_question($context['match_question'], $agent, csrf_token(), true); ?>
        <?php if (!empty($context['package_preparing'])): ?><p class="bd-notice"><?= e(MP_BD_EDR_PREPARING) ?></p><?php endif; ?>
        <?php if (!$context['eligibility']['ok']): ?>
          <p><?php bd_customer_install_render_reason($context, (int)($m['clientId'] ?? 0)); ?></p>
        <?php elseif (!$context['may_request']): ?>
          <p>An admin or technician must review an available package and confirm installation.</p>
        <?php elseif ($canChoose): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($agent['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="install_computer">
            <input type="hidden" name="review_token" value="<?= e($m['installationReview']) ?>">
            <fieldset><legend>Choose the exact installation package</legend>
            <?php foreach ($context['packages'] as $package): $current = $package['name'] === ($context['current_package_name'] ?? null); ?>
              <div class="bd-package">
                <label><input type="radio" name="package_ref" value="<?= e($package['package_ref']) ?>" required<?= $current ? ' checked' : '' ?>> <span><strong><?= e($package['name']) ?></strong><?= $current ? ' (current package for this client)' : '' ?></span></label>
                <p><strong>Competing antivirus:</strong> <?php $other = $otherAv === [] ? 'other security software' : implode(', ', $otherAv); ?><?= e(match ($package['removes_competitors']) {
                    'yes' => "This package removes $other from this computer.",
                    'no' => "This package reports that it will not remove $other. That software may stop the installation.",
                    default => "Bitdefender has not confirmed removal behavior. This package may remove $other.",
                }) ?></p>
                <dl class="bd-facts"><?php foreach (mp_bd_workspace_module_labels() as $key => $label): ?>
                  <div><dt><?= e($label) ?></dt><dd><?= e(ucfirst($package['modules'][$key])) ?></dd></div>
                <?php endforeach; ?></dl>
                <?php foreach ($package['warnings'] as $warning): ?><p class="bd-help"><?= e(bd_deploy_warning_text($warning)) ?></p><?php endforeach; ?>
              </div>
            <?php endforeach; ?></fieldset>
            <p>This review is valid for 15 minutes. Installation runs with full system rights at the next agent check-in. Installing can take up to 30 minutes and may require a restart. The receipt remains pending until Bitdefender confirms enrollment, policy and the selected modules.</p>
            <?php if (($m['basis'] ?? null) === 'staff_direct'): ?>
              <p role="note" data-bd-basis="staff_direct"><?= e("This client uses 8 West ID and has not asked for included protection on this computer. This is a staff installation. It does not use the client's included protection.") ?></p>
            <?php endif; ?>
            <label for="bd-customer-confirm">Type <strong>INSTALL BITDEFENDER</strong> to confirm installation on this computer.</label>
            <input id="bd-customer-confirm" name="confirm" class="mp-confirm-input" autocomplete="off" required>
            <button type="submit" class="btn-primary">Confirm installation</button>
          </form>
        <?php endif; ?>
        <?php if ($receipt !== null): ?><p><a href="agent.php?id=<?= (int)$agent['id'] ?>&amp;tab=actions#bitdefender-deploy">Open this computer's installation history</a></p><?php endif; ?>
        <?php bd_customer_replacement_render($m, $context); ?>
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
        <?php if (in_array($step['state'], ['proposed', 'prepared'], true) && $replacement['enabled']): ?>
          <form method="post" action="<?= e(bd_customer_install_action($m)) ?>" data-bd-install-form="<?= (int)($m['installationAgent']['id'] ?? 0) ?>" data-bd-since="<?= time() ?>">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="action" value="replacement_install">
            <input type="hidden" name="step_ref" value="<?= e($step['step_ref']) ?>">
            <p>Milepost first asks the Security Gateway to confirm the old computer no longer has the protection. Only then is the installation created.</p>
            <label for="bd-replacement-install-confirm">Type <strong>INSTALL BITDEFENDER</strong> to install the moved protection on this computer.</label>
            <input id="bd-replacement-install-confirm" name="confirm" class="mp-confirm-input" autocomplete="off" required>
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
      <?php elseif ($context['may_request'] && !empty($m['installationReview'])): ?>
        <form method="post" action="<?= e(bd_customer_install_action($m)) ?>">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="action" value="replacement_propose">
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
          <label for="bd-replacement-confirm">Type <strong>INSTALL BITDEFENDER</strong> to record this replacement.</label>
          <input id="bd-replacement-confirm" name="confirm" class="mp-confirm-input" autocomplete="off" required>
          <button type="submit">Record replacement</button>
        </form>
      <?php endif; ?>
    </section>
    <?php
}
