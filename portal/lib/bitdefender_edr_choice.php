<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_provisioning.php';

const MP_BD_EDR_PLAN_LABELS = ['aLaCarte' => 'À la carte', 'mspSecureEssentials' => 'Secure Essentials',
    'mspSecure' => 'Secure', 'mspSecurePlus' => 'Secure Plus', 'mspSecureExtra' => 'Secure Extra', 'mspSecureUnified' => 'Secure Unified'];
const MP_BD_EDR_PLAN_BLOCKED = 'EDR needs the Secure Plus plan; change it in GravityZone.';
const MP_BD_EDR_OFF_NOTICE = 'EDR is off for this client. An administrator chose this.';
const MP_BD_EDR_PREPARING = 'A new package is being prepared. Until it is ready, the earlier package is still offered.';

/** GET with the provisioning identity. A missing route on an older gateway is an unknown plan. */
function mp_bd_subscription_read(string $slug, string $customer, array $config, ?callable $transport = null, ?int $now = null): array
{
    $result = mp_security_gateway_request($slug, 'customer_subscription', ['timeout_seconds' => 15] + $config, $transport, $now, null, $customer);
    if (!$result['ok']) return $result;
    $view = $result['data'];
    if (!mp_security_gateway_keys_exact($view, ['binding', 'source_mode', 'subscription', 'changeable_to'])
        || $view['source_mode'] !== 'live' || !bd_customer_binding_valid($view['binding'])
        || $view['binding']['tenant'] !== $slug || $view['binding']['customer_id'] !== $customer
        || !is_array($view['subscription']) || !mp_security_gateway_keys_exact($view['subscription'], ['protection_model', 'expired', 'observed_at'])
        || !is_string($view['subscription']['protection_model']) || !isset(MP_BD_EDR_PLAN_LABELS[$view['subscription']['protection_model']])
        || !is_bool($view['subscription']['expired']) || !bd_customer_fresh($view['subscription']['observed_at'], $now)
        || !is_array($view['changeable_to']) || !array_is_list($view['changeable_to'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    foreach ($view['changeable_to'] as $model) {
        if (!is_string($model) || !isset(MP_BD_EDR_PLAN_LABELS[$model])) return ['ok' => false, 'error' => 'invalid_response'];
    }
    return ['ok' => true, 'data' => $view];
}

/** The catalogue establishes the binding independently of G1. Keep it even when the plan is unknown. */
function mp_bd_edr_bound_subscription(array $binding, array $config, ?callable $transport = null): array
{
    $read = mp_bd_subscription_read($binding['tenant'], $binding['customer_id'], $config, $transport);
    if (!$read['ok']) return ['binding' => $binding, 'subscription' => null, 'error' => $read['error']];
    return bd_customer_binding_same($binding, $read['data']['binding'])
        ? $read['data'] : ['binding' => $binding, 'subscription' => null];
}

function mp_bd_edr_effective(?array $settings): bool
{
    return ($settings['edr_mode'] ?? null) !== 'off';
}

function mp_bd_edr_current_package_edr(?array $settings, ?array $queueRow): bool
{
    if ($settings !== null || $queueRow === null) return mp_bd_edr_effective($settings);
    $marker = $queueRow['edr_attempt'] ?? (explode('|', $queueRow['reason_code'] ?? '', 2)[1] ?? '');
    return !in_array($marker, ['fallback', 'fallback_created'], true)
        && !in_array($queueRow['template_reason'] ?? null, ['edr_off_license', 'edr_off_essentials'], true);
}

function mp_bd_edr_form_valid(array $post, array $session): bool
{
    return mp_security_gateway_keys_exact($post, ['action', 'csrf', 'edr'])
        && $post['action'] === 'set_edr_choice' && in_array($post['edr'], ['on', 'off'], true)
        && is_string($post['csrf']) && is_string($session['csrf'] ?? null)
        && preg_match('/^[a-f0-9]{64}$/D', $session['csrf']) === 1 && hash_equals($session['csrf'], $post['csrf']);
}

/** A joined MySQL row carries JSON text; a settings read exposes the decoded list. */
function mp_bd_edr_retired_names(?array $row): array
{
    $names = $row['retired_package_names'] ?? [];
    return is_string($names) ? json_decode($names, true, 64, JSON_THROW_ON_ERROR) : $names;
}

function mp_bd_edr_settings(PDO $pdo, int $clientId, bool $lock = false): ?array
{
    $settings = tenant_query($pdo, 'SELECT edr_mode, package_generation, current_package_name, retired_package_names, updated_by
        FROM bitdefender_client_protection WHERE tenant_id = ? AND client_id = ?' . ($lock ? ' FOR UPDATE' : ''),
        [tenant_require(), $clientId])->fetch(PDO::FETCH_ASSOC);
    if (!$settings) return null;
    $settings['package_generation'] = (int)$settings['package_generation'];
    $settings['retired_package_names'] = mp_bd_edr_retired_names($settings);
    return $settings;
}

/** A confirmed catalogue binding survives a failed subscription read. Null means the client has no binding. */
function mp_bd_edr_choice_save(PDO $pdo, string $slug, array $raw, int $clientId, string $choice, int $adminId, ?array $subscription): array
{
    require_once __DIR__ . '/bitdefender_auto_provision.php';
    $config = mp_bd_auto_config($raw);
    $refused = ['ok' => false, 'code' => 'unavailable'];
    if (!in_array($choice, ['on', 'off'], true) || $config === null) return $refused;
    $tenant = tenant_require();
    $pdo->beginTransaction();
    try {
        // The tenant before the client, like every installation path, so neither can wait for the other in a circle.
        $pdo->prepare('SELECT id FROM tenants WHERE id = ? FOR SHARE')->execute([$tenant]);
        $client = tenant_query($pdo, 'SELECT c.name, c.suite_customer_id FROM clients c WHERE c.tenant_id = ? AND c.id = ? FOR UPDATE',
            [$tenant, $clientId])->fetch(PDO::FETCH_ASSOC);
        if (!$client || mp_bd_auto_admin($pdo, $adminId, true) === null || !mp_bd_auto_scope($pdo, $config, $slug)) {
            $pdo->rollBack();
            return $refused;
        }
        $settings = mp_bd_edr_settings($pdo, $clientId, true);
        $queue = tenant_query($pdo, "SELECT r.* FROM bitdefender_provision_requests r
            JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
            WHERE r.tenant_id = ? AND r.client_id = ? AND r.kind = 'package' FOR UPDATE", [$tenant, $clientId])->fetch(PDO::FETCH_ASSOC) ?: null;
        if (in_array($queue['state'] ?? null, ['queued', 'submitted'], true)) {
            $pdo->rollBack();
            return ['ok' => false, 'code' => 'setup_in_progress'];
        }
        $binding = $subscription['binding'] ?? null;
        if ($subscription !== null && (!bd_customer_binding_valid($binding) || $binding['tenant'] !== $slug
            || $binding['customer_id'] !== $client['suite_customer_id'])) {
            $pdo->rollBack();
            return $refused;
        }
        $facts = $subscription['subscription'] ?? null;
        if ($choice === 'on' && ($facts['protection_model'] ?? null) === 'mspSecureEssentials' && bd_customer_fresh($facts['observed_at'] ?? null)) {
            $pdo->rollBack();
            return ['ok' => false, 'code' => 'edr_needs_plan'];
        }
        if ($settings === null && $queue !== null) {
            foreach (mp_bd_auto_client_requests($pdo, $clientId) as $request) {
                if ($request['kind'] === 'package') $queue['template_reason'] = $request['template_reason'];
            }
        }
        $newPackage = $binding !== null && mp_bd_edr_current_package_edr($settings, $queue) !== ($choice === 'on');
        $generation = $settings['package_generation'] ?? 0;
        $current = $settings['current_package_name'] ?? null;
        $retired = mp_bd_edr_retired_names($settings);
        $outgoing = mp_bd_auto_row_package_name($client + ($settings ?? []));
        $attempted = (int)($queue['attempts'] ?? 0) > 0 || isset($queue['operation_ref']);
        // Generation zero can be "done" solely because somebody made a manual package. That proves no automatic name.
        if ($generation === 0 && $current === null && ($queue['state'] ?? null) === 'done'
            && ($attempted || explode('|', $queue['reason_code'], 2)[0] === 'verified')) $current = $outgoing;
        if ($newPackage) {
            if ($current !== null) $retired[] = $current;
            if ($attempted) $retired[] = $outgoing;
            $retired = array_slice(array_values(array_unique($retired)), -50);
            ++$generation;
            $current = null;
        }
        tenant_query($pdo, 'INSERT INTO bitdefender_client_protection
            (tenant_id, client_id, edr_mode, package_generation, current_package_name, retired_package_names, updated_by)
            VALUES (?,?,?,?,?,?,?) AS chosen ON DUPLICATE KEY UPDATE edr_mode = chosen.edr_mode, package_generation = chosen.package_generation,
            current_package_name = chosen.current_package_name, retired_package_names = chosen.retired_package_names, updated_by = chosen.updated_by',
            [$tenant, $clientId, $choice, $generation, $current, json_encode($retired, JSON_THROW_ON_ERROR), $adminId]);
        if ($newPackage) {
            if ($queue === null) {
                if (!mp_bd_auto_insert($pdo, $clientId, 'package', $adminId, 'queued', '')) throw new RuntimeException('Package enqueue failed');
            } else {
                tenant_query($pdo, "UPDATE bitdefender_provision_requests r
                    JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                    SET r.state='queued', r.attempts=0, r.reason_code='', r.operation_ref=NULL, r.requested_by=?, r.next_attempt_at=UTC_TIMESTAMP()
                    WHERE r.tenant_id=? AND r.id=?", [$adminId, $tenant, $queue['id']]);
            }
        }
        mp_audit_write($pdo, $tenant, $adminId, null, 'bitdefender_edr_choice', 'client=' . $clientId . ' edr=' . $choice
            . ' previous=' . ($settings['edr_mode'] ?? 'default') . ' generation=' . $generation . ' package=' . ($newPackage ? 'new' : 'unchanged'), null, true);
        $pdo->commit();
        return ['ok' => true, 'code' => $newPackage ? 'saved_new_package' : 'saved'];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** Called in the transaction closing the matching queue row. Never stamp another generation's result. */
function mp_bd_edr_confirm_package(PDO $pdo, array $row, ?string $name): void
{
    if (($row['edr_mode'] ?? null) === null) return;
    tenant_query($pdo, 'UPDATE bitdefender_client_protection SET current_package_name = ?
        WHERE tenant_id = ? AND client_id = ? AND package_generation = ? AND edr_mode = ?',
        [$name, tenant_require(), $row['client_id'], $row['package_generation'], $row['edr_mode']]);
}

/**
 * Only retire exact recorded names after the confirmed successor is visible in this customer's live catalogue.
 *
 * The standard package is the one a person gets without picking: the recorded current one, else the one with the name
 * Milepost gives its own ($automaticName), else the only one there is, unless Milepost is still making its own.
 * Otherwise null, and the person picks one. A retired package is never the standard one. Without $automaticName the
 * caller could not read what Milepost made for this client, and only the recorded one is sure.
 *
 * @return array{packages:list<array>,current_package_name:?string,package_preparing:bool,
 *   standard_package:?array{package_ref:string,why:'recorded'|'automatic'|'only'}}
 */
function mp_bd_edr_package_offers(array $packages, ?array $settings, ?string $automaticName = null): array
{
    $name = $settings['current_package_name'] ?? null;
    $current = $name !== null && in_array($name, array_column($packages, 'name'), true);
    $retired = mp_bd_edr_retired_names($settings);
    if ($current) {
        $packages = array_values(array_filter($packages, static fn(array $p): bool => $p['name'] === $name || !in_array($p['name'], $retired, true)));
    }
    $making = in_array($settings['package_state'] ?? null, ['queued', 'submitted'], true);
    $standard = null;
    foreach ($packages as $package) {
        $why = match (true) {
            $current => $package['name'] === $name ? 'recorded' : null,
            $automaticName === null, in_array($package['name'], $retired, true) => null,
            $package['name'] === $automaticName => 'automatic',
            default => count($packages) === 1 && !$making ? 'only' : null,
        };
        if ($why !== null) $standard = ['package_ref' => $package['package_ref'], 'why' => $why];
    }
    // Only a replacement is announced, never the first package.
    return ['packages' => $packages, 'current_package_name' => $current ? $name : null,
        'package_preparing' => !$current && (int)($settings['package_generation'] ?? 0) > 0 && $making, 'standard_package' => $standard];
}

function mp_bd_edr_choice_render(array $m): void
{
    $clientId = (int)($m['clientId'] ?? 0);
    if ($clientId <= 0 || empty($m['autoVisible']) || !is_array($m['autoRequests'] ?? null)) return;
    $settings = $m['edrChoice'] ?? null;
    $on = mp_bd_edr_effective($settings);
    $isAdmin = ($m['user']['role'] ?? '') === 'admin';
    $model = $m['clientSubscription']['subscription']['protection_model'] ?? null;
    $label = is_string($model) ? (MP_BD_EDR_PLAN_LABELS[$model] ?? null) : null;
    $expired = ($m['clientSubscription']['subscription']['expired'] ?? false) === true ? '. This plan has expired. Renew it in GravityZone.' : '';
    $blocked = $model === 'mspSecureEssentials';
    $status = $on ? 'EDR: On' : 'EDR: Off';
    $package = array_column($m['autoRequests'], null, 'kind')['package'] ?? null;
    if ($settings === null) {
        $reason = $package['template_reason'] ?? null;
        if ($blocked) {
            $status = 'EDR: On by default. This plan has no EDR, so packages are made without it.';
        } elseif ($reason === 'edr_off_essentials') {
            $status = 'EDR: On by default, but the last package was requested without it because the plan had no EDR then. An administrator can save EDR on here to make a package with it.';
        } elseif ($reason === 'edr_off_license') {
            $status = "EDR: On by default, but the last package was requested without it because Bitdefender rejected EDR for this client's license. An administrator has to check the license in GravityZone. After that, saving EDR on here makes a package with it.";
        }
    }
    ?>
    <section class="bd-package bd-edr" aria-labelledby="bd-edr-title">
      <h2 id="bd-edr-title">EDR for this client</h2>
      <?php if ($isAdmin): ?><p><?= e($label === null ? $m['planNote'] ?? 'Plan could not be read from Bitdefender.' : 'Plan: ' . $label . $expired) ?></p>
        <?php if (($m['planFailed'] ?? '') !== ''): ?><p class="bd-help" data-bd-plan-failed><?= e($m['planFailed']) ?></p><?php endif; ?>
      <?php endif; ?>
      <p><?= e($status) ?></p>
      <?php if (!$on && $package === null): ?><p><?= e(MP_BD_EDR_OFF_NOTICE) ?></p><?php endif; ?>
      <?php if ($isAdmin): ?>
        <form method="post" action="<?= e(mp_bd_workspace_url('setup', $clientId)) ?>">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="action" value="set_edr_choice">
          <fieldset><legend>Windows package EDR sensor</legend>
            <label><input type="radio" name="edr" value="on" required<?= $on && !$blocked ? ' checked' : '' ?><?= $blocked ? ' disabled' : '' ?>> EDR on: new packages include the EDR sensor.</label>
            <label><input type="radio" name="edr" value="off" required<?= !$on ? ' checked' : '' ?>> EDR off: new packages leave the EDR sensor out.</label>
          </fieldset>
          <?php if ($blocked): ?><p><?= e(MP_BD_EDR_PLAN_BLOCKED) ?></p><?php endif; ?>
          <p>Changing this makes a new Windows package for this client. Computers that already have Bitdefender keep their current setup until they are reinstalled.</p>
          <button type="submit" class="btn-primary">Save EDR choice</button>
        </form>
      <?php else: ?><p>An administrator can change this.</p><?php endif; ?>
    </section>
    <?php
}
