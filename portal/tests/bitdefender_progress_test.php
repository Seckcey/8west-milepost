<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/bitdefender_deploy.php';
require_once __DIR__ . '/../lib/bitdefender_progress.php';
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try {
    require_once __DIR__ . '/../lib/tenancy.php';
} catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';

$pass = $fail = 0;
function progress_case(string $name, callable $check): void
{
    global $pass, $fail;
    try {
        if ($check() === true) {
            $pass++;
            echo "PASS  $name\n";
            return;
        }
    } catch (Throwable $e) {
        $name .= ' - ' . $e->getMessage();
    }
    $fail++;
    echo "FAIL  $name\n";
}

$refusals = [
    'role_not_allowed', 'confirmation_mismatch', 'package_ref_invalid', 'tenant_not_enabled', 'form_invalid',
    'endpoint_archived', 'unknown_job_type', 'unknown_platform', 'platform_not_allowed', 'capability_missing',
    'agent_version_unsupported', 'deployment_in_flight', 'already_protected', 'record_elsewhere', 'record_unread', 'provider_evidence_stale',
    'provider_evidence_unknown', 'customer_evidence_unavailable', 'customer_company_not_linked',
    'customer_gateway_unavailable', 'customer_gateway_busy', 'customer_gateway_slow', 'customer_mapping_changed',
    'match_needs_answer', 'no_package_available', 'package_not_offered',
    'review_expired', 'review_changed', 'benefit_refused', 'replacement_requires_preparation', 'replacement_not_included',
    'customer_authorization_changed', 'customer_ownership_changed', 'customer_request_changed', 'customer_package_changed',
    'customer_deployment_not_connected', 'create_failed',
];
foreach (array_merge(bd_deploy_outcome_codes(), bd_deploy_reconcile_reasons(), ['provider_modules_confirmed'], $refusals) as $code) {
    progress_case("plain sentence for $code", static function () use ($code) {
        $sentence = bd_deploy_outcome_text($code);
        return $sentence !== bd_deploy_outcome_text('unrecognized') && preg_match('/\S.+[.!?]$/u', $sentence)
            && !str_contains($sentence, '_');
    });
}
foreach (array_merge(bd_deploy_refusal_codes(), bd_deploy_outcome_codes()) as $code) {
    progress_case("panel and window agree for $code", static function () use ($code) {
        $sentence = bd_deploy_outcome_text($code);
        return $sentence !== bd_deploy_outcome_text('unrecognized')
            && $sentence === bd_deploy_reason_text($code) && !str_contains($sentence, '1.25.0');
    });
}
progress_case('an unknown refusal still tells staff the installation was refused', static function () {
    $message = 'This computer cannot receive a Bitdefender deployment right now.';
    return bd_deploy_reason_text('unrecognized') === $message
        && bd_deploy_outcome_text('unrecognized') === 'No further installation details are available.';
});
progress_case('only the refusal that a sync can settle asks staff to wait for one', static function () {
    $waits = array_filter(bd_deploy_refusal_codes(), static fn(string $code): bool => stripos(bd_deploy_reason_text($code), 'sync') !== false);
    return array_values($waits) === ['provider_evidence_stale']
        && bd_deploy_reason_text('record_unread') === 'Milepost could not check this computer\'s earlier Bitdefender record, so it cannot install yet. Try again shortly. If you still see this, contact 8 West IT.'
        && bd_deploy_reason_text('record_elsewhere') === 'Bitdefender still lists a computer that may be this one, but not under this client. Check its current and previous names in Bitdefender. If you cannot identify the record, contact 8 West IT.';
});
foreach (['agent_version_unsupported', 'capability_missing'] as $code) {
    progress_case("$code names the supported version", static fn() =>
        str_contains(bd_deploy_outcome_text($code), $code === 'capability_missing' ? 'needs agent 1.25.2 or newer' : 'is too old to install Bitdefender. It needs 1.25.2 or newer. Update it first.'));
}

foreach (bd_deploy_recovery_reasons() as $code) {
    progress_case("$code has its own words", static fn() => bd_deploy_outcome_text($code) !== bd_deploy_outcome_text('unrecognized'));
}

$labels = [
    'requested' => 'Requested', 'picked_up' => 'Picked up by the computer',
    'downloading' => 'Downloading the installer', 'verified' => 'Installer checked',
    'installing' => 'Installing', 'awaiting' => 'Waiting for Bitdefender to confirm', 'protected' => 'Installation verified',
];
progress_case('ordered step labels', static fn() => bd_progress_steps() === $labels);
$states = [
    'requested' => 'requested', 'authorized' => 'requested', 'link_acquired' => 'picked_up', 'delivered' => 'picked_up',
    'downloading' => 'downloading', 'verified' => 'verified', 'installing' => 'installing',
    'reboot_required' => 'awaiting', 'awaiting_enrollment' => 'awaiting', 'policy_applied' => 'awaiting',
    'edr_active' => 'awaiting', 'modules_active' => 'awaiting', 'pending_verification' => 'awaiting', 'succeeded' => 'protected',
];
$now = 1797700000;
$at = gmdate('Y-m-d H:i:s', $now - 43);
$agent = ['last_seen_at' => gmdate('Y-m-d H:i:s', $now - 119)];
$deployment = ['id' => 42, 'package_name' => 'Example', 'created_at' => gmdate('Y-m-d H:i:s', $now - 300),
    'updated_at' => $at, 'state_reason' => '', 'ticket' => 'omit-1', 'ticket_hash' => 'omit-2',
    'package_ref' => 'omit-3', 'correlation_id' => 'omit-4', 'idempotency_key' => 'omit-5',
    'link' => 'https://example.invalid/omit-6'];
$event = ['occurred_at' => $at, 'source' => 'agent', 'reason_code' => '', 'actor_user_id' => null];
foreach ($states as $state => $key) {
    progress_case("$state maps to $key", static function () use ($state, $key, $labels, $deployment, $agent, $now) {
        $view = bd_progress_view(['state' => $state] + $deployment, [], $agent, $now);
        $success = $state === 'succeeded';
        $steps = $view['steps'];
        if (!$view['found'] || trim($view['deployment']['state_text']) === '' || $view['deployment']['final'] !== $success || $view['deployment']['failed'] !== false
            || array_column($steps, 'key') !== array_keys($labels) || array_column($steps, 'label') !== array_values($labels)) return false;
        $index = array_search($key, array_keys($labels), true);
        foreach ($steps as $i => $step) {
            $expected = $success || $i < $index ? 'done' : ($i === $index ? 'current' : 'pending');
            // Without a record of these steps nobody may claim they happened.
            if ($state === 'pending_verification' && in_array($step['key'], ['downloading', 'verified', 'installing'], true)) $expected = 'skipped';
            if ($step['status'] !== $expected || !array_key_exists('at', $step)) return false;
        }
        return true;
    });
    if ($state === 'succeeded') continue;
    foreach (['failed', 'canceled', 'unknown'] as $end) {
        progress_case("$end after $state marks $key failed", static function () use ($end, $state, $key, $deployment, $event, $agent, $now) {
            // The deployment ledger reads newest first.
            $events = [['from_state' => $state, 'to_state' => $end] + $event,
                ['from_state' => 'requested', 'to_state' => 'authorized', 'occurred_at' => $deployment['created_at']] + $event];
            $view = bd_progress_view(['state' => $end] + $deployment, $events, $agent, $now);
            $statuses = array_column($view['steps'], 'status', 'key');
            return trim($view['deployment']['state_text']) !== '' && $view['deployment']['final'] === true && $view['deployment']['failed'] === true
                && array_keys($statuses, 'failed', true) === [$key] && $statuses['protected'] === 'pending'
                && !in_array('current', $statuses, true);
        });
    }
}
progress_case('a check shows only the steps that were recorded', static function () use ($deployment, $event, $agent, $now) {
    $events = [['from_state' => 'downloading', 'to_state' => 'pending_verification'] + $event, ['from_state' => 'delivered', 'to_state' => 'downloading'] + $event];
    $statuses = array_column(bd_progress_view(['state' => 'pending_verification'] + $deployment, $events, $agent, $now)['steps'], 'status', 'key');
    return [$statuses['downloading'], $statuses['verified'], $statuses['installing'], $statuses['awaiting']] === ['done', 'skipped', 'skipped', 'current'];
});
progress_case('a waiting installation asks nobody to try again', static function () use ($deployment, $agent, $now) {
    foreach (['customer_gateway_unavailable', 'customer_gateway_busy', 'customer_gateway_slow'] as $reason) {
        $shown = bd_progress_view(['state' => 'authorized'] + $deployment, [], $agent, $now, $reason)['deployment'];
        if ($shown['waiting'] !== true || str_contains($shown['reason_text'], 'Try again') || !str_ends_with($shown['reason_text'], '.')
            || !str_starts_with(bd_deploy_outcome_text($reason), $shown['reason_text'] . ' Try again')) return false;
    }
    return true;
});
progress_case('a waiting installation does not say that its approval is over', static function () use ($deployment, $agent, $now) {
    foreach (['customer_mapping_changed', 'customer_package_changed'] as $reason) {
        $shown = bd_progress_view(['state' => 'authorized'] + $deployment, [], $agent, $now, $reason)['deployment']['reason_text'];
        if (str_contains($shown, 'no longer counts') || !str_ends_with($shown, '.')) return false;
    }
    return str_contains(bd_progress_view(['state' => 'failed', 'state_reason' => 'customer_mapping_changed'] + $deployment, [], $agent, $now)['deployment']['reason_text'], 'no longer counts');
});
progress_case('two packages with one name are something a person can fix', static fn() =>
    str_contains(bd_deploy_outcome_text('customer_package_changed'), 'have the same name')
    && !str_contains(bd_deploy_outcome_text('customer_mapping_changed'), 'have the same name'));
progress_case('failure explains its reason in a sentence', static function () use ($agent, $deployment, $now) {
    $view = bd_progress_view(['state' => 'failed', 'state_reason' => 'download_failed'] + $deployment, [], $agent, $now);
    $reason = $view['deployment']['reason_text'];
    return !str_contains($reason, '_') && preg_match('/\S.+[.!?]$/u', $reason)
        && $reason === bd_deploy_outcome_text('download_failed');
});
progress_case('safe event history, online computer and elapsed step time', static function () use ($agent, $deployment, $event, $now, $at) {
    $events = [['from_state' => 'verified', 'to_state' => 'installing', 'url' => 'https://example.invalid/omit-7'] + $event];
    $view = bd_progress_view(['state' => 'installing'] + $deployment, $events, $agent, $now);
    $wire = json_encode($view, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    return !preg_match('~ticket|ticket_hash|package_ref|correlation_id|idempotency_key|https?://|omit-~i', $wire)
        && $view['computer']['online'] === true && $view['computer']['last_seen_at'] === $agent['last_seen_at']
        && $view['step_seconds'] === 43 && $view['events'][0]['at'] === $at
        && $view['events'][0]['source'] === 'agent' && trim($view['events'][0]['text']) !== '';
});
progress_case('no deployment and last seen over two minutes ago', static function () use ($now) {
    $view = bd_progress_view(null, [], ['last_seen_at' => gmdate('Y-m-d H:i:s', $now - 121)], $now);
    return $view['found'] === false && $view['computer']['online'] === false;
});
progress_case('package display text cannot expose an installer address', static function () use ($deployment, $agent, $now) {
    $view = bd_progress_view(['state' => 'installing', 'package_name' => 'Sample https://example.invalid/private'] + $deployment, [], $agent, $now);
    return !str_contains(json_encode($view, JSON_THROW_ON_ERROR), 'example.invalid');
});
progress_case('ordinary words in package names stay visible', static function () use ($deployment, $agent, $now) {
    $view = bd_progress_view(['state' => 'installing', 'package_name' => 'Ticketing desk'] + $deployment, [], $agent, $now);
    return $view['deployment']['package_name'] === 'Ticketing desk';
});
progress_case('package names with a web address are hidden', static function () use ($deployment, $agent, $now) {
    $view = bd_progress_view(['state' => 'installing', 'package_name' => 'Visit WWW.example.invalid'] + $deployment, [], $agent, $now);
    return $view['deployment']['package_name'] === '';
});

// A part of the package that is off or not reported on the computer: only a complete and current report may name it.
$labels = mp_bd_workspace_module_labels();
$approved = gmdate('Y-m-d H:i:s', time() - 3600);
$receipt = ['package' => ['modules' => ['antimalware' => 'enabled', 'edr_sensor' => 'enabled', 'firewall' => 'enabled', 'device_control' => 'disabled', 'content_control' => 'unknown']
    + array_fill_keys(array_keys($labels), 'disabled')]];
$partsReport = static fn(array $modules = [], array $over = []): array => $over + ['detail_state' => 'complete', 'observed_at' => gmdate('c'), 'last_seen_at' => gmdate('c'),
    'protection_state' => 'agent_current', 'policy' => ['state' => 'applied'], 'security_agent' => ['product_version' => '8.test'],
    'modules' => $modules + ['device_control' => 'disabled', 'content_control' => 'disabled'] + array_fill_keys(array_keys($labels), 'enabled')];
$missing = static fn(array $record): array => bd_customer_missing_parts($record, $receipt, ['created_at' => $approved]);
$nothing = ['off' => [], 'unreported' => []];
$offText = static fn(string $names): string => "Bitdefender is on this computer, but these parts of the package are still off: $names. Right after an installation this can take a few minutes. If they stay off, turn them on in GravityZone.";
$unreportedText = static fn(string $names): string => "Bitdefender has not reported these parts yet: $names.";
foreach ([
    'one part off' => [['edr_sensor' => 'disabled'], ['edr_sensor'], [], $offText('EDR sensor')],
    'two parts off' => [['edr_sensor' => 'disabled', 'firewall' => 'disabled'], ['edr_sensor', 'firewall'], [], $offText('EDR sensor, Firewall')],
    'one part not reported' => [['firewall' => 'unknown'], [], ['firewall'], $unreportedText('Firewall')],
    'one off and one not reported' => [['edr_sensor' => 'disabled', 'firewall' => 'unknown'], ['edr_sensor'], ['firewall'], $offText('EDR sensor') . ' ' . $unreportedText('Firewall')],
    'every part on' => [[], [], [], ''],
] as $name => [$modules, $off, $unreported, $sentence]) {
    progress_case("the missing-part sentence: $name", static fn(): bool => $missing($partsReport($modules)) === ['off' => $off, 'unreported' => $unreported]
        && bd_missing_parts_text($missing($partsReport($modules))) === $sentence);
    progress_case("the rule for finished is unchanged: $name", static fn(): bool => bd_customer_evidence_ready($partsReport($modules), $receipt['package']) === ($sentence === ''));
}
$off = ['edr_sensor' => 'disabled'];
$before = gmdate('c', time() - 7200);
foreach ([
    'an old report' => ['observed_at' => gmdate('c', time() - 901)],
    'an incomplete report' => ['detail_state' => 'unavailable'],
    'a stale report' => ['detail_state' => 'stale'],
    'a computer Bitdefender lost sight of' => ['protection_state' => 'stale'],
    'a computer without the program' => ['security_agent' => ['product_version' => '']],
    'a computer not seen since the approval' => ['last_seen_at' => $before],
] as $name => $over) {
    progress_case("$name names no part", static fn(): bool => $missing($partsReport($off, $over)) === $nothing);
}
progress_case('a problem or a missing policy does not hide the part', static fn(): bool => $missing($partsReport($off, ['protection_state' => 'attention_required',
    'policy' => ['state' => 'unknown']])) === ['off' => ['edr_sensor'], 'unreported' => []]);
$partsPanel = static fn(?array $parts): string => bd_deploy_render_panel(['deployment' => ['id' => 1, 'state' => 'policy_applied', 'state_reason' => '',
    'package_name' => 'Sample', 'created_at' => $approved], 'missing_parts' => $parts, 'history' => [], 'customer' => null, 'catalogue_error' => null, 'packages' => [],
    'eligibility' => ['ok' => false, 'reason' => 'deployment_in_flight'], 'may_request' => false, 'may_confirm_match' => false, 'match_choices' => []],
    'csrf', ['id' => 7, 'client_id' => 2, 'os_name' => 'Windows 11'], null, ['role' => 'tech']);
progress_case('the page of the computer names the part and still waits', static function () use ($partsPanel, $offText): bool {
    $html = $partsPanel(['off' => ['edr_sensor'], 'unreported' => []]);
    return str_contains($html, '<p data-bd-missing>' . $offText('EDR sensor') . '</p>') && str_contains($html, 'Watch progress')
        && !str_contains($html, bd_deploy_state_text('succeeded'));
});
progress_case('and says nothing when there is nothing to name', static fn(): bool => !str_contains($partsPanel($GLOBALS['nothing']) . $partsPanel(null), 'data-bd-missing'));

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
