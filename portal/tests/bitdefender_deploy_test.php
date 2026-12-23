<?php
/**
 * Hermetic tests for the Milepost Bitdefender Phase 2D deployment contract.
 *
 * Covers the third (deploy) gateway identity, the package/installation-link client boundary,
 * and the pure deployment library: role, confirmation, state machine, eligibility, endpoint
 * matching confidence, and the redaction rules that keep a private installer link out of
 * everything except the one response that carries it.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/security_gateway.php';
require_once __DIR__ . '/../lib/bitdefender_deploy.php';

$PASS = 0;
$FAIL = 0;
function bd_t(string $name, bool $ok): void
{
    global $PASS, $FAIL;
    if ($ok) { $PASS++; echo "PASS  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

$readSecret = str_repeat('reader-test-', 3);
$actionSecret = str_repeat('action-test-', 3);
$deploySecret = str_repeat('deploy-test-', 3);
$packageRef = 'pkg_' . str_repeat('a', 32);
$otherPackageRef = 'pkg_' . str_repeat('b', 32);
$endpointRef = 'ep_' . str_repeat('c', 32);

$base = [
    'enabled' => true,
    'base_url' => 'https://security-gateway.example.test',
    'key_id' => 'milepost-reader-v1',
    'hmac_secret' => $readSecret,
    'tenant_slugs' => ['8west'],
    'timeout_seconds' => 5,
    'actions_enabled' => true,
    'action_key_id' => 'milepost-action-v1',
    'action_hmac_secret' => $actionSecret,
];
$deployConfig = array_replace($base, [
    'deploy_enabled' => true,
    'deploy_key_id' => 'milepost-deploy-v1',
    'deploy_hmac_secret' => $deploySecret,
]);

/* ── A. the deploy identity is a third, independently gated credential ─────────────── */
bd_t('A1 deployment is off with no deploy identity', mp_security_gateway_deploy_config($base) === null);
bd_t('A2 a complete deploy identity enables the channel', mp_security_gateway_deploy_config($deployConfig) !== null);
bd_t('A3 deploy_enabled must be literal true', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['deploy_enabled' => 'true'])
) === null);
bd_t('A4 the read key cannot be reused as the deploy key', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['deploy_key_id' => 'milepost-reader-v1'])
) === null);
bd_t('A5 the action key cannot be reused as the deploy key', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['deploy_key_id' => 'milepost-action-v1'])
) === null);
bd_t('A6 the read secret cannot be reused as the deploy secret', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['deploy_hmac_secret' => $readSecret])
) === null);
bd_t('A7 the action secret cannot be reused as the deploy secret', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['deploy_hmac_secret' => $actionSecret])
) === null);
bd_t('A8 turning the action gate off does not enable deployment', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['actions_enabled' => false])
) !== null);
bd_t('A9 a disabled reader disables deployment too', mp_security_gateway_deploy_config(
    array_replace($deployConfig, ['enabled' => false])
) === null);

/* ── B. references and routes ──────────────────────────────────────────────────────── */
bd_t('B1 package references are their own reference kind',
    mp_security_gateway_reference_valid($packageRef, 'package')
    && !mp_security_gateway_reference_valid($endpointRef, 'package')
    && !mp_security_gateway_reference_valid($packageRef, 'endpoint'));
bd_t('B2 package listing route', (mp_security_gateway_route('8west', 'packages') ?? [])['path']
    === '/v1/tenants/8west/packages');
$linkRoute = mp_security_gateway_route('8west', 'installation_link', $packageRef);
bd_t('B3 installation link route is a POST bound to the package reference',
    is_array($linkRoute) && $linkRoute['method'] === 'POST'
    && $linkRoute['path'] === '/v1/tenants/8west/packages/' . $packageRef . '/installation-link');
bd_t('B4 the installation link route refuses a non-package reference',
    mp_security_gateway_route('8west', 'installation_link', $endpointRef) === null);

/* ── C. package normalization ──────────────────────────────────────────────────────── */
$wirePackage = [
    'package_ref' => $packageRef,
    'name' => '8 West IT-Default-Install',
    'description' => 'Windows workstation',
    'platform' => 'windows',
    'modules' => [
        'antimalware' => 'enabled', 'advanced_threat_control' => 'enabled',
        'advanced_anti_exploit' => 'enabled', 'network_attack_defense' => 'enabled',
        'firewall' => 'disabled', 'content_control' => 'disabled',
        'device_control' => 'unknown', 'edr_sensor' => 'enabled',
    ],
    'removes_competitors' => 'yes',
    'warnings' => ['removes_competing_software'],
    'observed_at' => '2026-09-11T12:00:00Z',
];
$normalized = mp_security_gateway_normalize_package($wirePackage);
bd_t('C1 a complete package normalizes', is_array($normalized)
    && $normalized['package_ref'] === $packageRef
    && $normalized['removes_competitors'] === 'yes'
    && $normalized['warnings'] === ['removes_competing_software']);
bd_t('C2 a non-windows package is refused', mp_security_gateway_normalize_package(
    array_replace($wirePackage, ['platform' => 'linux'])
) === null);
bd_t('C3 an unknown warning code is refused', mp_security_gateway_normalize_package(
    array_replace($wirePackage, ['warnings' => ['please_ignore_this']])
) === null);
bd_t('C4 an unknown tri-state is refused', mp_security_gateway_normalize_package(
    array_replace($wirePackage, ['removes_competitors' => 'probably'])
) === null);
bd_t('C5 an extra field is refused', mp_security_gateway_normalize_package(
    $wirePackage + ['external_package_id' => 'gz-1']
) === null);
bd_t('C6 a provider identifier anywhere is refused', mp_security_gateway_normalize_package(
    array_replace($wirePackage, ['description' => 'ok', 'modules' => $wirePackage['modules'] + ['provider_task_id' => 'x']])
) === null);
bd_t('C7 an installation link smuggled into the catalogue is refused',
    mp_security_gateway_normalize_package($wirePackage + ['installation_link' => 'https://x.test/a.exe']) === null);
bd_t('C8 a package missing its module evidence is refused',
    mp_security_gateway_normalize_package(array_diff_key($wirePackage, ['modules' => 1])) === null);

/* ── D. installation link responses ────────────────────────────────────────────────── */
bd_t('D1 an https link is accepted', mp_security_gateway_installer_url_valid(
    'https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[t].exe'));
foreach ([
    'http link' => 'http://cloud.gravityzone.bitdefender.com/Packages/x.exe',
    'relative link' => '/Packages/x.exe',
    'credentials in link' => 'https://user:pass@cloud.gravityzone.bitdefender.com/Packages/x.exe',
    'bare host' => 'https://cloud.gravityzone.bitdefender.com',
    'empty' => '',
    'not a string' => null,
] as $case => $value) {
    bd_t("D2 rejects $case", !mp_security_gateway_installer_url_valid($value));
}

/* ── E. role, confirmation, and the master gates ───────────────────────────────────── */
bd_t('E1 deployment is allowed for a technician',
    bd_deploy_role_allowed(['id' => 9, 'role' => 'tech'], $deployConfig));
bd_t('E2 deployment is allowed for an admin',
    bd_deploy_role_allowed(['id' => 7, 'role' => 'admin'], $deployConfig));
bd_t('E3 an admin is still refused while the gate is off',
    !bd_deploy_role_allowed(['id' => 7, 'role' => 'admin'], $base));
bd_t('E4 an unknown role is refused',
    !bd_deploy_role_allowed(['id' => 7, 'role' => 'owner'], $deployConfig));
bd_t('E5 the confirmation phrase is distinct from quick scan',
    bd_deploy_confirmation() === 'INSTALL BITDEFENDER' && bd_deploy_confirmation() !== 'QUICK SCAN');
foreach ([
    'role_not_allowed', 'confirmation_mismatch', 'package_ref_invalid', 'tenant_not_enabled', 'form_invalid',
    'endpoint_archived', 'unknown_job_type', 'unknown_platform', 'platform_not_allowed', 'capability_missing',
    'agent_version_unsupported', 'deployment_in_flight', 'already_protected', 'record_elsewhere', 'record_unread', 'provider_evidence_stale',
    'provider_evidence_unknown', 'customer_evidence_unavailable', 'customer_company_not_linked',
    'customer_gateway_unavailable', 'customer_gateway_busy', 'customer_gateway_slow', 'customer_mapping_changed',
    'match_needs_answer', 'no_package_available', 'package_not_offered',
    'review_expired', 'review_changed', 'benefit_refused', 'replacement_requires_preparation', 'replacement_not_included',
    'customer_authorization_changed', 'customer_ownership_changed', 'customer_request_changed', 'customer_package_changed',
    'customer_deployment_not_connected', 'create_failed',
] as $code) {
    bd_t("E6 the refusal audit preserves $code", bd_deploy_refusal_code($code) === $code);
}
foreach (['Some provider text', $packageRef, str_repeat('B', 43), 'review_expired extra', 'looks_like_a_code', ''] as $untrusted) {
    bd_t('E7 unrecognized audit detail is reduced to other', bd_deploy_refusal_code($untrusted) === 'other');
}

/* ── F. the deployment state machine ───────────────────────────────────────────────── */
$states = bd_deploy_states();
foreach ([
    'requested', 'authorized', 'link_acquired', 'delivered', 'downloading', 'verified',
    'installing', 'reboot_required', 'awaiting_enrollment', 'policy_applied', 'edr_active',
    'succeeded', 'failed', 'canceled', 'unknown',
] as $state) {
    bd_t("F1 the state vocabulary contains $state", in_array($state, $states, true));
}
bd_t('F2 the vocabulary is closed', count($states) === 17);
bd_t('F3 terminal states are exactly the four end states',
    bd_deploy_terminal_states() === ['succeeded', 'failed', 'canceled', 'unknown']);
bd_t('F4 the happy path advances one step at a time',
    bd_deploy_transition_allowed('requested', 'authorized')
    && bd_deploy_transition_allowed('authorized', 'link_acquired')
    && bd_deploy_transition_allowed('link_acquired', 'delivered')
    && bd_deploy_transition_allowed('delivered', 'downloading')
    && bd_deploy_transition_allowed('downloading', 'verified')
    && bd_deploy_transition_allowed('verified', 'installing')
    && bd_deploy_transition_allowed('installing', 'awaiting_enrollment')
    && bd_deploy_transition_allowed('awaiting_enrollment', 'policy_applied')
    && bd_deploy_transition_allowed('policy_applied', 'edr_active')
    && bd_deploy_transition_allowed('edr_active', 'succeeded'));
bd_t('F5 installation success alone cannot reach succeeded',
    !bd_deploy_transition_allowed('installing', 'succeeded')
    && !bd_deploy_transition_allowed('verified', 'succeeded')
    && !bd_deploy_transition_allowed('awaiting_enrollment', 'succeeded')
    && !bd_deploy_transition_allowed('reboot_required', 'succeeded'));
bd_t('F6 only provider-confirmed EDR evidence reaches succeeded',
    bd_deploy_transition_allowed('edr_active', 'succeeded')
    && !bd_deploy_transition_allowed('policy_applied', 'succeeded'));
bd_t('F7 a reboot requirement is reported and then resumes enrollment',
    bd_deploy_transition_allowed('installing', 'reboot_required')
    && bd_deploy_transition_allowed('reboot_required', 'awaiting_enrollment'));
bd_t('F8 every non-terminal state may fail or be canceled', (function (): bool {
    foreach (bd_deploy_states() as $state) {
        if (in_array($state, bd_deploy_terminal_states(), true)) continue;
        if (!bd_deploy_transition_allowed($state, 'failed')) return false;
        if (!bd_deploy_transition_allowed($state, 'canceled')) return false;
    }
    return true;
})());
bd_t('F9 a terminal state never transitions again', (function (): bool {
    foreach (bd_deploy_terminal_states() as $from) {
        foreach (bd_deploy_states() as $to) {
            if (bd_deploy_transition_allowed($from, $to)) return false;
        }
    }
    return true;
})());
bd_t('F10 the machine never skips backwards',
    !bd_deploy_transition_allowed('installing', 'requested')
    && !bd_deploy_transition_allowed('edr_active', 'installing'));
bd_t('F11 an unknown state name is never a legal transition',
    !bd_deploy_transition_allowed('requested', 'finished')
    && !bd_deploy_transition_allowed('made_up', 'failed'));

/* ── G. eligibility ────────────────────────────────────────────────────────────────── */
$capableAgent = [
    'id' => 41, 'os_name' => 'Microsoft Windows 11 Pro', 'agent_version' => '1.25.0',
    'capabilities_json' => '["bitdefender_install"]', 'is_archived' => 0,
];
bd_t('G1 a capable Windows agent with no existing deployment is eligible',
    bd_deploy_eligibility($capableAgent, null, null)['ok'] === true);
bd_t('G2 an incapable agent is refused with the contract reason',
    bd_deploy_eligibility(array_replace($capableAgent, ['capabilities_json' => '[]']), null, null)['reason']
    === 'capability_missing');
bd_t('G3 an old agent is refused',
    bd_deploy_eligibility(array_replace($capableAgent, ['agent_version' => '1.24.0']), null, null)['reason']
    === 'agent_version_unsupported');
bd_t('G4 a non-Windows agent is refused',
    bd_deploy_eligibility(array_replace($capableAgent, ['os_name' => 'Ubuntu 24.04']), null, null)['ok'] === false);
bd_t('G5 an in-flight deployment blocks a second one',
    bd_deploy_eligibility($capableAgent, null, ['state' => 'installing'])['reason'] === 'deployment_in_flight');
bd_t('G6 a finished deployment does not block a retry',
    bd_deploy_eligibility($capableAgent, null, ['state' => 'failed'])['ok'] === true);
bd_t('G7 an endpoint that already reports Bitdefender is not reinstalled',
    bd_deploy_eligibility($capableAgent, ['protection_state' => 'agent_current'], null)['reason']
    === 'already_protected');
bd_t('G8 an endpoint needing attention is still not silently reinstalled',
    bd_deploy_eligibility($capableAgent, ['protection_state' => 'attention_required'], null)['reason']
    === 'already_protected');
bd_t('G9 an endpoint the provider has never enrolled is eligible',
    bd_deploy_eligibility($capableAgent, ['protection_state' => 'not_enrolled'], null)['ok'] === true);
bd_t('G10 stale provider evidence is not treated as absence of Bitdefender',
    bd_deploy_eligibility($capableAgent, ['protection_state' => 'stale'], null)['reason'] === 'provider_evidence_stale');
bd_t('G11 an archived agent is refused',
    bd_deploy_eligibility(array_replace($capableAgent, ['is_archived' => 1]), null, null)['ok'] === false);

/* ── H. endpoint matching confidence (founder ruling: guess, ask when unsure) ──────── */
$agentForMatch = ['id' => 41, 'hostname' => 'RPM-DC1', 'os_name' => 'Microsoft Windows 11 Pro'];
$exact = ['endpoint_ref' => $endpointRef, 'name' => 'RPM-DC1', 'fqdn' => 'rpm-dc1.example.test',
          'milepost_linked' => false, 'milepost_agent_id' => null];
bd_t('H1 a single exact hostname match is high confidence',
    bd_deploy_match_confidence($agentForMatch, [$exact]) === ['confidence' => 'high', 'endpoint_ref' => $endpointRef]);
bd_t('H2 case differences do not lower confidence',
    bd_deploy_match_confidence(array_replace($agentForMatch, ['hostname' => 'rpm-dc1']), [$exact])['confidence'] === 'high');
bd_t('H3 two identically named candidates can never be high confidence',
    bd_deploy_match_confidence($agentForMatch, [
        $exact, array_replace($exact, ['endpoint_ref' => 'ep_' . str_repeat('e', 32)]),
    ])['confidence'] === 'low');
bd_t('H4 no name match is no match at all',
    bd_deploy_match_confidence($agentForMatch, [array_replace($exact, ['name' => 'OTHER-PC', 'fqdn' => 'other-pc.example.test'])])
    === ['confidence' => 'none', 'endpoint_ref' => null]);
bd_t('H4b a display name that disagrees with its own DNS name is never auto-linked',
    bd_deploy_match_confidence($agentForMatch, [array_replace($exact, ['name' => 'OTHER-PC'])])
    === ['confidence' => 'low', 'endpoint_ref' => null]);
bd_t('H4c an exact name match alongside a competing DNS match is downgraded',
    bd_deploy_match_confidence($agentForMatch, [
        $exact,
        array_replace($exact, ['endpoint_ref' => 'ep_' . str_repeat('f', 32), 'name' => 'SOMETHING-ELSE']),
    ])['confidence'] === 'low');
bd_t('H5 an empty candidate list is no match',
    bd_deploy_match_confidence($agentForMatch, [])['confidence'] === 'none');
bd_t('H6 an endpoint already linked to another agent is never matched',
    bd_deploy_match_confidence($agentForMatch, [
        array_replace($exact, ['milepost_linked' => true, 'milepost_agent_id' => 99]),
    ])['confidence'] === 'none');
bd_t('H7 an endpoint already linked to THIS agent is high confidence',
    bd_deploy_match_confidence($agentForMatch, [
        array_replace($exact, ['milepost_linked' => true, 'milepost_agent_id' => 41]),
    ])['confidence'] === 'high');
bd_t('H8 a blank agent hostname can never produce a match',
    bd_deploy_match_confidence(array_replace($agentForMatch, ['hostname' => '']), [$exact])['confidence'] === 'none');
bd_t('H9 only high confidence may link without a technician',
    bd_deploy_match_autolink(['confidence' => 'high', 'endpoint_ref' => $endpointRef]) === true
    && bd_deploy_match_autolink(['confidence' => 'low', 'endpoint_ref' => $endpointRef]) === false
    && bd_deploy_match_autolink(['confidence' => 'none', 'endpoint_ref' => null]) === false);

/* ── I. sanitized failure reporting ────────────────────────────────────────────────── */
bd_t('I1 known agent outcome codes survive', bd_deploy_outcome_code('installer_exit_nonzero') === 'installer_exit_nonzero');
bd_t('I2 an unknown outcome code collapses to a safe generic', bd_deploy_outcome_code('boom') === 'unknown_error');
bd_t('I3 an outcome code can never carry a link',
    bd_deploy_outcome_code('https://cloud.test/setupdownloader_[t].exe') === 'unknown_error');
bd_t('I4 agent text is never echoed into the deployment record',
    bd_deploy_outcome_code("installer_exit_nonzero\nhttps://cloud.test/x.exe") === 'unknown_error');

/* ── J. provider evidence → the highest state it supports (never an exit code) ──────── */
$detailFor = static fn(array $over = []): array => array_replace_recursive([
    'endpoint_ref' => $endpointRef,
    'detail_state' => 'complete',
    'protection_state' => 'agent_current',
    'product_outdated' => false,
    'policy' => ['name' => 'Workstations', 'state' => 'applied'],
    'modules' => ['antimalware' => 'enabled', 'advanced_threat_control' => 'enabled', 'edr_sensor' => 'enabled'],
    'license_state' => 'pending_authentication',
], $over);
bd_t('J1 no evidence supports nothing beyond awaiting enrollment',
    bd_deploy_evidence_state(null) === 'awaiting_enrollment');
bd_t('J2 current BEST, policy applied, antimalware and EDR sensor on is edr_active',
    bd_deploy_evidence_state($detailFor()) === 'edr_active');
bd_t('J3 license state never gates the verdict (the licensing discrepancy is honored)',
    bd_deploy_evidence_state($detailFor(['license_state' => 'none_or_not_applicable'])) === 'edr_active'
    && bd_deploy_evidence_state($detailFor(['license_state' => 'expired'])) === 'edr_active');
bd_t('J4 EDR sensor off caps the verdict at policy_applied',
    bd_deploy_evidence_state($detailFor(['modules' => ['edr_sensor' => 'disabled']])) === 'policy_applied');
bd_t('J5 antimalware unknown caps the verdict at policy_applied',
    bd_deploy_evidence_state($detailFor(['modules' => ['antimalware' => 'unknown']])) === 'policy_applied');
bd_t('J6 an outdated product caps the verdict at policy_applied',
    bd_deploy_evidence_state($detailFor(['product_outdated' => true])) === 'policy_applied');
bd_t('J7 attention_required with the policy applied is policy_applied, not active',
    bd_deploy_evidence_state($detailFor(['protection_state' => 'attention_required'])) === 'policy_applied');
bd_t('J8 a policy not yet applied is only awaiting enrollment',
    bd_deploy_evidence_state($detailFor(['policy' => ['state' => 'not_applied']])) === 'awaiting_enrollment');
bd_t('J9 stale or unavailable detail can never advance a deployment',
    bd_deploy_evidence_state($detailFor(['detail_state' => 'stale'])) === 'awaiting_enrollment'
    && bd_deploy_evidence_state($detailFor(['detail_state' => 'unavailable'])) === 'awaiting_enrollment');
bd_t('J10 a provider that says not enrolled supports nothing',
    bd_deploy_evidence_state($detailFor(['protection_state' => 'not_enrolled'])) === 'awaiting_enrollment');

/* ── K. reconcile steps: forward only, evidence-bounded, agent states untouched ─────── */
bd_t('K1 full evidence walks awaiting_enrollment to succeeded through every provider state',
    bd_deploy_reconcile_steps('awaiting_enrollment', 'edr_active') === ['policy_applied', 'edr_active', 'succeeded']);
$walk = 'awaiting_enrollment';
$allAllowed = true;
foreach (bd_deploy_reconcile_steps('awaiting_enrollment', 'edr_active') as $step) {
    $allAllowed = $allAllowed && bd_deploy_transition_allowed($walk, $step);
    $walk = $step;
}
bd_t('K2 every reconcile step is a transition the state machine already permits', $allAllowed);
bd_t('K3 policy-only evidence stops at policy_applied and never reaches succeeded',
    bd_deploy_reconcile_steps('awaiting_enrollment', 'policy_applied') === ['policy_applied']);
bd_t('K4 weaker evidence never moves a deployment backward',
    bd_deploy_reconcile_steps('policy_applied', 'awaiting_enrollment') === []
    && bd_deploy_reconcile_steps('edr_active', 'policy_applied') === []);
bd_t('K5 a matched endpoint moves reboot_required forward',
    bd_deploy_reconcile_steps('reboot_required', 'awaiting_enrollment') === ['awaiting_enrollment']);
bd_t('K6 edr_active with active evidence closes as succeeded',
    bd_deploy_reconcile_steps('edr_active', 'edr_active') === ['succeeded']);
bd_t('K7 agent-owned states are never advanced by provider evidence',
    bd_deploy_reconcile_steps('installing', 'edr_active') === []
    && bd_deploy_reconcile_steps('verified', 'edr_active') === []
    && bd_deploy_reconcile_steps('requested', 'edr_active') === []);
bd_t('K8 terminal states are never reopened',
    bd_deploy_reconcile_steps('succeeded', 'edr_active') === []
    && bd_deploy_reconcile_steps('failed', 'edr_active') === []
    && bd_deploy_reconcile_steps('unknown', 'edr_active') === []);
bd_t('K9 reconcile reasons are their own vocabulary, distinct from agent outcomes',
    array_intersect(bd_deploy_reconcile_reasons(), bd_deploy_outcome_codes()) === []
    && bd_deploy_reconcile_reason('succeeded') === 'provider_confirmed'
    && bd_deploy_reconcile_reason('edr_active') === 'provider_edr_active'
    && bd_deploy_reconcile_reason('policy_applied') === 'provider_policy_applied'
    && bd_deploy_reconcile_reason('awaiting_enrollment') === 'provider_enrolled');
bd_t('K10 only provider-side live states and a computer that needs a check are reconciled',
    bd_deploy_reconcile_states() === ['pending_verification', 'reboot_required', 'awaiting_enrollment', 'policy_applied', 'edr_active', 'modules_active']);

/* ── K2. an unclear result is a question, never "failed" and never free to start again ── */
$decide = static fn(string $state, string $code, bool $checked = false, bool $delivered = true, string $reason = '', bool $finished = false): ?array => bd_deploy_report_decision(
    ['state' => $state, 'state_reason' => $reason, 'link_delivered_at' => $delivered ? '2026-12-22 10:00:00' : null], $code,
    ['checked' => $checked, 'finished' => $finished || in_array($state, ['reboot_required', 'awaiting_enrollment'], true),
        'disputed' => in_array($reason, ['already_installed', 'report_conflict'], true)]);
foreach (['already_installed', 'unknown_error', 'installer_timeout'] as $code) {
    bd_t("K11 $code after a delivered link needs a check", $decide('installing', $code, true) === ['pending_verification', $code]);
    // "Already installed" is what the computer itself found, before it asked for a link.
    bd_t("K12 $code without a delivered link",
        $decide('authorized', $code, false, false) === [$code === 'already_installed' ? 'pending_verification' : 'failed', $code]);
}
bd_t('K12a a second run without the link cannot end the run that has it',
    $decide('delivered', 'link_unavailable') === ['pending_verification', 'delivery_unconfirmed']
    && $decide('authorized', 'link_unavailable', false, false) === ['failed', 'link_unavailable']);
foreach (['downloading', 'verified', 'installing', 'reboot_required', 'awaiting_enrollment', 'pending_verification', 'policy_applied'] as $state) {
    bd_t("K12b no link reported while $state changes nothing", $decide($state, 'link_unavailable', true) === null);
}
bd_t('K12c a failure that fits what was recorded is final',
    $decide('downloading', 'download_failed') === ['failed', 'download_failed']
    && $decide('installing', 'installer_exit_nonzero', true) === ['failed', 'installer_exit_nonzero']
    && $decide('pending_verification', 'installer_exit_nonzero', true, true, 'result_missing') === ['failed', 'installer_exit_nonzero']);
foreach ([['installing', 'download_failed', true, ''], ['pending_verification', 'signer_not_allowed', true, 'result_missing'],
    ['awaiting_enrollment', 'installer_exit_nonzero', true, ''], ['reboot_required', 'download_failed', true, ''],
    ['pending_verification', 'installer_exit_nonzero', false, 'already_installed'], ['edr_active', 'installer_exit_nonzero', true, '']] as [$state, $code, $checked, $reason]) {
    bd_t("K12d $code while $state contradicts the record", $decide($state, $code, $checked, true, $reason) === ['pending_verification', 'report_conflict']);
}
bd_t('K12e nothing unclear undoes a finished installer', $decide('awaiting_enrollment', 'already_installed', true) === null
    && $decide('reboot_required', 'unknown_error', true) === null && $decide('installing', 'ok', true) === ['awaiting_enrollment', '']
    && $decide('authorized', 'ok', false, false) === null);
foreach (['enrollment_overdue', 'customer_ownership_changed'] as $reason) {
    bd_t("K12g a finished installer stays finished after $reason",
        $decide('pending_verification', 'installer_exit_nonzero', true, true, $reason, true) === ['pending_verification', 'report_conflict']
        && $decide('pending_verification', 'download_failed', true, true, $reason, true) === ['pending_verification', 'report_conflict']
        && $decide('pending_verification', 'ok', true, true, $reason, true) === null);
}
bd_t('K12h canceled does not prove that a delivered installer stopped',
    $decide('installing', 'canceled', true) === ['pending_verification', 'canceled']
    && $decide('awaiting_enrollment', 'canceled', true) === ['pending_verification', 'report_conflict']
    && $decide('authorized', 'canceled', false, false) === ['canceled', 'canceled']);
bd_t('K12i a computer that needs a check gets a new reason only from a report that says something new',
    $decide('pending_verification', 'installer_timeout', true, true, 'result_missing') === ['pending_verification', 'installer_timeout']
    && $decide('pending_verification', 'unknown_error', true, true, 'installer_timeout') === null
    && $decide('pending_verification', 'already_installed', true, true, 'installer_timeout') === ['pending_verification', 'already_installed']
    && $decide('pending_verification', 'already_installed', true, true, 'already_installed') === null
    && $decide('pending_verification', 'installer_exit_nonzero', true, true, 'report_conflict') === null);
$events = static fn(array ...$rows): array => bd_deploy_history_facts(array_map(static fn(array $row): array => ['to_state' => $row[0], 'reason_code' => $row[1] ?? ''], $rows));
bd_t('K12j the whole history counts, not only the last state',
    $events(['delivered'], ['downloading']) === ['checked' => false, 'finished' => false, 'disputed' => false]
    && $events(['installing'], ['awaiting_enrollment'], ['pending_verification', 'enrollment_overdue']) === ['checked' => true, 'finished' => true, 'disputed' => false]
    && $events(['pending_verification', 'installer_timeout']) === ['checked' => true, 'finished' => false, 'disputed' => false]
    && $events(['pending_verification', 'already_installed'], ['pending_verification', 'delivery_unconfirmed'])['disputed'] === true);
bd_t('K12k after a delivered link only a fitting failure or a person ends an installation',
    bd_deploy_failure_proven('download_failed', $events(['downloading'])) && !bd_deploy_failure_proven('download_failed', $events(['verified']))
    && bd_deploy_failure_proven('installer_exit_nonzero', $events(['installing'])) && !bd_deploy_failure_proven('installer_exit_nonzero', $events(['awaiting_enrollment']))
    && bd_deploy_failure_proven('staff_not_installed', $events(['awaiting_enrollment'], ['pending_verification', 'report_conflict']))
    && array_filter(['installer_timeout', 'unknown_error', 'link_unavailable', 'canceled', 'already_installed', 'customer_ownership_changed', ''],
        static fn(string $reason): bool => bd_deploy_failure_proven($reason, $events(['delivered']))) === []);
bd_t('K12f only the outcome code of a job result is kept',
    bd_deploy_job_output('outcome=ok — https://cloud.example.invalid/private?ticket=abc') === 'outcome=ok'
    && bd_deploy_job_output('outcome=secret_thing') === 'outcome=unknown_error'
    && bd_deploy_job_output('https://cloud.example.invalid/private') === 'The computer sent no Bitdefender outcome.');
bd_t('K13 a computer that needs a check stays reserved', !in_array('pending_verification', bd_deploy_terminal_states(), true));
foreach (['authorized', 'link_acquired', 'delivered', 'downloading', 'verified', 'installing', 'reboot_required', 'awaiting_enrollment', 'pending_verification'] as $from) {
    bd_t("K14 $from can need a check", bd_deploy_transition_allowed($from, 'pending_verification'));
}
foreach (['authorized', 'link_acquired', 'delivered', 'installing', 'policy_applied', 'succeeded'] as $to) {
    bd_t("K15 a computer that needs a check never returns to $to", !bd_deploy_transition_allowed('pending_verification', $to));
}
foreach ([...bd_deploy_recovery_reasons(), 'customer_authorization_changed', 'customer_ownership_changed', 'customer_mapping_changed',
    'customer_request_changed', 'customer_package_changed'] as $code) {
    bd_t("K16 $code is a reason an event may carry", bd_deploy_event_reason($code) === $code);
}

/* ── L. asking when unsure: the choices a person may confirm ───────────────────────── */
$endpointRef2 = 'ep_' . str_repeat('d', 32);
$twin = array_replace($exact, ['endpoint_ref' => $endpointRef2, 'fqdn' => 'rpm-dc1.other.test']);
$choices = bd_deploy_match_choices($agentForMatch, [$exact, $twin]);
bd_t('L1 two computers with the same name are both offered as choices',
    array_column($choices, 'endpoint_ref') === [$endpointRef, $endpointRef2]);
bd_t('L2 a listed choice can be confirmed',
    bd_deploy_match_confirmable($agentForMatch, [$exact, $twin], $endpointRef2) === true);
bd_t('L3 a valid reference that is not a choice cannot be confirmed',
    bd_deploy_match_confirmable($agentForMatch, [$exact, $twin], 'ep_' . str_repeat('e', 32)) === false
    && bd_deploy_match_confirmable($agentForMatch, [$exact, $twin], 'not-a-ref') === false
    && bd_deploy_match_confirmable($agentForMatch, [$exact, $twin], null) === false);
bd_t('L4 when the rule is already confident there is nothing to confirm',
    bd_deploy_match_confirmable($agentForMatch, [$exact], $endpointRef) === false
    && bd_deploy_match_choices($agentForMatch, [$exact]) === []);
bd_t('L5 with no candidates there is nothing to confirm',
    bd_deploy_match_confirmable($agentForMatch, [], $endpointRef) === false);
bd_t('L6 a computer already linked to another agent is never a choice',
    bd_deploy_match_choices($agentForMatch, [
        $exact, array_replace($twin, ['milepost_linked' => true, 'milepost_agent_id' => 99]),
    ]) === []);
$dnsOnly = array_replace($exact, ['endpoint_ref' => $endpointRef2, 'name' => 'WS-OLD-NAME']);
$mixed = bd_deploy_match_choices($agentForMatch, [$exact, $dnsOnly]);
bd_t('L7 a name/DNS disagreement is offered with its basis so a person can judge it',
    array_column($mixed, 'basis', 'endpoint_ref') === [$endpointRef => 'name', $endpointRef2 => 'fqdn']
    && $mixed[0]['name'] === 'RPM-DC1' && $mixed[1]['fqdn'] === 'rpm-dc1.example.test');
bd_t('L8 a choice never carries more than the reference, the two names and the basis',
    array_keys($mixed[0]) === ['endpoint_ref', 'name', 'fqdn', 'basis']);
bd_t('L9 the confidence rule still reads the same candidates (refactor kept H intact)',
    bd_deploy_match_confidence($agentForMatch, [$exact, $twin])['confidence'] === 'low'
    && bd_deploy_match_confidence($agentForMatch, [$exact, $dnsOnly])['confidence'] === 'low');

/* ── M. what an event may say ───────────────────────────────────────────────────────── */
bd_t('M1 agent outcome codes are valid event reasons', bd_deploy_event_reason('installer_timeout') === 'installer_timeout');
bd_t('M2 reconcile reasons are valid event reasons',
    bd_deploy_event_reason('provider_confirmed') === 'provider_confirmed'
    && bd_deploy_event_reason('endpoint_matched') === 'endpoint_matched'
    && bd_deploy_event_reason('match_confirmed') === 'match_confirmed');
bd_t('M3 anything else is blanked, never stored', bd_deploy_event_reason('https://cloud.test/x.exe') === ''
    && bd_deploy_event_reason('') === '');
bd_t('M4 a person-confirmed link is its own match confidence, distinct from a guess',
    bd_deploy_match_confidences() === ['high', 'low', 'none', 'confirmed']);

/* ── N. the ledger's own links outrank the provider's mapping flag (which is off) ───── */
$endpointRef3 = 'ep_' . str_repeat('f', 32);
$stranger = array_replace($exact, ['endpoint_ref' => $endpointRef3, 'name' => 'SOMETHING-ELSE', 'fqdn' => '']);
$ledger = [
    ['agent_id' => 99, 'endpoint_ref' => $endpointRef],   // another agent's deployment already owns E
    ['agent_id' => 41, 'endpoint_ref' => $endpointRef3],  // this agent's earlier deployment recorded F
];
$applied = bd_deploy_apply_ledger_links([$exact, $twin, $stranger], $ledger, 41);
bd_t('N1 an endpoint another agent already claimed in the ledger is never a candidate',
    bd_deploy_match_confidence($agentForMatch, bd_deploy_apply_ledger_links([$exact], [['agent_id' => 99, 'endpoint_ref' => $endpointRef]], 41))['confidence'] === 'none');
bd_t('N2 an endpoint this agent recorded before is the answer whatever its name says now',
    bd_deploy_match_confidence($agentForMatch, bd_deploy_apply_ledger_links([$stranger], [['agent_id' => 41, 'endpoint_ref' => $endpointRef3]], 41))
        === ['confidence' => 'high', 'endpoint_ref' => $endpointRef3]);
bd_t('N3 unrelated endpoints pass through untouched and the claimed one is gone',
    array_column($applied, 'endpoint_ref') === [$endpointRef2, $endpointRef3]
    && $applied[0] === $twin
    && $applied[1]['milepost_linked'] === true && $applied[1]['milepost_agent_id'] === 41);
bd_t('N4 a claimed endpoint cannot be offered as a choice or confirmed',
    bd_deploy_match_choices($agentForMatch, bd_deploy_apply_ledger_links([$exact, $twin], [['agent_id' => 99, 'endpoint_ref' => $endpointRef]], 41)) === []
    && bd_deploy_match_confirmable($agentForMatch, bd_deploy_apply_ledger_links([$exact, $twin], [['agent_id' => 99, 'endpoint_ref' => $endpointRef]], 41), $endpointRef) === false);
bd_t('N5 an empty ledger changes nothing',
    bd_deploy_apply_ledger_links([$exact, $twin], [], 41) === [$exact, $twin]);
bd_t('N6 a malformed ledger row is ignored rather than trusted',
    bd_deploy_apply_ledger_links([$exact], [['agent_id' => 'x', 'endpoint_ref' => $endpointRef], ['endpoint_ref' => 'junk']], 41) === [$exact]);

/* ── O. when Milepost itself cannot be sure, a name match is never "high" ──────────── */
bd_t('O1 a single exact name match is only low when another Milepost agent shares the hostname or the listing may be incomplete',
    bd_deploy_match_confidence($agentForMatch, [$exact], true) === ['confidence' => 'low', 'endpoint_ref' => null]
    && bd_deploy_match_confidence($agentForMatch, [$exact], false) === ['confidence' => 'high', 'endpoint_ref' => $endpointRef]);
bd_t('O2 the one candidate is then offered as a choice a person can confirm',
    array_column(bd_deploy_match_choices($agentForMatch, [$exact], true), 'endpoint_ref') === [$endpointRef]
    && bd_deploy_match_confirmable($agentForMatch, [$exact], $endpointRef, true) === true
    && bd_deploy_match_choices($agentForMatch, [$exact], false) === []);
bd_t('O3 an endpoint the ledger already attributes to this agent stays the answer even then',
    bd_deploy_match_confidence($agentForMatch, [array_replace($exact, ['milepost_linked' => true, 'milepost_agent_id' => 41])], true)
        === ['confidence' => 'high', 'endpoint_ref' => $endpointRef]);
bd_t('O4 nothing plausible is still none, not low',
    bd_deploy_match_confidence($agentForMatch, [], true)['confidence'] === 'none'
    && bd_deploy_match_confidence($agentForMatch, [array_replace($exact, ['name' => 'OTHER', 'fqdn' => 'other.example.test'])], true)['confidence'] === 'none');
bd_t('O5 an autolink is refused whenever the rule had to ask',
    bd_deploy_match_autolink(bd_deploy_match_confidence($agentForMatch, [$exact], true)) === false);

/* ── P. the deploy identity actually SENDS the installation-link request ───────────── */
// The first canary (2026-09-13) failed here: the deploy config carried can_mutate=false, the
// request helper refused every POST for such a config, and the link request never left the
// portal. The response-handling tests above could not see it. This one drives the real client
// through a capturing transport.
$sentRequests = [];
$linkTransport = static function (string $url, array $headers, int $timeout, int $maxBytes, string $method = 'GET', string $body = '') use (&$sentRequests, $wirePackage): array {
    $sentRequests[] = ['url' => $url, 'method' => $method, 'body' => $body];
    return ['status' => 200, 'body' => json_encode([
        'package' => $wirePackage,
        'installation_link' => 'https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[t].exe',
    ], JSON_UNESCAPED_SLASHES), 'error' => ''];
};
$issued = mp_security_gateway_installation_link('8west', $packageRef, ['id' => 7, 'role' => 'admin'],
    'bd-deploy-000000000002', 'corr-' . str_repeat('a', 32), 'INSTALL BITDEFENDER', $deployConfig, $linkTransport);
bd_t('P1 the deploy identity sends the installation-link POST and gets the link back',
    ($issued['ok'] ?? false) === true
    && count($sentRequests) === 1
    && $sentRequests[0]['method'] === 'POST'
    && str_ends_with($sentRequests[0]['url'], '/packages/' . $packageRef . '/installation-link')
    && ($issued['data']['installation_link'] ?? '') !== '');
$sentBody = json_decode($sentRequests[0]['body'] ?? '{}', true);
bd_t('P2 the request names the human actor, the typed confirmation and both intents',
    ($sentBody['actor']['role'] ?? '') === 'admin' && ($sentBody['actor']['id'] ?? '') === '7'
    && ($sentBody['confirmation'] ?? '') === 'INSTALL BITDEFENDER'
    && ($sentBody['idempotency_key'] ?? '') === 'bd-deploy-000000000002'
    && str_starts_with((string)($sentBody['correlation_id'] ?? ''), 'corr-'));
$sentRequests = [];
$techIssued = mp_security_gateway_installation_link('8west', $packageRef, ['id' => 9, 'role' => 'tech'],
    'bd-deploy-000000000003', 'corr-' . str_repeat('b', 32), 'INSTALL BITDEFENDER', $deployConfig, $linkTransport);
$techBody = json_decode($sentRequests[0]['body'] ?? '{}', true);
bd_t('P2b technician identity is preserved in the signed request', $techIssued['ok'] && $techBody['actor'] === ['type' => 'milepost_user', 'id' => '9', 'role' => 'tech']);
bd_t('E3b technician cannot bypass a disabled gate', !bd_deploy_role_allowed(['id' => 9, 'role' => 'tech'], $base));
bd_t('E3c role without a human identity is refused', !bd_deploy_role_allowed(['role' => 'tech'], $deployConfig));
$sentRequests = [];
$refused = mp_security_gateway_request('8west', 'endpoint_action', mp_security_gateway_deploy_config($deployConfig),
    $linkTransport, null, null, $endpointRef, ['anything' => true]);
bd_t('P3 the deploy identity is still refused every other mutation, before any request is sent',
    ($refused['error'] ?? '') === 'route_not_allowed' && $sentRequests === []);
$sentRequests = [];
$readerRefused = mp_security_gateway_request('8west', 'installation_link', mp_security_gateway_config($deployConfig),
    $linkTransport, null, null, $packageRef, ['anything' => true]);
bd_t('P4 the read identity can never send the installation-link POST',
    ($readerRefused['error'] ?? '') === 'route_not_allowed' && $sentRequests === []);
bd_t('P5 the deploy config still cannot mutate in general',
    (mp_security_gateway_deploy_config($deployConfig)['can_mutate'] ?? null) === false
    && (mp_security_gateway_deploy_config($deployConfig)['post_routes'] ?? null) === ['installation_link']);

/* ── Q. agent reports walk the agent-side ladder in the agent's own order ─────────────── */
// The canary (2026-09-13 05:47) reported "downloading" before its link exchange (row still
// authorized → rightly refused), then "verified" and "installing" with "downloading" never
// recorded → refused by the one-step map, and the final outcome would have been refused too.
$pairwise = static function (string $from, array $steps): bool {
    foreach ($steps as $to) { if (!bd_deploy_transition_allowed($from, $to)) return false; $from = $to; }
    return true;
};
bd_t('Q1 a final outcome from delivered walks every implied step to awaiting_enrollment',
    bd_deploy_agent_steps('delivered', 'awaiting_enrollment') === ['downloading', 'verified', 'installing', 'awaiting_enrollment']
    && $pairwise('delivered', bd_deploy_agent_steps('delivered', 'awaiting_enrollment')));
bd_t('Q2 a later stage walks the skipped ones; a repeat or earlier stage is a no-op',
    bd_deploy_agent_steps('delivered', 'verified') === ['downloading', 'verified']
    && bd_deploy_agent_steps('installing', 'installing') === []
    && bd_deploy_agent_steps('verified', 'downloading') === []);
bd_t('Q3 a stage reported before the link was delivered is still refused',
    bd_deploy_agent_steps('authorized', 'downloading') === []
    && bd_deploy_agent_steps('link_acquired', 'verified') === []
    && bd_deploy_agent_steps('requested', 'awaiting_enrollment') === []);
bd_t('Q4 reboot_required is reached the same way',
    bd_deploy_agent_steps('installing', 'reboot_required') === ['reboot_required']
    && bd_deploy_agent_steps('delivered', 'reboot_required') === ['downloading', 'verified', 'installing', 'reboot_required']
    && $pairwise('delivered', bd_deploy_agent_steps('delivered', 'reboot_required')));
bd_t('Q5 containment targets are direct from any live state and never from a terminal one',
    bd_deploy_agent_steps('delivered', 'failed') === ['failed']
    && bd_deploy_agent_steps('installing', 'unknown') === ['unknown']
    && bd_deploy_agent_steps('authorized', 'failed') === ['failed']
    && bd_deploy_agent_steps('succeeded', 'failed') === []
    && bd_deploy_agent_steps('failed', 'canceled') === []);
bd_t('Q6 an agent report can never walk onto a provider-side state',
    bd_deploy_agent_steps('delivered', 'policy_applied') === []
    && bd_deploy_agent_steps('installing', 'edr_active') === []
    && bd_deploy_agent_steps('installing', 'succeeded') === []
    && bd_deploy_agent_steps('awaiting_enrollment', 'succeeded') === []);
bd_t('Q7 the agent ladder is exactly the four agent-side states after the link',
    bd_deploy_agent_ladder() === ['delivered', 'downloading', 'verified', 'installing']);

/* ── R. a finished job is the agent's own final report ─────────────────────────────── */
bd_t('R1 a done job with outcome=ok reports ok',
    bd_deploy_outcome_from_job(['status' => 'done', 'exit_code' => 0, 'output' => 'outcome=ok — Bitdefender installed.']) === 'ok');
bd_t('R2 an errored job with a coded outcome reports that code',
    bd_deploy_outcome_from_job(['status' => 'error', 'exit_code' => 1, 'output' => 'outcome=installer_exit_nonzero — The installer exited 1.']) === 'installer_exit_nonzero'
    && bd_deploy_outcome_from_job(['status' => 'done', 'exit_code' => 3010, 'output' => 'outcome=reboot_required reboot_pending=true']) === 'reboot_required');
bd_t('R3 a job still running or queued reports nothing',
    bd_deploy_outcome_from_job(['status' => 'running', 'output' => 'outcome=ok']) === null
    && bd_deploy_outcome_from_job(['status' => 'queued', 'output' => '']) === null);
bd_t('R4 output that is not an outcome line reports nothing; a coded but unknown outcome collapses safely',
    bd_deploy_outcome_from_job(['status' => 'done', 'output' => 'Installed successfully']) === null
    && bd_deploy_outcome_from_job(['status' => 'done', 'output' => '']) === null
    && bd_deploy_outcome_from_job(['status' => 'done', 'output' => 'outcome=weird_thing — x']) === 'unknown_error');
bd_t('R5 a job output can never smuggle a link into an outcome',
    bd_deploy_outcome_from_job(['status' => 'done', 'output' => 'outcome=https://cloud.test/setupdownloader_[t].exe']) === 'unknown_error');

echo "\n" . ($FAIL === 0 ? 'BITDEFENDER PHASE 2D TESTS PASSED' : 'BITDEFENDER PHASE 2D TESTS FAILED')
    . " ($PASS pass, $FAIL fail)\n";
exit($FAIL === 0 ? 0 : 1);
