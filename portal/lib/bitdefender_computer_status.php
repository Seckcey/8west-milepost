<?php
declare(strict_types=1);
/**
 * One computer in the list: its status, one sentence and at most one button. PURE and for showing only.
 *
 * An installation that is still open decides. Otherwise the report does, and Milepost's own reason not to install
 * only refines "no Bitdefender". Nothing here turns "can't tell" into "no Bitdefender", and nothing allows an
 * installation: that is always checked live.
 */
require_once __DIR__ . '/bitdefender_workspace.php';
require_once __DIR__ . '/bitdefender_progress.php';
require_once __DIR__ . '/capabilities.php';

/** The other antivirus on this computer. Windows turns Microsoft Defender off by itself, so no package decides about it. */
function bd_install_other_av(array $context): array
{
    return array_values(array_diff($context['protection']['other_av'] ?? [], ['Microsoft Defender']));
}

/** In the order of the list: what needs someone comes first. */
const MP_BD_COMPUTER_STATUSES = [
    'unprotected' => MP_BD_COMPUTER_STATES['unprotected'], 'look' => MP_BD_COMPUTER_STATES['look'], 'installing' => 'Installing',
    'protected' => MP_BD_COMPUTER_STATES['protected'], 'unknown' => MP_BD_COMPUTER_STATES['unknown'],
];

const MP_BD_COMPUTER_BUTTONS = [
    'install' => 'Install', 'update_agent' => 'Update Milepost agent', 'set_up_client' => 'Set up client', 'open_packages' => 'Open packages',
    'open_report' => 'Open report', 'check_now' => 'Check now', 'answer' => 'Answer the question', 'open_computer' => 'Open computer',
    'watch_progress' => 'Watch progress', 'check_computer' => 'Check this computer',
];

/** Open installation => status, button, sentence. After a final state the report decides. */
const MP_BD_INSTALLATION_STATUS = [
    'requested' => ['installing', 'watch_progress', 'Waiting for the computer to check in.'],
    'authorized' => ['installing', 'watch_progress', 'Waiting for the computer to check in.'],
    'link_acquired' => ['installing', 'watch_progress', 'Installing. This can take up to 30 minutes.'],
    'delivered' => ['installing', 'watch_progress', 'Installing. This can take up to 30 minutes.'],
    'downloading' => ['installing', 'watch_progress', 'Installing. This can take up to 30 minutes.'],
    'verified' => ['installing', 'watch_progress', 'Installing. This can take up to 30 minutes.'],
    'installing' => ['installing', 'watch_progress', 'Installing. This can take up to 30 minutes.'],
    'awaiting_enrollment' => ['installing', 'watch_progress', 'Installed. Waiting for Bitdefender to confirm it.'],
    'policy_applied' => ['installing', 'watch_progress', 'Installed. Waiting for Bitdefender to confirm it.'],
    'edr_active' => ['installing', 'watch_progress', 'Installed. Waiting for Bitdefender to confirm it.'],
    'modules_active' => ['installing', 'watch_progress', 'Installed. Waiting for Bitdefender to confirm it.'],
    'reboot_required' => ['look', 'open_computer', 'Restart this computer to finish the installation.'],
    'pending_verification' => ['look', 'check_computer', "Milepost can't confirm how the last installation ended. Check the computer before anyone installs again."],
];

/** Why Milepost would refuse to install on a computer that the report does not list => status, button, sentence. */
const MP_BD_REFUSAL_STATUS = [
    'deployment_in_flight' => ['look', 'watch_progress', 'An earlier Bitdefender installation on this computer is still running or needs a check.'],
    'already_protected' => ['look', 'open_report', "Bitdefender is already on this computer, but this client's report does not list it. Open the report to see what to do."],
    'match_needs_answer' => ['look', 'answer', 'Bitdefender lists a computer with this name. Say whether it is this one.'],
    'customer_package_changed' => ['look', 'open_packages', "This client's packages changed, or two have the same name. Fix it in GravityZone, then try again."],
    'capability_missing' => ['unprotected', 'update_agent', 'The Milepost agent on this computer is too old to install Bitdefender.'],
    'agent_version_unsupported' => ['unprotected', 'update_agent', 'The Milepost agent on this computer is too old to install Bitdefender.'],
    'platform_not_allowed' => ['unprotected', null, 'Milepost installs Bitdefender on Windows only.'],
    'customer_company_not_linked' => ['unprotected', 'set_up_client', 'This client is not connected to Bitdefender yet. An admin connects it in Client setup.'],
    'no_package_available' => ['unprotected', 'set_up_client', 'This client has no installation package. An admin creates one.'],
    'provider_evidence_stale' => ['unknown', 'check_now', 'Milepost has no current report for this computer.'],
    'provider_evidence_unknown' => ['unknown', 'check_now', 'Milepost has no current report for this computer.'],
    'customer_evidence_unavailable' => ['unknown', 'check_now', 'Milepost has no current report for this computer.'],
    'customer_gateway_unavailable' => ['unknown', 'check_now', "Couldn't check Bitdefender. Try again in a minute."],
    'customer_gateway_busy' => ['unknown', 'check_now', "Couldn't check Bitdefender. Try again in a minute."],
    'customer_gateway_slow' => ['unknown', 'check_now', "Couldn't check Bitdefender. Try again in a minute."],
    'unknown_platform' => ['unknown', 'open_computer', "Milepost doesn't know which system this computer runs."],
    'record_elsewhere' => ['look', 'open_computer', 'Bitdefender may list this computer under another client. Check its current and earlier names in Bitdefender.'],
    'record_unread' => ['unknown', 'check_now', "Milepost couldn't check this computer's earlier Bitdefender record. Try again shortly."],
];

/** These say nothing about the computer, so they give it no status. */
const MP_BD_REFUSALS_WITHOUT_STATUS = [
    // The answer to one click.
    'confirmation_mismatch', 'package_ref_invalid', 'package_not_offered', 'form_invalid', 'review_expired', 'review_changed', 'create_failed',
    'role_not_allowed', 'customer_authorization_changed', 'customer_ownership_changed', 'customer_mapping_changed', 'customer_request_changed',
    'benefit_refused', 'replacement_requires_preparation', 'replacement_not_included',
    // Only about installing on several at once.
    'group_none', 'group_too_many', 'group_other_client', 'group_server', 'group_included', 'group_old_record',
    // About the whole account.
    'tenant_not_enabled', 'customer_deployment_not_connected',
    // Never in the list: archived computers are left out, and the other is a programming error.
    'endpoint_archived', 'unknown_job_type',
];

/**
 * @param array $verdict what mp_bd_protection_status() says
 * @param ?array $installation this computer's latest installation: state, state_reason and updated_at
 * @param array{report?:string,checked_at?:?int,platform?:string,online?:bool,refusal?:?string,missing_parts?:?array,connections?:bool} $computer
 *   report: the state of the client's report, and checked_at when it was read; refusal: why Milepost would not install here,
 *   if it already knows; missing_parts: what bd_customer_missing_parts() found; connections: whether clients can be connected here
 * @return array{key:string,label:string,sentence:string,button:?string,notes:list<string>}
 */
function mp_bd_computer_status(array $verdict, ?array $installation, array $computer): array
{
    $state = $installation['state'] ?? null;
    $notes = [];
    if ($state !== null && !in_array($state, bd_deploy_terminal_states(), true)) {
        // Someone looks before anything else happens to a state nobody knows.
        $row = MP_BD_INSTALLATION_STATUS[$state] ?? MP_BD_INSTALLATION_STATUS['pending_verification'];
        if (in_array($state, ['requested', 'authorized'], true) && ($computer['online'] ?? true) === false) {
            $row[2] = 'This computer is offline. The installation starts when it is back.';
        }
        $missing = isset($computer['missing_parts']) ? bd_missing_parts_text($computer['missing_parts']) : '';
        if ($missing !== '' && in_array($state, BD_MISSING_PARTS_STATES, true)) $row[2] = $missing;
    } elseif ($state === 'succeeded' && in_array($verdict['key'] ?? null, ['unprotected', 'look'], true) && isset($computer['checked_at'])
        && strtotime($installation['updated_at'] . ' UTC') >= $computer['checked_at'] && ($verdict['record']['malware']['infected'] ?? '') !== 'yes') {
        // The last check was before the end of this installation, so it cannot know it. An infection is told at once.
        $row = ['installing', 'check_now', 'Installed. The next check shows whether it is protected.'];
    } else {
        $row = mp_bd_computer_report_row($verdict, $computer);
        if ($state !== null && $state !== 'succeeded' && $row[0] !== 'protected') {
            $why = bd_deploy_known_text((string)($installation['state_reason'] ?? ''));
            $notes[] = 'The last installation did not finish' . ($why === null ? '.' : ': ' . $why);
        }
        if ($row[1] === 'install' && $verdict['other_av'] !== []) $notes[] = 'Other antivirus: ' . implode(', ', $verdict['other_av']);
    }
    return ['key' => $row[0], 'label' => MP_BD_COMPUTER_STATUSES[$row[0]], 'sentence' => $row[2], 'button' => $row[1], 'notes' => $notes];
}

/** @return array{0:string,1:?string,2:string} status, button and sentence from the report */
function mp_bd_computer_report_row(array $verdict, array $computer): array
{
    $report = $computer['report'] ?? 'unavailable';
    $platform = $computer['platform'] ?? 'unknown';
    $refusal = $computer['refusal'] ?? null;
    // Only a Windows computer has a Bitdefender card on its page. For any other the report is in GravityZone alone.
    $card = $platform === 'windows';
    $noReport = MP_BD_REFUSAL_STATUS['customer_evidence_unavailable'];
    $why = $verdict['why'] ?? $noReport[2];
    switch ($verdict['key'] ?? null) {
        case 'protected':
            return ['protected', $card ? 'open_report' : null, 'Bitdefender reports this computer is protected and up to date.'];
        case 'look':
            // Milepost asks only about the computer's own name. A shared display name is a hint without a question.
            if (!empty($verdict['name_only']) && !$card) return ['look', null, 'Bitdefender lists a computer with this name. Check in GravityZone whether it is this one.'];
            if (!empty($verdict['name_only'])) return $refusal === 'match_needs_answer' ? MP_BD_REFUSAL_STATUS[$refusal] : ['look', 'open_computer', $why];
            return mp_bd_computer_look_row($why, $verdict['record'] ?? null, $report, $card);
        case 'unprotected':
            if (in_array($platform, ['macos', 'linux'], true)) return MP_BD_REFUSAL_STATUS['platform_not_allowed'];
            if ($platform !== 'windows') return MP_BD_REFUSAL_STATUS['unknown_platform'];
            if ($report === 'not_connected') {
                $row = MP_BD_REFUSAL_STATUS['customer_company_not_linked'];
                // Client setup connects nobody while company connections are switched off.
                if (!($computer['connections'] ?? true)) $row[2] = 'This client is not connected to Bitdefender. An admin connects it first.';
                return $row;
            }
            if ($refusal !== null && !in_array($refusal, MP_BD_REFUSALS_WITHOUT_STATUS, true)) return MP_BD_REFUSAL_STATUS[$refusal] ?? $noReport;
            return ['unprotected', !empty($verdict['may_install']) ? 'install' : null, "This client's Bitdefender does not list this computer."];
        default:
            return match ($report) {
                'no_client' => ['unknown', 'open_computer', 'Assign this computer to a client first.'],
                'mock' => ['unknown', 'open_computer', $why],
                'not_connected' => ['unknown', 'set_up_client', 'This client is not connected to Bitdefender, and this computer sent no current software list.'],
                default => ['unknown', 'check_now', $why],
            };
    }
}

/** What to do about a computer that needs attention. The order is that of mp_bd_protection_status(). */
function mp_bd_computer_look_row(string $why, ?array $endpoint, string $report, bool $card): array
{
    if ($endpoint === null) {
        if ($report === 'not_connected') return ['look', 'set_up_client', 'Bitdefender is on this computer, but this client is not connected to Bitdefender. An admin connects it first.'];
        return ['look', 'open_computer', "Bitdefender is on this computer, but not in this client's report. Check which company it reports to."];
    }
    $infected = ($endpoint['malware']['infected'] ?? '') === 'yes';
    // The account's own list has no detail state.
    if (!$infected && ($endpoint['detail_state'] ?? ($report === 'not_connected' ? 'complete' : 'unavailable')) !== 'complete') {
        return ['look', 'check_now', $why];
    }
    $outdated = ($endpoint['security_agent']['signatures_outdated'] ?? '') === 'yes' || !empty($endpoint['product_outdated']);
    if (!$infected && !$outdated && in_array($endpoint['license_state'] ?? '', ['expired', 'pending_authentication'], true)) {
        return ['look', $card ? 'open_report' : null, $why . ' Check the license in GravityZone.'];
    }
    $why = preg_replace('/ Open the report\.$/D', '', $why);
    return $card ? ['look', 'open_report', $why . ' Open the report to see what to do.'] : ['look', null, $why . ' Look in GravityZone to see what to do.'];
}

/** Where a button leads. Nothing happens there without a check of its own. */
function mp_bd_computer_button_url(string $button, array $agent): string
{
    $id = (int)$agent['id'];
    $clientId = (int)($agent['client_id'] ?? 0);
    $computer = 'agent.php?id=' . $id;
    return match ($button) {
        'install', 'answer' => bd_customer_install_url($clientId, $id),
        'update_agent' => $computer . '&tab=details#agent-update',
        'set_up_client' => mp_bd_workspace_url('setup', $clientId),
        'open_packages' => mp_bd_workspace_url('products', $clientId),
        'check_now' => mp_bd_workspace_url('computers', $clientId) . '#check-now',   // bitdefender-saved.js asks at once
        'watch_progress' => 'bitdefender_progress_view.php?id=' . $id,
        // Only a client's Windows computer has a Bitdefender card.
        'open_report', 'open_computer', 'check_computer' => $computer
            . ($clientId > 0 && mp_agent_platform($agent) === 'windows' ? '&tab=actions#bitdefender-deploy' : ''),
    };
}
