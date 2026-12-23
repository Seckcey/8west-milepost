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

const MP_BD_COMPUTER_STATUSES = [
    'unprotected' => 'No 8 West Bitdefender', 'look' => 'Needs attention', 'installing' => 'Installing',
    'protected' => 'Protected', 'unknown' => "Can't tell",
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
    'pending_verification' => ['look', 'check_computer', "Milepost can't confirm what happened. Check the computer before anyone installs again."],
];

/** Why Milepost would refuse to install on a computer that the report does not list => status, button, sentence. */
const MP_BD_REFUSAL_STATUS = [
    'deployment_in_flight' => ['look', 'watch_progress', 'An earlier Bitdefender installation on this computer is still running or needs a check.'],
    'already_protected' => ['look', 'open_report', 'Bitdefender is already on this computer.'],
    'match_needs_answer' => ['look', 'answer', 'Bitdefender lists a computer with this name. Say whether it is this one.'],
    'customer_package_changed' => ['look', 'open_packages', "This client's packages changed, or two have the same name. Fix it in GravityZone, then try again."],
    'capability_missing' => ['unprotected', 'update_agent', 'The Milepost agent on this computer is too old to install Bitdefender.'],
    'agent_version_unsupported' => ['unprotected', 'update_agent', 'The Milepost agent on this computer is too old to install Bitdefender.'],
    'platform_not_allowed' => ['unprotected', null, 'Milepost installs Bitdefender on Windows only.'],
    'customer_company_not_linked' => ['unprotected', 'set_up_client', 'This client is not connected to Bitdefender. An admin connects it first.'],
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
 * @param ?array $installation this computer's latest installation: state and state_reason
 * @param array{report?:string,platform?:string,endpoint?:?array,online?:bool,refusal?:?string,missing_parts?:?array} $computer
 *   report: the state of the client's report; endpoint: the Bitdefender record the verdict is about, if there is one;
 *   refusal: why Milepost would not install here, if it already knows; missing_parts: what bd_customer_missing_parts() found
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
    $noReport = MP_BD_REFUSAL_STATUS['customer_evidence_unavailable'];
    $why = $verdict['why'] ?? $noReport[2];
    switch ($verdict['key'] ?? null) {
        case 'protected':
            return ['protected', 'open_report', 'Bitdefender reports this computer is protected and up to date.'];
        case 'look':
            // Milepost asks only about the computer's own name. A shared display name is a hint without a question.
            if (!empty($verdict['name_only'])) return $refusal === 'match_needs_answer' ? MP_BD_REFUSAL_STATUS[$refusal] : ['look', 'open_computer', $why];
            return mp_bd_computer_look_row($why, $computer['endpoint'] ?? null, $report);
        case 'unprotected':
            if (in_array($platform, ['macos', 'linux'], true)) return MP_BD_REFUSAL_STATUS['platform_not_allowed'];
            if ($platform !== 'windows') return MP_BD_REFUSAL_STATUS['unknown_platform'];
            if ($report === 'not_connected') return MP_BD_REFUSAL_STATUS['customer_company_not_linked'];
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
function mp_bd_computer_look_row(string $why, ?array $endpoint, string $report): array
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
        return ['look', 'open_report', $why . ' Check the licence in GravityZone.'];
    }
    return ['look', 'open_report', preg_replace('/ Open the report\.$/D', '', $why) . ' Open the report to see what to do.'];
}
