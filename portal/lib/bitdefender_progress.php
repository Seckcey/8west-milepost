<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_deploy.php';
require_once __DIR__ . '/bitdefender_workspace.php';

// Progress can lack detail without the installation being refused.
function bd_deploy_outcome_text(string $code): string
{
    return bd_deploy_known_text($code) ?? 'No further installation details are available.';
}

// Share one sentence for every known installation outcome or refusal.
function bd_deploy_known_text(string $code): ?string
{
    return match ($code) {
        'ok' => 'The installer finished without reporting an error.',
        'endpoint_matched', 'match_confirmed' => 'Milepost linked the computer to its Bitdefender record.',
        'provider_enrolled' => 'Bitdefender lists this computer.',
        'provider_policy_applied' => 'Bitdefender applied the protection policy.',
        'provider_edr_active' => 'Bitdefender confirmed that EDR is active on this computer.',
        'provider_modules_confirmed' => 'Bitdefender confirmed the selected protection modules.',
        'provider_confirmed' => 'Bitdefender confirmed protection for this computer.',
        'already_installed' => 'The computer reported that Bitdefender was already on it.',
        'link_unavailable' => 'The computer could not get the installer link. Nothing was installed.',
        'not_started' => 'The installation never reached the installer, so nothing was installed. You can start it again.',
        'result_missing' => 'Milepost sent the installer link, but the computer never said what happened.',
        'delivery_unconfirmed' => 'Milepost sent the installer link, but the computer says it never arrived.',
        'report_conflict' => 'The computer sent reports about this installation that contradict each other.',
        'enrollment_overdue' => 'The installer finished, but Bitdefender has not confirmed this computer for a day. It may still need a restart.',
        'record_gone' => 'Bitdefender no longer lists this computer.',
        'record_rejected' => 'Your team said the Bitdefender record that confirmed this installation is not this computer.',
        'staff_not_installed' => 'Your team checked this computer: Bitdefender is not installed.',
        'download_failed' => 'The computer could not download the installer.',
        'download_too_large' => 'The installer exceeded the download size limit.',
        'signature_untrusted_or_invalid' => 'The computer could not verify the installer signature.',
        'signer_not_allowed' => 'The installer was not signed by an approved publisher.',
        'installer_exit_nonzero' => 'The installer stopped with an error.',
        'installer_timeout' => 'The installer did not finish within the time limit.',
        'reboot_required' => 'Restart the computer to finish installation.',
        'prerequisite_missing' => 'The computer is missing a component required by the installer.',
        'incompatible_security_software' => 'Other security software on this computer prevents installation.',
        'insufficient_disk_space' => 'Free up disk space before installing Bitdefender.',
        'another_install_in_progress' => 'Wait for the other installation on this computer to finish.',
        'canceled' => 'The computer reported that the installation was canceled.',
        'unknown_error' => 'The computer reported an unidentified installation error.',
        'role_not_allowed' => 'Only an admin or technician can install Bitdefender on a computer.',
        'confirmation_mismatch' => 'The installation was not confirmed. Open the page again and press the confirm button.',
        'package_ref_invalid' => 'Choose an installation package.',
        'package_not_offered' => 'That installation package is no longer offered. Refresh the page and choose again.',
        'tenant_not_enabled' => 'Bitdefender installation is not enabled for this account.',
        'form_invalid' => 'The installation form could not be verified. Review the installation again.',
        'already_protected' => 'Bitdefender is already installed, so Milepost will not install it again.',
        'record_elsewhere' => 'Bitdefender still lists a computer that may be this one, but not under this client. Check its current and previous names in Bitdefender. If you cannot identify the record, contact 8 West IT.',
        'record_unread' => 'Milepost could not check this computer\'s earlier Bitdefender record, so it cannot install yet. Try again shortly. If you still see this, contact 8 West IT.',
        'provider_evidence_stale' => 'Bitdefender information about this computer is out of date, so Milepost cannot tell whether it is already protected. Wait for the next sync.',
        'provider_evidence_unknown' => 'Bitdefender has not reported on this computer yet, so Milepost cannot tell whether it is already protected.',
        'deployment_in_flight' => 'An earlier Bitdefender installation on this computer is still running or needs a check, so no other one can start.',
        'capability_missing' => 'This computer has not reported Bitdefender installation support. It needs agent 1.25.2 or newer for a supported installation.',
        'no_package_available' => 'Bitdefender has no installation package for this client yet. Create one in GravityZone or in Protection, then refresh.',
        'customer_company_not_linked' => 'This client is not linked to a Bitdefender company, or the link needs review. An admin links it in Protection.',
        'customer_gateway_unavailable' => 'Milepost could not reach Bitdefender for this client right now. Try again shortly.',
        'customer_gateway_busy' => 'Milepost is already checking Bitdefender for this client. Try again in a minute.',
        'customer_gateway_slow' => 'Bitdefender took too long to answer for this client. Try again in a minute.',
        'match_needs_answer' => 'Bitdefender already lists a computer with this name. Answer whether it is this computer before installing.',
        'customer_deployment_not_connected' => 'Client installation is not connected yet. The existing account package cannot be used for this client.',
        'customer_evidence_unavailable' => 'Current client packages and computer evidence are unavailable. Verify the client connection and deployment storage, then refresh.',
        'customer_ownership_changed' => 'This computer was moved or archived. Review its current client before starting another installation.',
        'customer_mapping_changed', 'customer_request_changed' => 'The client connection or its packages changed. An approval from before that no longer counts.',
        'customer_package_changed' => 'The Bitdefender packages of this client changed, or two of them have the same name. Check them in GravityZone.',
        'customer_authorization_changed' => 'The requesting operator no longer has permission to install.',
        'agent_version_unsupported' => 'The Milepost agent on this computer is too old to install Bitdefender. It needs 1.25.2 or newer. Update it first.',
        'platform_not_allowed', 'unknown_platform' => 'Milepost installs Bitdefender on Windows only.',
        'endpoint_archived' => 'This computer is archived.',
        'unknown_job_type' => 'This computer does not support the requested installation.',
        'review_changed' => 'The client connection, the package, the name of this computer or an answer about it changed. Review the installation again.',
        'review_expired' => 'That review expired. Reviews last 15 minutes. Review the installation again.',
        'benefit_refused' => 'The request for included protection was refused.',
        'replacement_requires_preparation' => 'Record the replacement computer before installing its protection.',
        'replacement_not_included' => 'This replacement does not qualify for included protection.',
        'group_none' => 'No computer was ticked, so nothing was installed. Tick at least one.',
        'group_too_many' => 'Choose at most 10 computers at a time.',
        'group_other_client' => 'This computer does not belong to this client.',
        'group_server' => 'This is a Windows server, or Milepost can\'t tell which Windows it runs. Installing on a server from Milepost has not been tested yet, so review it by itself.',
        'group_included' => 'A request for included protection or a replacement names this computer. Review it by itself.',
        'group_old_record' => 'Bitdefender has an earlier record of this computer that must be looked up first. Review it by itself.',
        'create_failed' => 'Milepost could not save this installation request. Check its progress before you try again.',
        default => null,
    };
}

/** Only here is a missing part news: before a restart it is not, and an installation in question needs a person first. */
const BD_MISSING_PARTS_STATES = ['awaiting_enrollment', 'policy_applied', 'edr_active', 'modules_active'];

/** Name the parts bd_customer_missing_parts() found. Empty when there are none. */
function bd_missing_parts_text(array $parts): string
{
    $names = static fn(array $keys): string => implode(', ', array_map(static fn(string $key): string => mp_bd_workspace_module_labels()[$key], $keys));
    $text = [];
    if ($parts['off'] !== []) $text[] = 'Bitdefender is on this computer, but these parts of the package are still off: ' . $names($parts['off']) . '. Right after an installation this can take a few minutes. If they stay off, turn them on in GravityZone.';
    if ($parts['unreported'] !== []) $text[] = 'Bitdefender has not reported these parts yet: ' . $names($parts['unreported']) . '.';
    return implode(' ', $text);
}

// List progress step keys and their display labels in order.
function bd_progress_steps(): array
{
    return [
        'requested' => 'Requested', 'picked_up' => 'Picked up by the computer',
        'downloading' => 'Downloading the installer', 'verified' => 'Installer checked',
        'installing' => 'Installing', 'awaiting' => 'Waiting for Bitdefender to confirm',
        'protected' => 'Installation verified',
    ];
}

function bd_progress_step(string $state): string
{
    return match ($state) {
        'link_acquired', 'delivered' => 'picked_up',
        'downloading', 'verified', 'installing' => $state,
        'reboot_required', 'awaiting_enrollment', 'pending_verification', 'policy_applied', 'edr_active', 'modules_active' => 'awaiting',
        'succeeded' => 'protected',
        default => 'requested',
    };
}

// Project the deployment, its history and computer availability into safe display fields.
function bd_progress_view(?array $deployment, array $events, array $agentRow, int $now, string $waitReason = ''): array
{
    $seen = $agentRow['last_seen_at'] ?? null;
    $view = ['found' => $deployment !== null, 'deployment' => null, 'steps' => [], 'events' => [],
        'computer' => ['online' => $seen !== null && strtotime($seen . ' UTC') >= $now - 120, 'last_seen_at' => $seen],
        'step_seconds' => 0];
    if ($deployment === null) return $view;

    $state = $deployment['state'];
    if (!in_array($state, bd_deploy_states(), true)) $state = 'unknown';
    $final = in_array($state, bd_deploy_terminal_states(), true);
    $failed = $final && $state !== 'succeeded';
    $current = bd_progress_step($failed ? ($events[0]['from_state'] ?? '') : $state);
    $labels = bd_progress_steps();
    $texts = ['failed' => 'Installation failed', 'unknown' => 'Installation result unknown',
        'canceled' => 'Installation canceled', 'reboot_required' => 'A restart is required to finish installation',
        'pending_verification' => 'Milepost needs to check this computer'];
    $waiting = $state === 'authorized' && $waitReason !== '';
    $reason = $waiting ? $waitReason : $deployment['state_reason'] ?? '';
    $why = $reason === '' ? '' : bd_deploy_outcome_text($reason);
    // Milepost tries again by itself, and the window says so. Nobody else has to, and the approval still counts.
    if ($waiting) $why = (string)preg_replace('/ (?:Try again|An approval) [^.]*\.$/', '', $why);
    $package = (string)$deployment['package_name'];
    if (preg_match('~://|www\.~i', $package)) $package = '';
    $view['deployment'] = [
        'id' => (int)$deployment['id'], 'state' => $state, 'state_text' => $texts[$state] ?? $labels[$current],
        'reason_text' => $why, 'package_name' => $package, 'waiting' => $waiting,
        'created_at' => $deployment['created_at'], 'updated_at' => $deployment['updated_at'],
        'final' => $final, 'failed' => $failed,
    ];
    // History is newest first. Retain the first arrival time for states sharing a step.
    $times = [];
    foreach ($events as $event) {
        $to = $event['to_state'];
        if (!in_array($to, bd_deploy_states(), true)) continue;
        $key = bd_progress_step($to);
        if (!in_array($to, ['failed', 'canceled', 'unknown'], true)) $times[$key] = $event['occurred_at'];
        $source = in_array($event['source'], ['agent', 'portal', 'gateway', 'reconcile', 'system'], true)
            ? $event['source'] : 'system';
        $eventText = $texts[$to] ?? $labels[$key];
        if (!empty($event['reason_code'])) $eventText .= ' · ' . bd_deploy_outcome_text($event['reason_code']);
        $view['events'][] = ['at' => $event['occurred_at'], 'text' => $eventText, 'source' => $source];
    }
    $times['requested'] = $deployment['created_at'];
    $times[$current] ??= $deployment['updated_at'];
    $view['step_seconds'] = max(0, $now - strtotime($times[$current] . ' UTC'));
    $pending = false;
    // A computer that needs a check may never have downloaded or started anything: show only what was recorded.
    $unsure = ($failed ? ($events[0]['from_state'] ?? '') : $state) === 'pending_verification';
    foreach ($labels as $key => $label) {
        $status = $pending ? 'pending' : ($unsure && in_array($key, ['downloading', 'verified', 'installing'], true) && !isset($times[$key]) ? 'skipped' : 'done');
        if ($current === $key) {
            $status = $failed ? 'failed' : ($final ? 'done' : 'current');
            $pending = true;
        }
        $view['steps'][] = ['key' => $key, 'label' => $label, 'status' => $status, 'at' => $times[$key] ?? null];
    }
    return $view;
}

// Read only the computer's presence, under the already authenticated tenant.
function bd_progress_computer(PDO $pdo, int $id, int $tenant): ?array
{
    return tenant_query($pdo, 'SELECT a.id, a.last_seen_at FROM agents a
        LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
        WHERE a.id = ? AND a.tenant_id = ? AND a.is_archived = 0
          AND (a.client_id IS NULL OR c.id IS NOT NULL)', [$tenant, $id, $tenant], $tenant)->fetch() ?: null;
}
