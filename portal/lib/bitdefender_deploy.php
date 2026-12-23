<?php
declare(strict_types=1);
/**
 * Milepost — Phase 2D Bitdefender Endpoint Security Tools deployment (PURE).
 *
 * Milepost owns the deployment ledger (founder ruling, 2026-09-11); the Security Gateway owns
 * the provider credential, the company/package identifiers, the installation link, and the
 * final "is this endpoint really protected" verdict. Nothing in this file talks to a provider,
 * a database, or a session: it is the closed vocabulary and the decision logic that the page,
 * the API endpoint and the tests all share, so there is one definition of each rule.
 *
 * Design doc: docs/PHASE_6_1F_BITDEFENDER_PHASE_2D_DEPLOYMENT.md.
 *
 * Three rules carried from the Phase 2A review and worth restating here, because every function
 * below exists to keep one of them true:
 *  - An installer that exits 0 is not a protected endpoint. Only GravityZone's own evidence
 *    closes a deployment, so no transition reaches `succeeded` from an agent-side state.
 *  - "The provider did not say" is not "no". Unknown protection evidence blocks a deployment
 *    instead of authorizing a reinstall over a working product.
 *  - A refusal is a bounded code, never provider or agent text. Agent output can contain the
 *    private installer URL, so it never becomes part of a stored reason.
 */
require_once __DIR__ . '/capabilities.php';

/** The exact phrase the confirm button sends and the Gateway requires. Nobody types it. Deliberately not the Quick Scan phrase. */
function bd_deploy_confirmation(): string
{
    return 'INSTALL BITDEFENDER';
}

/** Only these install refusal codes may be written to the audit log. */
function bd_deploy_refusal_codes(): array
{
    return [
        'role_not_allowed', 'confirmation_mismatch', 'package_ref_invalid', 'tenant_not_enabled', 'form_invalid',
        'endpoint_archived', 'unknown_job_type', 'unknown_platform', 'platform_not_allowed', 'capability_missing',
        'agent_version_unsupported', 'deployment_in_flight', 'already_protected', 'record_elsewhere', 'record_unread', 'provider_evidence_stale',
        'provider_evidence_unknown', 'customer_evidence_unavailable', 'customer_company_not_linked',
        'customer_gateway_unavailable', 'customer_gateway_busy', 'customer_gateway_slow', 'customer_mapping_changed',
        'match_needs_answer', 'no_package_available', 'package_not_offered', 'review_expired', 'review_changed', 'benefit_refused', 'replacement_requires_preparation', 'replacement_not_included',
        'customer_authorization_changed', 'customer_ownership_changed', 'customer_request_changed', 'customer_package_changed',
        'customer_deployment_not_connected', 'create_failed',
        'group_none', 'group_too_many', 'group_other_client', 'group_server', 'group_included', 'group_old_record',
    ];
}

function bd_deploy_refusal_code(string $reason): string
{
    return in_array($reason, bd_deploy_refusal_codes(), true) ? $reason : 'other';
}

/**
 * The stable idempotency key this deployment presents to the gateway.
 *
 * Stable per deployment on purpose: if an agent's link request is retried after a transport
 * failure, the gateway sees the same request identity rather than a fresh one. It is derived
 * rather than random so it survives without another stored column, and it is not a secret —
 * the ticket is what authenticates the exchange.
 */
function bd_deploy_gateway_idempotency(int $deploymentId): string
{
    return sprintf('bd-deploy-%012d', max(0, $deploymentId));
}

/** The agent capability and job type this slice owns. Never a generic execution surface. */
function bd_deploy_job_type(): string
{
    return 'bitdefender_install';
}

/**
 * An admin or tech must deliberately confirm a selected computer (founder ruling, 2026-09-14).
 * The separately keyed deployment identity must also be fully configured. Mapping a client
 * or reconciling existing receipts never authorizes installation on its computers.
 */
function bd_deploy_role_allowed(array $user, ?array $rawConfig = null): bool
{
    if (mp_security_gateway_deploy_config($rawConfig) === null) return false;
    return in_array($user['role'] ?? null, ['admin', 'tech'], true) && (int)($user['id'] ?? 0) > 0;
}

/**
 * The closed deployment state vocabulary, in lifecycle order.
 *
 * The split between the agent-side states and the provider-side states is the load-bearing part:
 * everything up to `installing`/`reboot_required` is what the endpoint told us, and everything
 * from `awaiting_enrollment` on is what GravityZone told us.
 *
 * @return list<string>
 */
function bd_deploy_states(): array
{
    return [
        'requested',           // an admin or tech confirmed; nothing has happened yet
        'authorized',          // role, gates, tenant, package and eligibility all re-checked
        'link_acquired',       // the gateway issued a private link (never stored)
        'delivered',           // the agent collected the link through its one-shot ticket
        'downloading',         // the agent is fetching the installer over HTTPS
        'verified',            // Authenticode signature and Bitdefender publisher both proved
        'installing',          // the installer is running silently as SYSTEM
        'reboot_required',     // installed, but the endpoint needs a restart to finish
        'awaiting_enrollment', // installed; GravityZone has not shown the endpoint yet
        'pending_verification', // something may be installed; the computer stays reserved until that is settled
        'policy_applied',      // GravityZone shows the endpoint with its expected policy
        'edr_active',          // GravityZone shows current BEST, active modules and EDR Sensor
        'modules_active',      // Customer package's selected modules are provider-confirmed
        'succeeded',           // provider-confirmed; the only success state
        'failed',
        'canceled',
        'unknown',             // delivery or outcome genuinely indeterminate; never a success
    ];
}

/** @return list<string> */
function bd_deploy_terminal_states(): array
{
    return ['succeeded', 'failed', 'canceled', 'unknown'];
}

/**
 * The legal transition map. PURE and fail-closed: an unrecognized state on either side is
 * never a legal transition, and a terminal state never moves again.
 *
 * `succeeded` is reachable only from provider-owned `edr_active` or `modules_active`. This enforces the
 * rule that installation success is insufficient — an agent can never drive a deployment to
 * success, because every agent-reported state is on the other side of `awaiting_enrollment`.
 */
function bd_deploy_transition_allowed(string $from, string $to): bool
{
    $states = bd_deploy_states();
    if (!in_array($from, $states, true) || !in_array($to, $states, true)) return false;
    if (in_array($from, bd_deploy_terminal_states(), true)) return false;

    // Containment is always permitted from any live state, and never blocked by a master switch.
    if ($to === 'failed' || $to === 'canceled' || $to === 'unknown') return true;

    $forward = [
        'requested' => ['authorized'],
        'authorized' => ['link_acquired'],
        'link_acquired' => ['delivered'],
        'delivered' => ['downloading'],
        'downloading' => ['verified'],
        'verified' => ['installing'],
        'installing' => ['reboot_required', 'awaiting_enrollment'],
        'reboot_required' => ['awaiting_enrollment'],
        'awaiting_enrollment' => ['policy_applied'],
        'pending_verification' => ['reboot_required', 'awaiting_enrollment'],
        'policy_applied' => ['edr_active', 'modules_active'],
        'edr_active' => ['succeeded'],
        'modules_active' => ['succeeded'],
    ];
    // The link may have reached the computer, or the computer says Bitdefender is already there.
    // A computer that already waits to be checked can only get another reason.
    if ($to === 'pending_verification') {
        return in_array($from, ['authorized', 'link_acquired', ...bd_deploy_agent_ladder(), 'reboot_required', 'awaiting_enrollment',
            'pending_verification', 'policy_applied', 'edr_active', 'modules_active'], true);
    }
    return in_array($to, $forward[$from] ?? [], true);
}

/** True while a deployment still owns the endpoint and a second one must be refused. */
function bd_deploy_state_in_flight(string $state): bool
{
    return in_array($state, bd_deploy_states(), true)
        && !in_array($state, bd_deploy_terminal_states(), true);
}

/**
 * Decide whether one endpoint may receive a Bitdefender deployment right now. PURE.
 *
 * $providerEndpoint is the gateway's normalized endpoint evidence for this device, or null when
 * the provider has never seen it. `stale` evidence refuses: a deployment decision taken on an
 * unrefreshed snapshot is how a working installation gets overwritten.
 *
 * @param array<string,mixed>      $agentRow        the Milepost agents row
 * @param array<string,mixed>|null $providerEndpoint normalized gateway endpoint, or null
 * @param array<string,mixed>|null $existing        the most recent deployment row, or null
 * @return array{ok:bool,reason:string}
 */
function bd_deploy_eligibility(array $agentRow, ?array $providerEndpoint, ?array $existing): array
{
    if ((int)($agentRow['is_archived'] ?? 0) === 1) {
        return ['ok' => false, 'reason' => 'endpoint_archived'];
    }
    $decision = mp_agent_job_decision($agentRow, bd_deploy_job_type());
    if (!$decision['ok']) {
        return ['ok' => false, 'reason' => $decision['reason']];
    }
    if (is_array($existing) && bd_deploy_state_in_flight((string)($existing['state'] ?? ''))) {
        return ['ok' => false, 'reason' => 'deployment_in_flight'];
    }
    if (is_array($providerEndpoint)) {
        $protection = (string)($providerEndpoint['protection_state'] ?? 'unknown');
        // Anything other than an explicit "the provider has never enrolled this device" is a
        // refusal. agent_current and attention_required both mean Bitdefender is already there;
        // stale and unknown mean nobody currently knows, which is not permission to reinstall.
        if ($protection === 'agent_current' || $protection === 'attention_required') {
            return ['ok' => false, 'reason' => 'already_protected'];
        }
        if ($protection === 'stale') {
            return ['ok' => false, 'reason' => 'provider_evidence_stale'];
        }
        if ($protection !== 'not_enrolled') {
            return ['ok' => false, 'reason' => 'provider_evidence_unknown'];
        }
    }
    return ['ok' => true, 'reason' => 'ok'];
}

/** Apply a successfully read package list and any customer inventory matches to this computer's eligibility. */
function bd_deploy_catalogue_eligibility(array $eligibility, array $packages, ?array $candidates = null): array
{
    if (!$eligibility['ok']) return $eligibility;
    if ($candidates !== null) {
        if ($candidates['owned'] !== null) return ['ok' => false, 'reason' => 'already_protected'];
        // A shared name is a question for a person, never proof that Bitdefender is on this computer.
        if ($candidates['name'] !== [] || $candidates['fqdn'] !== []) return ['ok' => false, 'reason' => 'match_needs_answer'];
    }
    return $packages === [] ? ['ok' => false, 'reason' => 'no_package_available'] : $eligibility;
}

/**
 * The provider endpoints that could be this agent, bucketed the way the confidence rule reads
 * them. One place reads the candidates, so the guess, the "ask when unsure" list and the
 * confirmation check can never disagree about who is a candidate.
 *
 * @param array<string,mixed>       $agentRow  needs `id` and `hostname`
 * @param list<array<string,mixed>> $endpoints normalized gateway endpoints
 * @return array{owned:?string,name:list<array{endpoint_ref:string,name:string,fqdn:string}>,fqdn:list<array{endpoint_ref:string,name:string,fqdn:string}>}
 */
function bd_deploy_match_candidates(array $agentRow, array $endpoints): array
{
    $buckets = ['owned' => null, 'name' => [], 'fqdn' => []];
    $agentId = (int)($agentRow['id'] ?? 0);
    $hostname = strtolower(trim((string)($agentRow['hostname'] ?? '')));
    if ($hostname === '') return $buckets;

    $seen = [];
    foreach ($endpoints as $endpoint) {
        if (!is_array($endpoint)) continue;
        $ref = (string)($endpoint['endpoint_ref'] ?? '');
        if (!mp_security_gateway_reference_valid($ref, 'endpoint') || isset($seen[$ref])) continue;
        $seen[$ref] = true;
        $linked = ($endpoint['milepost_linked'] ?? false) === true;
        $linkedAgent = $endpoint['milepost_agent_id'] ?? null;
        // An endpoint already owned by this agent is the answer, whatever its name says.
        if ($linked && is_int($linkedAgent) && $linkedAgent === $agentId && $agentId > 0) {
            $buckets['owned'] ??= $ref;
            continue;
        }
        // An endpoint owned by a different agent is never a candidate; claiming it would move
        // another device's provider evidence onto this one.
        if ($linked) continue;

        $name = trim((string)($endpoint['name'] ?? ''));
        $fqdn = trim((string)($endpoint['fqdn'] ?? ''));
        $fqdnHost = $fqdn === '' ? '' : explode('.', strtolower($fqdn))[0];
        $candidate = ['endpoint_ref' => $ref, 'name' => $name, 'fqdn' => $fqdn];
        if (strtolower($name) === $hostname) {
            $buckets['name'][] = $candidate;
        } elseif ($fqdnHost !== '' && $fqdnHost === $hostname) {
            // The provider's display name disagrees with its own DNS name. That is plausible,
            // and it is precisely the case a person should confirm rather than a rule decide.
            $buckets['fqdn'][] = $candidate;
        }
    }
    return $buckets;
}

/**
 * Score the match between a Milepost agent and the provider's endpoints after an install.
 *
 * Founder ruling (2026-09-11): Milepost may guess, and must ask when unsure. This is that rule
 * in one place. `high` means exactly one unambiguous candidate; anything a human should look at
 * is `low`; nothing plausible is `none`. Ambiguity can never be resolved by picking one.
 *
 * `$mustAsk` is the caller saying Milepost itself cannot be sure — another Milepost agent shares
 * this hostname, or the provider listing may be incomplete — so a name match is never `high`.
 * An endpoint the ledger already attributes to this agent is still the answer.
 *
 * @param array<string,mixed>              $agentRow  needs `id` and `hostname`
 * @param list<array<string,mixed>>        $endpoints normalized gateway endpoints
 * @return array{confidence:string,endpoint_ref:?string}
 */
function bd_deploy_match_confidence(array $agentRow, array $endpoints, bool $mustAsk = false): array
{
    $candidates = bd_deploy_match_candidates($agentRow, $endpoints);
    if ($candidates['owned'] !== null) {
        return ['confidence' => 'high', 'endpoint_ref' => $candidates['owned']];
    }
    if ($candidates['name'] === [] && $candidates['fqdn'] === []) {
        return ['confidence' => 'none', 'endpoint_ref' => null];
    }
    // Exactly one unambiguous candidate, and nothing else plausible, is the only auto-link case —
    // and only when nothing on Milepost's side makes that uniqueness suspect.
    if (!$mustAsk && count($candidates['name']) === 1 && $candidates['fqdn'] === []) {
        return ['confidence' => 'high', 'endpoint_ref' => $candidates['name'][0]['endpoint_ref']];
    }
    // More than one device answering to the same name, or a name/DNS disagreement, is the case
    // a human must settle. Milepost never resolves ambiguity by picking one.
    return ['confidence' => 'low', 'endpoint_ref' => null];
}

/** Only a high-confidence match with a valid reference is linked without a person. */
function bd_deploy_match_autolink(array $match): bool
{
    return ($match['confidence'] ?? '') === 'high'
        && mp_security_gateway_reference_valid($match['endpoint_ref'] ?? null, 'endpoint');
}

/** The match confidences the ledger may record. `confirmed` is a person's answer, never a guess. */
function bd_deploy_match_confidences(): array
{
    return ['high', 'low', 'none', 'confirmed'];
}

/**
 * What a person may pick from when the rule could not decide. Empty whenever the rule was
 * confident (nothing to ask) or found nothing (nothing to offer).
 *
 * @return list<array{endpoint_ref:string,name:string,fqdn:string,basis:string}>
 */
function bd_deploy_match_choices(array $agentRow, array $endpoints, bool $mustAsk = false): array
{
    if (bd_deploy_match_confidence($agentRow, $endpoints, $mustAsk)['confidence'] !== 'low') return [];
    $candidates = bd_deploy_match_candidates($agentRow, $endpoints);
    $choices = [];
    foreach (['name', 'fqdn'] as $basis) {
        foreach ($candidates[$basis] as $candidate) {
            $choices[] = $candidate + ['basis' => $basis];
        }
    }
    return $choices;
}

/** True only when the rule asked, and the answer is one of the choices it offered. */
function bd_deploy_match_confirmable(array $agentRow, array $endpoints, mixed $endpointRef, bool $mustAsk = false): bool
{
    if (!is_string($endpointRef) || !mp_security_gateway_reference_valid($endpointRef, 'endpoint')) return false;
    foreach (bd_deploy_match_choices($agentRow, $endpoints, $mustAsk) as $choice) {
        if (hash_equals($choice['endpoint_ref'], $endpointRef)) return true;
    }
    return false;
}

/**
 * The closed vocabulary of agent-reported outcomes.
 *
 * Agent output is untrusted text that can contain the private installer URL, so it is never
 * stored. Only a code from this list survives; everything else becomes `unknown_error`.
 *
 * @return list<string>
 */
function bd_deploy_outcome_codes(): array
{
    return [
        'ok',
        'already_installed',
        'link_unavailable',
        'download_failed',
        'download_too_large',
        'signature_untrusted_or_invalid',
        'signer_not_allowed',
        'installer_exit_nonzero',
        'installer_timeout',
        'reboot_required',
        'prerequisite_missing',
        'incompatible_security_software',
        'insufficient_disk_space',
        'another_install_in_progress',
        'canceled',
        'unknown_error',
    ];
}

/** Collapse an agent-supplied outcome to the closed vocabulary. Fail-closed by construction. */
function bd_deploy_outcome_code(mixed $value): string
{
    return is_string($value) && in_array($value, bd_deploy_outcome_codes(), true)
        ? $value
        : 'unknown_error';
}

/** The state an agent outcome maps to. An outcome never maps to `succeeded` — only GravityZone does. */
function bd_deploy_state_for_outcome(string $code): string
{
    return match (bd_deploy_outcome_code($code)) {
        'ok' => 'awaiting_enrollment',
        'reboot_required' => 'reboot_required',
        'canceled' => 'canceled',
        // Bitdefender is or may be on the computer. Only its own evidence or a person can settle that.
        'already_installed', 'unknown_error', 'installer_timeout' => 'pending_verification',
        default => 'failed',
    };
}

/** Failures from before the installer was started, and failures of a started installer. All of them need the link. */
const BD_FAILED_BEFORE_START = ['download_failed', 'download_too_large', 'signature_untrusted_or_invalid', 'signer_not_allowed'];
const BD_FAILED_AFTER_START = ['installer_exit_nonzero', 'prerequisite_missing', 'incompatible_security_software',
    'insufficient_disk_space', 'another_install_in_progress'];

/**
 * What an installation's whole history says, whatever its state is now.
 *
 * @param list<array{to_state:string,reason_code:string}> $events
 * @return array{checked:bool,finished:bool,disputed:bool} checked: this installer passed its check or was started.
 *         finished: it reported that it finished. disputed: Bitdefender was already there, or two reports contradict each other.
 */
function bd_deploy_history_facts(array $events): array
{
    $states = array_column($events, 'to_state');
    $reasons = array_column($events, 'reason_code');
    return [
        'checked' => array_intersect(['verified', 'installing'], $states) !== [] || in_array('installer_timeout', $reasons, true),
        'finished' => array_intersect(['reboot_required', 'awaiting_enrollment'], $states) !== [],
        'disputed' => array_intersect(['already_installed', 'report_conflict'], $reasons) !== [],
    ];
}

/**
 * After a delivered link an installer may be running. Does this ending rule that out? A person's answer
 * does. The computer's own does only while nothing in the history says otherwise. The trigger
 * bd_deployment_unproven_failure applies the same rule to code from before this release.
 */
function bd_deploy_failure_proven(string $reason, array $history): bool
{
    if ($reason === 'staff_not_installed') return true;
    if ($history['finished'] || $history['disputed']) return false;
    return in_array($reason, BD_FAILED_AFTER_START, true) || (!$history['checked'] && in_array($reason, BD_FAILED_BEFORE_START, true));
}

/** Why a computer has to be checked after an ending that proves nothing. The same trigger writes the same reasons. */
function bd_deploy_unproven_reason(string $reason): string
{
    return match (true) {
        $reason === '' => 'result_missing',
        $reason === 'link_unavailable' => 'delivery_unconfirmed',
        in_array($reason, [...BD_FAILED_BEFORE_START, ...BD_FAILED_AFTER_START], true) => 'report_conflict',
        default => $reason,
    };
}

/** An outcome only the run that had the link can report. */
function bd_deploy_outcome_needs_link(string $code): bool
{
    return in_array($code, ['ok', 'reboot_required', 'installer_timeout', ...BD_FAILED_BEFORE_START, ...BD_FAILED_AFTER_START], true);
}

/**
 * What an agent outcome means for the installation as it is now. A computer may run the same job
 * twice, so a report can come from a run that never had the link while the other one installs.
 * After the link was delivered only a failure that fits everything recorded so far is final.
 *
 * @param array{checked:bool,finished:bool,disputed:bool} $history bd_deploy_history_facts
 * @return ?array{0:string,1:string} the state and reason, or null when the report changes nothing
 */
function bd_deploy_report_decision(array $deployment, string $code, array $history): ?array
{
    $code = bd_deploy_outcome_code($code);
    $target = bd_deploy_state_for_outcome($code);
    $state = (string)$deployment['state'];
    $final = in_array($target, ['failed', 'canceled'], true);
    $waiting = $state === 'pending_verification' ? (string)($deployment['state_reason'] ?? '') : null;
    if (($deployment['link_delivered_at'] ?? null) === null) {
        // The computer said Bitdefender is already on it. A run without a link proves nothing against that.
        if ($waiting !== null) return null;
        // No installer can come from a link that never left Milepost.
        if ($code === 'already_installed' || $final) return [$target, $code];
        return $target === 'pending_verification' ? ['failed', $code] : null;
    }
    // Nothing was heard from the run that has the link yet.
    $silent = in_array($waiting, ['result_missing', 'delivery_unconfirmed'], true);
    if ($code === 'ok' || $code === 'reboot_required') {
        // An installer that finished before is not news. What the computer waits for since then is still open.
        return $history['finished'] && $waiting !== null && !$silent ? null : [$target, $code === 'ok' ? '' : $code];
    }
    if ($code === 'link_unavailable') return $state === 'delivered' ? ['pending_verification', 'delivery_unconfirmed'] : null;
    $history['finished'] = $history['finished'] || !in_array($state, [...bd_deploy_agent_ladder(), 'pending_verification'], true);
    if (bd_deploy_failure_proven($code, $history)) return [$target, $code];
    if ($final) {
        // A canceled report does not say that the installer stopped, and any other failure contradicts the history.
        $reason = $code === 'canceled' && !$history['finished'] && !$history['disputed'] ? $code : 'report_conflict';
    } elseif ($history['finished']) {
        return null; // nothing here contradicts an installer that already reported it finished
    } else {
        $reason = $code;
    }
    // A computer that already waits to be checked gets a new reason only when the report says something new.
    return $waiting === null || $silent || ($waiting !== 'report_conflict' && in_array($reason, ['report_conflict', 'already_installed'], true) && $waiting !== $reason)
        ? ['pending_verification', $reason] : null;
}

/** The only text a Bitdefender job result may leave in the job history. */
function bd_deploy_job_output(string $output): string
{
    $code = bd_deploy_outcome_from_job(['status' => 'done', 'output' => $output]);
    return $code === null ? 'The computer sent no Bitdefender outcome.' : 'outcome=' . $code;
}

/**
 * Apply Milepost's own ledger to a provider endpoint listing before scoring it.
 *
 * The gateway's endpoint→agent mapping flag is off in this release, so `milepost_linked` in the
 * listing cannot reflect what this ledger already knows. Founder ruling 2: Milepost owns the
 * list. A reference another agent's deployment recorded is removed outright — two agents that
 * happen to share a hostname must never close on each other's evidence — and one this agent
 * recorded is marked as owned, which the confidence rule treats as the answer.
 *
 * @param list<array<string,mixed>>                      $endpoints normalized gateway endpoints
 * @param list<array{agent_id:int,endpoint_ref:string}>  $links     every (agent_id, endpoint_ref) the tenant's ledger holds
 * @return list<array<string,mixed>>
 */
function bd_deploy_apply_ledger_links(array $endpoints, array $links, int $agentId): array
{
    $owner = [];
    foreach ($links as $link) {
        if (!is_array($link)) continue;
        $ref = $link['endpoint_ref'] ?? null;
        $owningAgent = $link['agent_id'] ?? null;
        if (!is_string($ref) || !mp_security_gateway_reference_valid($ref, 'endpoint')
            || !is_int($owningAgent) || $owningAgent <= 0) continue;
        // A reference the ledger attributes to two different agents is contested: nobody's.
        $owner[$ref] = isset($owner[$ref]) && $owner[$ref] !== $owningAgent ? 0 : $owningAgent;
    }
    $applied = [];
    foreach ($endpoints as $endpoint) {
        if (!is_array($endpoint)) continue;
        $ref = $endpoint['endpoint_ref'] ?? null;
        $owningAgent = is_string($ref) ? ($owner[$ref] ?? null) : null;
        if ($owningAgent === null) { $applied[] = $endpoint; continue; }
        if ($owningAgent !== $agentId || $agentId <= 0) continue;
        $applied[] = array_replace($endpoint, ['milepost_linked' => true, 'milepost_agent_id' => $agentId]);
    }
    return $applied;
}

/* ── Agent reports: the agent-side ladder, walked in the agent's own order ──────────── */

/** Does this record say anything about the computer after its installation was approved? */
function bd_deploy_record_seen_since(array $record, string $approvedAt): bool
{
    $since = strtotime($approvedAt . ' UTC');
    $contact = mp_security_gateway_endpoint_contact($record);
    return is_string($contact) && strtotime($contact) >= $since && strtotime((string)($record['observed_at'] ?? '')) >= $since;
}

/** The agent-side states a stage or outcome report may walk, once the link has been delivered. */
function bd_deploy_agent_ladder(): array
{
    return ['delivered', 'downloading', 'verified', 'installing'];
}

/**
 * The steps to walk from $from to an agent-reported $target.
 *
 * The agent reports in its own order and timing. On the canary (2026-09-13) "downloading"
 * arrived before the link exchange — the row was still `authorized`, and refusing that report is
 * right, because moving the row early would break the one-shot link exchange about to happen —
 * and then "verified" arrived with "downloading" never recorded, which a one-step map refused
 * forever. So a report from `delivered` onward walks every implied step; a report before
 * `delivered` is refused; a provider-side target is never walked (only provider evidence moves
 * those); containment targets are direct, because containment is always allowed.
 *
 * @return list<string>
 */
function bd_deploy_agent_steps(string $from, string $target): array
{
    if ($target === 'failed' || $target === 'canceled' || $target === 'unknown') {
        return bd_deploy_transition_allowed($from, $target) ? [$target] : [];
    }
    $ladder = bd_deploy_agent_ladder();
    if ($target === 'pending_verification') {
        return in_array($from, ['authorized', 'link_acquired', ...$ladder, 'reboot_required', 'awaiting_enrollment', $target], true) ? [$target] : [];
    }
    // A late final report still settles a computer that was waiting to be checked.
    if ($from === 'pending_verification') {
        return in_array($target, ['reboot_required', 'awaiting_enrollment'], true) ? [$target] : [];
    }
    $fromIndex = array_search($from, $ladder, true);
    if ($fromIndex === false) return [];
    if ($target === 'reboot_required' || $target === 'awaiting_enrollment') {
        return array_merge(array_slice($ladder, $fromIndex + 1), [$target]);
    }
    $targetIndex = array_search($target, $ladder, true);
    if ($targetIndex === false || $targetIndex <= $fromIndex) return [];
    return array_slice($ladder, $fromIndex + 1, $targetIndex - $fromIndex);
}

/**
 * The agent's final outcome as it lands in a finished job's result ("outcome=<code> …"). The
 * agent writes that line precisely so the portal can reconcile a deployment whose progress
 * reports never landed. Anything that is not a coded outcome line is nothing; a coded but
 * unknown outcome collapses to the safe generic exactly as a live report would.
 */
function bd_deploy_outcome_from_job(array $job): ?string
{
    if (!in_array((string)($job['status'] ?? ''), ['done', 'error'], true)) return null;
    if (preg_match('/^outcome=([a-z_]{2,40})(?![a-z_])/', (string)($job['output'] ?? ''), $m) !== 1) return null;
    return bd_deploy_outcome_code($m[1]);
}

/* ── Reconcile: the provider's evidence drives the provider-side states ─────────────── */

/**
 * The live states the reconcile loop may advance. Everything before `reboot_required` is the
 * endpoint's own account of the install and belongs to the agent channel; nothing here touches it.
 */
function bd_deploy_reconcile_states(): array
{
    return ['pending_verification', 'reboot_required', 'awaiting_enrollment', 'policy_applied', 'edr_active', 'modules_active'];
}

/** Milepost's own findings about an installation that stopped answering. */
function bd_deploy_recovery_reasons(): array
{
    return [
        'not_started',         // the job is over and no link ever left Milepost
        'result_missing',      // the link was delivered and the computer never said what happened
        'delivery_unconfirmed', // the link was sent, but the computer says it never arrived
        'report_conflict',     // the computer's reports contradict each other
        'enrollment_overdue',  // installed, but Bitdefender has not confirmed the computer for a day
        'record_gone',         // Bitdefender confirmed a part, and then its record disappeared
        'record_rejected',     // staff said the record that confirmed it is not this computer
        'staff_not_installed', // an admin or technician checked: Bitdefender is not on the computer
        // Why the Gateway gave no link. None was delivered.
        'customer_company_not_linked', 'customer_gateway_busy', 'customer_gateway_slow', 'customer_gateway_unavailable',
    ];
}

/** Reason codes only the reconcile loop and a person's match confirmation may write. */
function bd_deploy_reconcile_reasons(): array
{
    return [
        'endpoint_matched',        // the rule linked the provider endpoint to this agent
        'match_confirmed',         // an administrator settled an ambiguous match
        'provider_enrolled',       // GravityZone lists the endpoint
        'provider_policy_applied', // ... with its policy applied
        'provider_edr_active',     // ... with current BEST, antimalware and the EDR sensor on
        'provider_confirmed',      // the only way a deployment succeeds
    ];
}

/** The reason recorded for each reconcile step. */
function bd_deploy_reconcile_reason(string $to): string
{
    return match ($to) {
        'awaiting_enrollment' => 'provider_enrolled',
        'policy_applied' => 'provider_policy_applied',
        'edr_active' => 'provider_edr_active',
        'succeeded' => 'provider_confirmed',
        default => '',
    };
}

/** An event reason is an agent outcome code or a reconcile reason; anything else is blanked. */
function bd_deploy_event_reason(string $reason): string
{
    if (in_array($reason, ['customer_ownership_changed', 'customer_mapping_changed', 'customer_package_changed', 'customer_request_changed',
        'customer_authorization_changed', 'provider_modules_confirmed'], true)) return $reason;
    return in_array($reason, bd_deploy_outcome_codes(), true) || in_array($reason, bd_deploy_reconcile_reasons(), true)
        || in_array($reason, bd_deploy_recovery_reasons(), true)
        ? $reason
        : '';
}

/**
 * The highest state the provider's own evidence supports for a matched endpoint.
 *
 * Reads a normalized endpoint detail (mp_security_gateway_read_endpoint). Only `complete` detail
 * counts; `stale` and `unavailable` support nothing, because "nobody currently knows" is not
 * evidence. License state is deliberately absent: the licensing discrepancy is reported
 * separately and never gates protection (design doc, "The licensing discrepancy").
 *
 * @return string awaiting_enrollment | policy_applied | edr_active
 */
function bd_deploy_evidence_state(?array $detail): string
{
    if (!is_array($detail) || ($detail['detail_state'] ?? null) !== 'complete') return 'awaiting_enrollment';
    $protection = $detail['protection_state'] ?? 'unknown';
    if (!in_array($protection, ['agent_current', 'attention_required'], true)
        || (($detail['policy']['state'] ?? null) !== 'applied')) {
        return 'awaiting_enrollment';
    }
    $modules = is_array($detail['modules'] ?? null) ? $detail['modules'] : [];
    if ($protection === 'agent_current'
        && ($detail['product_outdated'] ?? true) === false
        && ($modules['antimalware'] ?? null) === 'enabled'
        && ($modules['edr_sensor'] ?? null) === 'enabled') {
        return 'edr_active';
    }
    return 'policy_applied';
}

/** The provider-side states in order. A computer waiting to be checked joins at awaiting_enrollment. */
function bd_deploy_provider_ladder(string $from, string $modules): array
{
    return [$from === 'pending_verification' ? $from : 'reboot_required', 'awaiting_enrollment', 'policy_applied', $modules, 'succeeded'];
}

/**
 * The ordered states to walk from $from toward what the evidence supports. Forward only, never
 * past the evidence, never from an agent-owned or terminal state. `succeeded` follows
 * `edr_active` evidence and nothing else, which is the state machine's own rule restated.
 *
 * @return list<string>
 */
function bd_deploy_reconcile_steps(string $from, string $evidenceState): array
{
    if (!in_array($from, bd_deploy_reconcile_states(), true)) return [];
    $ladder = bd_deploy_provider_ladder($from, 'edr_active');
    // An endpoint without complete evidence does not settle a computer that is waiting to be checked.
    if ($from === 'pending_verification' && $evidenceState === 'awaiting_enrollment') return [];
    $target = $evidenceState === 'edr_active' ? 'succeeded' : $evidenceState;
    $fromIndex = array_search($from, $ladder, true);
    $targetIndex = array_search($target, $ladder, true);
    if ($fromIndex === false || $targetIndex === false || $targetIndex <= $fromIndex) return [];
    return array_slice($ladder, $fromIndex + 1, $targetIndex - $fromIndex);
}
