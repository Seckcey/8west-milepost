<?php
declare(strict_types=1);

// Operator-owned metadata only. Neither the staff switch nor a heartbeat can
// introduce a release or an approval. The reference identifies private evidence.
function mp_fleet_valid_profile(mixed $fleet): bool
{
    if (!is_array($fleet) || !mp_frontera_tunnel_require_exact_fields($fleet,
        ['approval_ref', 'source', 'valid_from', 'releases', ...(array_key_exists('require_mfa', $fleet) ? ['require_mfa'] : [])])
        || (array_key_exists('require_mfa', $fleet) && !is_bool($fleet['require_mfa']))
        || $fleet['source'] !== 'owner' || !is_string($fleet['approval_ref'])
        || !preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}\z/', $fleet['approval_ref'])
        || !mp_frontera_tunnel_positive_id($fleet['valid_from']) || $fleet['valid_from'] >= MP_FRONTERA_V1_TIME_CEILING
        || !is_array($fleet['releases']) || !array_is_list($fleet['releases'])) return false;
    $seen = [];
    foreach ($fleet['releases'] as $release) {
        if (!is_array($release)) return false;
        // A forward recovery is an approved update only. It cannot grant a console lease.
        $recovery = ($release['recovery'] ?? null) === true;
        if (!mp_frontera_tunnel_require_exact_fields($release, $recovery
            ? ['agent_version', 'installer_sha256', 'recovery']
            : ['agent_version', 'helper_version', 'payload', 'candidate_sha256', 'installer_sha256'])) return false;
        foreach ($recovery ? ['agent_version'] : ['agent_version', 'helper_version'] as $key) {
            if (!is_string($release[$key]) || !preg_match('/\A\d{1,8}\.\d{1,8}\.\d{1,8}\z/', $release[$key])) return false;
        }
        // The private pilot. Its reader refuses renewable fleet sessions.
        if ($release['agent_version'] === '1.40.0') return false;
        if (isset($seen[$release['agent_version']]) || !is_string($release['installer_sha256']) || isset($seen[$release['installer_sha256']])
            || !mp_frontera_tunnel_sha256_hex($release['installer_sha256'])) return false;
        if (!$recovery && (!in_array($release['payload'], MP_FRONTERA_CONSOLE_PAYLOADS, true)
            || !mp_frontera_tunnel_sha256_hex($release['candidate_sha256']))) return false;
        $seen[$release['agent_version']] = $seen[$release['installer_sha256']] = true;
    }
    return true;
}

/** Release order is arbitrary. An empty list cannot establish an ordinary version range. */
function mp_fleet_before_releases(array $fleet, string $version): bool
{
    foreach ($fleet['releases'] as $release) {
        if (version_compare($version, $release['agent_version'], '>=')) return false;
    }
    return $fleet['releases'] !== [];
}

/** Above the ordinary range, setup and self-update must agree on the same approved MSI. */
function mp_fleet_core_release(array $profile, int $tenantId, string $version, string $digest): ?array
{
    if ($tenantId !== $profile['tenant_id'] || $profile['fleet']['valid_from'] > time()
        || $version !== (cfg('agent_update', [])['core_target_version'] ?? null)) return null;
    foreach ($profile['fleet']['releases'] as $release) {
        if ($version === $release['agent_version'] && $digest === $release['installer_sha256']) return $release;
    }
    return null;
}

function mp_fleet_release(array $fleet, array $row): ?array
{
    $caps = json_decode((string)($row['capabilities_json'] ?? ''), true);
    if (!is_array($caps) || !array_is_list($caps) || $fleet['valid_from'] > time()
        || !mp_agent_supports_capability($row, 'frontera_support_v1')
        || count(array_intersect(MP_FRONTERA_CONSOLE_PAYLOADS, $caps)) !== 1) return null;
    foreach ($fleet['releases'] as $r) {
        if (empty($r['recovery']) && $r['agent_version'] === $row['agent_version'] && mp_agent_supports_capability($row, $r['payload'])
            && $r['candidate_sha256'] === mp_frontera_candidate_stored($row['capabilities_json'])
            && in_array(mp_frontera_release_marker($r['helper_version'], $r['installer_sha256']), $caps, true)) {
            return $r;
        }
    }
    return null;
}

// Resolve the route from the caller's scope. The separate primary reads below
// establish eligibility. Keep the old nomination solely for the existing pilot.
function mp_fleet_target(array $config, int $clientId, int $agentId, ?int $userId): ?array
{
    if ($clientId <= 0 || $agentId <= 0 || ($userId !== null && $userId <= 0)) return null;
    $config['pilot_user_id'] = $config['staff_user_id'];
    $config['client_id'] = $clientId;
    $config['agent_id'] = $agentId;
    $config['staff_user_id'] = $userId;
    return $config;
}

function mp_fleet_switches(PDO $pdo, int $tenant, int $client, int $agent): array
{
    if (tenant_require() !== $tenant || min($tenant, $client, $agent) < 1) throw new RuntimeException('Invalid scope.');
    $q = tenant_prepare($pdo, 'SELECT client_id,agent_id,disabled,revision FROM frontera_switches
        WHERE tenant_id=? AND ((client_id=0 AND agent_id IN (0,?)) OR (client_id=? AND agent_id=0))');
    $q->execute([$tenant, $agent, $client]);
    $states = array_fill_keys(['global', 'client', 'pc'], ['disabled' => false, 'revision' => 0]);
    foreach ($q as $row) {
        $scope = (int)$row['agent_id'] !== 0 ? 'pc' : ((int)$row['client_id'] !== 0 ? 'client' : 'global');
        $states[$scope] = ['disabled' => (int)$row['disabled'] !== 0, 'revision' => (int)$row['revision']];
    }
    return $states;
}

function mp_fleet_snapshot(PDO $pdo, array $config, string $revision, array $row, bool $requireOnline): ?array
{
    $device = mp_frontera_device_identity($row);
    if (!$device || $device['tenant_id'] !== $config['tenant_id'] || $device['client_id'] !== $config['client_id']
        || $device['agent_id'] !== $config['agent_id'] || !mp_frontera_enrolled_windows($row)) return null;
    $switches = mp_fleet_switches($pdo, $device['tenant_id'], $device['client_id'], $device['agent_id']);
    if (in_array(true, array_column($switches, 'disabled'), true)) return null;
    $online = mp_frontera_agent_online($row);
    if (!$online && $requireOnline) return null;
    $who = $config['staff_user_id'];
    $fleet = $config['fleet'];
    $r = mp_fleet_release($fleet, $row);
    if ($r === null) {
        // Only the exact previously approved installation retains the old wire
        // contract. A withdrawal or a newer, unlisted build cannot fall back.
        if (!mp_frontera_tunnel_console_chosen($config, $device['agent_id'])
            || !in_array($row['agent_version'], ['1.33.10', '1.34.0', '1.35.0', '1.40.0'], true)
            || ($who !== null && $who !== $config['pilot_user_id'])) return null;
        $who = $config['pilot_user_id'];
        $config['staff_user_id'] = $who;
        if (!isset($row['staff_role'])) {
            $row = mp_frontera_staff_enrollment($pdo, $who, $device['tenant_id'], $device['agent_id'], $device['client_id'], true, true);
            if (!$row || mp_frontera_device_identity($row) !== $device) return null;
        }
        $snapshot = mp_frontera_tunnel_build_snapshot($config, $revision, $row, $who, $online, $requireOnline);
        return isset($snapshot['console']) ? $snapshot : null;
    }
    if ($who !== null && !in_array($row['staff_role'] ?? null, ['tech', 'admin'], true)) return null;
    $revisions = array_column($switches, 'revision');
    $policy = hash('sha256', implode("\n", ['frontera-fleet-v1', $device['generation'], 'screen_and_control',
        hash('sha256', $fleet['approval_ref']), $fleet['valid_from'], $r['agent_version'], $r['helper_version'],
        $r['payload'], $r['candidate_sha256'], $r['installer_sha256'], ...$revisions]));
    $device['generation'] = hexdec(substr($policy, 0, 15)) + 1;
    // A lease has no staff identity. Only the launch and its descendants do.
    if ($who !== null) $device += ['user_id' => $who, 'role' => $row['staff_role']];
    return ['config' => $config, 'revision' => $revision, 'staff' => $device, 'online' => $online,
        'enrollment_marker' => ['agent_uid' => strtolower($row['agent_uid']), 'auth_token_hash' => $row['auth_token_hash'],
            'enrolled_at' => $row['enrolled_at']],
        'console' => ['payload' => $r['payload'], 'candidate_sha256' => $r['candidate_sha256']],
        'fleet_policy' => $policy, 'fleet_revisions' => $revisions];
}

const MP_FLEET_AUTH_AGE_SECONDS = 900;
const MP_FLEET_MFA_NOTICE = 'Sign in through 8 West ID with a second factor, or ask your administrator to enable it for your account.';

// Only switch-on requires a recent sign-in. Staff launches, including the pilot,
// require a current session version. The pilot PC uses its original device checks.
function mp_fleet_fresh_claims(): ?array
{
    $claims = mp_fleet_verified_claims(true);
    return mp_fleet_second_factor($claims) ? $claims : null;
}

// The protected setting can extend the admin requirement to technicians.
function mp_fleet_mfa_required(array $fleet, string $role): bool
{
    return $role !== 'tech' || ($fleet['require_mfa'] ?? false) === true;
}

function mp_fleet_launch_claims(array $fleet, string $role, ?string &$notice = null): ?array
{
    $notice = null;
    $claims = mp_fleet_verified_claims(false);
    if (!$claims || suite_sso_local_role($claims['8west:role'] ?? null) !== $role) return null;
    if (mp_fleet_mfa_required($fleet, $role) && !mp_fleet_second_factor($claims)) {
        $notice = MP_FLEET_MFA_NOTICE;
        return null;
    }
    return $claims;
}

function mp_fleet_second_factor(?array $claims): bool
{
    // This accepts only ID's verified completion event, never a local session
    // hint, an enrollment flag, a role or a policy/grace decision.
    return $claims !== null && suite_mfa_policy_evaluate($claims, time(),
        (int)(cfg('suite_sso', [])['mfa_max_age'] ?? SUITE_MFA_POLICY_MAX_AGE))['compliant'];
}

function mp_fleet_verified_claims(bool $requireRecent): ?array
{
    // Milepost password sign-in has no local second factor or ID session version.
    if (auth_session_origin($_SESSION) !== 'sso') return null;
    [$claims] = suite_sso_current_claims_reason();
    if (!$claims || !mp_fleet_claims_bound($claims, $_SESSION, time(), $requireRecent)) return null;
    $feed = suite_revocation_current(cfg('suite_sso', []));
    return mp_fleet_session_current($feed, $claims['sub'], $claims['8west:session_version']) ? $claims : null;
}

function mp_fleet_claims_bound(array $claims, array $session, int $now, bool $requireRecent): bool
{
    return (!$requireRecent || (is_int($claims['auth_time'] ?? null) && $claims['auth_time'] <= $now + 120
            && $now - $claims['auth_time'] <= MP_FLEET_AUTH_AGE_SECONDS))
        && is_int($claims['exp'] ?? null) && $claims['exp'] > $now
        && is_string($claims['sub'] ?? null) && $claims['sub'] === ($session['suite_subject'] ?? null)
        && suite_session_version_valid($session['suite_session_version'] ?? null)
        && ($claims['8west:session_version'] ?? null) === $session['suite_session_version'];
}

function mp_fleet_session_current(array $feed, string $subject, string $version): bool
{
    return ($feed['snapshot']['mode'] ?? '') === 'versioned'
        && suite_revocation_decision($feed, $subject, $version)['action'] === 'allow';
}

// A successful private connect creates the only mapping a device may use.
// Store neither the raw attempt nor the JWT. A concurrent first poll may retry.
function mp_fleet_bind_attempt(PDO $pdo, array $staff, string $attempt, array $claims): void
{
    $tenant = $staff['tenant_id'];
    if (tenant_require() !== $tenant || !mp_frontera_attempt($attempt)) throw new RuntimeException('Invalid attempt.');
    mp_active_tenant_write($pdo, $tenant, static function (PDO $p) use ($tenant, $staff, $attempt, $claims): void {
        $check = tenant_prepare($p, 'SELECT u.suite_subject FROM users u JOIN agents a ON a.tenant_id=u.tenant_id
            WHERE u.tenant_id=? AND u.id=? AND u.role=? AND u.is_active=1 AND u.removed_at IS NULL
            AND a.id=? AND a.client_id=? AND a.is_archived=0 AND a.isolated=0 FOR UPDATE');
        $check->execute([$tenant, $staff['user_id'], $staff['role'], $staff['agent_id'], $staff['client_id']]);
        if ($check->fetchColumn() !== $claims['sub']) throw new RuntimeException('Authority changed.');
        tenant_prepare($p, 'DELETE FROM frontera_attempts WHERE tenant_id=? AND last_verified_at<UTC_TIMESTAMP()-INTERVAL 1 DAY LIMIT 100')->execute([$tenant]);
        tenant_prepare($p, 'INSERT INTO frontera_attempts
            (tenant_id,client_id,agent_id,generation,attempt_hash,user_id,staff_role,subject,session_version,last_verified_at,created_at)
            VALUES (?,?,?,?,UNHEX(?),?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP())')
            ->execute([$tenant, $staff['client_id'], $staff['agent_id'], $staff['generation'], hash('sha256', $attempt),
                $staff['user_id'], $staff['role'], $claims['sub'], $claims['8west:session_version']]);
        $q = tenant_prepare($p, 'SELECT COUNT(DISTINCT agent_id) FROM frontera_attempts
            WHERE tenant_id=? AND user_id=? AND created_at>=UTC_TIMESTAMP()-INTERVAL 5 MINUTE');
        $q->execute([$tenant, $staff['user_id']]);
        $detail = 'client=' . $staff['client_id'] . ' role=' . $staff['role'] . ' correlation=' . substr(hash('sha256', $attempt), 0, 24);
        mp_audit_write($p, $tenant, $staff['user_id'], $staff['agent_id'], 'frontera_fleet_launch', $detail, null, true);
        if ((int)$q->fetchColumn() >= 5) {
            mp_audit_write($p, $tenant, $staff['user_id'], $staff['agent_id'], 'frontera_rapid_access', $detail, null, true);
        }
    });
}

// Only the browser's accepted, authenticated progress can extend this stamp.
// A late tab or a different login must never revive an expired attempt.
function mp_fleet_progress(PDO $pdo, array $staff, string $attempt, array $claims): bool
{
    if (tenant_require() !== $staff['tenant_id'] || !mp_frontera_attempt($attempt)) return false;
    $args = [$staff['tenant_id'], $staff['client_id'], $staff['agent_id'], $staff['generation'], hash('sha256', $attempt),
        $staff['user_id'], $staff['role'], $claims['sub'], $claims['8west:session_version']];
    $q = tenant_prepare($pdo, "UPDATE frontera_attempts SET last_verified_at=UTC_TIMESTAMP() WHERE tenant_id=? AND client_id=? AND agent_id=? AND generation=? AND attempt_hash=UNHEX(?)
        AND user_id=? AND staff_role=? AND BINARY subject=BINARY ? AND session_version=?
        AND last_verified_at>=UTC_TIMESTAMP()-INTERVAL 150 SECOND");
    $q->execute($args);
    if ($q->rowCount() === 1) return true;
    // MySQL reports zero changed rows for progress in the same second as connect.
    $q = tenant_prepare($pdo, "SELECT 1 FROM frontera_attempts WHERE tenant_id=? AND client_id=? AND agent_id=? AND generation=? AND attempt_hash=UNHEX(?)
        AND user_id=? AND staff_role=? AND BINARY subject=BINARY ? AND session_version=?
        AND last_verified_at>=UTC_TIMESTAMP()-INTERVAL 150 SECOND");
    $q->execute($args);
    return (bool)$q->fetchColumn();
}

function mp_fleet_attempt_actor(PDO $pdo, array $device, string $attempt, ?callable $feedReader = null): ?array
{
    if ($pdo->inTransaction() || tenant_require() !== $device['tenant_id'] || !mp_frontera_attempt($attempt)) return null;
    // The two tables may have inherited different collations. Both identity fields must match exactly.
    $q = tenant_prepare($pdo, 'SELECT f.user_id,f.staff_role,f.subject,f.session_version FROM frontera_attempts f
        JOIN users u ON u.tenant_id=f.tenant_id AND u.id=f.user_id
          AND BINARY u.role=BINARY f.staff_role AND BINARY u.suite_subject=BINARY f.subject
        WHERE f.tenant_id=? AND f.client_id=? AND f.agent_id=? AND f.generation=? AND f.attempt_hash=UNHEX(?)
          AND f.last_verified_at>=UTC_TIMESTAMP()-INTERVAL 150 SECOND AND u.is_active=1 AND u.removed_at IS NULL');
    $q->execute([$device['tenant_id'], $device['client_id'], $device['agent_id'], $device['generation'], hash('sha256', $attempt)]);
    $actor = $q->fetch(PDO::FETCH_ASSOC);
    if (!$actor || !in_array($actor['staff_role'], ['tech', 'admin'], true)) return null;
    $feed = $feedReader ? $feedReader() : suite_revocation_current(cfg('suite_sso', []));
    if (!mp_fleet_session_current($feed, $actor['subject'], $actor['session_version'])) return null;
    return ['user_id' => (int)$actor['user_id'], 'role' => $actor['staff_role']];
}

function mp_fleet_launch(PDO $pdo, array $snapshot, array $reply, array $fields, bool $supported, ?callable $transport,
    FronteraTunnelDiagnostic $diagnostic): array
{
    $staff = $snapshot['staff'];
    $diagnostic->code = 'fleet_attempt';
    $actor = mp_fleet_attempt_actor($pdo, $staff, $reply['attempt']);
    if ($actor === null) {
        // Connect and the first launch poll can cross. Send no authority.
        return ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'registered']
            + array_intersect_key($reply, array_flip(['payload', 'admission_revision', 'report_seq']));
    }
    $staff += $actor;
    if (!$supported || $actor['user_id'] !== $reply['user_id'] || $actor['role'] !== $reply['role']) {
        mp_frontera_tunnel_best_effort_revoke($snapshot['config'], $staff,
            mp_frontera_tunnel_public_key_binding($fields['public_key']), $reply['attempt'], $transport);
        return $diagnostic->refuse($supported ? 'fleet_actor' : 'fleet_support');
    }
    $diagnostic->code = 'fleet_receipt';
    $fleet = $snapshot['config']['fleet'];
    $enrollment = mp_frontera_device_identity(['id' => $staff['agent_id']] + $staff + $snapshot['enrollment_marker']);
    $reply['support'] = ['scope' => 'screen_and_control', 'enrollment_generation' => $enrollment['generation'],
        'reference_hash' => hash('sha256', $fleet['approval_ref']), 'valid_from' => $fleet['valid_from'],
        'expires_at' => MP_FRONTERA_V1_TIME_CEILING, 'fleet_policy' => $snapshot['fleet_policy'], 'fleet_revisions' => $snapshot['fleet_revisions'],
        'binding' => hash('sha256', implode("\n", ['frontera-fleet-launch-v1', $snapshot['fleet_policy'],
            $staff['user_id'], $staff['role'], $reply['attempt'], $reply['challenge']]))] + $snapshot['console'];
    return $reply;
}

function mp_fleet_observe_poll(PDO $pdo, array $device, string $state): void
{
    if (tenant_require() !== $device['tenant_id']) return;
    $ready = in_array($state, [...MP_FRONTERA_CONSOLE_READY, ...MP_FRONTERA_CONSOLE_OCCUPIED], true);
    // Avoid writing a new timestamp on every short poll. Changes take effect immediately.
    tenant_prepare($pdo, 'INSERT INTO frontera_health (tenant_id,agent_id,generation,available,polled_at)
        VALUES (?,?,?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
        polled_at=IF(generation<>? OR available<>? OR polled_at<=UTC_TIMESTAMP()-INTERVAL 30 SECOND,
            UTC_TIMESTAMP(),polled_at),generation=?,available=?')
        ->execute([$device['tenant_id'], $device['agent_id'], $device['generation'], (int)$ready,
            $device['generation'], (int)$ready, $device['generation'], (int)$ready]);
}
