<?php
/**
 * Pure remote-endpoint readiness contract plus narrowly scoped receipt readers.
 *
 * The agent reports bounded local facts. The portal, not the agent, decides whether an
 * operator may test, launch, or reveal a credential. No raw probe output or secret is
 * accepted by this contract.
 */
declare(strict_types=1);

require_once __DIR__ . '/capabilities.php';

const MP_REMOTE_SCHEMA = 'milepost.remote_endpoint.v1';
const MP_REMOTE_PROVIDER = 'rustdesk';
const MP_REMOTE_MAC_CAPABILITY = 'macos_rustdesk_remote_in';
// Mac 0.6.0 sets RustDesk's permanent password itself and reports it once over the authenticated
// heartbeat. Attended launches need no stored credential: the person at the Mac clicks Accept.
const MP_REMOTE_MAC_MANAGED_CREDENTIAL_CAPABILITY = 'macos_rustdesk_managed_credential';
const MP_REMOTE_MAC_ATTENDED_CAPABILITY = 'macos_rustdesk_attended';
const MP_REMOTE_RECEIPT_ACTION = 'remote_verification_receipt';
const MP_REMOTE_REPORT_MAX_BYTES = 2048;
// Budget for the existing inventory and readiness fields. The inbound watch has its own fixed limits.
const MP_REMOTE_STATUS_MAX_BYTES = 4000;
const MP_REMOTE_INBOUND_CONTRACT = 'inbound_watch_v1';
const MP_REMOTE_INBOUND_MAX_AGE_SECS = 2678400;
const MP_REMOTE_INBOUND_MAX_INTERVALS = 20;
const MP_REMOTE_INBOUND_KINDS = ['session', 'gap', 'unknown'];
// Founder decision 2026-10-18: a matching success stays valid until the endpoint generation changes,
// for at most 30 days. Configuration may shorten (never extend) it; see mp_remote_receipt_ttl_seconds().
const MP_REMOTE_RECEIPT_TTL_SECONDS = 2592000;
const MP_REMOTE_RECEIPT_TTL_MAX_HOURS = 720;
const MP_REMOTE_WINDOWS_READINESS_CONTRACT = 'windows_private_relay_v3';
// The agent proves a managed credential reached the portal by comparing this one-way digest.
const MP_REMOTE_MAC_CREDENTIAL_DIGEST_CONTEXT = "milepost.macos.rustdesk.credential.v1\0";

/** @return array<string, array<string, array<int, string>>> */
function mp_remote_report_enums(): array
{
    return [
        'artifact' => [
            'installed' => ['present', 'missing', 'unknown'],
            'architecture' => ['arm64', 'x86_64', 'unknown'],
            'version' => ['match', 'mismatch', 'unknown'],
            'bundle_id' => ['match', 'mismatch', 'unknown'],
            'team_id' => ['match', 'mismatch', 'unknown'],
            'signature' => ['valid', 'invalid', 'unknown'],
            'gatekeeper' => ['accepted', 'rejected', 'unknown'],
        ],
        'runtime' => [
            'machine_service' => ['running', 'not_running', 'unknown'],
            'session_kind' => ['console_user', 'no_console_user', 'unknown'],
            'session_server' => ['running', 'not_running', 'not_applicable', 'unknown'],
        ],
        'configuration' => [
            'serving_context' => ['console_user', 'none', 'unknown'],
            'relay' => ['match', 'mismatch', 'missing', 'unknown'],
            'stop_service' => ['clear', 'set', 'unknown'],
            'credential' => ['configured_unbound', 'verified_generation', 'agent_managed', 'missing', 'unknown'],
        ],
        'identity' => [
            'device_id' => ['present', 'missing', 'invalid', 'not_applicable', 'unknown'],
        ],
        'network' => [
            'rendezvous' => ['reachable', 'unreachable', 'unknown'],
            'relay' => ['reachable', 'unreachable', 'unknown'],
        ],
    ];
}

/**
 * Mac 0.6.0 adds two configuration facts read from the serving user's RustDesk options. Earlier
 * agents omit both; a report carrying either must carry both.
 *
 * @return array<string, array<int, string>>
 */
function mp_remote_report_configuration_extension(): array
{
    return [
        'approval' => ['click_allowed', 'password_only', 'unknown'],
        'permanent_password' => ['allowed', 'disabled', 'unknown'],
    ];
}

/** Closed managed-credential outcome vocabulary; anything else is stored as ''. @param mixed $value */
function mp_remote_credential_status_token($value): string
{
    return is_string($value) && in_array($value, ['applied', 'pending', 'failed'], true) ? $value : '';
}

/** @param mixed $value */
function mp_remote_credential_detail_token($value): string
{
    $allowed = [
        'password_set', 'awaiting_session_server', 'rustdesk_refused', 'rustdesk_unavailable',
        'storage_unchanged', 'console_changed', 'artifact_untrusted', 'rotation_requested',
    ];
    return is_string($value) && in_array($value, $allowed, true) ? $value : '';
}

/**
 * Exact grammar of an agent-generated Mac credential. Manual credentials keep their own 8-128
 * printable rule in remote.php; a heartbeat may never deliver anything outside this alphabet.
 */
function mp_remote_mac_managed_password_valid(string $password): bool
{
    return preg_match('/\A[A-Za-z0-9]{24,64}\z/D', $password) === 1;
}

/** One-way, domain-separated digest the agent compares with its own copy. '' means none stored. */
function mp_remote_mac_credential_digest(string $storedPassword): string
{
    return $storedPassword === '' ? '' : hash('sha256', MP_REMOTE_MAC_CREDENTIAL_DIGEST_CONTEXT . $storedPassword);
}

/**
 * Verification lifetime. The default and hard maximum are 30 days; remote_access.
 * mac_verification_max_age_hours (1-720) may shorten it, for example back to 24.
 *
 * @param mixed $configuredHours
 */
function mp_remote_receipt_ttl_from_hours($configuredHours): int
{
    if (is_int($configuredHours) && $configuredHours >= 1 && $configuredHours <= MP_REMOTE_RECEIPT_TTL_MAX_HOURS) {
        return $configuredHours * 3600;
    }
    return MP_REMOTE_RECEIPT_TTL_SECONDS;
}

function mp_remote_receipt_ttl_seconds(): int
{
    $hours = null;
    if (function_exists('cfg')) {
        $settings = cfg('remote_access', []);
        if (is_array($settings)) $hours = $settings['mac_verification_max_age_hours'] ?? null;
    }
    return mp_remote_receipt_ttl_from_hours($hours);
}

/**
 * The agent owns the unattended password; the manual capture form never applies. The registry
 * check also enforces the capability's stable 0.6.0 version floor.
 */
function mp_remote_mac_credential_managed(array $agent): bool
{
    return mp_agent_platform($agent) === 'macos'
        && mp_agent_supports_capability($agent, MP_REMOTE_MAC_MANAGED_CREDENTIAL_CAPABILITY);
}

/**
 * Mac heartbeat credential intake. A managed build delivers the password it applied only while the
 * same heartbeat's sanitized readiness report states RustDesk now holds exactly that agent-applied
 * credential. Any other Mac value is discarded, so the stored copy and its verification are untouched.
 * A new password always changes RustDesk's local storage and therefore the endpoint generation, so a
 * rotated credential can never inherit an earlier success receipt.
 *
 * @param array $agentSnapshot the authenticated row overlaid with this heartbeat's version/capabilities
 * @param mixed $rawStatus the untrusted rustdesk_status root from this heartbeat
 */
function mp_remote_mac_heartbeat_credential(
    array $agentSnapshot,
    string $reported,
    $rawStatus,
    string $rustdeskId,
    int $receivedAt
): string {
    if ($reported === '' || !mp_remote_mac_credential_managed($agentSnapshot)
        || !mp_remote_mac_managed_password_valid($reported)
        || !is_array($rawStatus) || array_is_list($rawStatus) || !array_key_exists('remote', $rawStatus)) {
        return '';
    }
    $remote = mp_remote_report_sanitize($rawStatus['remote'], $rustdeskId, $receivedAt);
    return $remote !== null && ($remote['configuration']['credential'] ?? '') === 'agent_managed'
        ? $reported : '';
}

/** @param array<int, string> $expected */
function mp_remote_exact_keys(array $value, array $expected): bool
{
    if (array_is_list($value)) return false;
    $actual = array_keys($value);
    sort($actual, SORT_STRING);
    sort($expected, SORT_STRING);
    return $actual === $expected;
}

/** Strict UTC timestamp parser for the two storage formats this contract owns. */
function mp_remote_time_parse($value): ?int
{
    if (!is_string($value) || $value !== trim($value)) return null;
    $tz = new DateTimeZone('UTC');
    $formats = [
        'Y-m-d\TH:i:s\Z' => 'Y-m-d\TH:i:s\Z',
        'Y-m-d H:i:s' => 'Y-m-d H:i:s',
    ];
    foreach ($formats as $format => $roundTrip) {
        $dt = DateTimeImmutable::createFromFormat('!' . $format, $value, $tz);
        $errors = DateTimeImmutable::getLastErrors();
        $clean = $errors === false
            || ((int)($errors['warning_count'] ?? 0) === 0 && (int)($errors['error_count'] ?? 0) === 0);
        if ($dt instanceof DateTimeImmutable && $clean && $dt->format($roundTrip) === $value) {
            return $dt->getTimestamp();
        }
    }
    return null;
}

/** Agent/server report timestamps are narrower than database timestamps: UTC RFC3339 seconds only. */
function mp_remote_rfc3339_parse($value): ?int
{
    if (!is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/D', $value) !== 1) {
        return null;
    }
    $dt = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $value, new DateTimeZone('UTC'));
    $errors = DateTimeImmutable::getLastErrors();
    $clean = $errors === false
        || ((int)($errors['warning_count'] ?? 0) === 0 && (int)($errors['error_count'] ?? 0) === 0);
    return $dt instanceof DateTimeImmutable && $clean && $dt->format('Y-m-d\TH:i:s\Z') === $value
        ? $dt->getTimestamp() : null;
}

/**
 * Validate and canonicalize the agent-owned portion of rustdesk_status.remote.
 *
 * @param mixed $value
 * @return array<string, mixed>|null
 */
function mp_remote_agent_report_parse($value): ?array
{
    if (!is_array($value) || array_is_list($value)) return null;
    $rawJson = json_encode($value, JSON_UNESCAPED_SLASHES);
    if (!is_string($rawJson) || strlen($rawJson) > MP_REMOTE_REPORT_MAX_BYTES) return null;

    $enums = mp_remote_report_enums();
    $topKeys = ['schema', 'provider', 'observed_at', 'generation', 'artifact', 'runtime',
        'configuration', 'identity', 'network'];
    if (!mp_remote_exact_keys($value, $topKeys)) return null;
    if (($value['schema'] ?? null) !== MP_REMOTE_SCHEMA || ($value['provider'] ?? null) !== MP_REMOTE_PROVIDER) {
        return null;
    }
    if (!is_string($value['observed_at']) || mp_remote_rfc3339_parse($value['observed_at']) === null
        || preg_match('/^[0-9a-f]{32}$/D', is_string($value['generation']) ? $value['generation'] : '') !== 1) {
        return null;
    }

    $clean = [
        'schema' => MP_REMOTE_SCHEMA,
        'provider' => MP_REMOTE_PROVIDER,
        'observed_at' => $value['observed_at'],
        'generation' => $value['generation'],
    ];
    foreach ($enums as $section => $fields) {
        $rawSection = $value[$section] ?? null;
        $expectedFields = array_keys($fields);
        if ($section === 'identity' && is_array($rawSection)
            && array_key_exists('device_id_binding', $rawSection)) {
            $expectedFields[] = 'device_id_binding';
        }
        if ($section === 'configuration' && is_array($rawSection)) {
            $extension = mp_remote_report_configuration_extension();
            if (array_intersect(array_keys($extension), array_keys($rawSection)) !== []) {
                // All-or-nothing: a partial extension is malformed rather than silently defaulted.
                $expectedFields = array_merge($expectedFields, array_keys($extension));
                $fields = $fields + $extension;
            }
        }
        if (!is_array($rawSection) || !mp_remote_exact_keys($rawSection, $expectedFields)) return null;
        $cleanSection = [];
        foreach ($fields as $field => $allowed) {
            $raw = $rawSection[$field] ?? null;
            if (!is_string($raw) || !in_array($raw, $allowed, true)) return null;
            $cleanSection[$field] = $raw;
        }
        if ($section === 'identity') {
            $binding = $value['identity']['device_id_binding'] ?? null;
            // The binding is the sole non-enum local fact. The agent omits it when no valid serving
            // ID was observed; a present ID must always carry the exact 64-hex digest.
            if (($cleanSection['device_id'] ?? '') === 'present') {
                if (!is_string($binding) || preg_match('/^[0-9a-f]{64}$/D', $binding) !== 1) return null;
                $cleanSection['device_id_binding'] = $binding;
            } elseif ($binding !== null) {
                return null;
            }
        }
        $clean[$section] = $cleanSection;
    }

    $canonical = json_encode($clean, JSON_UNESCAPED_SLASHES);
    return is_string($canonical) && strlen($canonical) <= MP_REMOTE_REPORT_MAX_BYTES ? $clean : null;
}

/**
 * Sanitize one untrusted nested report and inject server receipt/ID binding facts.
 * The RustDesk ID must be from the same heartbeat as the report.
 *
 * @param mixed $value
 * @return array<string, mixed>|null
 */
function mp_remote_report_sanitize($value, string $rustdeskId, ?int $receivedAt = null): ?array
{
    $id = trim($rustdeskId);
    if ($id === '' || mb_strlen($id) > 32 || preg_match('/[\x00-\x1f\x7f]/', $id) === 1) return null;
    $clean = mp_remote_agent_report_parse($value);
    if ($clean === null) return null;
    $receivedAt = $receivedAt ?? time();
    if ($receivedAt < 0) return null;
    $clean['received_at'] = gmdate('Y-m-d\TH:i:s\Z', $receivedAt);
    $clean['device_id_binding'] = hash('sha256', $id);
    $canonical = json_encode($clean, JSON_UNESCAPED_SLASHES);
    return is_string($canonical) && strlen($canonical) <= MP_REMOTE_REPORT_MAX_BYTES ? $clean : null;
}

/** Convert a complete wire ledger to server UTC seconds. A partial ledger cannot prove coverage. */
function mp_remote_inbound_sanitize(mixed $value, int $receivedAt): ?array
{
    if (!is_array($value) || !mp_remote_exact_keys($value, ['contract', 'watch_age_secs', 'truncated', 'intervals'])
        || $value['contract'] !== MP_REMOTE_INBOUND_CONTRACT || !is_bool($value['truncated'])
        || !is_array($value['intervals']) || !array_is_list($value['intervals'])
        || count($value['intervals']) > MP_REMOTE_INBOUND_MAX_INTERVALS) return null;

    $validAge = static fn($age): bool => is_int($age) && $age >= 0 && $age <= MP_REMOTE_INBOUND_MAX_AGE_SECS;
    if (!$validAge($value['watch_age_secs']) || $receivedAt < 0) return null;
    $stamp = static fn(int $age): string => gmdate('Y-m-d\TH:i:s\Z', $receivedAt - $age);
    $intervals = [];
    $previousAge = 0;
    foreach ($value['intervals'] as $item) {
        if (!is_array($item) || !mp_remote_exact_keys($item, ['kind', 'start_age_secs', 'end_age_secs'])
            || !in_array($item['kind'], MP_REMOTE_INBOUND_KINDS, true)) return null;
        $start = $item['start_age_secs'];
        $end = $item['end_age_secs'];
        if (!$validAge($start) || $start < $previousAge
            || ($end !== null && (!$validAge($end) || $end > $start))) return null;
        $intervals[] = ['kind' => $item['kind'], 'start_at' => $stamp($start), 'end_at' => $end === null ? null : $stamp($end)];
        $previousAge = $start;
    }
    return ['contract' => MP_REMOTE_INBOUND_CONTRACT, 'received_at' => $stamp(0),
        'watch_started_at' => $stamp($value['watch_age_secs']), 'truncated' => $value['truncated'], 'intervals' => $intervals];
}

/**
 * Canonicalize a present rustdesk_status heartbeat root.
 *
 * A malformed root still returns a bounded legacy-shaped object without `remote`, so writing it
 * immediately invalidates any older ready generation. Callers distinguish an absent key and keep
 * the stored value for legacy agents by not calling this function.
 *
 * @param mixed $value
 */
function mp_remote_status_sanitize(
    $value,
    string $rustdeskId,
    ?int $receivedAt = null,
    bool $currentHeartbeatCredentialPresent = false,
    string $platform = 'unknown'
): string
{
    $status = is_array($value) && !array_is_list($value) ? $value : [];
    $receivedAt = $receivedAt ?? time();
    $currentId = trim($rustdeskId);
    $currentIdValid = $currentId !== '' && mb_strlen($currentId) <= 32
        && preg_match('/[\x00-\x1f\x7f]/', $currentId) !== 1;
    $string = static function ($candidate, int $max): string {
        return is_scalar($candidate) ? mb_substr(trim((string)$candidate), 0, $max) : '';
    };
    $warnings = [];
    if (isset($status['config_warnings']) && is_array($status['config_warnings'])) {
        foreach (array_slice($status['config_warnings'], 0, 10) as $warning) {
            if (is_string($warning) && trim($warning) !== '') {
                $warnings[] = mb_substr(trim($warning), 0, 200);
            }
        }
    }
    $clean = [
        'installed' => !empty($status['installed']),
        'exe_path' => $string($status['exe_path'] ?? '', 260),
        'service' => $string($status['service'] ?? '', 32),
        'readiness_contract' => $string($status['readiness_contract'] ?? '', 64),
        'provision_status' => $string($status['provision_status'] ?? '', 32),
        'provision_detail' => $string($status['provision_detail'] ?? '', 300),
        'provision_at' => $string($status['provision_at'] ?? '', 40),
        'update_status' => $string($status['update_status'] ?? '', 32),
        'update_detail' => $string($status['update_detail'] ?? '', 300),
        'update_at' => $string($status['update_at'] ?? '', 40),
        // Mac 0.6.0 managed unattended credential outcome: fixed tokens only, never the value.
        'credential_status' => mp_remote_credential_status_token($status['credential_status'] ?? null),
        'credential_detail' => mp_remote_credential_detail_token($status['credential_detail'] ?? null),
        'credential_at' => $string($status['credential_at'] ?? '', 40),
        'config_warnings' => $warnings,
        // Server-owned facts: these bind the Windows status and ID to this exact heartbeat.
        // An older stored ID therefore cannot remain launchable after the endpoint stops
        // reporting it, and an old healthy status cannot ride newer generic heartbeats forever.
        'status_received_at' => gmdate('Y-m-d\TH:i:s\Z', $receivedAt),
        'id_present' => $currentIdValid,
        'device_id_binding' => $currentIdValid ? hash('sha256', $currentId) : '',
        // Server-owned receipt only. Never copy the password or an agent-supplied ready flag.
        // The caller derives this boolean from the sanitized password in this exact heartbeat.
        'credential_present_current_heartbeat' => $currentHeartbeatCredentialPresent,
    ];
    if (array_key_exists('remote', $status)) {
        $remote = mp_remote_report_sanitize($status['remote'], $rustdeskId, $receivedAt);
        if ($remote !== null) $clean['remote'] = $remote;
    }

    $flags = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
    $encoded = json_encode($clean, $flags);
    if (!is_string($encoded) || strlen($encoded) > MP_REMOTE_STATUS_MAX_BYTES) {
        unset($clean['remote']);
        $encoded = json_encode($clean, $flags);
        if (!is_string($encoded) || strlen($encoded) > MP_REMOTE_STATUS_MAX_BYTES) {
            // Even escaped legacy strings can exceed their budget. Preserve the non-ready fallback.
            $encoded = '{"installed":false,"exe_path":"","service":"","readiness_contract":"","provision_status":"",'
                . '"provision_detail":"","provision_at":"","update_status":"",'
                . '"update_detail":"","update_at":"","credential_status":"","credential_detail":"",'
                . '"credential_at":"","config_warnings":[],'
                . '"status_received_at":"","id_present":false,"device_id_binding":"",'
                . '"credential_present_current_heartbeat":false}';
            $clean = json_decode($encoded, true, 512, JSON_THROW_ON_ERROR);
        }
    }
    if ($platform === 'windows' && isset($status['inbound'])) {
        $inbound = mp_remote_inbound_sanitize($status['inbound'], $receivedAt);
        if ($inbound !== null) {
            $clean['inbound'] = $inbound;
            return json_encode($clean, $flags | JSON_THROW_ON_ERROR);
        }
    }
    return $encoded;
}

/** @param mixed $value @return array<string, mixed>|null */
function mp_remote_stored_report_parse($value): ?array
{
    if (!is_array($value) || array_is_list($value)) return null;
    $expected = ['schema', 'provider', 'observed_at', 'generation', 'artifact', 'runtime',
        'configuration', 'identity', 'network', 'received_at', 'device_id_binding'];
    if (!mp_remote_exact_keys($value, $expected)) return null;
    $agentPart = $value;
    unset($agentPart['received_at'], $agentPart['device_id_binding']);
    $clean = mp_remote_agent_report_parse($agentPart);
    if ($clean === null
        || !is_string($value['received_at']) || mp_remote_rfc3339_parse($value['received_at']) === null
        || !is_string($value['device_id_binding'])
        || preg_match('/^[0-9a-f]{64}$/D', $value['device_id_binding']) !== 1) {
        return null;
    }
    $clean['received_at'] = $value['received_at'];
    $clean['device_id_binding'] = $value['device_id_binding'];
    $canonical = json_encode($clean, JSON_UNESCAPED_SLASHES);
    return is_string($canonical) && strlen($canonical) <= MP_REMOTE_REPORT_MAX_BYTES ? $clean : null;
}

/**
 * Derive the receipt generation from both the agent's opaque generation and the server-bound ID.
 * An untrusted agent may replay its own generation string; it cannot carry a successful receipt
 * across a RustDesk ID change because the server binding changes the authorization generation.
 */
function mp_remote_authorization_generation(array $storedRemote): string
{
    $agentGeneration = $storedRemote['generation'] ?? null;
    $serverBinding = $storedRemote['device_id_binding'] ?? null;
    if (!is_string($agentGeneration) || preg_match('/^[0-9a-f]{32}$/D', $agentGeneration) !== 1
        || !is_string($serverBinding) || preg_match('/^[0-9a-f]{64}$/D', $serverBinding) !== 1) {
        return '';
    }
    return substr(hash('sha256', "milepost.remote.authorization.v1\0"
        . $agentGeneration . "\0" . $serverBinding), 0, 32);
}

function mp_remote_heartbeat_ttl(array $agent): int
{
    $heartbeat = (int)($agent['heartbeat_secs'] ?? 60);
    $heartbeat = max(30, $heartbeat > 0 ? $heartbeat : 60);
    return max(90, min(900, (int)ceil($heartbeat * 2.5)));
}

function mp_remote_agent_online(array $agent, int $now): bool
{
    $seen = mp_remote_time_parse($agent['last_seen_at'] ?? null);
    return $seen !== null && $seen <= $now + 300 && ($now - $seen) <= mp_remote_heartbeat_ttl($agent);
}

function mp_remote_credential_present(array $agent): bool
{
    if (array_key_exists('rustdesk_credential_present', $agent)) {
        $value = $agent['rustdesk_credential_present'];
        if ($value === true || $value === 1 || $value === '1') return true;
        if ($value === false || $value === 0 || $value === '0' || $value === null) return false;
        return false;
    }
    return is_string($agent['rustdesk_pass'] ?? null) && trim((string)$agent['rustdesk_pass']) !== '';
}

// Inventory only. An old portal value cannot establish what this PC knows now.
function mp_remote_windows_password_review(array $agent): ?string
{
    $status = json_decode((string)($agent['rustdesk_status_json'] ?? ''), true);
    if (empty($status['installed']) || ($status['service'] ?? '') === 'updating') return null;
    if (($status['provision_status'] ?? '') === 'legacy'
        || (($status['provision_status'] ?? '') === 'degraded'
            && str_starts_with((string)($status['provision_detail'] ?? ''), 'legacy_password_unverified '))) return 'legacy';
    if (str_starts_with((string)($status['provision_detail'] ?? ''), 'unmanaged_password_unknown')
        || !($status['credential_present_current_heartbeat'] ?? mp_remote_credential_present($agent))) return 'unknown';
    return null;
}

/** M1 authorization requires the stable Mac build that first implements the signed fact schema. */
function mp_remote_mac_version_supported(array $agent): bool
{
    $version = is_string($agent['agent_version'] ?? null) ? trim((string)$agent['agent_version']) : '';
    $registry = mp_capabilities_registry();
    $minimum = $registry[MP_REMOTE_MAC_CAPABILITY]['min_version'] ?? null;
    return is_string($minimum) && preg_match('/^\d+\.\d+\.\d+$/D', $minimum) === 1
        && preg_match('/^\d+\.\d+\.\d+$/D', $version) === 1
        && version_compare($version, $minimum, '>=');
}

/** Windows v3 readiness is valid only on the agent version that owns its relay config safely. */
function mp_remote_windows_version_supported(array $agent): bool
{
    $version = is_string($agent['agent_version'] ?? null)
        ? trim((string)$agent['agent_version']) : '';
    $requirement = mp_job_requirements()['rustdesk_refresh'] ?? null;
    $minimum = is_array($requirement)
        ? trim((string)($requirement['min_agent_version'] ?? '')) : '';
    return preg_match('/^\d+(\.\d+){1,3}$/D', $minimum) === 1
        && preg_match('/^\d+(\.\d+){1,3}$/D', $version) === 1
        && version_compare($version, $minimum, '>=');
}

/**
 * Extract only fixed, secret-free agent outcome tokens that mean RustDesk liveness is
 * active or unknowable. Never return or render arbitrary provision_detail text.
 */
function mp_remote_windows_session_deferred_outcome($detail): string
{
    if (!is_string($detail) || strlen($detail) > 300
        || preg_match('/(?:^|\s)outcome=([a-z0-9_]{1,80})(?=\s|$)/D', $detail, $match) !== 1) {
        return '';
    }
    $outcome = (string)$match[1];
    $allowed = [
        'active_or_unknown_session_deferred_installer',
        'active_session_deferred_before_config_change',
        'active_session_deferred_before_stopped_mutation',
        'active_session_deferred_before_pending_restart',
        'device_id_missing_active_session_deferred',
    ];
    return in_array($outcome, $allowed, true) ? $outcome : '';
}

/** @return array<string, string> */
function mp_remote_reason_texts(): array
{
    return [
        'unknown_platform' => 'This computer\'s operating system cannot be verified.',
        'unsupported_platform' => 'Remote access is not supported on this computer\'s operating system.',
        'remote_capability_missing' => 'This agent build does not advertise the required remote-access capability.',
        'agent_version_unsupported' => 'This Mac needs a supported Milepost agent version for remote access.',
        'windows_agent_version_unsupported' => 'This Windows computer needs the current supported Milepost agent build before remote access can be checked.',
        'agent_offline' => 'The device is not currently online.',
        'device_id_missing' => 'The remote ID has not been reported.',
        'portal_credential_missing' => 'The unattended credential has not been recorded in Milepost.',
        'remote_status_missing' => 'Milepost has not received a current RustDesk status report from this computer.',
        'remote_status_malformed' => 'The current RustDesk status report was rejected. Wait for a fresh check-in.',
        'remote_status_stale' => 'The RustDesk status report is outside the current heartbeat window. Wait for the next check-in.',
        'remote_status_from_future' => 'The RustDesk status report time is invalid. Wait for a corrected check-in.',
        'device_id_not_current' => 'The saved RustDesk ID was not confirmed by the same current status report. Wait for the computer to report its current ID.',
        'remote_credential_not_current' => 'The computer did not confirm its unattended password in its latest report. Remote access stays off until setup reports it again.',
        'remote_service_not_running' => 'The RustDesk Windows service is not running. Milepost will retry setup; an administrator can also use the repair action.',
        'remote_readiness_contract_missing' => 'This computer has not reported the new verified private-relay readiness contract. Update or repair the Milepost agent before connecting.',
        'remote_provisioning_failed' => 'RustDesk setup failed. An administrator should use Repair remote-access credentials once the computer is online.',
        'remote_provisioning_degraded' => 'RustDesk setup is not working yet and is scheduled to retry. Remote access stays off until the computer reports that setup is ready.',
        'remote_provisioning_repair_required' => 'RustDesk found an uncertain setup state that automatic retry cannot safely change. An administrator must use Repair remote access.',
        'remote_provisioning_not_ready' => 'RustDesk setup has not reached verified ready yet. Wait for the next retry or use the administrator repair action.',
        'remote_session_may_be_active' => 'RustDesk may have a live or unknown control session, so Milepost will not interrupt it. Close any RustDesk Connection Manager or control-panel windows (or reboot), then retry Repair remote access.',
        'remote_report_missing' => 'No current remote-readiness report is available.',
        'remote_report_malformed' => 'The remote-readiness report was rejected.',
        'remote_report_stale' => 'The remote-readiness report is stale.',
        'remote_report_from_future' => 'The remote-readiness report time is invalid.',
        'device_id_binding_mismatch' => 'The reported remote identity does not match this computer.',
        'artifact_missing' => 'RustDesk is not installed. The Milepost agent installs the approved version automatically while someone is signed in at the Mac.',
        'artifact_architecture_unknown' => 'The installed RustDesk architecture is not verified.',
        'artifact_version_mismatch' => 'The installed RustDesk version does not match the approved version. Remove the other RustDesk copy from /Applications so Milepost can install the approved one.',
        'artifact_bundle_mismatch' => 'The RustDesk bundle identity is not verified.',
        'artifact_team_mismatch' => 'The RustDesk vendor identity is not verified.',
        'artifact_signature_invalid' => 'The RustDesk signature is not valid.',
        'artifact_gatekeeper_rejected' => 'macOS has not accepted the RustDesk application.',
        'machine_service_not_running' => 'The RustDesk machine service is not running. Milepost restarts it automatically; check the Mac setup status on the computer page.',
        'console_session_missing' => 'No one is signed in at this Mac. Connecting to a Mac works only while someone is signed in.',
        'session_server_not_running' => 'The RustDesk user-session server is not running. Milepost restarts it automatically while someone is signed in.',
        'serving_context_mismatch' => 'RustDesk is not running in the supported user context.',
        'relay_configuration_mismatch' => 'The configured RustDesk relay does not match Milepost policy.',
        'stop_service_set' => 'RustDesk is configured to stop its background service.',
        'local_credential_not_ready' => 'The Mac has not confirmed a configured unattended credential.',
        'managed_credential_pending' => 'Milepost is setting this Mac’s unattended password automatically. Wait for the next check-in.',
        'portal_credential_pending' => 'This Mac has not reported its automatically managed unattended password yet. Wait for the next check-in.',
        'permanent_password_disabled' => 'RustDesk on this Mac accepts only one-time passwords, so unattended access cannot work. In RustDesk Settings → Security, allow the permanent password.',
        'attended_capability_missing' => 'This Mac needs Milepost agent 0.6.0 or newer for attended (click to accept) connections.',
        'attended_click_approval_disabled' => 'RustDesk on this Mac accepts only password logins, so the person at the Mac cannot click Accept. In RustDesk Settings → Security, allow accepting sessions by click.',
        'attended_approval_unknown' => 'This Mac has not reported whether RustDesk allows click-to-accept sessions. Wait for the next check-in.',
        'reported_device_id_missing' => 'The serving RustDesk process did not report a valid device ID.',
        'rendezvous_unreachable' => 'The RustDesk rendezvous service is unreachable.',
        'relay_unreachable' => 'The RustDesk relay service is unreachable.',
        'verification_receipt_missing' => 'A successful operator verification is required.',
        'verification_receipt_malformed' => 'The latest operator verification receipt is invalid.',
        'verification_receipt_tenant_mismatch' => 'The latest verification receipt belongs to another tenant.',
        'verification_receipt_agent_mismatch' => 'The latest verification receipt belongs to another device.',
        'verification_receipt_generation_mismatch' => 'The endpoint changed after its latest operator verification.',
        'verification_receipt_stale' => 'The latest operator verification has expired.',
        'last_session_failed' => 'The latest operator verification failed.',
    ];
}

function mp_remote_reason_text(string $code): string
{
    return mp_remote_reason_texts()[$code] ?? 'Remote access is not ready.';
}

/**
 * Plain fix steps for the Mac agent's fixed provisioning and managed-credential tokens. Unknown or
 * free-form text is never rendered; a successful/idle state yields no hint.
 *
 * @param array<string, mixed>|null $status sanitized rustdesk_status root
 * @return array<int, string>
 */
function mp_remote_mac_setup_hints(?array $status): array
{
    if ($status === null) return [];
    $provision = [
        'no_eligible_console' => 'RustDesk stays off while no one is signed in at the Mac. It starts automatically at the next sign-in.',
        'serving_context_changed' => 'The signed-in user changed, so Milepost is setting RustDesk up for the new user. This finishes within a few minutes.',
        'console_transition_disabled' => 'The signed-in user changed, so Milepost is setting RustDesk up for the new user. This finishes within a few minutes.',
        'startup_console_mismatch_disabled' => 'The signed-in user changed while the agent restarted. Milepost sets RustDesk up again automatically.',
        'pre_network_endpoint_disabled' => 'Milepost turned RustDesk off while the agent restarted and sets it up again automatically.',
        'install_failed' => 'RustDesk could not be downloaded or installed. Check the Mac’s internet access; Milepost retries automatically.',
        'artifact_untrusted' => 'The RustDesk app in /Applications is not the approved, signed version. Delete /Applications/RustDesk.app and Milepost reinstalls the approved one.',
        'global_agent_conflict' => 'An old RustDesk login item (/Library/LaunchAgents/com.carriez.RustDesk_server.plist) blocks setup. An administrator must remove that file and restart the Mac.',
        'relay_configuration_invalid' => 'Milepost’s RustDesk relay settings are missing or invalid. An administrator must check the relay configuration.',
        'relay_config_failed' => 'Milepost could not write RustDesk’s network settings. It retries automatically; reinstall the Milepost agent if this persists.',
        'service_setup_failed' => 'RustDesk’s background services could not be started. Restart the Mac; Milepost retries afterwards.',
        'disable_transition_failed' => 'RustDesk’s background services could not be stopped cleanly. Restart the Mac; Milepost retries afterwards.',
        'managed_session_not_recorded' => 'Milepost found inconsistent RustDesk session records and turned remote access off for safety. Restart the Mac; reinstall the agent if this persists.',
        'managed_session_ledger_invalid' => 'Milepost found inconsistent RustDesk session records and turned remote access off for safety. Restart the Mac; reinstall the agent if this persists.',
        'previous_session_stop_failed' => 'A previous user’s RustDesk session could not be stopped. Restart the Mac; Milepost retries afterwards.',
        'portal_token_revoked' => 'This Mac’s Milepost sign-in was revoked, so remote access stays off until it enrolls again.',
        'authorization_unavailable' => 'This Mac is re-enrolling with Milepost, so remote access stays off until it checks in again.',
    ];
    $credential = [
        'awaiting_session_server' => 'Waiting for RustDesk to start for the signed-in user before setting the unattended password.',
        'rustdesk_refused' => 'RustDesk refused the automatic unattended password. Check RustDesk Settings → Security allows a permanent password; Milepost retries automatically.',
        'rustdesk_unavailable' => 'RustDesk was not reachable to set the unattended password. Milepost retries automatically.',
        'storage_unchanged' => 'RustDesk reported success but its stored password did not change. Milepost retries automatically.',
        'console_changed' => 'The signed-in user changed while the unattended password was being set. Milepost retries for the new user.',
        'artifact_untrusted' => 'The unattended password was not set because the RustDesk app failed its integrity checks.',
    ];
    $hints = [];
    if (($status['provision_status'] ?? '') === 'error') {
        $hint = $provision[(string)($status['provision_detail'] ?? '')] ?? null;
        if ($hint !== null) $hints[] = $hint;
    }
    if (in_array($status['credential_status'] ?? '', ['pending', 'failed'], true)) {
        $hint = $credential[(string)($status['credential_detail'] ?? '')] ?? null;
        if ($hint !== null) $hints[] = $hint;
    }
    return array_values(array_unique($hints));
}

/**
 * @param array<int, string> $reasons
 * @param array{allowed?:bool,reasons?:array<int,string>,managed?:bool} $mac Mac-only attended/managed facts
 */
function mp_remote_decision_result(
    string $state,
    bool $endpointLaunchable,
    bool $testLaunchAllowed,
    bool $launchAllowed,
    bool $credentialAllowed,
    bool $credentialEntryAllowed,
    array $reasons,
    string $generation,
    array $mac = []
): array {
    $attendedAllowed = ($mac['allowed'] ?? false) === true;
    return [
        'state' => $state,
        'endpoint_launchable' => $endpointLaunchable,
        'test_launch_allowed' => $testLaunchAllowed,
        'launch_allowed' => $launchAllowed,
        'credential_allowed' => $credentialAllowed,
        'credential_entry_allowed' => $credentialEntryAllowed,
        'reason_codes' => array_values(array_unique($reasons)),
        'generation' => $generation,
        // Attended Remote In never discloses a stored credential: the person at the Mac must click
        // Accept in RustDesk. It is decided independently of the unattended receipt.
        'attended_launch_allowed' => $attendedAllowed,
        'attended_reason_codes' => $attendedAllowed ? [] : array_values(array_unique($mac['reasons'] ?? [])),
        'credential_managed' => ($mac['managed'] ?? false) === true,
    ];
}

function mp_remote_receipt_action(): string
{
    return MP_REMOTE_RECEIPT_ACTION;
}

function mp_remote_receipt_detail(string $generation, string $outcome): ?string
{
    if (preg_match('/^[0-9a-f]{32}$/D', $generation) !== 1
        || !in_array($outcome, ['success', 'failed'], true)) return null;
    return 'provider=rustdesk mode=unattended_user generation=' . $generation
        . ' outcome=' . $outcome . ' source=operator';
}

/**
 * Strictly parse one audit_log row. No detail outside the fixed receipt grammar survives.
 *
 * @return array<string, mixed>
 */
function mp_remote_receipt_parse(array $row, int $tenantId, int $agentId): array
{
    $bad = static fn(string $reason): array => ['valid' => false, 'reason' => $reason];
    if ((int)($row['tenant_id'] ?? 0) !== $tenantId) return $bad('verification_receipt_tenant_mismatch');
    if ((int)($row['agent_id'] ?? 0) !== $agentId) return $bad('verification_receipt_agent_mismatch');
    if ((int)($row['user_id'] ?? 0) <= 0 || ($row['action'] ?? null) !== MP_REMOTE_RECEIPT_ACTION) {
        return $bad('verification_receipt_malformed');
    }
    $detail = $row['detail'] ?? null;
    if (!is_string($detail)
        || preg_match('/^provider=rustdesk mode=unattended_user generation=([0-9a-f]{32}) outcome=(success|failed) source=operator$/D',
            $detail, $match) !== 1) {
        return $bad('verification_receipt_malformed');
    }
    $created = mp_remote_time_parse($row['created_at'] ?? null);
    if ($created === null) return $bad('verification_receipt_malformed');
    return [
        'valid' => true,
        'reason' => '',
        'tenant_id' => $tenantId,
        'agent_id' => $agentId,
        'generation' => $match[1],
        'outcome' => $match[2],
        'created_at' => gmdate('Y-m-d\TH:i:s\Z', $created),
        'created_at_unix' => $created,
        'provider' => MP_REMOTE_PROVIDER,
        'mode' => 'unattended_user',
        'source' => 'operator',
    ];
}

/**
 * Read the latest receipt action for each requested device inside one explicit tenant boundary.
 * Invalid latest rows are returned raw so the pure decision rejects them instead of falling back
 * to an older success.
 *
 * @param array<int, int|string> $agentIds
 * @return array<int, array<string, mixed>>
 */
function mp_remote_latest_receipts(PDO $pdo, int $tenantId, array $agentIds): array
{
    if ($tenantId <= 0) return [];
    $ids = [];
    foreach ($agentIds as $candidate) {
        if ((!is_int($candidate) && !(is_string($candidate) && ctype_digit($candidate)))
            || (int)$candidate <= 0) continue;
        $ids[(int)$candidate] = (int)$candidate;
        if (count($ids) >= 250) break;
    }
    $ids = array_values($ids);
    if ($ids === []) return [];
    $marks = implode(',', array_fill(0, count($ids), '?'));
    try {
        $sql = "SELECT a.id,a.tenant_id,a.user_id,a.agent_id,a.action,a.detail,a.created_at
                  FROM audit_log a
                  JOIN (
                        SELECT agent_id,MAX(id) AS latest_id
                          FROM audit_log
                         WHERE tenant_id=? AND action=? AND agent_id IN ($marks)
                         GROUP BY agent_id
                       ) latest ON latest.latest_id=a.id AND latest.agent_id=a.agent_id
                 WHERE a.tenant_id=? AND a.action=?";
        $st = $pdo->prepare($sql);
        $st->execute(array_merge([$tenantId, MP_REMOTE_RECEIPT_ACTION], $ids,
            [$tenantId, MP_REMOTE_RECEIPT_ACTION]));
        $out = [];
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $id = (int)($row['agent_id'] ?? 0);
            if ($id > 0 && in_array($id, $ids, true)) $out[$id] = $row;
        }
        return $out;
    } catch (Throwable $e) {
        return [];
    }
}

function mp_remote_latest_receipt(PDO $pdo, int $tenantId, int $agentId): ?array
{
    $rows = mp_remote_latest_receipts($pdo, $tenantId, [$agentId]);
    return $rows[$agentId] ?? null;
}

/**
 * Central launch/credential authorization decision. Pure: all state and the latest receipt are supplied.
 *
 * @return array{state:string,endpoint_launchable:bool,test_launch_allowed:bool,launch_allowed:bool,
 *     credential_allowed:bool,credential_entry_allowed:bool,reason_codes:array<int,string>,generation:string}
 */
function mp_remote_access_decision(
    array $agent,
    ?array $latestReceipt = null,
    ?bool $online = null,
    ?int $now = null
): array {
    $now = $now ?? time();
    $platform = mp_agent_platform($agent);
    if ($platform === 'unknown') {
        return mp_remote_decision_result('blocked', false, false, false, false, false,
            ['unknown_platform'], '');
    }
    if ($platform === 'linux') {
        return mp_remote_decision_result('blocked', false, false, false, false, false,
            ['unsupported_platform'], '');
    }

    $isOnline = $online ?? mp_remote_agent_online($agent, $now);
    $id = is_string($agent['rustdesk_id'] ?? null) ? trim((string)$agent['rustdesk_id']) : '';
    $credentialPresent = mp_remote_credential_present($agent);

    if ($platform === 'windows') {
        $reasons = [];
        if (!mp_remote_windows_version_supported($agent)) {
            $reasons[] = 'windows_agent_version_unsupported';
        }
        if (!$isOnline) $reasons[] = 'agent_offline';
        if ($id === '') $reasons[] = 'device_id_missing';

        $status = $agent['rustdesk_status_json'] ?? null;
        $statusMalformed = false;
        if (is_string($status)) {
            if (trim($status) === '') {
                $status = null;
            } else {
                $status = json_decode($status, true);
                if (!is_array($status) || array_is_list($status)) $statusMalformed = true;
            }
        } elseif ($status !== null && (!is_array($status) || array_is_list($status))) {
            $statusMalformed = true;
        }

        if ($statusMalformed) {
            $reasons[] = 'remote_status_malformed';
        } elseif ($status === null) {
            $reasons[] = 'remote_status_missing';
        } else {
            $received = mp_remote_time_parse($status['status_received_at'] ?? null);
            if ($received === null) {
                $reasons[] = 'remote_status_stale';
            } elseif ($received > $now + 300) {
                $reasons[] = 'remote_status_from_future';
            } elseif (($now - $received) > mp_remote_heartbeat_ttl($agent)) {
                $reasons[] = 'remote_status_stale';
            }

            $expectedBinding = $id === '' ? '' : hash('sha256', $id);
            $reportedBinding = $status['device_id_binding'] ?? null;
            if (($status['id_present'] ?? null) !== true
                || $expectedBinding === '' || !is_string($reportedBinding)
                || preg_match('/^[0-9a-f]{64}$/D', $reportedBinding) !== 1
                || !hash_equals($expectedBinding, $reportedBinding)) {
                $reasons[] = 'device_id_not_current';
            }

            if (($status['credential_present_current_heartbeat'] ?? null) !== true) {
                $reasons[] = 'remote_credential_not_current';
            }

            if (($status['service'] ?? null) !== 'running') {
                $reasons[] = 'remote_service_not_running';
            }
            if (($status['readiness_contract'] ?? null) !== MP_REMOTE_WINDOWS_READINESS_CONTRACT) {
                $reasons[] = 'remote_readiness_contract_missing';
            }
            $provision = $status['provision_status'] ?? null;
            if (mp_remote_windows_session_deferred_outcome(
                $status['provision_detail'] ?? null) !== '') {
                $reasons[] = 'remote_session_may_be_active';
            }
            if ($provision === 'failed') {
                $reasons[] = 'remote_provisioning_failed';
            } elseif ($provision === 'degraded') {
                $reasons[] = 'remote_provisioning_degraded';
            } elseif ($provision === 'repair_required') {
                $reasons[] = 'remote_provisioning_repair_required';
            } elseif ($provision !== 'ok') {
                $reasons[] = 'remote_provisioning_not_ready';
            }
        }
        if (!$credentialPresent) $reasons[] = 'portal_credential_missing';
        $ready = $reasons === [];
        return mp_remote_decision_result($ready ? 'ready' : 'blocked', $ready, $ready, $ready,
            $ready, false, $reasons, '');
    }

    $reasons = [];
    $unattendedReasons = [];
    $attendedReasons = [];
    $managed = mp_remote_mac_credential_managed($agent);
    $attendedCapable = mp_agent_supports_capability($agent, MP_REMOTE_MAC_ATTENDED_CAPABILITY);
    if (!mp_agent_supports_capability($agent, MP_REMOTE_MAC_CAPABILITY)) $reasons[] = 'remote_capability_missing';
    if (!mp_remote_mac_version_supported($agent)) $reasons[] = 'agent_version_unsupported';
    if (!$isOnline) $reasons[] = 'agent_offline';
    if ($id === '') $reasons[] = 'device_id_missing';

    $stored = $agent['rustdesk_status_json'] ?? null;
    $storedMalformed = false;
    if (is_string($stored)) {
        if (trim($stored) === '') {
            $stored = null;
        } else {
            $decoded = json_decode($stored, true);
            if (!is_array($decoded)) $storedMalformed = true;
            $stored = $decoded;
        }
    }
    $generation = '';
    $remote = null;
    if ($storedMalformed) {
        $reasons[] = 'remote_report_malformed';
    } elseif ($stored === null) {
        $reasons[] = 'remote_report_missing';
    } elseif (!is_array($stored) || array_is_list($stored)) {
        $reasons[] = 'remote_report_malformed';
    } elseif (!array_key_exists('remote', $stored)) {
        $reasons[] = 'remote_report_missing';
    } else {
        $rawRemote = $stored['remote'];
        $remote = mp_remote_stored_report_parse($rawRemote);
        if ($remote === null) {
            $reasons[] = 'remote_report_malformed';
        } else {
            $generation = mp_remote_authorization_generation($remote);
            if ($generation === '') $reasons[] = 'remote_report_malformed';
        }
    }

    if ($remote !== null) {
        $ttl = mp_remote_heartbeat_ttl($agent);
        $observed = mp_remote_time_parse($remote['observed_at']);
        $received = mp_remote_time_parse($remote['received_at']);
        if ($observed === null || $received === null) {
            $reasons[] = 'remote_report_malformed';
        } elseif ($observed > $now + 300 || $received > $now + 300) {
            $reasons[] = 'remote_report_from_future';
        } elseif (($now - $observed) > $ttl || ($now - $received) > $ttl) {
            $reasons[] = 'remote_report_stale';
        }

        $expectedBinding = $id === '' ? '' : hash('sha256', $id);
        $agentBinding = (string)($remote['identity']['device_id_binding'] ?? '');
        $serverBinding = (string)($remote['device_id_binding'] ?? '');
        $reportedIdPresent = ($remote['identity']['device_id'] ?? '') === 'present';
        if ($expectedBinding === '' || !hash_equals($expectedBinding, $serverBinding)
            || ($reportedIdPresent && !hash_equals($expectedBinding, $agentBinding))) {
            $reasons[] = 'device_id_binding_mismatch';
        }

        // Facts every Mac launch needs, attended or unattended.
        $facts = [
            'artifact_missing' => ($remote['artifact']['installed'] ?? '') === 'present',
            'artifact_architecture_unknown' => in_array($remote['artifact']['architecture'] ?? '', ['arm64', 'x86_64'], true),
            'artifact_version_mismatch' => ($remote['artifact']['version'] ?? '') === 'match',
            'artifact_bundle_mismatch' => ($remote['artifact']['bundle_id'] ?? '') === 'match',
            'artifact_team_mismatch' => ($remote['artifact']['team_id'] ?? '') === 'match',
            'artifact_signature_invalid' => ($remote['artifact']['signature'] ?? '') === 'valid',
            'artifact_gatekeeper_rejected' => ($remote['artifact']['gatekeeper'] ?? '') === 'accepted',
            'machine_service_not_running' => ($remote['runtime']['machine_service'] ?? '') === 'running',
            'console_session_missing' => ($remote['runtime']['session_kind'] ?? '') === 'console_user',
            'session_server_not_running' => ($remote['runtime']['session_server'] ?? '') === 'running',
            'serving_context_mismatch' => ($remote['configuration']['serving_context'] ?? '') === 'console_user',
            'relay_configuration_mismatch' => ($remote['configuration']['relay'] ?? '') === 'match',
            'stop_service_set' => ($remote['configuration']['stop_service'] ?? '') === 'clear',
            'reported_device_id_missing' => ($remote['identity']['device_id'] ?? '') === 'present',
            'rendezvous_unreachable' => ($remote['network']['rendezvous'] ?? '') === 'reachable',
            'relay_unreachable' => ($remote['network']['relay'] ?? '') === 'reachable',
        ];
        foreach ($facts as $reason => $passes) if (!$passes) $reasons[] = $reason;

        // Unattended-only: a usable permanent credential. A managed build must report the exact
        // credential it applied; an operator-set local password means its own copy is pending.
        $credential = (string)($remote['configuration']['credential'] ?? '');
        if (!in_array($credential, ['configured_unbound', 'verified_generation', 'agent_managed'], true)) {
            $unattendedReasons[] = $managed ? 'managed_credential_pending' : 'local_credential_not_ready';
        } elseif ($managed && $credential !== 'agent_managed') {
            $unattendedReasons[] = 'managed_credential_pending';
        }
        $optionsReported = array_key_exists('approval', $remote['configuration']);
        if ($optionsReported && ($remote['configuration']['permanent_password'] ?? '') === 'disabled') {
            $unattendedReasons[] = 'permanent_password_disabled';
        }
        // Attended-only: RustDesk must let the person at the Mac accept by click.
        $approval = $optionsReported ? (string)($remote['configuration']['approval'] ?? '') : '';
        if ($approval === 'password_only') {
            $attendedReasons[] = 'attended_click_approval_disabled';
        } elseif ($approval !== 'click_allowed') {
            $attendedReasons[] = 'attended_approval_unknown';
        }
    }

    $sharedReasons = array_values(array_unique($reasons));
    if (!$attendedCapable) $attendedReasons = ['attended_capability_missing'];
    $mac = [
        'allowed' => $sharedReasons === [] && $attendedReasons === [],
        'reasons' => array_merge($sharedReasons, $attendedReasons),
        'managed' => $managed,
    ];

    $localReasons = array_values(array_unique(array_merge($sharedReasons, $unattendedReasons)));
    if (!$credentialPresent) {
        if ($managed) {
            // The agent reports its own credential over the authenticated heartbeat. There is no
            // manual capture path that could diverge from the password RustDesk actually holds.
            return mp_remote_decision_result('blocked', false, false, false, false, false,
                array_merge($localReasons, ['portal_credential_pending']), $generation, $mac);
        }
        $entryAllowed = $localReasons === [];
        return mp_remote_decision_result('blocked', false, false, false, false, $entryAllowed,
            array_merge($localReasons, ['portal_credential_missing']), $generation, $mac);
    }
    if ($localReasons !== []) {
        return mp_remote_decision_result('blocked', false, false, false, false, false,
            $localReasons, $generation, $mac);
    }

    $receiptReason = 'verification_receipt_missing';
    $entryAllowed = false;
    if ($latestReceipt !== null) {
        $parsed = mp_remote_receipt_parse($latestReceipt, (int)($agent['tenant_id'] ?? 0), (int)($agent['id'] ?? 0));
        if (empty($parsed['valid'])) {
            $receiptReason = (string)($parsed['reason'] ?? 'verification_receipt_malformed');
        } elseif (!hash_equals($generation, (string)$parsed['generation'])) {
            $receiptReason = 'verification_receipt_generation_mismatch';
        } elseif ((int)$parsed['created_at_unix'] > $now + 300
            || ($now - (int)$parsed['created_at_unix']) > mp_remote_receipt_ttl_seconds()) {
            $receiptReason = 'verification_receipt_stale';
        } elseif (($parsed['outcome'] ?? '') === 'failed') {
            $receiptReason = 'last_session_failed';
            // Only an operator-held credential can be mistyped; a managed one is never re-entered.
            $entryAllowed = !$managed;
        } elseif (($parsed['outcome'] ?? '') === 'success') {
            return mp_remote_decision_result('ready', true, true, true, true, false, [], $generation, $mac);
        } else {
            $receiptReason = 'verification_receipt_malformed';
        }
    }
    // Credential disclosure is limited to the explicit controlled-test response while verification
    // is pending. Normal launch remains withheld until a matching success receipt exists.
    return mp_remote_decision_result('verification_required', true, true, false, true, $entryAllowed,
        [$receiptReason], $generation, $mac);
}
