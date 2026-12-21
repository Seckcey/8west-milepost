<?php
declare(strict_types=1);
/**
 * Agent capability registry, fleet visibility, and platform/job authorization contract (PURE).
 *
 * The known-capability registry, the receipt-time sanitizer, and the NOC coverage fold.
 * Design doc: docs/PHASE_6_R3_CAPABILITY_VISIBILITY.md.
 *
 * Doctrine (all copied from already-reviewed seams):
 *  - Agents ADVERTISE their set on the existing heartbeat as a compile-time constant (version-pinned
 *    by construction). Old portals ignore the unknown key; old agents don't send it.
 *  - The sanitizer whitelists against THIS registry (never just character classes), caps count,
 *    dedupes — the Phase 2.1 mp_monitor_services_sanitize() discipline over a closed set.
 *  - The snapshot is a PURE fold (the noc_version_snapshot() pattern): unknown versions are never
 *    counted "below" a minimum; capabilities with no recorded minimum show no number; a capability
 *    zero agents advertise is displayed as 0, never hidden.
 *  - Capability reporting remains visibility-only, but platform/capability decisions below are a
 *    load-bearing authorization boundary for job mint, claim, real-time delivery, and requeue.
 */

// Set to the first Windows agent release that ships the inbound session watcher.
const MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION = '1.31.0';

/** Server-only, independent of hello v2. The replacement key has not checked in yet. */
const MP_KEY_CHANGED_MARKER = 'key_changed';

/**
 * What the installed Frontera parts of a computer can speak for sessions that follow the Windows screen. The Agent reports the one
 * that its parts have, as a capability. Every request and reply of such a session names it.
 */
const MP_FRONTERA_CONSOLE_PAYLOADS = ['frontera_console_v2'];
// Only the server writes this marker. An invalid report from a selected PC
// must not silently become an ordinary offer when old claims are filtered.
const MP_FRONTERA_CONSOLE_REJECTED = 'frontera_console:rejected';

function mp_frontera_console_retired_key(mixed $key): bool
{
    return is_string($key) && strtolower(trim($key)) === 'frontera_console_v1';
}

/** Inspect the original list before the registry and its 32-entry limit hide a mixed report. */
function mp_frontera_console_retired(array $caps): bool
{
    foreach ($caps as $cap) {
        if (mp_frontera_console_retired_key($cap)) return true;
    }
    return false;
}

/** Server-only too: the installed Frontera parts this computer reported, stored beside its capabilities. */
const MP_FRONTERA_CANDIDATE_RECEIPT = 'frontera_candidate:';
const MP_FRONTERA_RELEASE_RECEIPT = 'frontera_release:';

function mp_frontera_release_marker(mixed $helper, mixed $installer): ?string
{
    if (!is_string($helper) || !preg_match('/\A\d{1,8}\.\d{1,8}\.\d{1,8}\z/', $helper)
        || !is_string($installer) || !preg_match('/\A[0-9a-f]{64}\z/', $installer)) return null;
    return MP_FRONTERA_RELEASE_RECEIPT . hash('sha256', $helper . "\n" . $installer);
}

/** Add the hold to the fresh enrollment list, never to the previous installation's claims. */
function mp_key_changed_add(?string $json): string
{
    $caps = json_decode($json ?? '[]', false, 512, JSON_THROW_ON_ERROR);
    if (!in_array(MP_KEY_CHANGED_MARKER, $caps, true)) $caps[] = MP_KEY_CHANGED_MARKER;
    return json_encode($caps, JSON_THROW_ON_ERROR);
}

function mp_key_changed_has(?string $json): bool
{
    if ($json === null || $json === '') return false;
    $caps = json_decode($json);
    return is_array($caps) && in_array(MP_KEY_CHANGED_MARKER, $caps, true);
}

function mp_key_changed_remove(?string $json): ?string
{
    $caps = json_decode((string)$json);
    if (!is_array($caps) || !in_array(MP_KEY_CHANGED_MARKER, $caps, true)) return $json;
    $caps = array_filter($caps, static fn($cap) => $cap !== MP_KEY_CHANGED_MARKER);
    return $caps === [] ? null : json_encode(array_values($caps), JSON_THROW_ON_ERROR);
}

/** The reported parts count only together with the capability they belong to. An agent's own list can never carry this entry. */
function mp_frontera_candidate_add(array $caps, mixed $candidate): array
{
    if (!mp_frontera_console_retired($caps) && array_intersect(MP_FRONTERA_CONSOLE_PAYLOADS, $caps) !== [] && is_string($candidate)
        && preg_match('/\A[0-9a-f]{64}\z/', $candidate) === 1 && $candidate !== str_repeat('0', 64)) {
        $caps[] = MP_FRONTERA_CANDIDATE_RECEIPT . $candidate;
    }
    return $caps;
}

function mp_frontera_candidate_stored(?string $json): ?string
{
    $caps = json_decode((string)$json, true);
    foreach (is_array($caps) ? $caps : [] as $cap) {
        if (is_string($cap) && str_starts_with($cap, MP_FRONTERA_CANDIDATE_RECEIPT)) {
            return substr($cap, strlen(MP_FRONTERA_CANDIDATE_RECEIPT));
        }
    }
    return null;
}

/** A check-in without a capability list does not speak for the installed parts. Null when there is nothing to take away. */
function mp_frontera_console_withdraw(?string $json): ?string
{
    $caps = json_decode((string)$json, true);
    if (!is_array($caps)) return null;
<<<<<<< HEAD
<<<<<<< HEAD
=======
>>>>>>> claude/frontera-140s-agent-78442df3
    $kept = array_filter($caps, static fn($cap): bool => !mp_frontera_console_retired_key($cap)
        && !in_array($cap, [...MP_FRONTERA_CONSOLE_PAYLOADS, MP_FRONTERA_CONSOLE_REJECTED], true)
        && !(is_string($cap) && str_starts_with($cap, MP_FRONTERA_CANDIDATE_RECEIPT)));
=======
    $kept = array_filter($caps, static fn($cap): bool => !in_array($cap, MP_FRONTERA_CONSOLE_PAYLOADS, true)
        && !(is_string($cap) && (str_starts_with($cap, MP_FRONTERA_CANDIDATE_RECEIPT) || str_starts_with($cap, MP_FRONTERA_RELEASE_RECEIPT))));
>>>>>>> claude/frontera-fleet-portal-78442df3
    return count($kept) === count($caps) ? null : json_encode(array_values($kept), JSON_THROW_ON_ERROR);
}

/**
 * The known-capability universe. Keyed by capability key; each row:
 *   label       human-facing name for the NOC card
 *   platforms   fleet platforms the capability can exist on ('windows' | 'macos' | 'linux')
 *   min_version the version_compare minimum WHERE THE CODEBASE ALREADY DOCUMENTS ONE, else null
 *               (null renders "no minimum recorded" — never an invented number)
 *
 * @return array<string, array{label: string, platforms: array<int, string>, min_version: ?string}>
 */
function mp_capabilities_registry(): array
{
    return [
        'heartbeat_presence' => ['label' => 'Heartbeat + presence',          'platforms' => ['windows', 'macos', 'linux'], 'min_version' => null],
        'frontera_support_v1' => ['label' => 'Frontera support approval verification', 'platforms' => ['windows'], 'min_version' => '1.33.4'],
        // FC02 protocol floor. The approved installation is checked separately by its digest.
        'frontera_console_v2' => ['label' => 'Frontera on the Windows sign-in and lock screen', 'platforms' => ['windows'], 'min_version' => '1.33.10'],
        'inventory'          => ['label' => 'Hardware/software inventory',   'platforms' => ['windows', 'macos', 'linux'], 'min_version' => null],
        // 0.1.0 = the first Linux build shipping the bounded, read-only host-health inventory.
        'linux_host_health'  => ['label' => 'Linux host health inventory',   'platforms' => ['linux'],          'min_version' => '0.1.0'],
        'macos_host_health'  => ['label' => 'Mac health and security posture', 'platforms' => ['macos'],         'min_version' => '0.4.0'],
        'native_jobs_linux' => ['label' => 'Linux native diagnostics and jobs', 'platforms' => ['linux'], 'min_version' => '0.2.0'],
        'native_jobs_macos' => ['label' => 'Mac native diagnostics and jobs', 'platforms' => ['macos'], 'min_version' => '0.5.0'],
        'native_telemetry_linux' => ['label' => 'Linux operational telemetry', 'platforms' => ['linux'], 'min_version' => '0.2.0'],
        'native_telemetry_macos' => ['label' => 'Mac operational telemetry', 'platforms' => ['macos'], 'min_version' => '0.5.0'],
        'native_command_linux' => ['label' => 'Linux isolated script runner', 'platforms' => ['linux'], 'min_version' => '0.2.0'],
        'native_command_macos' => ['label' => 'Mac isolated script runner', 'platforms' => ['macos'], 'min_version' => '0.5.0'],
        'native_privileged_linux' => ['label' => 'Linux approved local operations', 'platforms' => ['linux'], 'min_version' => '0.2.0'],
        'native_privileged_macos' => ['label' => 'Mac approved local operations', 'platforms' => ['macos'], 'min_version' => '0.5.0'],
        'native_update_linux' => ['label' => 'Linux verified agent upgrade', 'platforms' => ['linux'], 'min_version' => '0.2.0'],
        'native_update_macos' => ['label' => 'Mac verified agent upgrade', 'platforms' => ['macos'], 'min_version' => '0.5.0'],
        'powershell_jobs'    => ['label' => 'Job polling + PowerShell',      'platforms' => ['windows'],        'min_version' => null],
        'metrics_stream'     => ['label' => 'Metric series streaming',       'platforms' => ['windows'],        'min_version' => null],
        // 1.6.0 = rustdesk_agent_min_version() (portal/lib/rustdesk.php) — documented in code.
        'rustdesk_remote_in' => ['label' => 'Remote-in (RustDesk)',          'platforms' => ['windows'],        'min_version' => '1.6.0'],
        'rustdesk_inbound_watch_v1' => ['label' => 'RustDesk inbound session watch', 'platforms' => ['windows'], 'min_version' => MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION],
        // 0.3.0 = the first Mac build reporting the bounded milepost.remote_endpoint.v1 contract.
        // This stays separate from the Windows capability: the agents have independent version lines,
        // and no existing Windows RustDesk job may become a Mac job by association.
        'macos_rustdesk_remote_in' => ['label' => 'Remote-in (RustDesk, macOS)', 'platforms' => ['macos'],       'min_version' => '0.3.0'],
        // 0.6.0 = the first Mac build that sets RustDesk's permanent password itself, reports the
        // serving user's click-to-accept/permanent-password options, and pairs Westy Companion.
        'macos_rustdesk_managed_credential' => ['label' => 'Mac managed unattended password', 'platforms' => ['macos'], 'min_version' => '0.6.0'],
        'macos_rustdesk_attended' => ['label' => 'Mac attended Remote In (click to accept)', 'platforms' => ['macos'], 'min_version' => '0.6.0'],
        'macos_westy_companion' => ['label' => 'Westy Companion for Mac pairing', 'platforms' => ['macos'], 'min_version' => '0.6.0'],
        'service_monitoring' => ['label' => 'Windows service watch (2.1)',   'platforms' => ['windows'],        'min_version' => null],
        'patch_scan'         => ['label' => 'Windows Update scanning (3.x)', 'platforms' => ['windows'],        'min_version' => null],
        'action_patch_install' => ['label' => 'Windows Update install/rollback', 'platforms' => ['windows'],     'min_version' => '1.16.0'],
        'action_patch_reboot' => ['label' => 'Controlled post-patch restart', 'platforms' => ['windows'],        'min_version' => '1.16.0'],
        'winget_scan'        => ['label' => 'App patching scan (winget)',    'platforms' => ['windows'],        'min_version' => null],
        'action_winget_install' => ['label' => 'App patching install (winget)', 'platforms' => ['windows'],     'min_version' => '1.16.0'],
        // 1.7.0 = api/heartbeat.php documents "1.7.0+ agents" for the lan_scan directive.
        'lan_scan'           => ['label' => 'LAN discovery (5.x)',           'platforms' => ['windows'],        'min_version' => '1.7.0'],
        // Installing the Milepost agent on other Windows computers on the network from the SIGNED,
        // unmodified MSI (manifest + artifact, SHA-256 and Authenticode checked by the sender, the
        // enrollment key held in memory). Its own capability on purpose: builds that only knew the
        // retired byte-patched installer advertise lan_scan but not this, so they can never be
        // handed a lan_deploy job. No minimum is recorded until a release is allocated for it.
        'lan_agent_install'  => ['label' => 'Signed agent install over the network', 'platforms' => ['windows'], 'min_version' => null],
        'lan_agent_install_v2' => ['label' => 'Install over the network (signed core installer)', 'platforms' => ['windows'], 'min_version' => null],
        'file_transfer' => ['label' => 'Administrator file transfer', 'platforms' => ['windows'], 'min_version' => '1.32.0'],
        'computer_rename' => ['label' => 'Rename this PC', 'platforms' => ['windows'], 'min_version' => '1.36.0'],
        // 1.17.0 = the first build containing the fenced, read-only Phase 7.3 SNMP collector.
        'snmp_collector'     => ['label' => 'SNMP network collector (7.3)', 'platforms' => ['windows'], 'min_version' => '1.17.0'],
        // 1.19.0 = the first build containing the bounded IF-MIB/IF-X-MIB snapshot operation.
        'snmp_interface_polling' => ['label' => 'SNMP interface polling (7.3)', 'platforms' => ['windows'], 'min_version' => '1.19.0'],
        'snmp_lldp_topology' => ['label' => 'SNMP LLDP topology (7.3)', 'platforms' => ['windows'], 'min_version' => '1.20.0'],
        'self_update_signed' => ['label' => 'Signed self-update (1.3)',      'platforms' => ['windows'],        'min_version' => null],
        'realtime_ws'        => ['label' => 'Real-time channel',             'platforms' => ['windows'],        'min_version' => null],
        'linux_realtime_ws' => ['label' => 'Linux real-time channel', 'platforms' => ['linux'], 'min_version' => '0.3.0'],
        'linux_terminal' => ['label' => 'Linux administrator terminal', 'platforms' => ['linux'], 'min_version' => '0.3.0'],
        'linux_terminal_key' => ['label' => 'Linux terminal key handshake', 'platforms' => ['linux'], 'min_version' => '0.3.0'],
        'linux_terminal_off' => ['label' => 'Linux terminal turned off', 'platforms' => ['linux'], 'min_version' => '0.3.0'],
        'linux_terminal_blocked' => ['label' => 'Linux terminal cannot start', 'platforms' => ['linux'], 'min_version' => '0.3.0'],
        // 1.10.0 = the first agent build shipping the 6.1a sampler (Worker.AdvertisedCapabilities
        // + AvPosture.cs) — the minimum is recorded where the codebase documents it, per doctrine.
        'sensor_av_posture' => ['label' => 'AV/EDR posture sensor (6.1a)', 'platforms' => ['windows'], 'min_version' => '1.10.0'],
        // The planned Phase 6.1 sensor. Nothing advertises it yet: the zero-support honesty path is
        // exercised from day one (the kickoff acceptance: a capability zero agents support displays
        // honestly rather than being hidden).
        'sensor_script_signals' => ['label' => 'Script-signal sensor (6.1, planned)', 'platforms' => ['windows', 'macos'], 'min_version' => null],
        // Phase 6.1b ransomware canary + write-velocity sensing. 1.12.0 = the first agent build
        // shipping the sampler (Worker.AdvertisedCapabilities + RwCanary.cs) — the minimum is
        // recorded where the codebase documents it, per the R3 doctrine (min moved null -> 1.12.0
        // DELIBERATELY in the b2 PR, the exact 6.1c i2 shape).
        'sensor_rw_canary' => ['label' => 'Ransomware canary sensor (6.1b)', 'platforms' => ['windows'], 'min_version' => '1.12.0'],
        // Phase 6.1c governed host isolation (i2 agent ships it in 1.11.0 — Worker.AdvertisedCapabilities
        // + IsolationManager.cs; the minimum is recorded where the codebase documents it, per doctrine).
        // Zero-support displays honestly pre-rollout, and tool_invoke refuses dispatch to agents that
        // don't advertise it (mp_isolation_required_capability).
        'action_host_isolate' => ['label' => 'Governed host isolation (6.1c)', 'platforms' => ['windows'], 'min_version' => '1.11.0'],
        // Phase 6.2b USB-storage presence sensor. 1.15.0 = the first agent build shipping the
        // sampler (Worker.AdvertisedCapabilities + UsbStorage.cs) — the minimum is recorded where
        // the codebase documents it, per the R3 doctrine.
        'sensor_usb_storage' => ['label' => 'USB storage presence sensor (6.2b)', 'platforms' => ['windows'], 'min_version' => '1.15.0'],
        // Phase 6.4 interactive ConPTY terminal over milepost.v1. 1.24.0 = the first agent build
        // shipping TerminalManager (docs/PHASE_6_4_REALTIME_TERMINAL.md §7) — the minimum is
        // recorded where the codebase documents it, per the R3 doctrine. The portal gates the
        // terminal button on this advertisement instead of trying and failing.
        'terminal' => ['label' => 'Interactive terminal (6.4)', 'platforms' => ['windows'], 'min_version' => '1.24.0'],
        // Terminal grant v2 with a signed open answer (docs/TERMINAL_USER_SHELL_DESIGN.md §5–§6): the
        // agent holds its per-agent terminal key, verifies v2 grants and signs what it started. It is
        // about HOW a terminal is opened, not which shell: it protects the SYSTEM shell too. 1.27.0 =
        // the first agent build shipping it; the portal mints v2 only for agents advertising it.
        'terminal_v2' => ['label' => 'Signed terminal open (grant v2)', 'platforms' => ['windows'], 'min_version' => '1.27.0'],
        // The agent can hold a terminal key. It only asks the portal to SEND one (to an agent that has
        // rotated its token); it is never proof of holding a key and never what a v2 grant is minted on.
        'terminal_v2_capable' => ['label' => 'Can hold a terminal key', 'platforms' => ['windows'], 'min_version' => '1.27.0'],
        'modules_v1' => ['label' => 'Downloads Westy tools', 'platforms' => ['windows'], 'min_version' => '1.28.0'],
        // Phase 2D Bitdefender Endpoint Security Tools deployment. 1.25.0 = the first agent
        // build shipping BitdefenderInstaller (docs/PHASE_6_1F_BITDEFENDER_PHASE_2D_DEPLOYMENT.md)
        // — the minimum is recorded where the codebase documents it, per the R3 doctrine.
        // This capability exists so the install job can NEVER be satisfied by a generic
        // execution capability: an agent with powershell_jobs, winget or LAN deploy and
        // nothing else is refused, and so is every agent built before the compiled installer.
        'bitdefender_install' => ['label' => 'Bitdefender BEST deployment (2D)', 'platforms' => ['windows'], 'min_version' => '1.25.0'],
    ];
}

/**
 * Receipt-time sanitizer: whitelist an untrusted agent-supplied list against the registry.
 * Non-array → []. Cap 32 entries; string keys only; unknown keys dropped silently (the stored set
 * can never carry an invented capability); case-insensitive dedupe keeps the registry's casing.
 *
 * @param mixed $value raw $in['capabilities']
 * @return array<int, string> registry keys, registry order preserved by insertion
 */
function mp_capabilities_sanitize($value): array
{
    return mp_capabilities_sanitize_without($value, []);
}

/**
 * The same, with registry keys that count as unknown for this call, so that they take no place from any other.
 *
 * @param mixed $value
 * @param array<int, string> $without
 * @return array<int, string>
 */
function mp_capabilities_sanitize_without($value, array $without): array
{
    if (!is_array($value)) return [];
    if (mp_frontera_console_retired($value)) $without = [...$without, ...MP_FRONTERA_CONSOLE_PAYLOADS];
    $known = array_diff_key(mp_capabilities_registry(), array_flip($without));
    $canon = [];
    foreach (array_keys($known) as $k) $canon[strtolower($k)] = $k;
    $out = [];
    foreach ($value as $item) {
        if (count($out) >= 32) break;
        if (!is_string($item)) continue;
        $lk = strtolower(trim(mb_substr($item, 0, 64)));
        if ($lk === '' || !isset($canon[$lk])) continue;
        $key = $canon[$lk];
        if (in_array($key, $out, true)) continue;
        $out[] = $key;
    }
    return $out;
}

function mp_frontera_console_inventory(array $value): array
{
    return mp_capabilities_sanitize_without($value, array_diff(array_keys(mp_capabilities_registry()), MP_FRONTERA_CONSOLE_PAYLOADS));
}

/**
 * Decode a stored agents.capabilities_json cell into a sanitized set. '' / NULL / invalid JSON → [].
 * Use mp_capabilities_stored_reported() when the caller must distinguish an explicit [] report
 * from the legacy "never reported" state.
 *
 * @param mixed $json stored cell
 * @return array<int, string>
 */
function mp_capabilities_from_stored($json): array
{
    $j = trim((string)$json);
    if ($j === '') return [];
    $d = json_decode($j, true);
    if (!is_array($d) || !array_is_list($d)) return [];
    return [...mp_capabilities_sanitize_without($d, MP_FRONTERA_CONSOLE_PAYLOADS), ...mp_frontera_console_inventory($d)];
}

/** True when storage contains a valid JSON list, including the meaningful explicit empty list. */
function mp_capabilities_stored_reported($json): bool
{
    $j = trim((string)$json);
    if ($j === '') return false;
    $d = json_decode($j, true);
    return is_array($d) && array_is_list($d);
}

/** True only when the agent advertised a known capability in its stored, sanitized set. */
function mp_agent_has_capability(array $agentRow, string $capability): bool
{
    if (!array_key_exists($capability, mp_capabilities_registry())) return false;
    return in_array($capability, mp_capabilities_from_stored($agentRow['capabilities_json'] ?? ''), true);
}

/** The closed platform vocabulary. `unknown` is an explicit quarantine state. */
function mp_platform_values(): array
{
    return ['windows', 'macos', 'linux', 'android', 'unknown'];
}

/** The network map identifies servers from the OS caption in inventory. */
function mp_os_name_is_server(string $osName): bool
{
    return stripos($osName, 'server') !== false;
}

/**
 * Normalize a legacy agents.os_name value into the closed platform vocabulary. PURE.
 *
 * A label that names more than one family (for example "Windows Subsystem for Linux") is
 * ambiguous and therefore `unknown`. Unsupported systems and blank/malformed labels are also
 * `unknown`; absence can never grant the Windows execution surface.
 */
function mp_platform_from_os_name(string $osName): string
{
    $os = strtolower(trim($osName));
    if ($os === '') return 'unknown';

    $families = [];
    // Android is a separate managed-device platform. It never inherits Linux or Windows actions.
    if (preg_match('/\bandroid\b/', $os) === 1) $families[] = 'android';
    if (strpos($os, 'windows') !== false) $families[] = 'windows';
    if (strpos($os, 'macos') !== false
        || strpos($os, 'mac os') !== false
        || strpos($os, 'os x') !== false
        || strpos($os, 'darwin') !== false
        || strpos($os, 'macintosh') !== false) {
        $families[] = 'macos';
    }
    if (preg_match('/\b(linux|ubuntu|debian|fedora|centos|rhel|red hat|rocky|almalinux|alpine|arch|suse|nixos|gentoo)\b/', $os) === 1) {
        $families[] = 'linux';
    }

    $families = array_values(array_unique($families));
    return count($families) === 1 ? $families[0] : 'unknown';
}

/**
 * Fleet platform classifier. A future persisted `platform` value is authoritative only when it is
 * canonical and does not contradict a recognizable os_name. Rows without that column (today's
 * schema and legacy fixtures) derive conservatively from os_name. Nothing defaults to Windows.
 */
function mp_agent_platform(array $agentRow): string
{
    $derived = mp_platform_from_os_name((string)($agentRow['os_name'] ?? ''));
    if (!array_key_exists('platform', $agentRow)) return $derived;

    $stored = strtolower(trim((string)$agentRow['platform']));
    if (!in_array($stored, mp_platform_values(), true) || $stored === 'unknown') return 'unknown';
    if ($derived !== 'unknown' && $derived !== $stored) return 'unknown';
    return $stored;
}

/**
 * Authorization-level capability check: advertisement alone is insufficient. The normalized
 * platform must also be one on which the registry says that capability can exist.
 */
function mp_agent_supports_capability(array $agentRow, string $capability): bool
{
    $meta = mp_capabilities_registry()[$capability] ?? null;
    if (!is_array($meta)) return false;
    $platform = mp_agent_platform($agentRow);
    if ($platform === 'unknown' || !in_array($platform, $meta['platforms'], true)) return false;
    // Mac health v1 ships in 0.4.0. Its new ingestion contract requires a stable, supported build.
    // Mac remote/companion reports, the Windows inbound watch and the Linux terminal also need a stable build.
    // Other legacy capabilities retain their existing version/authorization contracts.
    if ($capability === 'macos_host_health' || str_starts_with($capability, 'native_')
        || in_array($capability, ['frontera_support_v1', ...MP_FRONTERA_CONSOLE_PAYLOADS, 'macos_rustdesk_managed_credential', 'macos_rustdesk_attended',
            'macos_westy_companion', 'rustdesk_inbound_watch_v1',
            'linux_realtime_ws', 'linux_terminal', 'linux_terminal_key', 'linux_terminal_off', 'linux_terminal_blocked'], true)) {
        $version = trim((string)($agentRow['agent_version'] ?? ''));
        if (preg_match('/^\d+\.\d+\.\d+$/D', $version) !== 1
            || version_compare($version, (string)$meta['min_version'], '<')) return false;
    }
    return mp_agent_has_capability($agentRow, $capability);
}

/**
 * Closed contract for every job type the current jobs table can hold. All existing job handlers
 * execute Windows-specific code. Future Linux/macOS operations must receive new, explicit job
 * types and capabilities; they never inherit a Windows type by omission.
 *
 * @return array<string, array{platforms: array<int, string>, capability: string, min_agent_version?: string}>
 */
function mp_job_requirements(): array
{
    return [
        'powershell'        => ['platforms' => ['windows'], 'capability' => 'powershell_jobs'],
        'cmd'               => ['platforms' => ['windows'], 'capability' => 'powershell_jobs'],
        'restart'           => ['platforms' => ['windows'], 'capability' => 'powershell_jobs'],
        'message'           => ['platforms' => ['windows'], 'capability' => 'powershell_jobs'],
        // 1.21.3 is the first agent whose repair preserves unrelated RustDesk configuration while
        // proving the complete Windows private-relay v3 readiness contract. This belongs to the
        // shared job contract so mint, poll claim,
        // real-time delivery, requeue, and presentation all fail closed from the same rule.
        'rustdesk_refresh'  => ['platforms' => ['windows'], 'capability' => 'rustdesk_remote_in', 'min_agent_version' => '1.21.3'],
        'patch_scan'        => ['platforms' => ['windows'], 'capability' => 'patch_scan'],
        'patch_install'     => ['platforms' => ['windows'], 'capability' => 'action_patch_install'],
        'patch_rollback'    => ['platforms' => ['windows'], 'capability' => 'action_patch_install'],
        'winget_scan'       => ['platforms' => ['windows'], 'capability' => 'winget_scan'],
        'winget_install'    => ['platforms' => ['windows'], 'capability' => 'action_winget_install'],
        'rustdesk_update'   => ['platforms' => ['windows'], 'capability' => 'rustdesk_remote_in'],
        'lan_scan'          => ['platforms' => ['windows'], 'capability' => 'lan_scan'],
        'wol_send'          => ['platforms' => ['windows'], 'capability' => 'lan_scan'],
        'lan_deploy'        => ['platforms' => ['windows'], 'capability' => 'lan_agent_install'],
        'host_isolate'      => ['platforms' => ['windows'], 'capability' => 'action_host_isolate'],
        'host_isolate_lift' => ['platforms' => ['windows'], 'capability' => 'action_host_isolate'],
        // Phase 2D: downloads and runs the authorized Bitdefender installer through compiled,
        // narrowly scoped agent code. It is deliberately its own job type with its own
        // capability and its own version floor — it must never be expressible as a
        // powershell/cmd payload, an automation template, a WinGet package or a LAN push.
        'bitdefender_install' => ['platforms' => ['windows'], 'capability' => 'bitdefender_install', 'min_agent_version' => '1.25.0'],
        'linux_operation' => ['platforms' => ['linux'], 'capability' => 'native_jobs_linux', 'min_agent_version' => '0.2.0'],
        'macos_operation' => ['platforms' => ['macos'], 'capability' => 'native_jobs_macos', 'min_agent_version' => '0.5.0'],
        'lan_install' => ['platforms' => ['windows'], 'capability' => 'lan_agent_install_v2'],
        'file_push' => ['platforms' => ['windows'], 'capability' => 'file_transfer', 'min_agent_version' => '1.32.0'],
        'file_pull' => ['platforms' => ['windows'], 'capability' => 'file_transfer', 'min_agent_version' => '1.32.0'],
        'computer_rename' => ['platforms' => ['windows'], 'capability' => 'computer_rename', 'min_agent_version' => '1.36.0'],
    ];
}

/**
 * Decide whether one agent may receive one job type. PURE and fail-closed.
 *
 * @return array{ok: bool, reason: string, platform: string, capability: string}
 */
function mp_agent_job_decision(array $agentRow, string $jobType): array
{
    $req = mp_job_requirements()[$jobType] ?? null;
    $platform = mp_agent_platform($agentRow);
    if (!is_array($req)) {
        return ['ok' => false, 'reason' => 'unknown_job_type', 'platform' => $platform, 'capability' => ''];
    }
    $capability = (string)$req['capability'];
    if ($platform === 'unknown') {
        return ['ok' => false, 'reason' => 'unknown_platform', 'platform' => $platform, 'capability' => $capability];
    }
    if (!in_array($platform, $req['platforms'], true)) {
        return ['ok' => false, 'reason' => 'platform_not_allowed', 'platform' => $platform, 'capability' => $capability];
    }
    if (!mp_agent_supports_capability($agentRow, $capability)) {
        return ['ok' => false, 'reason' => 'capability_missing', 'platform' => $platform, 'capability' => $capability];
    }
    $minimum = trim((string)($req['min_agent_version'] ?? ''));
    if ($minimum !== '') {
        $version = trim((string)($agentRow['agent_version'] ?? ''));
        if (preg_match('/^\d+(\.\d+){1,3}$/D', $version) !== 1
            || version_compare($version, $minimum, '<')) {
            return ['ok' => false, 'reason' => 'agent_version_unsupported', 'platform' => $platform, 'capability' => $capability];
        }
    }
    return ['ok' => true, 'reason' => 'ok', 'platform' => $platform, 'capability' => $capability];
}

/** @return array<int, string> job types this exact platform/capability snapshot may receive. */
function mp_agent_allowed_job_types(array $agentRow): array
{
    $out = [];
    foreach (array_keys(mp_job_requirements()) as $jobType) {
        if (mp_agent_job_decision($agentRow, $jobType)['ok']) $out[] = $jobType;
    }
    return $out;
}

/**
 * NOC capability coverage snapshot (READ-ONLY, PURE).
 *
 * Folds fleet rows (capabilities_json + agent_version + normalized platform) into a capability × fleet matrix.
 * Per registry capability, scoped to the platforms it can exist on:
 *   advertised    devices whose stored set includes it
 *   not_reported  devices with NO stored set at all (old agent / pre-rollout — never interpreted)
 *   below_min     devices that reported a set, lack this capability, and whose known agent_version
 *                 sits below the registry's recorded minimum (version_compare). Unknown versions are
 *                 NEVER counted below; capabilities with min_version=null skip the metric entirely.
 *
 * @param array<int, array<string, mixed>> $agents fleet rows
 * @return array{rows: array<string, array{label: string, platforms: array<int, string>,
 *               min_version: ?string, advertised: int, not_reported: int, below_min: int}>,
 *               agents_total: int, agents_reporting: int}
 */
function noc_capability_snapshot(array $agents): array
{
    $registry = mp_capabilities_registry();
    $rows = [];
    foreach ($registry as $key => $meta) {
        $rows[$key] = [
            'label'        => $meta['label'],
            'platforms'    => $meta['platforms'],
            'min_version'  => $meta['min_version'],
            'advertised'   => 0,
            'not_reported' => 0,
            'below_min'    => 0,
        ];
    }
    $total = 0;
    $reporting = 0;
    foreach ($agents as $a) {
        $total++;
        $stored = $a['capabilities_json'] ?? '';
        $set = mp_capabilities_from_stored($stored);
        $reported = mp_capabilities_stored_reported($stored);
        if ($reported) $reporting++;
        $platform = mp_agent_platform($a);
        $ver = trim((string)($a['agent_version'] ?? ''));
        $verKnown = $ver !== '' && preg_match('/^\d+(\.\d+){1,3}$/', $ver) === 1;
        foreach ($registry as $key => $meta) {
            if (!in_array($platform, $meta['platforms'], true)) continue;  // not offered on this platform
            if (!$reported) { $rows[$key]['not_reported']++; continue; }
            if (in_array($key, $set, true)) { $rows[$key]['advertised']++; continue; }
            $min = $meta['min_version'];
            if ($min !== null && $verKnown && version_compare($ver, $min, '<')) $rows[$key]['below_min']++;
        }
    }
    return ['rows' => $rows, 'agents_total' => $total, 'agents_reporting' => $reporting];
}
