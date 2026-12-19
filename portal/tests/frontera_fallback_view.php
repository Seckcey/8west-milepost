<?php
/**
 * One Windows computer's head, for frontera_fallback_browser_test.mjs. The RustDesk decision comes from
 * the real mp_remote_access_decision() over a synthetic report and the head is the real one.
 *
 *   php portal/tests/frontera_fallback_view.php <running|stopped> <frontera JSON>
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || $argc !== 3) exit(2);

function cfg(string $key, mixed $default = null): mixed { return $default; }
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function workspace_enabled(): bool { return true; }
function scripts_list(): array { return []; }
function lan_enabled(): bool { return false; }
function lan_wake_verdict_text(array $v): string { return ''; }
function time_ago(?string $utc): string { return '1m ago'; }
require_once __DIR__ . '/../lib/remote_readiness.php';
require_once __DIR__ . '/page_head_standin.php';
eval(page_head_source());
require_once __DIR__ . '/../lib/computer_head.php';

$now = time();
$agent = ['id' => 7, 'client_id' => 3, 'client_name' => 'Cedar Ridge Dental', 'display_name' => 'Front desk 1', 'hostname' => 'SAMPLE',
    'os_name' => 'Microsoft Windows 11 Pro', 'os_version' => '', 'local_ip' => '192.0.2.10', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now),
    'platform' => 'windows', 'agent_version' => '1.33.7', 'rustdesk_id' => 'synthetic', 'rustdesk_credential_present' => true,
    'rustdesk_status_json' => ['status_received_at' => gmdate('Y-m-d H:i:s', $now), 'id_present' => true,
        'device_id_binding' => hash('sha256', 'synthetic'), 'credential_present_current_heartbeat' => true, 'service' => $argv[1],
        'readiness_contract' => MP_REMOTE_WINDOWS_READINESS_CONTRACT, 'provision_status' => 'ok'],
    'frontera' => json_decode($argv[2], true, 4, JSON_THROW_ON_ERROR)];
echo '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Fallback fixture</title>';
foreach (['w365/w365.css', 'css/app.css', 'css/endpoint.css', 'css/computer.css'] as $sheet) {
    echo '<style>' . file_get_contents(__DIR__ . '/../public/assets/' . $sheet) . '</style>';
}
echo '<body><main class="container"><div class="ep-workspace cp-workspace">';
mp_computer_head(['agent' => $agent, 'platform' => 'windows', 'online' => true, 'isAdmin' => true, 'csrf' => 'sample-csrf',
    'remoteDecision' => mp_remote_access_decision($agent, null, true, $now), 'rdRepairAgentOk' => true, 'curVer' => '1.33.7']);
echo '</div></main></body></html>';
