<?php
/** Durable device update policy. Target flags remain single-release selections. */
declare(strict_types=1);
require_once __DIR__ . '/update.php';
require_once __DIR__ . '/tenancy.php';

/** Missing migration or malformed state is unavailable, never implicit permission. */
function agent_update_policy_state(array $agent): array
{
    $held = $agent['update_held'] ?? null;
    $revision = $agent['update_policy_revision'] ?? null;
    $available = in_array($held, [0, 1, '0', '1'], true)
        && (is_int($revision) || is_string($revision)) && ctype_digit((string)$revision);
    return ['available' => $available, 'held' => !$available || (int)$held === 1,
        'revision' => $available ? (string)$revision : '',
        'reason' => $available ? (string)($agent['update_hold_reason'] ?? '') : ''];
}

/** For native request/claim/download gates; callers retain their existing ownership locks. */
function agent_update_device_allowed(PDO $pdo, int $tenantId, int $agentId): bool
{
    $au = cfg('agent_update', []);
    if (!is_array($au) || empty($au['enabled'])) return false;
    try {
        $q = $pdo->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? AND is_archived=0');
        $q->execute([$tenantId, $agentId]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        return is_array($row) && !agent_update_policy_state($row)['held'];
    } catch (Throwable $e) { return false; }
}

/**
 * One fresh, serialized decision for enrollment, heartbeat and MSI download. Holds and
 * ownership changes take the same tenant/agent locks. A hold cannot recall an already
 * downloaded installer; endpoint execution/backoff guards continue to govern that work.
 */
function agent_update_resolve_current(PDO $pdo, array $identity, bool $consumeTarget = false, mixed $fleetReport = null, ?string &$failureAck = null): ?array
{
    $failureAck = null;
    $tenantId = (int)($identity['tenant_id'] ?? 0);
    $agentId = (int)($identity['id'] ?? 0);
    if ($tenantId < 1 || $agentId < 1 || empty($identity['auth_token_hash'])) return null;
    try {
        return mp_active_tenant_write($pdo, $tenantId, static function (PDO $p) use ($tenantId, $agentId, $identity, $consumeTarget, $fleetReport, &$failureAck): ?array {
            $q = $p->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? AND is_archived=0 AND auth_token_hash=? FOR UPDATE');
            $q->execute([$tenantId, $agentId, (string)$identity['auth_token_hash']]);
            $row = $q->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) return null;
            if ($consumeTarget && update_optin_consumed((string)$row['agent_version'], $row['target_version'] ?? null)) {
                $p->prepare("UPDATE agents SET target_version='' WHERE tenant_id=? AND id=? AND target_version=?")
                    ->execute([$tenantId, $agentId, (string)$row['target_version']]);
                $row['target_version'] = '';
            }
            if (agent_update_policy_state($row)['held']) return null;
            // A running job defers both the installer and health observations.
            $busy = $p->prepare("SELECT 1 FROM jobs j JOIN agents a ON a.id=j.agent_id AND a.tenant_id=? WHERE a.id=? AND j.status='running' LIMIT 1");
            $busy->execute([$tenantId, $agentId]);
            if ($busy->fetchColumn() !== false) return null;
            $profile = null;
            $settings = cfg('frontera', []);
            $raw = $settings['staff_tunnel_v2'] ?? null;
            if (mp_agent_platform($row) === 'windows') {
                // Atomic, empty marker shared by PHP workers. It never decides eligibility.
                $hold = sys_get_temp_dir() . '/mp-update-hold-' . hash('sha256', __DIR__);
                if (is_array($raw) && array_key_exists('fleet', $raw)) {
                    require_once __DIR__ . '/frontera_offers.php';
                    $profile = mp_frontera_tunnel_config();
                    if (!isset($profile['fleet'])) {
                        if (@mkdir($hold, 0700) || !is_dir($hold)) {
                            error_log('Invalid Frontera configuration. Windows Agent updates are on hold.');
                        }
                        return null;
                    }
                }
                if (is_dir($hold)) @rmdir($hold);
                if ($consumeTarget && $profile !== null && $profile['tenant_id'] === $tenantId
                    && $profile['fleet']['valid_from'] <= time()) {
                    $fleet = $profile['fleet'];
                    $target = cfg('agent_update', [])['core_target_version'] ?? '';
                    foreach ($fleet['releases'] as $r) {
                        if ($target === $r['agent_version']
                            || (is_array($fleetReport) && ($fleetReport['installer_sha256'] ?? null) === $r['installer_sha256'])) {
                            if (mp_fleet_report($p, $row, $r, $fleet, $fleetReport)) {
                                $failureAck = $r['installer_sha256'];
                            }
                        }
                    }
                }
            }
            $offer = resolve_agent_update($row);
            if ($offer === null || $profile === null || mp_fleet_before_releases($profile['fleet'], $offer['target_version'])) {
                return $offer;
            }
            if ($offer['variant'] === 'core') {
                $release = mp_fleet_core_release($profile, $tenantId, $offer['target_version'], $offer['sha256']);
                if (!$release || !mp_fleet_offer($p, $row, $release)) return null;
            } elseif ($profile['tenant_id'] === $tenantId && $profile['fleet']['valid_from'] > time()) {
                return null;
            }
            return $offer;
        });
    } catch (Throwable $e) { $failureAck = null; return null; } // heartbeat/enrollment still succeed during migration/recovery
}

/** Admin-only, atomic policy/target mutation with current role and optimistic revision. */
function agent_update_change(PDO $pdo, int $agentId, int $userId, string $revision, string $action, string $reason = ''): void
{
    if (!in_array($action, ['hold', 'resume', 'target'], true) || !ctype_digit($revision)) {
        throw new InvalidArgumentException('Invalid update policy request.');
    }
    $reason = trim($reason);
    if (!mb_check_encoding($reason, 'UTF-8') || mb_strlen($reason) > 255 || preg_match('/[\x00-\x1f\x7f]/u', $reason)) {
        throw new InvalidArgumentException('Use a reason of at most 255 characters on one line.');
    }
    $tenantId = tenant_require();
    mp_active_tenant_write($pdo, $tenantId, static function (PDO $p) use ($tenantId, $agentId, $userId, $revision, $action, $reason): void {
        $q = $p->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? AND is_archived=0 FOR UPDATE');
        $q->execute([$tenantId, $agentId]);
        $agent = $q->fetch(PDO::FETCH_ASSOC);
        if (!is_array($agent)) throw new RuntimeException('Device unavailable.');
        $u = tenant_prepare($p, 'SELECT role FROM users WHERE tenant_id=? AND id=? AND is_active=1 FOR UPDATE');
        $u->execute([$tenantId, $userId]);
        if ($u->fetchColumn() !== 'admin') throw new RuntimeException('Only an active administrator can change update policy.');
        $state = agent_update_policy_state($agent);
        if (!$state['available']) throw new RuntimeException('Update policy storage is unavailable.');
        if ($state['revision'] !== $revision) throw new RuntimeException('Update policy changed. Reload the device before trying again.');
        if ($action === 'target') {
            if ($state['held']) throw new RuntimeException('Updates are held. Resume updates before selecting a release.');
            $au = cfg('agent_update', []);
            $target = agent_update_core_target($agent, is_array($au) ? $au : []) ?? trim((string)($au['target_version'] ?? ''));
            if (mp_agent_platform($agent) !== 'windows' || empty($au['enabled']) || $target === ''
                || !version_compare($target, (string)($agent['agent_version'] ?: '0'), '>')) {
                throw new RuntimeException('No newer Windows release is available for this device.');
            }
            $p->prepare('UPDATE agents SET target_version=?,update_policy_revision=update_policy_revision+1,update_policy_changed_at=NOW() WHERE tenant_id=? AND id=?')
                ->execute([$target, $tenantId, $agentId]);
            $detail = 'target=' . $target;
        } else {
            $p->prepare('UPDATE agents SET update_held=?,update_hold_reason=?,update_policy_revision=update_policy_revision+1,update_policy_changed_at=NOW() WHERE tenant_id=? AND id=?')
                ->execute([$action === 'hold' ? 1 : 0, $action === 'hold' ? $reason : '', $tenantId, $agentId]);
            $detail = 'revision=' . ((int)$revision + 1) . ' reason_present=' . ($action === 'hold' && $reason !== '' ? '1' : '0');
        }
        mp_audit_write($p, $tenantId, $userId, $agentId,
            $action === 'target' ? 'update_agent_version' : 'agent_update_' . $action, $detail, null, true);
    });
}
