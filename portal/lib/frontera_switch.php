<?php
declare(strict_types=1);
require_once __DIR__ . '/frontera_tunnel.php';

// Caller verified CSRF and, for On, recent ID authentication. Re-read the actor and the
// target under the same lifecycle lock as ordinary update policy changes.
function mp_fleet_change(PDO $pdo, array $config, array $actor, int $client, int $agent, string $scope,
    int $revision, bool $off, ?callable $transport = null): bool
{
    $tenant = tenant_require();
    if (!isset($config['fleet']) || $config['tenant_id'] !== $tenant || $actor['tenant_id'] !== $tenant
        || $actor['role'] !== 'admin' || !in_array($scope, ['global', 'client', 'pc'], true)
        || min($client, $agent) <= 0 || $revision < 0 || $pdo->inTransaction()) {
        throw new RuntimeException('Invalid policy request.');
    }
    $user = $actor['user_id'];
    $c = $scope === 'client' ? $client : 0;
    $a = $scope === 'pc' ? $agent : 0;
    mp_active_tenant_write($pdo, $tenant, static function (PDO $p) use ($tenant, $user, $client, $agent, $c, $a, $scope, $revision, $off): void {
        $q = tenant_prepare($p, "SELECT a.id FROM agents a JOIN clients c ON c.tenant_id=a.tenant_id AND c.id=a.client_id
            JOIN users u ON u.tenant_id=a.tenant_id AND u.id=? AND u.role='admin' AND u.is_active=1 AND u.removed_at IS NULL
            WHERE a.tenant_id=? AND a.client_id=? AND a.id=? AND a.is_archived=0 FOR UPDATE");
        $q->execute([$user, $tenant, $client, $agent]);
        if (!$q->fetchColumn()) throw new RuntimeException('Target changed.');
        $q = tenant_prepare($p, 'SELECT revision FROM frontera_switches WHERE tenant_id=? AND client_id=? AND agent_id=? FOR UPDATE');
        $q->execute([$tenant, $c, $a]);
        $current = (int)$q->fetchColumn();
        if (!$off && $current !== $revision) throw new RuntimeException('Reload policy.');
        tenant_prepare($p, 'INSERT INTO frontera_switches (tenant_id,client_id,agent_id,disabled,revision,changed_by,changed_at)
            VALUES (?,?,?,?,1,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE disabled=?,revision=revision+1,changed_by=?,changed_at=UTC_TIMESTAMP()')
            ->execute([$tenant, $c, $a, (int)$off, $user, (int)$off, $user]);
        mp_audit_write($p, $tenant, $user, $a ?: null, $off ? 'frontera_disabled' : 'frontera_enabled',
            "scope=$scope client=$c revision=" . ($current + 1), null, true);
    });
    if (!$off) return true;
    $fields = ['tenant_id' => $tenant] + ($c || $a ? ['client_id' => $client] : []) + ($a ? ['agent_id' => $a] : []);
    $confirmed = false;
    try {
        $confirmed = mp_frontera_tunnel_bridge_call($config, 'revoke', $fields, $transport)['state'] === 'revoked';
    } catch (Throwable) {
        // The durable switch already stops new grants and renewals.
    }
    mp_audit_write($pdo, $tenant, $user, $a ?: null, $confirmed ? 'frontera_revoke_sent' : 'frontera_revoke_unconfirmed',
        "scope=$scope client=$c", null, true);
    return $confirmed;
}
