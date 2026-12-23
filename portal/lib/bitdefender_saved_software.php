<?php
declare(strict_types=1);
/**
 * Which antivirus products each computer's own software list names. Reading 2,000 whole inventories for
 * one page takes seconds, so the few names a verdict needs are kept beside the time of the list.
 */
require_once __DIR__ . '/bitdefender_protection_status.php';
require_once __DIR__ . '/tenancy.php';

/** Changes whenever the file that holds the matching rules changes, so every list is then read again. */
function mp_bd_software_rules(): string
{
    static $rules = null;
    return $rules ??= md5_file(__DIR__ . '/bitdefender_protection_status.php');
}

/** @return array{0:string,1:list<string>} missing, empty or listed, and the products of the closed list */
function mp_bd_software_from_inventory(string $json): array
{
    $list = json_decode($json, true)['software'] ?? null;
    if (!is_array($list) || !array_is_list($list)) return ['missing', []];
    $products = mp_bd_protection_software($list);
    return [$list === [] ? 'empty' : 'listed', array_values(array_filter([$products['managed'], $products['consumer'], ...$products['other']]))];
}

/** Read the lists that changed since they were last read, at most $limit of them, one at a time. */
function mp_bd_software_refresh(PDO $pdo, int $limit): int
{
    $tenant = tenant_require();
    // A list saved in this very second could be replaced within it, so it waits for the next pass.
    $st = tenant_prepare($pdo, 'SELECT a.id FROM agents a JOIN inventory i ON i.agent_id = a.id
        LEFT JOIN bitdefender_saved_software s ON s.agent_id = a.id AND s.tenant_id = :saved_tenant
        WHERE a.tenant_id = :tenant AND a.is_archived = 0 AND i.updated_at < UTC_TIMESTAMP() - INTERVAL 2 SECOND
          AND (s.agent_id IS NULL OR s.inventory_at <> i.updated_at OR s.rules <> :rules)
        ORDER BY s.agent_id IS NOT NULL, i.updated_at LIMIT ' . max(1, $limit));
    $st->execute(['saved_tenant' => $tenant, 'tenant' => $tenant, 'rules' => mp_bd_software_rules()]);
    $ids = $st->fetchAll(PDO::FETCH_COLUMN);
    $read = $pdo->prepare('SELECT i.data_json, i.updated_at FROM inventory i JOIN agents a ON a.id = i.agent_id AND a.tenant_id = ? WHERE i.agent_id = ?');
    $save = tenant_prepare($pdo, 'INSERT INTO bitdefender_saved_software (tenant_id, agent_id, inventory_at, rules, list_state, products) VALUES (?,?,?,?,?,?)
        ON DUPLICATE KEY UPDATE inventory_at = VALUES(inventory_at), rules = VALUES(rules), list_state = VALUES(list_state), products = VALUES(products)');
    $done = 0;
    foreach ($ids as $id) {
        $read->execute([$tenant, $id]);
        $row = $read->fetch(PDO::FETCH_ASSOC);
        $read->closeCursor();
        if (!$row) continue;
        [$state, $products] = mp_bd_software_from_inventory((string)$row['data_json']);
        $save->execute([$tenant, $id, $row['updated_at'], mp_bd_software_rules(), $state, json_encode($products, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)]);
        $done++;
    }
    return $done;
}

/**
 * The software facts of every computer in view, in the shape mp_bd_protection_status() takes. At most
 * $inline lists that are new or changed are read here; the others keep the last list, with its own time.
 *
 * @return array<int,array{software:list<string>,software_at:?string,has_software:bool}>
 */
function mp_bd_software_facts(PDO $pdo, ?int $clientId, int $inline = 50): array
{
    $tenant = tenant_require();
    $where = 'a.tenant_id = :tenant AND a.is_archived = 0' . ($clientId === null ? '' : ($clientId === 0 ? ' AND a.client_id IS NULL' : ' AND a.client_id = :client'));
    $params = ['tenant' => $tenant] + ($clientId ? ['client' => $clientId] : []);
    $saved = true;
    try {
        $st = tenant_prepare($pdo, 'SELECT a.id, i.updated_at, s.inventory_at, s.rules, s.list_state, s.products
            FROM agents a JOIN inventory i ON i.agent_id = a.id
            LEFT JOIN bitdefender_saved_software s ON s.agent_id = a.id AND s.tenant_id = :saved_tenant WHERE ' . $where);
        $st->execute($params + ['saved_tenant' => $tenant]);
    } catch (PDOException $e) {
        if ((int)($e->errorInfo[1] ?? 0) !== 1146) throw $e;
        $saved = false;
        $st = $pdo->prepare('SELECT a.id, i.updated_at, NULL AS inventory_at, NULL AS rules, NULL AS list_state, NULL AS products
            FROM agents a JOIN inventory i ON i.agent_id = a.id WHERE ' . $where);
        $st->execute($params);
    }
    $facts = $new = $changed = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $id = (int)$row['id'];
        if ($row['inventory_at'] === null) {
            $new[] = $id;
            continue;
        }
        if ($row['inventory_at'] !== $row['updated_at'] || $row['rules'] !== mp_bd_software_rules()) $changed[] = $id;
        $facts[$id] = ['software' => json_decode($row['products'], true) ?: [], 'software_at' => $row['list_state'] === 'missing' ? null : $row['inventory_at'],
            'has_software' => $row['list_state'] === 'listed'];
    }
    // Without the table every list is read here, as before this release.
    $ids = [...$new, ...$changed];
    if ($saved) $ids = array_slice($ids, 0, $inline);
    $read = $pdo->prepare('SELECT i.data_json, i.updated_at FROM inventory i JOIN agents a ON a.id = i.agent_id AND a.tenant_id = ? WHERE i.agent_id = ?');
    foreach ($ids as $id) {
        $read->execute([$tenant, $id]);
        $row = $read->fetch(PDO::FETCH_ASSOC);
        $read->closeCursor();
        if (!$row) continue;
        [$state, $products] = mp_bd_software_from_inventory((string)$row['data_json']);
        $facts[$id] = ['software' => $products, 'software_at' => $state === 'missing' ? null : $row['updated_at'], 'has_software' => $state === 'listed'];
    }
    return $facts;
}
