<?php
/**
 * JSON: alert + rule mutations (session-authed, CSRF-checked). POST only.
 *   action=ack|resolve            id=<alert_id>
 *   action=rule_save              policy_id?, name?, scope_type, scope_id?, is_enabled?, thresholds=<json>
 *   action=rule_delete            policy_id=<policy_id>
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';    // current_user()/csrf_check() live here (alerts.php alone does NOT pull them in)
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/alerts.php';
require_once __DIR__ . '/../lib/snmp_network_alerts.php';
require_once __DIR__ . '/../lib/snmp_network_rules.php';
require_once __DIR__ . '/../lib/alert_workflow.php';
enforce_https();
$user = current_user();
if (!$user) json_err('Unauthorized', 401);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
csrf_check();

$uid    = (int)$user['id'];
$action = (string)($_POST['action'] ?? '');

if ($action === 'ack') {
    $id = (int)($_POST['id'] ?? 0);
    $ok = alert_ack($id, $uid);
    if ($ok) audit($uid, null, 'alert_ack', 'alert#' . $id);
    json_out(['ok' => $ok]);
}

if ($action === 'network_ack') {
    $id = (int)($_POST['id'] ?? 0);
    $ok = snmp_network_alert_ack($id, $uid);
    if ($ok) audit($uid, null, 'network_alert_ack', 'network_alert#' . $id);
    json_out(['ok' => $ok]);
}

if($action==='network_rule_ack'){
    $id=(int)($_POST['id']??0);$ok=snmp_network_rule_alert_ack($id,$uid);
    if($ok)audit($uid,null,'network_rule_alert_ack','network_rule_alert#'.$id);
    json_out(['ok'=>$ok]);
}

if ($action === 'resolve') {
    $id = (int)($_POST['id'] ?? 0);
    $ok = alert_manual_resolve($id);
    if ($ok) audit($uid, null, 'alert_resolve', 'alert#' . $id);
    json_out(['ok' => $ok]);
}

if ($action === 'workflow_assign') {
    $source = (string)($_POST['source'] ?? '');
    $id = (int)($_POST['id'] ?? 0);
    $assigneeId = (int)($_POST['assignee_id'] ?? 0);
    $ok = alert_workflow_assign($source, $id, $assigneeId, $uid);
    if ($ok) audit($uid, null, 'alert_assign', $source . '#'.$id . ' user#'.$assigneeId);
    json_out(['ok' => $ok]);
}

if ($action === 'workflow_mute') {
    $source = (string)($_POST['source'] ?? '');
    $id = (int)($_POST['id'] ?? 0);
    $minutes = (int)($_POST['minutes'] ?? -1);
    $ok = alert_workflow_mute($source, $id, $minutes, $uid);
    if ($ok) audit($uid, null, $minutes > 0 ? 'alert_mute' : 'alert_unmute', $source . '#'.$id . ' minutes='.$minutes);
    json_out(['ok' => $ok]);
}

if ($action === 'rule_delete') {
    // Alert rules drive fleet-wide alerting — admin-managed, like patch policies and
    // maintenance windows (and the blanket admin gate in patches_action.php).
    if (($user['role'] ?? '') !== 'admin') json_err('Admins only', 403);
    $pid = (int)($_POST['policy_id'] ?? 0);
    if ($pid <= 0) json_err('policy_id required', 400);
    // The `policies` table is shared with agent-facing operational policies (allow_remote, deny,
    // allowed_tools, metrics_interval_s, …). Only act on a policy that actually carries alert
    // thresholds, and if it ALSO carries operational keys, strip just the thresholds rather than
    // deleting the whole row (which would silently change fleet-wide policy resolution).
    $tid = tenant_require();
    $result = mp_active_tenant_write(db(), $tid, static function (PDO $pdo) use ($pid, $tid): array {
        $sel = tenant_prepare($pdo, 'SELECT doc_json FROM policies WHERE id=? AND tenant_id=? FOR UPDATE');
        $sel->execute([$pid, $tid]);
        $cur = $sel->fetchColumn();
        if ($cur === false) return ['ok' => false, 'error' => 'Not found', 'code' => 404];
        $doc = json_decode((string)$cur, true);
        if (!is_array($doc) || !isset($doc['thresholds'])) {
            return ['ok' => false, 'error' => 'Not an alert rule', 'code' => 400];
        }
        unset($doc['thresholds']);
        if ($doc === []) {
            tenant_prepare($pdo, 'DELETE FROM policies WHERE id=? AND tenant_id=?')->execute([$pid, $tid]);
        } else {
            tenant_prepare($pdo, 'UPDATE policies SET doc_json=? WHERE id=? AND tenant_id=?')
                ->execute([json_encode($doc, JSON_UNESCAPED_SLASHES), $pid, $tid]);
        }
        return ['ok' => true];
    });
    if (empty($result['ok'])) json_err((string)$result['error'], (int)$result['code']);
    audit($uid, null, 'alert_rule_delete', 'policy#' . $pid);
    json_out(['ok' => true]);
}

if ($action === 'rule_save') {
    // See rule_delete above: rule writes (including global scope) are admin-only.
    if (($user['role'] ?? '') !== 'admin') json_err('Admins only', 403);
    // THE shared writer (lib/alerts.php alert_rule_save, Phase 6.2c r3) — the SAME function Westy's
    // apply endpoint calls for kind="alert_rule". One behavior, two front doors.
    $in = [
        'policy_id'  => (int)($_POST['policy_id'] ?? 0),
        'name'       => (string)($_POST['name'] ?? ''),
        'scope_type' => (string)($_POST['scope_type'] ?? 'global'),
        'scope_id'   => (int)($_POST['scope_id'] ?? 0),
        'thresholds' => json_decode((string)($_POST['thresholds'] ?? ''), true),
    ];
    if (array_key_exists('is_enabled', $_POST)) $in['is_enabled'] = $_POST['is_enabled'];
    $r = alert_rule_save($in, $uid);
    if (empty($r['ok'])) json_err((string)$r['error'], (int)($r['code'] ?? 400));
    $policyId = (int)$r['policy_id'];
    audit($uid, null, 'alert_rule_save', 'policy#' . $policyId . ' ' . (string)$r['scope_type'] . ($r['scope_id'] ? (':' . (int)$r['scope_id']) : ''));
    json_out(['ok' => true, 'policy_id' => $policyId]);
}

if ($action === 'mw_save') {
    if (($user['role'] ?? '') !== 'admin') json_err('Admins only', 403);   // maintenance windows are admin-managed
    if (array_key_exists('purpose', $_POST) && !in_array($_POST['purpose'], ['quiet_hours', 'restarts_only'], true)) {
        json_err('Choose a valid window kind.', 400);
    }
    $purpose = $_POST['purpose'] ?? null;
    $scopeType = (string)($_POST['scope_type'] ?? 'global');
    if (!in_array($scopeType, ['global', 'client', 'site', 'group', 'device'], true)) json_err('Bad scope', 400);
    $scopeId = null;
    if ($scopeType !== 'global') {
        $scopeId = (int)($_POST['scope_id'] ?? 0);
        if ($scopeId <= 0) json_err('scope target required', 400);
        // T-SR remediation (2026-08-10, §10.4 lead): the old `SELECT id FROM $tbl WHERE id=?` was an
        // existence oracle AND let a window name another tenant's scope id. Each type now checks
        // ownership, not existence — a foreign id answers the same 404 as a nonexistent one. Static
        // per-type SQL (no interpolated table name); sites/groups scope through clients, agents by
        // its own tenant_id (R3), clients through the seam directly.
        if ($scopeType === 'client') {
            $chk = tenant_prepare(db(), 'SELECT id FROM clients WHERE id=? AND tenant_id=?');
            $chk->execute([$scopeId, tenant_require()]);
        } elseif ($scopeType === 'site') {
            $chk = tenant_prepare(db(), 'SELECT s.id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id = ?');
            $chk->execute([tenant_require(), $scopeId]);
        } elseif ($scopeType === 'group') {
            $chk = tenant_prepare(db(), 'SELECT g.id FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?');
            $chk->execute([tenant_require(), $scopeId]);
        } else {   // device
            $chk = db()->prepare('SELECT id FROM agents WHERE id=? AND tenant_id=?');
            $chk->execute([$scopeId, tenant_require()]);
        }
        if (!$chk->fetch()) json_err('scope target not found', 404);
    }
    $start = mw_normalize_dt((string)($_POST['starts_at'] ?? ''));
    $end   = mw_normalize_dt((string)($_POST['ends_at'] ?? ''));
    if ($start === null || $end === null)                 json_err('Valid start and end (UTC) required', 400);
    if (strtotime($end . ' UTC') <= strtotime($start . ' UTC')) json_err('End must be after start', 400);
    $recur = in_array(($_POST['recurrence'] ?? 'none'), ['none', 'daily', 'weekly'], true) ? (string)$_POST['recurrence'] : 'none';
    $name  = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 128);
    if ($name === '') $name = 'Maintenance';
    $isEnabled = array_key_exists('is_enabled', $_POST) ? (int)!!$_POST['is_enabled'] : 1;

    $id = (int)($_POST['id'] ?? 0);
    $tid = tenant_require();
    try {
        $saved = mp_active_tenant_write(db(), $tid, static function (PDO $pdo) use (
            $id, $tid, $name, $scopeType, $scopeId, $start, $end, $recur, $isEnabled, $uid, $purpose
        ): ?array {
            if ($id > 0) {
                tenant_prepare($pdo, 'UPDATE maintenance_windows SET name=?, scope_type=?, scope_id=?, starts_at=?, ends_at=?, recurrence=?, is_enabled=? WHERE id=? AND tenant_id=?')
                    ->execute([$name, $scopeType, $scopeId, $start, $end, $recur, $isEnabled, $id, $tid]);
            } else {
                tenant_prepare($pdo, 'INSERT INTO maintenance_windows (tenant_id, name, scope_type, scope_id, starts_at, ends_at, recurrence, is_enabled, created_by) VALUES (?,?,?,?,?,?,?,?,?)')
                    ->execute([$tid, $name, $scopeType, $scopeId, $start, $end, $recur, $isEnabled, $uid]);
                $id = (int)$pdo->lastInsertId();
            }
            // Read the row we just locked. Omitting kind preserves a newer editor's choice.
            $row = tenant_query($pdo, 'SELECT * FROM maintenance_windows WHERE id=? AND tenant_id=? FOR UPDATE', [$id, $tid])->fetch(PDO::FETCH_ASSOC);
            if (!$row) return null;
            $stored = $row['purpose'] ?? 'quiet_hours';
            if ($purpose !== null && $purpose !== $stored) {
                if (!array_key_exists('purpose', $row)) throw new DomainException('Update the database before saving a window for app updates.');
                tenant_query($pdo, 'UPDATE maintenance_windows SET purpose=? WHERE id=? AND tenant_id=?', [$purpose, $id, $tid]);
                $stored = $purpose;
            }
            return [$id, $stored];
        });
    } catch (DomainException $e) { json_err($e->getMessage(), 409); }
    if ($saved === null) json_err('Window not found.', 404);
    [$id, $kind] = $saved;
    audit($uid, null, 'maint_window_save', 'mw#' . $id . ' ' . $scopeType . ($scopeId ? (':' . $scopeId) : '') . ' ' . $kind);
    json_out(['ok' => true, 'id' => $id]);
}

if ($action === 'mw_delete') {
    if (($user['role'] ?? '') !== 'admin') json_err('Admins only', 403);   // maintenance windows are admin-managed
    $id = (int)($_POST['id'] ?? 0);
    if ($id <= 0) json_err('id required', 400);
    $tid = tenant_require();
    $kind = mp_active_tenant_write(db(), $tid, static function (PDO $pdo) use ($id, $tid): ?string {
        $row = tenant_query($pdo, 'SELECT * FROM maintenance_windows WHERE id=? AND tenant_id=? FOR UPDATE', [$id, $tid])->fetch(PDO::FETCH_ASSOC);
        if (!$row) return null;
        tenant_prepare($pdo, 'DELETE FROM maintenance_windows WHERE id=? AND tenant_id=?')->execute([$id, $tid]);
        return $row['purpose'] ?? 'quiet_hours';
    });
    if ($kind !== null) audit($uid, null, 'maint_window_delete', 'mw#' . $id . ' ' . $kind);
    json_out(['ok' => true]);
}

json_err('Unknown action', 400);

/** Normalize a datetime-local / "Y-m-d H:i" string (interpreted as UTC) to "Y-m-d H:i:s", or null. */
function mw_normalize_dt(string $v): ?string
{
    $v = trim(str_replace('T', ' ', $v));
    if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/', $v)) return null;
    if (strlen($v) === 16) $v .= ':00';
    $ts = strtotime($v . ' UTC');
    return $ts !== false ? gmdate('Y-m-d H:i:s', $ts) : null;
}
