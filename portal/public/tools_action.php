<?php
/**
 * JSON (mutating): run a Governed Quick Action, or (admin) enable/disable a catalog action. POST only.
 * Session-authed, internal-role only, CSRF-checked, gated by tools.enabled. Single-device (blast radius 1).
 *
 *   action=run     action_id, agent_id, params(JSON, optional), confirm(0|1)   (tier -> role enforced)
 *   action=toggle  id, on(0|1)                                                  (ADMIN only)
 *
 * The browser sends action_id + declared params only — NEVER a command. The server loads the template
 * from tool_actions and renders it from strictly-validated params (see lib/tools.php).
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/tools.php';
enforce_https();

$user = current_user();
if (!$user) json_err('Unauthorized', 401);
$uid  = (int)($user['id'] ?? 0);
$role = (string)($user['role'] ?? '');
// Safe metadata for auditing endpoint-level denials (action id may live under action_id [run] or id [toggle]).
$dActId = (string)($_POST['action_id'] ?? $_POST['id'] ?? '');
$dAgent = (int)($_POST['agent_id'] ?? 0);
if (!in_array($role, ['admin', 'tech'], true)) { tool_audit_denied($uid, $dActId, $dAgent, 'unauthorized_role'); json_err('Forbidden', 403); }   // future client roles denied
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
csrf_check();
if (!tools_enabled()) { tool_audit_denied($uid, $dActId, $dAgent, 'kill_switch'); json_err('Quick Actions are turned off.', 503); }

$action = (string)($_POST['action'] ?? '');

if ($action === 'run') {
    $actionId = (string)($_POST['action_id'] ?? '');
    $agentId  = (int)($_POST['agent_id'] ?? 0);
    $confirmed = !empty($_POST['confirm']);
    $params = [];
    if (isset($_POST['params']) && $_POST['params'] !== '') {
        $decoded = json_decode((string)$_POST['params'], true);
        if (!is_array($decoded)) json_err('Bad params.', 400);
        $params = $decoded;
    }
    $r = tool_invoke($actionId, $agentId, $params, $user, $confirmed);
    if (!empty($r['ok'])) json_out(['ok' => true, 'job_id' => $r['job_id'], 'via' => $r['via'], 'tier' => $r['tier'], 'notice' => $r['notice']]);
    json_err((string)($r['error'] ?? 'Action failed.'), (int)($r['code'] ?? 400));
}

if ($action === 'toggle') {
    if ($role !== 'admin') { tool_audit_denied($uid, (string)($_POST['id'] ?? ''), 0, 'unauthorized_toggle'); json_err('Admins only', 403); }
    $id = (string)($_POST['id'] ?? '');
    $on = !empty($_POST['on']);
    $row = $id === '' ? null : tool_get($id);
    if (!$row) json_err('Unknown action.', 404);
    $decision = tool_toggle_allowed($user, $row);
    if ($decision !== true) {
        tool_audit_denied($uid, $id, 0, 'shared_catalogue');
        json_err($decision, 403);
    }
    if (!tool_set_enabled($id, $on)) {
        try {
            audit($uid, null, 'tool_action_toggle_failed', 'action=' . $row['id'] . ' reason=toggle_failed on=' . (int)$on);
        } catch (Throwable $e) { /* Return the write failure even when auditing is unavailable. */ }
        json_err('The action could not be changed. Refresh and try again.', 409);
    }
    audit((int)$user['id'], null, 'tool_action_toggle', "action=$id on=" . ($on ? '1' : '0'));
    json_out(['ok' => true, 'id' => $id, 'enabled' => $on]);
}

json_err('Unknown action', 400);
