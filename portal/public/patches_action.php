<?php
/** JSON: patch rollout + patch-policy mutations (session-authed, CSRF, ADMIN-ONLY). POST only. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/jobs.php';
enforce_https();
$user = current_user();
if (!$user) json_err('Unauthorized', 401);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
csrf_check();
// Only administrators may change fleet-wide update plans and rules.
if (($user['role'] ?? '') !== 'admin') json_err('Only admins can manage patch rollouts.', 403);

$uid    = (int)$user['id'];
$action = (string)($_POST['action'] ?? '');
$pdo    = db();

// Master kill switch: containment actions (pause, halt, delete) remain available, but no new
// patch policy, rollout, start, or rollback may create endpoint work while patching is disabled.
if (!patch_enabled() && in_array($action, ['rollout_create', 'schedule_create', 'rollout_rollback', 'prule_save'], true)) {
    json_err('Windows patching is disabled by the Milepost master switch.', 409);
}

$scopeOwned = static function (PDO $transactionPdo, string $type, ?int $id, int $tenantId): bool {
    if ($type === 'global') return true;
    if ($id === null || $id <= 0) return false;
    // OWNERSHIP, not mere existence (T-7): a scope target in another tenant must read as not
    // found. Literal statements per type — an interpolated table name is invisible to both
    // tenancy scanners. sites/device_groups reach their tenant through clients; agents carries
    // its own tenant_id (ruling R3).
    if ($type === 'client') {
        $chk = tenant_prepare($transactionPdo, 'SELECT id FROM clients WHERE id=? AND tenant_id=?', $tenantId);
        $chk->execute([$id, $tenantId]);
    } elseif ($type === 'site') {
        $chk = tenant_prepare($transactionPdo, 'SELECT s.id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id=?', $tenantId);
        $chk->execute([$tenantId, $id]);
    } elseif ($type === 'group') {
        $chk = tenant_prepare($transactionPdo, 'SELECT g.id FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id=?', $tenantId);
        $chk->execute([$tenantId, $id]);
    } else {
        $chk = $transactionPdo->prepare('SELECT id FROM agents WHERE id=? AND tenant_id=?');
        $chk->execute([$id, $tenantId]);
    }
    return $chk->fetch() !== false;
};

$validateScope = static function (string $type, ?int $id) use ($pdo, $scopeOwned): void {
    if ($type !== 'global' && ($id === null || $id <= 0)) json_err('scope target required', 400);
    if (!$scopeOwned($pdo, $type, $id, tenant_require())) json_err('scope target not found', 404);
};

// Every rollout mutation shares the registry-row lock used by suspend/close. A request admitted
// while the tenant was active therefore either commits first (and lifecycle cancels its work) or
// waits and receives one bounded refusal; it cannot create, restart, delete, or roll back afterward.
$activeTenantWrite = static function (callable $write) use ($pdo): mixed {
    try {
        return mp_active_tenant_write($pdo, tenant_require(), $write);
    } catch (TenantLifecycleInvalid $e) {
        json_err('Not accepted', 409);
    }
};

if ($action === 'rollout_create') {
    $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 128); if ($name === '') $name = 'Rollout';
    $scopeType = (string)($_POST['scope_type'] ?? 'global');
    if (!in_array($scopeType, ['global', 'client', 'site', 'group', 'device'], true)) json_err('Bad scope', 400);
    $scopeId = $scopeType === 'global' ? null : (int)($_POST['scope_id'] ?? 0);
    if ($scopeType !== 'global' && ($scopeId === null || $scopeId <= 0)) json_err('scope target required', 400);
    $rawWindow = $_POST['window_id'] ?? '';
    if ($rawWindow !== '' && (!is_scalar($rawWindow) || !ctype_digit((string)$rawWindow))) json_err('scope or maintenance window not found', 404);
    $windowId = $rawWindow === '' ? null : (int)$rawWindow;
    $known = ['canary', 'early', 'broad', 'server'];
    $rings = [];
    foreach (explode(',', (string)($_POST['ring_order'] ?? '')) as $r) {
        $r = strtolower(trim($r));
        if (in_array($r, $known, true) && !in_array($r, $rings, true)) $rings[] = $r;
    }
    if (!$rings) $rings = ['canary', 'broad'];
    $advance = max(0, (int)($_POST['advance_after_min'] ?? 1440));
    $maxfail = max(0.0, min(100.0, (float)($_POST['max_failure_pct'] ?? 20)));
    $rid = $activeTenantWrite(static function (PDO $transactionPdo) use (
        $scopeOwned, $scopeType, $scopeId, $windowId, $name, $rings, $advance, $maxfail, $uid
    ): ?int {
        $tenantId = tenant_require();
        if (!$scopeOwned($transactionPdo, $scopeType, $scopeId, $tenantId)) return null;

        $effectiveWindowId = $windowId;
        if ($effectiveWindowId !== null) {
            $window = tenant_prepare(
                $transactionPdo,
                'SELECT id FROM maintenance_windows WHERE id=? AND tenant_id=? FOR UPDATE',
                $tenantId
            );
            $window->execute([$effectiveWindowId, $tenantId]);
            if ($window->fetch() === false) return null;
        }

        $insert = tenant_prepare(
            $transactionPdo,
            "INSERT INTO patch_rollouts (tenant_id,name,scope_type,scope_id,window_id,ring_order,current_ring,status,advance_after_min,max_failure_pct,created_by)
             VALUES (?,?,?,?,?,?,'','draft',?,?,?)",
            $tenantId
        );
        $insert->execute([
            $tenantId,
            $name,
            $scopeType,
            $scopeId,
            $effectiveWindowId,
            json_encode($rings),
            $advance,
            $maxfail,
            $uid,
        ]);
        $rolloutId = (int)$transactionPdo->lastInsertId();
        if ($rolloutId <= 0) throw new RuntimeException('patch rollout create failed');
        audit($uid, null, 'patch_rollout_create', "rollout#$rolloutId $scopeType" . ($scopeId ? ":$scopeId" : ''));
        return $rolloutId;
    });
    if ($rid === null) json_err('scope or maintenance window not found', 404);
    json_out(['ok' => true, 'id' => $rid]);
}

if ($action === 'rollout_status') {
    $rid = (int)($_POST['id'] ?? 0);
    $to  = (string)($_POST['to'] ?? '');
    if ($rid <= 0) json_err('id required', 400);
    if (!in_array($to, ['running', 'paused', 'halted'], true)) json_err('bad status', 400);
    if ($to === 'running' && !patch_enabled()) json_err('Windows patching is disabled by the Milepost master switch.', 409);
    // Server-side state machine — reject anything that isn't a legal transition (e.g. completed → running).
    $allowed = [
        'running' => ['draft', 'paused'],
        'paused'  => ['running'],
        'halted'  => ['running', 'paused'],
    ];
    $statusResult = $activeTenantWrite(static function (PDO $transactionPdo) use (
        $rid, $to, $allowed, $uid
    ): string {
        $tenantId = tenant_require();
        $current = tenant_prepare(
            $transactionPdo,
            'SELECT status FROM patch_rollouts WHERE id=? AND tenant_id=? FOR UPDATE',
            $tenantId
        );
        $current->execute([$rid, $tenantId]);
        $from = $current->fetchColumn();
        if ($from === false) return 'not_found';
        if (!in_array((string)$from, $allowed[$to], true)) return 'bad_transition';

        $update = tenant_prepare(
            $transactionPdo,
            'UPDATE patch_rollouts SET status=? WHERE id=? AND tenant_id=? AND status=?',
            $tenantId
        );
        $update->execute([$to, $rid, $tenantId, $from]);
        if ($update->rowCount() !== 1) throw new TenantLifecycleInvalid('patch rollout status changed');
        audit($uid, null, 'patch_rollout_status', "rollout#$rid $from -> $to");
        return 'ok';
    });
    if ($statusResult === 'not_found') json_err('Not found', 404);
    if ($statusResult === 'bad_transition') json_err('bad transition', 400);
    json_out(['ok' => true] + ($to === 'running' ? patch_stop_start_notice($pdo) : []));
}

if ($action === 'schedule_create') {
    $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 128);
    if ($name === '') $name = 'Recurring patch plan';
    $scopeType = (string)($_POST['scope_type'] ?? 'global');
    if (!in_array($scopeType, ['global', 'client', 'site', 'group', 'device'], true)) json_err('Bad scope', 400);
    $scopeId = $scopeType === 'global' ? null : (int)($_POST['scope_id'] ?? 0);
    if ($scopeType !== 'global' && ($scopeId === null || $scopeId <= 0)) json_err('scope target required', 400);
    $windowId = ($_POST['window_id'] ?? '') !== '' ? (int)$_POST['window_id'] : null;
    $known = ['canary', 'early', 'broad'];
    $rings = [];
    foreach (explode(',', (string)($_POST['ring_order'] ?? '')) as $ring) {
        $ring = strtolower(trim($ring));
        if (in_array($ring, $known, true) && !in_array($ring, $rings, true)) $rings[] = $ring;
    }
    if (!$rings) $rings = ['canary', 'broad'];
    $recurrence = in_array(($_POST['recurrence'] ?? ''), ['daily', 'weekly', 'monthly'], true)
        ? (string)$_POST['recurrence'] : 'monthly';
    $at = trim((string)($_POST['at_time'] ?? '03:00'));
    if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $at)) json_err('Bad schedule time', 400);
    $dow = $recurrence === 'weekly' ? max(0, min(6, (int)($_POST['dow'] ?? 0))) : null;
    $dom = $recurrence === 'monthly' ? max(1, min(28, (int)($_POST['dom'] ?? 1))) : null;
    $advance = max(0, (int)($_POST['advance_after_min'] ?? 1440));
    $maxfail = max(0.0, min(100.0, (float)($_POST['max_failure_pct'] ?? 20)));

    $scheduleId = $activeTenantWrite(static function (PDO $transactionPdo) use (
        $scopeOwned, $name, $scopeType, $scopeId, $windowId, $rings, $recurrence, $at,
        $dow, $dom, $advance, $maxfail, $uid
    ): ?int {
        $tenantId = tenant_require();
        if (!$scopeOwned($transactionPdo, $scopeType, $scopeId, $tenantId)) return null;
        $effectiveWindowId = $windowId;
        if ($effectiveWindowId !== null) {
            $window = tenant_prepare($transactionPdo,
                'SELECT id FROM maintenance_windows WHERE id=? AND tenant_id=?', $tenantId);
            $window->execute([$effectiveWindowId, $tenantId]);
            if ($window->fetch() === false) return null;
        }
        $insert = tenant_prepare($transactionPdo,
            'INSERT INTO patch_rollout_schedules
              (tenant_id,name,scope_type,scope_id,window_id,ring_order,recurrence,at_time,dow,dom,advance_after_min,max_failure_pct,is_enabled,created_by)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,?)',
            $tenantId
        );
        $insert->execute([
            $tenantId, $name, $scopeType, $scopeId, $effectiveWindowId, json_encode($rings),
            $recurrence, $at . ':00', $dow, $dom, $advance, $maxfail, $uid,
        ]);
        $id = (int)$transactionPdo->lastInsertId();
        if ($id <= 0) throw new RuntimeException('patch schedule create failed');
        audit($uid, null, 'patch_schedule_create', "schedule#$id $scopeType disabled");
        return $id;
    });
    if ($scheduleId === null) json_err('scope or maintenance window not found', 404);
    json_out(['ok' => true, 'id' => $scheduleId, 'enabled' => false]);
}

if ($action === 'schedule_toggle') {
    $id = (int)($_POST['id'] ?? 0);
    $on = !empty($_POST['enabled']);
    if ($id <= 0) json_err('id required', 400);
    if ($on && !patch_enabled()) json_err('Windows patching is disabled by the Milepost master switch.', 409);
    $changed = $activeTenantWrite(static function (PDO $transactionPdo) use ($id, $on, $uid): ?bool {
        $tenantId = tenant_require();
        $lock = tenant_prepare($transactionPdo,
            'SELECT is_enabled FROM patch_rollout_schedules WHERE id=? AND tenant_id=? FOR UPDATE',
            $tenantId
        );
        $lock->execute([$id, $tenantId]);
        $current = $lock->fetchColumn();
        if ($current === false) return null;
        if ((bool)$current === $on) return false;
        $update = tenant_prepare($transactionPdo,
            'UPDATE patch_rollout_schedules
                SET is_enabled=?, enabled_at=CASE WHEN ?=1 THEN UTC_TIMESTAMP() ELSE NULL END
              WHERE id=? AND tenant_id=?',
            $tenantId
        );
        $update->execute([$on ? 1 : 0, $on ? 1 : 0, $id, $tenantId]);
        if ($update->rowCount() !== 1) throw new TenantLifecycleInvalid('patch schedule changed');
        audit($uid, null, 'patch_schedule_toggle', "schedule#$id " . ($on ? 'on' : 'off'));
        return true;
    });
    if ($changed === null) json_err('Not found', 404);
    json_out(['ok' => true, 'changed' => $changed, 'enabled' => $on] + ($on ? patch_stop_start_notice($pdo) : []));
}

if ($action === 'schedule_delete') {
    $id = (int)($_POST['id'] ?? 0);
    if ($id <= 0) json_err('id required', 400);
    $deleted = $activeTenantWrite(static function (PDO $transactionPdo) use ($id, $uid): bool {
        $tenantId = tenant_require();
        $default = tenant_query($transactionPdo,
            'SELECT is_default FROM patch_rollout_schedules WHERE id=? AND tenant_id=? FOR UPDATE', [$id, $tenantId])->fetchColumn();
        if ((int)$default === 1) return false;
        tenant_prepare($transactionPdo,
            'DELETE FROM patch_rollout_schedules WHERE id=? AND tenant_id=?', $tenantId)
            ->execute([$id, $tenantId]);
        audit($uid, null, 'patch_schedule_delete', "schedule#$id");
        return true;
    });
    if (!$deleted) json_err('Turn the standard schedule off instead.', 409);
    json_out(['ok' => true]);
}

if ($action === 'rollout_delete') {
    $rid = (int)($_POST['id'] ?? 0);
    if ($rid <= 0) json_err('id required', 400);
    $activeTenantWrite(static function (PDO $transactionPdo) use ($rid, $uid): void {
        $tenantId = tenant_require();
        // Early rollouts queued an empty restart payload. Preserve its known origin before
        // deleting the target that distinguishes it from a manual restart.
        require_once __DIR__ . '/../lib/patch_restart_gate.php';
        $older = tenant_query($transactionPdo, "SELECT j.id, j.agent_id FROM patch_rollouts r
            JOIN patch_rollout_targets t ON t.rollout_id=r.id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
            JOIN jobs j ON j.id=t.reboot_job_id AND j.agent_id=a.id
            WHERE r.tenant_id=? AND r.id=? AND j.job_type='restart' AND j.status='queued'
              AND j.created_by IS NULL AND j.payload='' FOR UPDATE", [$tenantId, $rid]);
        foreach ($older->fetchAll() as $job) {
            patch_restart_expire($transactionPdo, (int)$job['agent_id'], (int)$job['id'], 'Restart cancelled: update plan deleted');
        }
        tenant_prepare(
            $transactionPdo,
            'DELETE FROM patch_rollouts WHERE id=? AND tenant_id=?',
            $tenantId
        )->execute([$rid, $tenantId]);   // cascades targets
        audit($uid, null, 'patch_rollout_delete', "rollout#$rid");
    });
    json_out(['ok' => true]);
}

if ($action === 'rollout_rollback') {
    // Best-effort roll back the KBs Milepost installed for this rollout's current ring. Fix-forward is
    // primary; some updates can't be uninstalled (a 1.4.0+ agent reports that per-KB). This is the manual
    // recourse after an auto-halt — an interrupted Windows install can leave part of the batch installed.
    $rid = (int)($_POST['id'] ?? 0);
    if ($rid <= 0) json_err('id required', 400);
    $rollbackResult = $activeTenantWrite(static function (PDO $transactionPdo) use ($rid, $uid): ?array {
        $tenantId = tenant_require();
        $rollout = tenant_prepare(
            $transactionPdo,
            'SELECT current_ring FROM patch_rollouts WHERE id=? AND tenant_id=? FOR UPDATE',
            $tenantId
        );
        $rollout->execute([$rid, $tenantId]);
        $row = $rollout->fetch();
        if (!is_array($row)) return null;
        $ring = (string)($row['current_ring'] ?? '');

        // A realtime reservation stamps pickup even if delivery is refused. A retained KB list
        // alone proves nothing, but a target can outlive its linked install job.
        $targets = $transactionPdo->prepare(
            "SELECT t.agent_id, t.kb_list
               FROM patch_rollout_targets t
               JOIN agents a ON a.id=t.agent_id AND a.tenant_id=? AND a.is_archived=0
               LEFT JOIN jobs j ON j.id=t.install_job_id
              WHERE t.rollout_id=? AND (?='' OR t.ring=?) AND t.install_job_id>0 AND t.kb_list<>''
                AND ((j.id IS NULL AND t.state IN ('installed','verified','failed'))
                  OR (j.agent_id=a.id AND j.job_type='patch_install' AND j.picked_at IS NOT NULL
                      AND j.status IN ('done','error','expired')
                      AND COALESCE(j.output,'') NOT LIKE ?
                      AND COALESCE(j.output,'') NOT LIKE ?
                      AND COALESCE(j.output,'')<>'Refused by the agent platform and capability contract.'))
              FOR UPDATE"
        );
        $targets->execute([$tenantId, $rid, $ring, $ring, PATCH_STOP_REFUSED.'%', PATCH_STOP_CANCELLED.'%']);

        $count = 0;
        $skipped = 0;
        foreach ($targets->fetchAll() as $target) {
            $kbs = patch_kb_sanitize((string)$target['kb_list']);
            if (!$kbs) continue;
            if (!patch_agent_supports_action($transactionPdo, (int)$target['agent_id'], 'action_patch_install')) {
                $skipped++;
                continue;
            }
            mp_job_insert(
                $transactionPdo,
                (int)$target['agent_id'],
                $uid,
                'patch_rollback',
                implode(',', $kbs)
            );
            $count++;
        }
        audit($uid, null, 'patch_rollout_rollback', "rollout#$rid ring=$ring targets=$count skipped_unsupported=$skipped");
        return ['targets' => $count, 'skipped_unsupported' => $skipped];
    });
    if ($rollbackResult === null) json_err('Not found', 404);
    json_out(['ok' => true, 'targets' => $rollbackResult['targets'], 'skipped_unsupported' => $rollbackResult['skipped_unsupported']]);
}

if ($action === 'prule_save') {
    if (!empty($_POST['winget_auto_upgrade']) && !winget_enabled()) {
        json_err('Third-party app patching is disabled by the Milepost master switch.', 409);
    }
    $scopeType = (string)($_POST['scope_type'] ?? 'global');
    if (!in_array($scopeType, ['global', 'client', 'site', 'group', 'device'], true)) json_err('Bad scope', 400);
    $scopeId = $scopeType === 'global' ? null : (int)($_POST['scope_id'] ?? 0);
    $validateScope($scopeType, $scopeId);

    $ring = in_array(($_POST['ring'] ?? ''), ['canary', 'early', 'broad', 'server', 'exclude'], true) ? (string)$_POST['ring'] : 'broad';
    $auto = [];
    $validClasses = ['SecurityUpdates', 'CriticalUpdates', 'UpdateRollups', 'Updates', 'Drivers', 'FeaturePacks'];
    foreach ((array)($_POST['auto_approve'] ?? []) as $a) {
        $a = (string)$a;
        if (in_array($a, $validClasses, true) && !in_array($a, $auto, true)) $auto[] = $a;
    }
    $ps = [
        'ring'         => $ring,
        'auto_approve' => $auto,
        'winget'       => ['auto_upgrade' => !empty($_POST['winget_auto_upgrade']), 'include' => 'all', 'exclude' => []],
    ];
    $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 128);
    if ($name === '') $name = 'Patch policy — ' . ($scopeType === 'global' ? 'Global' : ucfirst($scopeType) . ' #' . $scopeId);
    $isEnabled = array_key_exists('is_enabled', $_POST) ? (int)!!$_POST['is_enabled'] : 1;

    $policyId = (int)($_POST['policy_id'] ?? 0);
    $tenantId = tenant_require();
    $policyId = $activeTenantWrite(static function (PDO $transactionPdo) use (
        $policyId, $tenantId, $name, $ps, $scopeType, $scopeId, $isEnabled, $uid
    ): int {
        if ($policyId > 0) {
            $cur = tenant_prepare($transactionPdo, 'SELECT doc_json FROM policies WHERE id=? AND tenant_id=? FOR UPDATE');
            $cur->execute([$policyId, $tenantId]);
            $c = $cur->fetchColumn();
            if ($c === false) throw new RuntimeException('patch policy no longer exists');
            $doc = json_decode((string)$c, true);
            if (!is_array($doc)) $doc = [];
            // Keep legacy data intact for older readers. The editor cannot create or change it.
            if (is_array($doc['patch_settings'] ?? null) && array_key_exists('reboot', $doc['patch_settings'])) {
                $ps['reboot'] = $doc['patch_settings']['reboot'];
            }
            $doc['patch_settings'] = $ps;
            tenant_prepare($transactionPdo, 'UPDATE policies SET name=?, doc_json=? WHERE id=? AND tenant_id=?')
                ->execute([$name, json_encode($doc, JSON_UNESCAPED_SLASHES), $policyId, $tenantId]);
            tenant_prepare($transactionPdo, 'UPDATE policy_assignments SET scope_type=?, scope_id=?, is_enabled=? WHERE policy_id=? AND tenant_id=?')
                ->execute([$scopeType, $scopeId, $isEnabled, $policyId, $tenantId]);
            return $policyId;
        }
        tenant_prepare($transactionPdo, 'INSERT INTO policies (tenant_id, name, description, doc_json, created_by) VALUES (?,?,?,?,?)')
            ->execute([$tenantId, $name, 'Patch settings', json_encode(['patch_settings' => $ps], JSON_UNESCAPED_SLASHES), $uid]);
        $savedId = (int)$transactionPdo->lastInsertId();
        try {
            tenant_prepare($transactionPdo, 'INSERT INTO policy_assignments (tenant_id, policy_id, scope_type, scope_id, priority, is_enabled) VALUES (?,?,?,?,100,?)')
                ->execute([$tenantId, $savedId, $scopeType, $scopeId, $isEnabled]);
        } catch (PDOException $e) { /* uq_assign collision */ }
        return $savedId;
    });
    audit($uid, null, 'patch_rule_save', "policy#$policyId $scopeType" . ($scopeId ? ":$scopeId" : ''));
    json_out(['ok' => true, 'policy_id' => $policyId]);
}

if ($action === 'prule_delete') {
    $pid = (int)($_POST['policy_id'] ?? 0);
    if ($pid <= 0) json_err('policy_id required', 400);
    $tenantId = tenant_require();
    $result = $activeTenantWrite(static function (PDO $transactionPdo) use ($pid, $tenantId): array {
        $sel = tenant_prepare($transactionPdo, 'SELECT doc_json FROM policies WHERE id=? AND tenant_id=? FOR UPDATE');
        $sel->execute([$pid, $tenantId]);
        $cur = $sel->fetchColumn();
        if ($cur === false) return ['ok' => false, 'error' => 'Not found', 'code' => 404];
        $doc = json_decode((string)$cur, true);
        if (!is_array($doc) || !isset($doc['patch_settings'])) {
            return ['ok' => false, 'error' => 'Not a patch policy', 'code' => 400];
        }
        unset($doc['patch_settings']);
        if ($doc === []) {
            tenant_prepare($transactionPdo, 'DELETE FROM policies WHERE id=? AND tenant_id=?')->execute([$pid, $tenantId]);
        } else {
            tenant_prepare($transactionPdo, 'UPDATE policies SET doc_json=? WHERE id=? AND tenant_id=?')
                ->execute([json_encode($doc, JSON_UNESCAPED_SLASHES), $pid, $tenantId]);
        }
        return ['ok' => true];
    });
    if (empty($result['ok'])) json_err((string)$result['error'], (int)$result['code']);
    audit($uid, null, 'patch_rule_delete', "policy#$pid");
    json_out(['ok' => true]);
}

json_err('Unknown action', 400);
