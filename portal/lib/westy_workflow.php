<?php
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/westy_workflow_policy.php';
require_once __DIR__ . '/westy_workflow_learning.php';
require_once __DIR__ . '/westy_queue_policy.php';
require_once __DIR__ . '/westy_capability_policy.php';
require_once __DIR__ . '/westy_workflow_continuation.php';
require_once __DIR__ . '/westy_self_recovery.php';

function westy_workflow_config(): array
{
    $c = cfg('westy_workflow', []);
    return is_array($c) ? $c : [];
}

function westy_workflow_enabled(): bool
{
    return (westy_workflow_config()['enabled'] ?? false) === true;
}

function westy_workflow_available(PDO $pdo): bool
{
    try { tenant_query($pdo, 'SELECT id FROM westy_alert_workflows WHERE tenant_id=? LIMIT 0', [tenant_require()]); return true; }
    catch (Throwable $e) { return false; }
}

/** Every workflow query names its tenant explicitly, including when called from the worker. */
function westy_workflow_for_session(PDO $pdo, int $sid,bool $deliveryLock=false): ?array
{
    if (!westy_workflow_available($pdo)) {
        // The marker remains with the diagnostic session if its workflow ledger is unavailable.
        $session = tenant_prepare($pdo, 'SELECT * FROM westy_diag_sessions WHERE id=? AND tenant_id=?');
        $session->execute([$sid, tenant_require()]);
        $row = $session->fetch(PDO::FETCH_ASSOC);
        if (westy_workflow_enabled() || !empty($row['workflow_key'])) throw new RuntimeException('Workflow ledger unavailable; commands are stopped.');
        return null;
    }
    // A cron can enqueue after the device transaction's first snapshot. Pin the current binding
    // until commit without waiting for a sender that is already holding the workflow row.
    $lock=$deliveryLock&&$pdo->inTransaction()&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR SHARE NOWAIT':'';
    $s = tenant_prepare($pdo, 'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?'.$lock);
    $s->execute([tenant_require(), $sid]);
    $w = $s->fetch(PDO::FETCH_ASSOC) ?: null;
    $session = tenant_prepare($pdo, 'SELECT * FROM westy_diag_sessions WHERE id=? AND tenant_id=?');
    $session->execute([$sid, tenant_require()]);
    $row = $session->fetch(PDO::FETCH_ASSOC);
    if ($w === null && !empty($row['workflow_key'])) throw new RuntimeException('Workflow link unavailable; commands are stopped.');
    if ($w !== null && (!$row || ($row['workflow_key'] ?? '') !== $w['id']
        || (int)($row['agent_id'] ?? 0) !== (int)$w['agent_id'])) {
        throw new RuntimeException('Workflow session or computer binding changed; commands are stopped.');
    }
    return $w;
}

function westy_workflow_alert(PDO $pdo, int $alertId): ?array
{
    $tid = tenant_require();
    $s = tenant_prepare($pdo, "SELECT al.*, ag.tenant_id, ag.is_archived, c.suite_customer_id, t.slug AS tenant_slug
        FROM alerts al JOIN agents ag ON ag.id=al.agent_id
        JOIN clients c ON c.id=ag.client_id AND c.tenant_id=ag.tenant_id
        JOIN tenants t ON t.id=ag.tenant_id AND t.status='active'
        WHERE al.id=? AND ag.tenant_id=? AND c.tenant_id=? AND ag.is_archived=0" . ($pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql' ? ' FOR UPDATE' : ''));
    $s->execute([$alertId, $tid, $tid]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Dynamic scope is only for a currently admitted independent MSP and its current computer owner. */
function westy_workflow_managed_admitted(PDO $pdo, array $alert): bool
{
    if ((westy_workflow_config()['managed_providers_enabled'] ?? false) !== true
        || !is_string($alert['tenant_slug'] ?? null)
        || !westy_workflow_uuid_valid($alert['suite_customer_id'] ?? null)
        || (int)($alert['tenant_id'] ?? 0) !== tenant_require()) return false;
    $lock = $pdo->inTransaction();
    require_once __DIR__ . '/suite_managed_provider.php';
    $customer = suite_managed_customer($pdo, $alert['tenant_slug'], $alert['suite_customer_id'], $lock);
    if ($customer === null) return false;
    $q = tenant_prepare($pdo, 'SELECT a.id FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
        WHERE a.tenant_id=? AND a.client_id=? AND a.id=? AND a.is_archived=0'
        . ($lock && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite' ? ' FOR SHARE' : ''));
    $q->execute([tenant_require(), tenant_require(), (int)$customer['client_id'], (int)($alert['agent_id'] ?? 0)]);
    return $q->fetchColumn() !== false;
}

function westy_workflow_allowed(array $alert, ?PDO $pdo = null): bool
{
    $c = westy_workflow_config();
    if($pdo!==null&&westy_policy_read($pdo)!==null)return westy_workflow_enabled()
        &&westy_policy_allows($pdo,'diagnostics')&&westy_policy_workflow_admitted($pdo,$alert);
    if ($pdo !== null && ($c['managed_providers_enabled'] ?? false) === true
        && !in_array($alert['tenant_slug'] ?? '', ['8west', 'internal'], true)) {
        return westy_workflow_enabled() && westy_workflow_managed_admitted($pdo, $alert);
    }
    return westy_workflow_enabled()
        && in_array((int)($alert['agent_id'] ?? 0), westy_workflow_agent_ids(), true)
        && in_array($alert['tenant_slug'] ?? null, $c['tenant_slugs'] ?? [], true)
        && westy_workflow_uuid_valid($alert['suite_customer_id'] ?? null)
        && in_array($alert['suite_customer_id'], $c['customer_ids'] ?? [], true);
}

/** Admission follows current tenant/customer/device ownership, not historical pilot lists. */
function westy_policy_workflow_admitted(PDO $pdo,array $alert): bool
{
    if((int)($alert['tenant_id']??0)!==tenant_require()||!westy_workflow_uuid_valid($alert['suite_customer_id']??null))return false;
    if(!in_array($alert['tenant_slug']??'', ['8west','internal'],true))return westy_workflow_managed_admitted($pdo,$alert);
    $suffix=$pdo->inTransaction()&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='sqlite'?' FOR SHARE':'';
    $q=tenant_query($pdo,"SELECT a.id FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
        JOIN managed_customer_identity_bindings b ON b.tenant_id=c.tenant_id AND b.suite_customer_id=c.suite_customer_id
        JOIN managed_customer_outbox d ON d.tenant_id=c.tenant_id AND d.suite_customer_id=c.suite_customer_id
            AND d.source_version=c.suite_customer_version AND d.status='active' AND d.delivered_at IS NOT NULL
        JOIN managed_customer_identity_outbox i ON i.tenant_id=c.tenant_id AND i.suite_customer_id=c.suite_customer_id
            AND i.source_version=c.suite_customer_version AND i.status='active' AND i.delivered_at IS NOT NULL
        WHERE a.tenant_id=? AND c.tenant_id=? AND a.id=? AND c.suite_customer_id=? AND a.is_archived=0".$suffix,
        [tenant_require(),tenant_require(),$alert['agent_id'],$alert['suite_customer_id']]);
    return $q->fetchColumn()!==false;
}

function westy_workflow_current_readiness(PDO $pdo,array $alert): array
{
    $config=westy_workflow_config();
    if(westy_policy_read($pdo)===null)return westy_workflow_readiness($alert,$config,westy_workflow_available($pdo),westy_workflow_managed_admitted($pdo,$alert));
    $reasons=[];
    if(!westy_workflow_available($pdo))$reasons[]='storage_unavailable';
    if(!westy_workflow_enabled())$reasons[]='workflow_disabled';
    if(!westy_policy_allows($pdo,'diagnostics'))$reasons[]='policy_restricted';
    if(!westy_policy_workflow_admitted($pdo,$alert))$reasons[]='managed_access_unavailable';
    return $reasons;
}

/** Missing, malformed or empty device scope grants no workflow authority. */
function westy_workflow_agent_ids(): array
{
    $ids = westy_workflow_config()['agent_ids'] ?? [];
    if (!is_array($ids) || !array_is_list($ids) || !$ids || count($ids)>1000) return [];
    foreach ($ids as $id) if (!is_int($id) || $id<1) return [];
    return array_values(array_unique($ids));
}

/** Filter customer and device authority before bounding the automatic-start queue. */
function westy_workflow_auto_candidates(PDO $pdo, array $rules, ?array $policy = null): array
{
    $cfg = westy_workflow_config();
    $customers = $cfg['customer_ids'] ?? [];
    $slugs = $cfg['tenant_slugs'] ?? [];
    $agents = westy_workflow_agent_ids();
    if (!is_array($customers) || !is_array($slugs)) return [];
    // A cron policy has its own scope. Broad staff queue access cannot expand unattended starts.
    if ($policy !== null) {
        $policyCustomers = $policy['customer_ids'] ?? [];
        $policyAgents = $policy['agent_ids'] ?? [];
        if (!is_array($policyCustomers) || !array_is_list($policyCustomers) || count($policyCustomers)>1000
            || !is_array($policyAgents) || !array_is_list($policyAgents) || count($policyAgents)>1000) return [];
        foreach ($policyCustomers as $id) if (!westy_workflow_uuid_valid($id)) return [];
        foreach ($policyAgents as $id) if (!is_int($id) || $id<1) return [];
        $customers = array_values(array_intersect($customers, $policyCustomers));
        $agents = array_values(array_intersect($agents, $policyAgents));
    }
    if (!westy_workflow_enabled() || !is_array($customers) || !is_array($slugs)
        || !$customers || count($customers) > 1000 || !$slugs || count($slugs) > 1000
        || !$agents || !$rules || count($rules) > 20) return [];
    foreach ($customers as $id) if (!westy_workflow_uuid_valid($id)) return [];
    foreach ($slugs as $slug) if (!is_string($slug) || preg_match('/^[a-z0-9][a-z0-9-]{0,63}$/D', $slug) !== 1) return [];
    foreach ($rules as $rule) if (!is_string($rule) || $rule === '' || strlen($rule) > 190) return [];
    $marks = static fn(array $values): string => implode(',', array_fill(0, count($values), '?'));
    $tid = tenant_require();
    $q = tenant_prepare($pdo, "SELECT al.id,al.agent_id FROM alerts al JOIN agents a ON a.id=al.agent_id
        JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
        JOIN tenants t ON t.id=a.tenant_id AND t.status='active'
        WHERE a.tenant_id=? AND c.tenant_id=? AND a.is_archived=0 AND al.status IN ('open','acked')
        AND t.slug IN (" . $marks($slugs) . ") AND c.suite_customer_id IN (" . $marks($customers) . ")
        AND a.id IN (" . $marks($agents) . ")
        AND al.rule_key IN (" . $marks($rules) . ")
        AND NOT EXISTS (SELECT 1 FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.alert_id=al.id)
        ORDER BY a.last_seen_at DESC,al.id LIMIT 50");
    $q->execute(array_merge([$tid,$tid],array_values($slugs),array_values($customers),$agents,array_values($rules),[$tid]));
    return $q->fetchAll(PDO::FETCH_ASSOC);
}

/** A broken session must not keep the oldest queue position and starve other client work. */
function westy_workflow_hold(PDO $pdo, int $sid): void
{
    $tid = tenant_require();
    mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid,$sid): void {
        $held=tenant_query($pdo, "UPDATE westy_alert_workflows SET attempts=10,last_error=?,updated_at=? WHERE tenant_id=? AND session_id=?
            AND (last_error IS NULL OR (last_error NOT LIKE 'operator_retired:%' AND last_error NOT LIKE 'claim_refused:%'))",
            ['workflow_needs_operator',gmdate('Y-m-d H:i:s'),$tid,$sid]);
        if ($held->rowCount()===1) westy_workflow_log($pdo,'clear_lost_retries',$sid);
    });
}

/** Local retirement is separate from remote state. The original undelivered body stays frozen. */
function westy_workflow_operator_retired(array $w): bool
{
    $body = $w['pending_payload'] ?? null;
    if (!is_string($body) || $body === '' || (int)($w['attempts'] ?? 0)<10
        || ($w['remote_state'] ?? '')!=='unclaimed' || (int)($w['remote_version'] ?? -1)!==0
        || ($w['ticket_id'] ?? null)!==null || ($w['ticket_url'] ?? null)!==null
        || !hash_equals('operator_retired:'.hash('sha256',$body),(string)($w['last_error'] ?? ''))) return false;
    $request=json_decode($body,true);
    return is_array($request) && ($request['action']??null)==='claim' && ($request['expected_version']??null)===0
        && ($request['workflow_key']??null)===$w['id'] && ($request['tenant_slug']??null)===$w['tenant_slug']
        && ($request['customer_id']??null)===$w['customer_id'] && ($request['alert_key']??null)==='alert:'.(int)$w['alert_id'];
}

/** A start request must not present terminal history as a newly started handoff. */
function westy_workflow_start_blocker(array $workflow,array $session):?string
{
    if(westy_workflow_operator_retired($workflow))return 'historical_retired_handoff';
    if(($session['closed_at']??null)!==null||in_array($session['status']??'', ['done','aborted','error'],true))
        return 'historical_closed_handoff';
    return null;
}

/**
 * Explicit CLI administrator operation, under the existing queue/session named locks.
 * Only an exhausted first claim with no command history can retire after an authoritative
 * Safeharbor absence response. This does not delete a ticket or manufacture a recovery receipt.
 */
function westy_workflow_retire_unclaimed(PDO $pdo, int $sid, int $uid, string $workflowId,
    string $pendingSha, string $authorization, ?callable $sender = null): array
{
    if (PHP_SAPI!=='cli' || !westy_workflow_uuid_valid($workflowId)
        || preg_match('/^[a-f0-9]{64}$/D',$pendingSha)!==1
        || preg_match('/^[a-zA-Z0-9:_-]{1,100}$/D',$authorization)!==1) throw new InvalidArgumentException('Invalid retirement request.');
    $tid=tenant_require();$sender??='westy_workflow_send';
    return mp_active_tenant_write($pdo,$tid,static function(PDO $pdo) use($tid,$sid,$uid,$workflowId,$pendingSha,$authorization,$sender):array {
        $lock=$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':'';
        $actor=tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role='admin'".$lock,[$tid,$uid])->fetchColumn();
        if (!$actor) throw new RuntimeException('An active administrator is required.');
        $session=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=?'.$lock,[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
        $w=westy_workflow_for_session($pdo,$sid);
        if (!$session || !$w || $w['id']!==$workflowId || !is_string($w['pending_payload'])
            || !hash_equals($pendingSha,hash('sha256',$w['pending_payload']))) throw new RuntimeException('The frozen handoff changed.');
        if (westy_workflow_operator_retired($w) && $session['status']==='aborted' && $session['closed_at']!==null) return $w;
        if (!in_array($session['status'],['active','awaiting_approval','aborted'],true)
            || $w['remote_state']!=='unclaimed' || (int)$w['remote_version']!==0 || (int)$w['attempts']<10
            || $w['ticket_id']!==null || $w['ticket_url']!==null) throw new RuntimeException('Only an exhausted unclaimed handoff can retire.');
        $candidate=array_replace($w,['last_error'=>'operator_retired:'.$pendingSha]);
        if (!westy_workflow_operator_retired($candidate)) throw new RuntimeException('The pending request is not the original claim.');
        $probes=$pdo->prepare('SELECT id FROM westy_diag_probes WHERE session_id=? LIMIT 1'.$lock);$probes->execute([$sid]);
        $repair=tenant_query($pdo,'SELECT workflow_id FROM westy_repair_attempts WHERE tenant_id=? AND workflow_id=? LIMIT 1'.$lock,[$tid,$workflowId]);
        if ($probes->fetchColumn()!==false || $repair->fetchColumn()!==false || westy_queue_item_for_session($pdo,$sid)!==null) {
            throw new RuntimeException('Command or queue history requires separate reconciliation.');
        }
        $status=westy_workflow_payload($w,'status','An administrator is checking an exhausted unclaimed handoff before retiring it.');
        $raw=json_encode($status,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        $response=$sender($raw);
        if (!is_array($response) || ($response['ok']??null)!==false || ($response['error']??null)!=='workflow_not_found') {
            throw new RuntimeException('Safeharbor did not confirm that this workflow is absent.');
        }
        if ($session['status']!=='aborted') {
            if (!westy_diag_session_close($pdo,$tid,$sid,'aborted',null)) throw new RuntimeException('The session changed before retirement.');
        } elseif ($session['closed_at']===null) throw new RuntimeException('The aborted session lacks a terminal timestamp.');
        tenant_query($pdo,'UPDATE westy_alert_workflows SET last_error=?,updated_at=? WHERE tenant_id=? AND id=?',
            ['operator_retired:'.$pendingSha,gmdate('Y-m-d H:i:s'),$tid,$workflowId]);
        mp_audit_write($pdo,$tid,$uid,(int)$w['agent_id'],'westy_workflow_retire',
            'session='.$sid.' workflow='.$workflowId.' pending_sha256='.$pendingSha.' absence_request_sha256='.hash('sha256',$raw)
            .' authorization='.$authorization,'',true);
        return westy_workflow_for_session($pdo,$sid);
    });
}

/** Explicit Safeharbor staff identity, configured per tenant; never inferred from a model or name. */
function westy_workflow_escalation_assignee(string $tenantSlug): ?int
{
    $map = westy_workflow_config()['escalation_assignees'] ?? [];
    $id = is_array($map) ? ($map[$tenantSlug] ?? null) : null;
    return is_int($id) && $id > 0 ? $id : null;
}

/** Freeze a single outstanding operation; a retry sends the same UUID, body and expected version. */
function westy_workflow_payload(array $w, string $action, string $summary, array $proof = []): array
{
    if (!in_array($action, ['claim', 'progress', 'escalate', 'resolve', 'status','close_no_action','close_self_recovered'], true)) throw new InvalidArgumentException('Invalid workflow action');
    $now = time();
    if ($action === 'close_self_recovered') {
        $version=$w['remote_version']??null;
        $validVersion=(is_int($version) || is_string($version)) && (int)$version>0 && (string)(int)$version===(string)$version;
        $stamp=$proof['alert_resolved_at']??null;
        $resolved=is_string($stamp) && preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/',$stamp)
            ? westy_workflow_utc(str_replace(['T','Z'],[' ',''],$stamp)) : null;
        $method=match ($w['remote_state']??null) {
            'working'=>'alert_self_recovery', 'needs_human'=>WESTY_HANDOFF_RECOVERY_METHOD, default=>null,
        };
        if ($method===null || ($proof['verification_method']??null)!==$method || !$validVersion || trim(mb_substr($summary,0,2000))===''
            || !array_key_exists('job_id',$proof) || $proof['job_id']!==null
            || !array_key_exists('job_completed_at',$proof) || $proof['job_completed_at']!==null
            || !is_string($proof['evidence_sha256']??null) || !preg_match('/\A[0-9a-f]{64}\z/',$proof['evidence_sha256'])
            || $resolved===null || $resolved>$now-900 || $resolved<$now-86400) throw new InvalidArgumentException('Invalid self-recovery evidence');
    }
    if ($action === 'close_no_action') {
        $stamp = $proof['job_completed_at'] ?? null;
        $finished = is_string($stamp) && preg_match('/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/', $stamp)
            ? westy_workflow_utc(str_replace(['T','Z'],[' ',''],$stamp)) : null;
        $started = westy_workflow_utc($w['created_at'] ?? null);
        if (($w['remote_state'] ?? null) !== 'working' || $summary === '' || ($proof['verification_method'] ?? null) !== 'agent_read_only_check'
            || !is_int($proof['job_id'] ?? null) || $proof['job_id'] < 1 || ($proof['alert_resolved_at'] ?? null) !== null
            || !is_string($proof['evidence_sha256'] ?? null) || !preg_match('/\A[0-9a-f]{64}\z/',$proof['evidence_sha256'])
            || $finished === null || $started === null || $finished < max($started,$now-3600) || $finished > $now) {
            throw new InvalidArgumentException('Invalid read-only check evidence');
        }
    }
    return [
        'schema_version' => 1, 'event_key' => westy_workflow_uuid(), 'workflow_key' => $w['id'],
        'tenant_slug' => $w['tenant_slug'], 'customer_id' => $w['customer_id'],
        'alert_key' => 'alert:' . (int)$w['alert_id'], 'action' => $action,
        'expected_version' => (int)$w['remote_version'], 'summary' => mb_substr($summary, 0, 2000),
        'occurred_at' => gmdate('Y-m-d\TH:i:s\Z', $now),
        'evidence_sha256' => $proof['evidence_sha256'] ?? null,
        'verification_method' => $proof['verification_method'] ?? null,
        'job_id' => $proof['job_id'] ?? null,
        'job_completed_at' => $proof['job_completed_at'] ?? null,
        'alert_resolved_at' => $proof['alert_resolved_at'] ?? null,
        'assignee_id' => $action === 'escalate' ? westy_workflow_escalation_assignee((string)$w['tenant_slug']) : null,
    ];
}

function westy_workflow_enqueue(PDO $pdo, array $w, string $action, string $summary, array $proof = []): bool
{
    $body = json_encode(westy_workflow_payload($w, $action, $summary, $proof), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    $s = tenant_prepare($pdo, 'UPDATE westy_alert_workflows SET pending_payload=?, attempts=0, next_attempt_at=?, updated_at=? WHERE id=? AND tenant_id=? AND pending_payload IS NULL');
    $now = gmdate('Y-m-d H:i:s');
    $s->execute([$body, $now, $now, $w['id'], tenant_require()]);
    if ($s->rowCount()!==1) return false;
    westy_workflow_log($pdo,'sync',$w);
    westy_workflow_log($pdo,'event',$w,json_decode($body,true,32,JSON_THROW_ON_ERROR));
    return true;
}

/** Optional recording can fail independently only while the workflow's own transaction is intact. */
function westy_workflow_log(PDO $pdo,string $operation,mixed ...$args): mixed
{
    try {
        if (!is_file(__DIR__.'/westy_case_log.php')) return null;
        require_once __DIR__.'/westy_case_log.php';
        return match($operation) {
            'event'=>westy_case_log_event($pdo,...$args),
            'sync'=>westy_case_log_sync($pdo,...$args),
            'received'=>westy_case_log_received($pdo,...$args),
            'clear_lost_retries'=>westy_case_log_lost_retries($pdo,$args[0],false),
            'tick'=>westy_case_log_tick($pdo,...$args),
            default=>null,
        };
    } catch (WestyCaseLogTransactionLost $lost) {
        throw $lost;
    } catch (Throwable $logError) {
        if (function_exists('westy_case_log_error')) westy_case_log_error('hook');
        return null;
    }
}

/** Caller holds the tenant/session start lock and owns the surrounding transaction. */
function westy_workflow_attach(PDO $pdo, int $sid, array $alert): array
{
    if (!westy_workflow_allowed($alert, $pdo) || !in_array($alert['status'] ?? '', ['open', 'acked'], true)) {
        throw new RuntimeException('This alert is not enabled for the Westy ticket workflow.');
    }
    $id = westy_workflow_uuid();
    require_once __DIR__.'/ai_staff.php';
    ai_staff_insert($pdo, 'INSERT INTO westy_alert_workflows (id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id) VALUES (?,?,?,?,?,?,?)',
        [$id, tenant_require(), (int)$alert['id'], (int)$alert['agent_id'], $sid, $alert['tenant_slug'], $alert['suite_customer_id']]);
    $marker = tenant_prepare($pdo, 'UPDATE westy_diag_sessions SET workflow_key=? WHERE id=? AND tenant_id=? AND workflow_key IS NULL');
    $marker->execute([$id, $sid, tenant_require()]);
    if ($marker->rowCount() !== 1) throw new RuntimeException('Workflow session could not be bound.');
    $w = westy_workflow_for_session($pdo, $sid);
    if (!$w) throw new RuntimeException('Workflow could not be recorded.');
    westy_workflow_enqueue($pdo, $w, 'claim', 'Westy is investigating the computer alert. Device changes require approval.');
    return $w;
}

/** Pure signing contract, shared by transport and isolated interoperability tests. */
function westy_workflow_headers(string $body, ?int $now = null): array
{
    $secret = westy_workflow_config()['hmac_secret'] ?? '';
    if (!is_string($secret) || strlen($secret) < 32) throw new RuntimeException('integration_not_configured');
    $ts = (string)($now ?? time());
    $signature = hash_hmac('sha256', "safeharbor-westy-workflow-v1\n" . $ts . "\n" . $body, $secret);
    return ['Content-Type: application/json', 'X-8W-Service: milepost-workflow',
        'X-8W-Timestamp: ' . $ts, 'X-8W-Signature: ' . $signature];
}

const WESTY_CLAIM_REFUSALS = ['human_owns_ticket','ticket_customer_conflict','workflow_scope_conflict',
    'workflow_already_claimed','event_key_conflict'];

function westy_workflow_claim_refusal(int $code, array $request, mixed $raw): ?string
{
    if ($code!==409 || ($request['schema_version']??null)!==1 || ($request['action']??null)!=='claim'
        || ($request['expected_version']??null)!==0 || !is_string($raw)) return null;
    $data=westy_continuation_json($raw);
    return $data!==null && westy_continuation_keys($data,['ok','error']) && $data['ok']===false
        && in_array($data['error'],WESTY_CLAIM_REFUSALS,true) ? $data['error'] : null;
}

/** Only this fixed suite destination may receive workflow metadata. No redirects or raw output. */
function westy_workflow_send(string $body): array
{
    $c = westy_workflow_config();
    $secret = $c['hmac_secret'] ?? '';
    if (!is_string($secret) || strlen($secret) < 32 || !function_exists('curl_init')) return ['ok' => false, 'error' => 'integration_not_configured'];
    $ch = curl_init('https://safeharbor.8westit.com/api/svc/westy_workflow.php');
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body,
        CURLOPT_HTTPHEADER => westy_workflow_headers($body),
        CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CONNECTTIMEOUT_MS => min(4000,westy_workflow_send_budget()), CURLOPT_TIMEOUT_MS => westy_workflow_send_budget()]);
    $response = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $request=json_decode($body,true);
    if (($request['action']??null)==='claim') {
        $refusal=westy_workflow_claim_refusal($code,$request,$response);
        if ($refusal!==null) return ['ok'=>false,'error'=>'claim_refused','code'=>$refusal];
    }
    $v2=($request['schema_version']??null)>=2;
    $closeValidationError=($request['action']??'')==='close_no_action' && $code===422;
    if (($request['action']??null)==='close_self_recovered') {
        $afterHandoff=($request['verification_method']??null)===WESTY_HANDOFF_RECOVERY_METHOD;
        $receipt=is_string($response) && (in_array($code,[200,409],true) || ($afterHandoff && $code>=400 && $code<500))
            ? westy_continuation_json($response) : null;
        $error=is_array($receipt) && count($receipt)===2 && ($receipt['ok']??null)===false ? ($receipt['error']??null) : null;
        if ($code===409 && $error==='version_conflict')
            return ['ok'=>false,'error'=>'close_self_recovered_stale'];
        if ($afterHandoff && $code===422 && in_array($error,['invalid_request','invalid_action'],true))
            return ['ok'=>false,'error'=>'close_after_handoff_unsupported'];
        if ($code>=400 && $code<500 && !in_array($code,[401,403,408,429],true)) {
            if ($afterHandoff) return ['ok'=>false,'error'=>'close_self_recovered_refused',
                'code'=>in_array($error,WESTY_HANDOFF_RECOVERY_REFUSALS,true)?$error:'other'];
            return ['ok'=>false,'error'=>'close_self_recovered_refused'];
        }
        return $code===200 && is_array($receipt) && westy_workflow_receipt_valid($request,$receipt)
            ? $receipt : ['ok'=>false,'error'=>'handoff_http_'.$code];
    }
    $data = is_string($response) && strlen($response) <= 32768
        ? (($v2 || $closeValidationError) ? westy_continuation_json($response) : json_decode($response, true)) : null;
    if (($request['schema_version']??null)===2 && ($request['action']??null)==='takeback') {
        $refusal=westy_takeback_http_refusal($code,$request,$data);
        if ($refusal!==null) return ['ok'=>false,'error'=>$refusal];
        return $code===200 && ($data['ok']??null)===true ? $data : ['ok'=>false,'error'=>'handoff_http_'.$code];
    }
    if ($closeValidationError && is_array($data) && count($data)===2
        && ($data['ok'] ?? null) === false && ($data['error'] ?? null) === 'invalid_action')
        return ['ok'=>false,'error'=>'close_no_action_refused'];
    // Preserve only this fixed authoritative refusal for the CLI retirement operation.
    if ($code===409 && is_array($data) && ($data['ok']??null)===false && ($data['error']??null)==='workflow_not_found') {
        return ['ok'=>false,'error'=>'workflow_not_found'];
    }
    if($code===409&&($request['schema_version']??null)===3&&is_array($data)&&count($data)===2&&($data['ok']??null)===false
        &&in_array($data['error']??null,['version_conflict','hardware_finding_not_found'],true))return ['ok'=>false,'error'=>$data['error']];
    return $code >= 200 && $code < 300 && is_array($data) && ($data['error']??null)!=='close_no_action_refused'
        && !(($request['action']??null)==='claim' && ($data['error']??null)==='claim_refused')
        ? $data : ['ok' => false, 'error' => 'handoff_http_' . $code];
}

function westy_workflow_receipt_valid(array $request, array $r): bool
{
    $states = ['claim' => ['working'], 'progress' => ['working'], 'escalate' => ['needs_human'],
        'resolve' => ['resolved'], 'close_no_action'=>['closed_no_action'], 'close_self_recovered'=>['closed_self_recovered'],
        'status' => ['working','needs_human','resolved','human_owned','closed_no_action','closed_self_recovered']];
    return ($r['ok'] ?? false) === true
        && ($r['event_key'] ?? '') === $request['event_key']
        && ($r['tenant_slug'] ?? '') === $request['tenant_slug']
        && ($r['customer_id'] ?? '') === $request['customer_id']
        && ($r['alert_key'] ?? '') === $request['alert_key']
        && ($r['workflow_key'] ?? '') === $request['workflow_key']
        && ($r['action'] ?? '') === $request['action']
        && (!westy_handoff_recovery_request($request) || is_bool($r['replayed']??null))
        && array_key_exists('receipt_id', $r)
        && $r['receipt_id'] === ($request['action'] === 'status' ? null : $request['event_key'])
        && is_int($r['version'] ?? null) && $r['version'] >= (int)$request['expected_version']
        && ($request['action'] === 'status' || $r['version'] === (int)$request['expected_version'] + 1)
        && is_int($r['ticket_id'] ?? null) && $r['ticket_id'] > 0
        && in_array($r['state'] ?? '', $states[$request['action']] ?? [], true)
        // A status observation carries no job or proof and acknowledges no mutation.
        && ($request['action']!=='status' || (($request['job_id']??null)===null && ($request['verification_method']??null)===null
            && ($request['evidence_sha256']??null)===null && ($request['job_completed_at']??null)===null && ($request['alert_resolved_at']??null)===null))
        && is_string($r['ticket_url'] ?? null)
        && $r['ticket_url'] === 'https://safeharbor.8westit.com/ticket.php?id=' . $r['ticket_id'];
}

/** All ownership sends in one terminal request share one monotonic 1.5-second budget. */
function westy_workflow_send_budget():int
{
    $deadline=ai_tenant_context_memo_scope()['terminal_send_deadline']??null;
    return $deadline===null?12000:max(1,(int)(($deadline-hrtime(true))/1000000));
}

function westy_workflow_delivery_binding(PDO $pdo,array $w,?array &$alert=null):bool
{
    $alert=westy_workflow_alert($pdo,(int)$w['alert_id']);
    return $alert&&westy_workflow_allowed($alert,$pdo)&&$alert['suite_customer_id']===$w['customer_id']
        &&$alert['tenant_slug']===$w['tenant_slug']&&(int)$alert['agent_id']===(int)$w['agent_id'];
}

/** Serial delivery under the active-tenant lifecycle lock; errors are fixed codes, not remote bodies. */
function westy_workflow_deliver(PDO $pdo, int $sid, ?callable $sender = null, ?bool &$discardedUnsentClose=null): ?array
{
    $discardedUnsentClose=false;
    if (!westy_workflow_available($pdo)) return null;
    $sender ??= 'westy_workflow_send';
    $tid = tenant_require();
    return mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid, $sid, $sender, &$discardedUnsentClose): ?array {
        $suffix = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
        $s = tenant_prepare($pdo, 'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?' . $suffix);
        $s->execute([$tid, $sid]);
        $w = $s->fetch(PDO::FETCH_ASSOC);
        if (!$w) return null;
        $bound=westy_workflow_delivery_binding($pdo,$w,$alert);
        $request=$w['pending_payload']===null?null:json_decode($w['pending_payload'],true,32,JSON_THROW_ON_ERROR);
        $afterHandoff=westy_handoff_recovery_request($request);
        if (!$bound && !$afterHandoff) {
            throw new RuntimeException('Workflow ownership or authorization changed.');
        }
        if ($w['pending_payload'] === null || (int)$w['attempts'] >= 10
            || ($w['next_attempt_at'] !== null && $w['next_attempt_at'] > gmdate('Y-m-d H:i:s'))) return $w;
        // A service list can be frozen before the requester loses authority. Fence the actual send too.
        if ($request['action']==='escalate' && (str_starts_with($request['summary'],WESTY_MAC_SERVICES_FAILED_PREFIX)
            || str_starts_with($request['summary'],WESTY_MAC_SERVICES_CLEAR_PREFIX))) {
            require_once __DIR__.'/westy_diag_driver.php';
            require_once __DIR__.'/westy_mac_services.php';
            $item=westy_queue_item_for_session($pdo,$sid);
            try {
                if (!westy_queue_mac_services($pdo,$item) || !($queue=westy_queue_get($pdo,$item['queue_id']))) throw new WestyQueueRefused('alert_changed');
                if ($queue['status']==='paused') return $w;
                westy_mac_services_assert_review($pdo,$item,$queue);
            } catch (WestyQueueRefused $e) {
                tenant_query($pdo,'UPDATE westy_alert_workflows SET pending_payload=NULL WHERE tenant_id=? AND id=? AND pending_payload=?',
                    [$tid,$w['id'],$w['pending_payload']]);
                // An attempted event may already have transferred the ticket. Refresh ownership before replacing it.
                $sent=(int)$w['attempts']>0;
                if (!westy_workflow_enqueue($pdo,$w,$sent?'status':'escalate',$sent?'Check current ticket ownership.':westy_workflow_closed_summary($pdo,$w)))
                    throw new RuntimeException('Mac services handoff changed');
                return westy_workflow_for_session($pdo,$sid);
            }
        }
        // Check the baseline hold before self-recovery can replace a frozen resolution.
        if ($request['action']==='resolve' && str_starts_with($alert['rule_key']??'','baseline:')) {
            require_once __DIR__.'/westy_alert_queue.php';
            $item=westy_queue_item_for_session($pdo,$sid);
            $terminal=$item && in_array($item['status'],['skipped','needs_human'],true);
            if ($item && ($terminal || in_array($item['reason'],['observing_baseline','skipping_baseline'],true))) {
                require_once __DIR__.'/ai_staff.php';
                require_once __DIR__.'/baseline_repair.php';
                if (baseline_repair_role_stopped($pdo)) return $w;
                if ($terminal) {
                    if ($item['rule_key']!==$alert['rule_key'] || !baseline_repair_terminal_resolve_matches($pdo,$item,$w,$request)) return $w;
                } elseif ($item['status']!=='active' || (westy_queue_get($pdo,$item['queue_id'])['status']??null)!=='running') return $w;
            }
        }
        if ($afterHandoff) {
            $waitForMonitoring=false;
            $canSend=$bound && westy_handoff_recovery_can_send($pdo,$w,$waitForMonitoring);
            if (!$canSend && !$waitForMonitoring) {
                westy_handoff_recovery_clear($pdo,$w,'discarded');
                return westy_workflow_for_session($pdo,$sid);
            }
            $holdUntil=westy_handoff_recovery_hold_until($pdo,time());
            if ($holdUntil!==null || $waitForMonitoring) {
                // A temporary gap in samples delays a frozen replay without changing its identity or retry count.
                tenant_query($pdo,'UPDATE westy_alert_workflows SET next_attempt_at=? WHERE tenant_id=? AND id=? AND pending_payload=?',
                    [$holdUntil??gmdate('Y-m-d H:i:s',time()+60),$tid,$w['id'],$w['pending_payload']]);
                return westy_workflow_for_session($pdo,$sid);
            }
        } elseif (in_array($request['action'],['resolve','close_self_recovered'],true)) {
            require_once __DIR__.'/westy_self_recovery.php';
            if (!westy_self_recovery_can_send($pdo,$w,$request['action'])) {
                $cleared=tenant_query($pdo,'UPDATE westy_alert_workflows SET pending_payload=NULL WHERE tenant_id=? AND id=? AND pending_payload=?',
                    [$tid,$w['id'],$w['pending_payload']]);
                if ($cleared->rowCount()!==1) throw new RuntimeException('Self-recovery outbox changed');
                // A lost reply may have closed the ticket already. Read its actual state first.
                if ((int)$w['attempts']>0) {
                    if (!westy_workflow_enqueue($pdo,$w,'status','Check current ticket ownership before continuing the workflow.'))
                        throw new RuntimeException('Self-recovery outbox changed');
                } elseif ($request['action']==='resolve' || westy_self_recovery_was_released($pdo,$w)) {
                    if (westy_self_recovery_review($pdo,$w)!=='handoff') throw new RuntimeException('Self-recovery handoff changed');
                } else {
                    // Nothing was sent. Reconcile the ordinary session while its repair evidence is still fresh.
                    require_once __DIR__.'/ai_staff.php';
                    ai_staff_record_after($pdo,static fn()=>westy_self_recovery_audit($pdo,$w,'discarded'),
                        'Self-recovery discard audit unavailable');
                    $discardedUnsentClose=true;
                }
                return westy_workflow_for_session($pdo,$sid);
            }
        }
        $r = $sender($w['pending_payload']);
        if (is_array($r) && westy_workflow_receipt_valid($request, $r)
            && ($w['ticket_id']===null || (int)$r['ticket_id']===(int)$w['ticket_id'])) {
            westy_workflow_log($pdo,'sync',$w);
            westy_workflow_log($pdo,'event',$w,$request);
            $s = tenant_prepare($pdo, 'UPDATE westy_alert_workflows SET remote_version=?,remote_state=?,ticket_id=?,ticket_url=?,pending_payload=NULL,attempts=0,last_error=NULL,updated_at=? WHERE id=? AND tenant_id=?');
            $s->execute([$r['version'], $r['state'], $r['ticket_id'], $r['ticket_url'], gmdate('Y-m-d H:i:s'), $w['id'], $tid]);
            westy_workflow_log($pdo,'received',$w,$r);
            if ($afterHandoff || ($request['action']==='status' && $w['remote_state']==='needs_human'
                && $r['state']==='closed_self_recovered' && $r['version']===(int)$w['remote_version']+1)) {
                westy_handoff_recovery_settle($pdo,$w);
            }
        } elseif ($afterHandoff && westy_handoff_recovery_delivery_failure($pdo,$w,$r)) {
            return westy_workflow_for_session($pdo,$sid);
        } elseif ($request['action'] === 'close_no_action' && ($r['ok'] ?? null) === false
            && ($r['error']??null)==='close_no_action_refused') {
            // Atomically replace the refused event. A lost reply to this handoff retries the same escalation UUID.
            tenant_query($pdo,'UPDATE westy_alert_workflows SET pending_payload=NULL WHERE tenant_id=? AND id=? AND pending_payload=?',
                [$tid,$w['id'],$w['pending_payload']]);
            westy_workflow_enqueue($pdo,$w,'escalate','The ticket system declined the read-only closure. A technician must review the service alert.');
            tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='needs_human',reason='needs_human'
                WHERE tenant_id=? AND session_id=? AND agent_id=? AND status='seen'",[$tid,$sid,$w['agent_id']]);
        } elseif (!$afterHandoff && $request['action']==='close_self_recovered' && ($r['ok']??null)===false
            && in_array($r['error']??null,['close_self_recovered_refused','close_self_recovered_stale'],true)) {
            require_once __DIR__.'/westy_self_recovery.php';
            $cleared=tenant_query($pdo,'UPDATE westy_alert_workflows SET pending_payload=NULL WHERE tenant_id=? AND id=? AND pending_payload=?',
                [$tid,$w['id'],$w['pending_payload']]);
            if ($cleared->rowCount()!==1) throw new RuntimeException('Self-recovery outbox changed');
            if ($r['error']==='close_self_recovered_stale') {
                westy_self_recovery_audit($pdo,$w,'stale');
            } else {
                // The frozen first line is the monitoring verdict. Retain the exact report and findings beneath it.
                $suffix=strstr($request['summary'],"\n");
                if (!westy_workflow_enqueue($pdo,$w,'escalate',WESTY_WORKFLOW_CLEARED_SUMMARY.($suffix===false?'':$suffix)))
                    throw new RuntimeException('Self-recovery handoff changed');
                westy_self_recovery_audit($pdo,$w,'refused');
            }
        } elseif (!$afterHandoff && $request['action']==='claim' && ($request['schema_version']??null)===1
            && ($request['expected_version']??null)===0 && $w['remote_state']==='unclaimed'
            && (int)$w['remote_version']===0 && $w['ticket_id']===null
            && ($r['ok']??null)===false && ($r['error']??null)==='claim_refused'
            && in_array($r['code']??null,WESTY_CLAIM_REFUSALS,true)) {
            // Ten closes the outbox. Record the actual send count in the audit.
            $closed=tenant_query($pdo,'UPDATE westy_alert_workflows SET attempts=10,last_error=?,updated_at=?
                WHERE tenant_id=? AND id=? AND pending_payload=?',
                ['claim_refused:'.$r['code'],gmdate('Y-m-d H:i:s'),$tid,$w['id'],$w['pending_payload']]);
            if ($closed->rowCount()!==1) throw new RuntimeException('Claim outbox changed');
            // The queue closes its own sessions. Staff starts have no queue tick.
            require_once __DIR__.'/westy_alert_queue.php';
            if (!westy_queue_installed($pdo) || tenant_session_without_queue_item($pdo,$sid)) {
                require_once __DIR__.'/westy_diag.php';
                westy_diag_session_close($pdo,$tid,$sid,'error',null);
            }
            require_once __DIR__.'/ai_staff.php';
            ai_staff_record_after($pdo,static fn()=>mp_audit_write($pdo,$tid,null,(int)$w['agent_id'],'westy_claim_refused',
                'session='.$sid.' workflow='.$w['id'].' code='.$r['code'].' sent='.((int)$w['attempts']+1)
                .' alert='.($alert['status']==='resolved'?'resolved':'open'),'',true),'Westy claim refusal audit unavailable');
        } else {
            $attempt = (int)$w['attempts'] + 1;
            $s = tenant_prepare($pdo, 'UPDATE westy_alert_workflows SET attempts=?,next_attempt_at=?,last_error=?,updated_at=? WHERE id=? AND tenant_id=?');
            $s->execute([$attempt, gmdate('Y-m-d H:i:s', time() + min(900, 60 * $attempt)),
                $attempt >= 10 ? 'handoff_needs_operator' : 'handoff_retry_pending', gmdate('Y-m-d H:i:s'), $w['id'], $tid]);
        }
        return westy_workflow_for_session($pdo, $sid);
    });
}

/** Refresh ticket ownership before a provider turn or approved command; failures stop device work. */
function westy_workflow_can_work(PDO $pdo, int $sid,?callable $agentSender=null,?array &$verified=null): bool
{
    $scope=ai_tenant_context_memo_scope()['terminal_workflows']??null;
    if($scope!==null&&($scope['pdo']!==$pdo||$scope['tenant']!==tenant_require()||!array_key_exists($sid,$scope['sessions'])))return false;
    try{$w=westy_workflow_for_session($pdo,$sid,$scope!==null);}
    catch(PDOException $error){if($scope!==null&&(int)($error->errorInfo[1]??0)===3572)return false;throw $error;}
    if (!$w) return $scope===null||$scope['sessions'][$sid]===null;
    if($scope===null&&$agentSender!==null)return westy_workflow_verify_agent($pdo,$w,$agentSender,$verified);
    if (!westy_workflow_enabled() || (int)$w['attempts'] >= 10) return false;
    if($scope!==null){
        // Agent delivery and retry reservation bind their preflight answer under their own
        // locks. Local Stops stay live, including when progress reuses its recent proof.
        $entry=$scope['proofs'][$w['id']]??null;
        return $scope['sessions'][$sid]===$w['id']
            &&($entry['remote_state']??null)==='working'&&westy_workflow_ownership_matches($w,$entry['ownership'],$scope['running_progress']??false)
            &&westy_workflow_delivery_binding($pdo,$w);
    }
    if ($w['pending_payload'] !== null) $w = westy_workflow_deliver($pdo, $sid);
    if($w&&$w['pending_payload']===null&&($continuation=westy_continuation_current($pdo,$w))!==null)
        return westy_continuation_can_work($pdo,$w,$continuation);
    if ($w && $w['pending_payload'] === null && $w['remote_state'] === 'working') {
        westy_workflow_enqueue($pdo, $w, 'status', 'Checking who owns this ticket before continuing.');
    }
    $w = westy_workflow_deliver($pdo, $sid);
    return $w && $w['pending_payload'] === null && $w['remote_state'] === 'working';
}

/** Age is decided in preflight. The locked read pins the current version, owner and outbox for this request. */
function westy_workflow_ownership_matches(array $w,array $ownership,bool $running=false):bool
{
    if($ownership['workflow_id']!==$w['id']||$ownership['remote_version']!==(int)$w['remote_version']||$w['remote_state']!=='working')return false;
    if($w['pending_payload']===null)return true;
    if(!$running)return false;
    $q=json_decode($w['pending_payload'],true);
    return ($q['action']??null)==='status'&&($q['schema_version']??null)===1&&westy_workflow_uuid_valid($q['event_key']??null)&&($q['workflow_key']??null)===$w['id']
        &&($q['expected_version']??null)===(int)$w['remote_version']&&($q['tenant_slug']??null)===$w['tenant_slug']
        &&($q['customer_id']??null)===$w['customer_id']&&($q['alert_key']??null)==='alert:'.(int)$w['alert_id'];
}

/** Only a running action can supply its saved proof. Claim, Start and retry reservations always refresh live. */
function westy_workflow_verify_agent(PDO $pdo,array $w,callable $sender,?array &$verified,?array $saved=null,?callable $clock=null):bool
{
    $verified=null;
    if($pdo->inTransaction())throw new LogicException('Live terminal ownership requires an unlocked connection');
    if(!westy_workflow_enabled()||(int)$w['attempts']>=10)return false;
    $clock??='time';
    if($saved===null)return westy_workflow_live_proof($pdo,$w,$sender,$verified,false,$clock);
    if(!westy_workflow_ownership_matches($w,$saved,true))return false;
    $now=(int)$clock();$age=$now-$saved['verified_unix'];
    if($age<0)return false;
    if($age<20){$verified=$saved;return true;}
    $outage=false;
    $send=static function(string $body)use($sender,&$outage):array{
        $reply=$sender($body);
        $outage=($reply['ok']??false)!==true&&preg_match('/\Ahandoff_http_(?:0|408|429|5[0-9]{2})\z/D',(string)($reply['error']??''))===1;
        return $reply;
    };
    try{
        if(westy_workflow_live_proof($pdo,$w,$send,$fresh,true,$clock)){
            if($fresh['remote_version']!==$saved['remote_version'])return false;
            $verified=$fresh;return true;
        }
    }catch(RuntimeException $error){if(!$outage||$error instanceof PDOException)throw $error;}
    $age=(int)$clock()-$saved['verified_unix'];
    if(!$outage||$age<0||$age>=60)return false;
    $verified=$saved;return true;
}

/** Same receipt, continuation and current admission checks as the cron. The read-only status
 * request needs no outbox slot. A lost answer leaves the last successful verification intact. */
function westy_workflow_live_proof(PDO $pdo,array $w,callable $sender,?array &$verified,bool $running,callable $clock):bool
{
    if(!westy_workflow_delivery_binding($pdo,$w))return false;
    $sid=(int)$w['session_id'];
    // Running progress has already matched any pending status to this exact workflow/version.
    // Refresh even during cron backoff so a takeover is visible. Leave its event and retry schedule intact.
    if($w['pending_payload']!==null&&!$running){
        if($w['next_attempt_at']!==null&&$w['next_attempt_at']>gmdate('Y-m-d H:i:s'))return false;
        $body=$w['pending_payload'];
        $pending=json_decode($body,true,32,JSON_THROW_ON_ERROR);
        // Only the locked queue sender may decide the disposition of a released diagnostic.
        if ($pending['action']==='close_self_recovered') return false;
        if ($pending['action']==='resolve') {
            require_once __DIR__.'/westy_self_recovery.php';
            if (westy_self_recovery_was_released($pdo,$w)) return false;
        }
        $receipt=$sender($body);
        // A short poll is an opportunistic sender. The cron owns the retry/backoff counters.
        if(!westy_workflow_receipt_valid($pending,$receipt)
            ||($w['ticket_id']!==null&&(int)$w['ticket_id']!==$receipt['ticket_id']))return false;
        // The immutable outbox event is idempotent at Safeharbor. Apply its receipt only to
        // that exact event under the ordinary lifecycle lock, even if the cron raced the send.
        $w=westy_workflow_deliver($pdo,$sid,static function(string $current)use($body,$receipt):array{
            if(!hash_equals($body,$current))throw new RuntimeException('workflow_event_changed');
            return $receipt;
        });
        if(!$w||$w['pending_payload']!==null||!westy_workflow_delivery_binding($pdo,$w))return false;
    }
    $continuation=westy_continuation_current($pdo,$w);$verifiedAt=null;
    if($continuation!==null){
        $version=null;
        $ok=westy_continuation_can_work($pdo,$w,$continuation,static function(string $body)use($sender,$clock,&$version,&$verifiedAt):array{
            $reply=$sender($body);$verifiedAt=(int)$clock();$version=$reply['version']??null;return $reply;
        });
        if(!$ok)return false;
    }else{
        if($w['remote_state']!=='working')return false;
        $request=westy_workflow_payload($w,'status','Checking who owns this ticket before continuing.');
        $r=$sender(json_encode($request,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES));
        $verifiedAt=(int)$clock();
        if(!westy_workflow_receipt_valid($request,$r)||(int)$w['ticket_id']!==$r['ticket_id'])return false;
        $version=$r['version'];
        if($version!==(int)$w['remote_version']||$r['state']!==$w['remote_state']){
            mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$w,$r,$version):void{
                tenant_query($pdo,'UPDATE westy_alert_workflows SET remote_version=?,remote_state=?,updated_at=?
                    WHERE tenant_id=? AND id=? AND session_id=? AND ticket_id=? AND remote_version=? AND remote_state=? AND pending_payload IS NULL',
                    [$version,$r['state'],gmdate('Y-m-d H:i:s'),tenant_require(),$w['id'],$w['session_id'],$w['ticket_id'],$w['remote_version'],$w['remote_state']]);
            });
        }
        if($r['state']!=='working')return false;
    }
    $verified=['workflow_id'=>$w['id'],'remote_version'=>$version,'verified_unix'=>$verifiedAt];
    $current=westy_workflow_for_session($pdo,$sid);
    $age=(int)$clock()-$verifiedAt;
    return $current&&$age>=0&&$age<20&&westy_workflow_ownership_matches($current,$verified,$running);
}

function westy_workflow_evidence(PDO $pdo, array $w): ?array
{
    $tid = tenant_require();
    $session=null;$prerequisites=[];
    if(function_exists('westy_adaptive_recovery_prerequisites')){
        $session=westy_diag_session_get($pdo,$tid,(int)$w['session_id']);
        if($session)$prerequisites=westy_adaptive_recovery_prerequisites($pdo,$session);
    }
    if(function_exists('repair_execution_not_started_probes'))
        $prerequisites=array_unique(array_merge($prerequisites,repair_execution_not_started_probes($pdo,(int)$w['session_id'])));
    $checkProbe=null;
    if ((westy_workflow_alert($pdo,(int)$w['alert_id'])['rule_key']??null)==='eventlog_error_count:System') {
        require_once __DIR__.'/westy_case_verdict.php';
        $record=westy_case_check_record($pdo,$w,'eventlog_error_count:System');
        if (!empty($record['owned'])) {
            // The preliminary check is neither recovery evidence nor a failed diagnostic on the ordinary path.
            $checkProbe=$record['probe_id'];
            $prerequisites[]=$checkProbe;
        }
    }
    $prerequisiteFilter=$prerequisites?' AND p2.id NOT IN ('.implode(',',array_fill(0,count($prerequisites),'?')).')':'';
    $s = tenant_prepare($pdo, "SELECT j.id AS job_id,j.status AS job_status,j.exit_code,j.finished_at,
        a.status AS alert_status,a.resolved_at,a.metric_key,a.rule_key AS source_rule,a.id AS alert_id,a.agent_id,
        s.created_at AS started_at,s.tenant_id,p.script_sha256,st.last_eval_at,st.breach_level,
        (SELECT COUNT(*) FROM alerts a2 WHERE a2.agent_id=a.agent_id AND a2.rule_key=a.rule_key AND a2.status IN ('open','acked')) AS active_same_rule_count
        FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
        JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
        JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id AND ag.is_archived=0
        JOIN alerts a ON a.id=? AND a.agent_id=s.agent_id
        JOIN alert_state st ON st.agent_id=a.agent_id AND st.rule_key=a.rule_key
        WHERE s.id=? AND s.tenant_id=?".($checkProbe===null?'':' AND p.id<>?')." AND p.decision IN ('auto','approved') AND j.status='done' AND j.exit_code=0 AND j.finished_at<a.resolved_at
        AND NOT EXISTS (SELECT 1 FROM westy_diag_probes p2 LEFT JOIN jobs j2 ON j2.id=p2.job_id AND j2.agent_id=s.agent_id
            WHERE p2.session_id=s.id AND p2.decision IN ('auto','approved')
            AND (j2.id IS NULL OR j2.status<>'done' OR j2.exit_code IS NULL OR j2.exit_code<>0)".$prerequisiteFilter.")
        ORDER BY p.seq DESC LIMIT 1");
    $s->execute(array_merge([(int)$w['alert_id'], (int)$w['session_id'], $tid],$checkProbe===null?[]:[$checkProbe],$prerequisites));
    $e = $s->fetch(PDO::FETCH_ASSOC);
    if (!$e) return null;
    require_once __DIR__.'/script_catalog.php';
    if (in_array($e['source_rule'],mp_catalog_update_service_rules(),true)) return null;
    if(function_exists('westy_adaptive_recovery_ready')){
        $session=westy_diag_session_get($pdo,$tid,(int)$w['session_id']);
        if(!$session||!westy_adaptive_recovery_ready($pdo,$session))return null;
    }
    $e['lineage_valid'] = (int)$e['tenant_id'] === $tid && (int)$e['agent_id'] === (int)$w['agent_id'];
    return westy_workflow_recovery($e);
}

/** One snapshot of the original monitoring and execution-history predicates for a closed session. */
function westy_workflow_change_history(PDO $pdo,array $w):?array
{
    $sid=(int)$w['session_id'];
    try{
        $e=tenant_query($pdo,"SELECT s.status AS session_status,s.created_at AS started_at,a.resolved_at,a.status AS alert_status,a.metric_key,
            st.last_eval_at,st.breach_level,(SELECT COUNT(*) FROM alerts other WHERE other.agent_id=a.agent_id
                AND other.rule_key=a.rule_key AND other.status IN ('open','acked')) AS active_same_rule_count,
            (EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id AND (
                (l.action='westy_session_closed' AND l.detail=?) OR (l.action='westy_queue_unknown' AND l.detail LIKE ?)))
             OR EXISTS (SELECT 1 FROM westy_diag_sessions h WHERE h.tenant_id=s.tenant_id AND h.workflow_key=s.workflow_key AND h.agent_id=s.agent_id AND (
                EXISTS (SELECT 1 FROM endpoint_shell_actions n WHERE n.tenant_id=h.tenant_id AND n.agent_id=h.agent_id AND n.staff_session_id=h.id AND n.state='unknown')
                OR EXISTS (SELECT 1 FROM ai_actions x WHERE x.tenant_id=h.tenant_id AND x.agent_id=h.agent_id AND x.session_id=h.id
                    AND x.action='execution' AND x.phase='settled' AND x.outcome='unknown' AND NOT EXISTS (
                        SELECT 1 FROM ai_actions later WHERE later.tenant_id=x.tenant_id AND later.agent_id=x.agent_id AND later.session_id=x.session_id
                        AND later.job_id=x.job_id AND later.action='execution' AND later.phase='settled' AND later.id>x.id))))) AS execution_unknown,
            (NOT EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id AND (
                (l.action='assistant_diag_abort' AND l.detail LIKE ?) OR (l.action='westy_session_closed' AND l.detail=?)))
            AND NOT EXISTS (SELECT 1 FROM westy_diag_sessions prior JOIN ai_actions x ON x.tenant_id=prior.tenant_id AND x.session_id=prior.id
                WHERE prior.tenant_id=s.tenant_id AND prior.workflow_key=s.workflow_key AND x.phase='delivered' AND x.action='execution' AND x.action_class<>'C0')
            AND NOT EXISTS (SELECT 1 FROM westy_diag_sessions prior JOIN repair_executions r ON r.tenant_id=prior.tenant_id AND r.session_id=prior.id
                WHERE prior.tenant_id=s.tenant_id AND prior.workflow_key=s.workflow_key AND r.delivered_at IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM ai_actions x WHERE x.tenant_id=r.tenant_id AND x.agent_id=r.agent_id AND x.session_id=r.session_id
                    AND x.job_id=r.job_id AND x.phase='delivered' AND x.action='execution' AND x.action_class='C0'))) AS can_clear
            FROM westy_diag_sessions s LEFT JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id AND ag.is_archived=0
            LEFT JOIN alerts a ON a.agent_id=ag.id AND a.id=? LEFT JOIN alert_state st ON st.agent_id=a.agent_id AND st.rule_key=a.rule_key
            WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND s.workflow_key=? AND s.status IN ('done','aborted','error') AND s.closed_at IS NOT NULL",
            ['session='.$sid.' cause=escalation:execution_unknown','% workflow='.$w['id'].' session='.$sid.' jobs=%',
            'session='.$sid.' cancelled_pending=%','session='.$sid.' cause=escalation:stopped',$w['alert_id'],tenant_require(),$sid,$w['agent_id'],$w['id']])->fetch(PDO::FETCH_ASSOC);
    }catch(PDOException $error){
        require_once __DIR__.'/westy_stop.php';
        if(!westy_stop_missing_table($pdo,$error)&&(int)($error->errorInfo[1]??0)!==1054
            &&!($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'&&str_contains($error->getMessage(),'no such column')))throw $error;
        return null;
    }
    return $e?:null;
}

/** A monitoring-only handoff cannot create a resolve receipt, QA review, or billable repair. */
function westy_workflow_closed_summary(PDO $pdo,array $w,?string $ordinary=null):string
{
    $fallback=$ordinary??'Westy stopped troubleshooting. A technician must review the saved command history and continue the ticket.';
    $e=westy_workflow_change_history($pdo,$w);
    if(!$e||!in_array($e['session_status'],['aborted','error'],true))return $fallback;
    if((int)$e['execution_unknown']===1)return $ordinary??WESTY_WORKFLOW_UNKNOWN_SUMMARY;
    $monitoring=(int)$e['can_clear']===1?westy_workflow_monitoring($e+['lineage_valid'=>true],time()):null;
    return $monitoring!==null&&$monitoring[2]>=$monitoring[1]?WESTY_WORKFLOW_CLEARED_SUMMARY:$fallback;
}

function westy_workflow_reconcile(PDO $pdo, array $session,?callable $sender=null,?bool &$selfRecoveryHandled=null): ?array
{
    $selfRecoveryHandled=false;
    $sid = (int)$session['id'];
    $w = westy_workflow_for_session($pdo, $sid);
    if ($w) westy_workflow_log($pdo,'sync',$w);
    if (!$w || !westy_workflow_enabled() || (int)$w['attempts'] >= 10) return $w;
    $pending=$w['pending_payload']===null?null:json_decode($w['pending_payload'],true);
    // A newly recorded hardware outcome must invalidate a pending handoff close in the ordinary outbox.
    if(!westy_handoff_recovery_request($pending) && is_file(__DIR__.'/westy_hardware.php')){
        require_once __DIR__.'/westy_hardware.php';
        if(mp_hw_workflow_outcome($pdo,$w['id'])){mp_hw_tick($pdo);mp_hw_refresh_workflow($pdo,$w['id']);return westy_workflow_for_session($pdo,$sid);}
    }
    if ($w['pending_payload'] !== null) {
        $pendingClose=($pending['action']??null)==='close_self_recovered';
        $w=westy_workflow_deliver($pdo,$sid,$sender,$discardedUnsentClose);
        $selfRecoveryHandled=$pendingClose && !$discardedUnsentClose;
        if ($selfRecoveryHandled) return $w;
    }
    if (!$w || $w['pending_payload'] !== null || $w['remote_state'] !== 'working') return $w;
    if ($session['status']==='done' && function_exists('westy_case_log_available') && westy_case_log_available($pdo)
        && tenant_query($pdo,"SELECT seq FROM westy_case_log_entries WHERE tenant_id=? AND case_id=? AND step_key=? AND kind=?",
            [tenant_require(),$w['id'],'close:seen_no_action','finding'])->fetchColumn()!==false) return $w;
    // Refresh ownership even while waiting for approval or recovery so takeover is visible promptly.
    $continuation=westy_continuation_current($pdo,$w);
    if($continuation!==null){
        if(!westy_continuation_can_work($pdo,$w,$continuation,$sender))return westy_workflow_for_session($pdo,$sid);
        $w=westy_workflow_for_session($pdo,$sid);
    }else{
        westy_workflow_enqueue($pdo, $w, 'status', 'Check current ticket ownership before continuing the workflow.');
        $w = westy_workflow_deliver($pdo, $sid,$sender);
    }
    if (!$w || $w['pending_payload'] !== null || $w['remote_state'] !== 'working') return $w;
    $state = (string)$session['status'];
    $released=false;
    if ($state==='done') {
        require_once __DIR__.'/westy_self_recovery.php';
        $released=westy_self_recovery_was_released($pdo,$w);
    }
    if (!$released && function_exists('repair_execution_required') && repair_execution_required($pdo)) {
        require_once __DIR__.'/westy_repair.php';
        $repair=westy_repair_reconcile($pdo,$w);
        if ($repair !== null && !isset($repair['no_action'])) return westy_workflow_deliver($pdo,$sid,$sender);
    }
    if (in_array($state,['done','error'],true)) {
        require_once __DIR__.'/westy_self_recovery.php';
        $step=westy_self_recovery_step($pdo,$session,$w);
        if ($step===null && $released) $step=westy_self_recovery_review($pdo,$w);
        if ($step!==null) {
            $selfRecoveryHandled=true;
            if ($step==='wait') return $w;
            $w=westy_workflow_deliver($pdo,$sid,$sender,$discardedUnsentClose);
            if (!$discardedUnsentClose) return $w;
            $selfRecoveryHandled=false;
        }
    }
    if ($state === 'done') {
        $proof = westy_workflow_evidence($pdo, $w);
        $findings=function_exists('westy_adaptive_ticket_note')?westy_adaptive_ticket_note($pdo,$session):'';
        $report=function_exists('westy_case_text')?westy_case_text((string)($session['report']??''),300):'';
        if ($proof !== null) {
            westy_workflow_enqueue($pdo, $w, 'resolve', 'Westy completed troubleshooting. A successful agent job and fresh monitoring confirm the original alert recovered.'.($findings!==''?"\n".$report."\n".$findings:''), $proof);
        } elseif (time() - strtotime((string)$session['closed_at'] . ' UTC') > 1800) {
            westy_workflow_enqueue($pdo, $w, 'escalate', 'Westy finished its report, but fresh monitoring did not verify recovery within 30 minutes. A technician must review the session.'.($findings!==''?"\n".$report."\n".$findings:''));
        }
    } elseif (in_array($state, ['aborted', 'error'], true)) {
        westy_workflow_enqueue($pdo, $w, 'escalate', westy_workflow_closed_summary($pdo,$w));
    }
    return westy_workflow_deliver($pdo, $sid,$sender);
}

/** Finished queue items release the device immediately. Drain their due ticket events independently. */
function westy_workflow_seen_outbox(PDO $pdo): void
{
    if (!westy_workflow_enabled() || !westy_workflow_available($pdo)) return;
    $tid=tenant_require();
    $rows=tenant_query($pdo,"SELECT w.session_id FROM westy_alert_workflows w JOIN westy_diag_sessions s
        ON s.tenant_id=w.tenant_id AND s.agent_id=w.agent_id AND s.id=w.session_id AND s.workflow_key=w.id
        WHERE w.tenant_id=? AND s.status='done' AND w.remote_state='working' AND w.pending_payload IS NOT NULL
        AND w.attempts<10 AND w.next_attempt_at<=? AND EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=s.tenant_id
        AND l.agent_id=s.agent_id AND l.action='westy_session_closed' AND l.detail=CONCAT('session=',s.id,' cause=closed:seen_no_action'))
        ORDER BY w.next_attempt_at,w.id LIMIT 5",[$tid,gmdate('Y-m-d H:i:s')]);
    foreach ($rows->fetchAll(PDO::FETCH_COLUMN) as $sid) westy_workflow_deliver($pdo,(int)$sid);
}

function westy_workflow_public(?array $w): ?array
{
    if (!$w) return null;
    $retired=westy_workflow_operator_retired($w);
    $error=$w['last_error']??'';
    $refused=(int)$w['attempts']>=10 && str_starts_with($error,'claim_refused:')
        && in_array(substr($error,strlen('claim_refused:')),WESTY_CLAIM_REFUSALS,true);
    $state=$retired?'retired':$w['remote_state'];
    if ($refused) $state=$error==='claim_refused:human_owns_ticket'?'ticket_handled':'claim_conflict';
    return ['id' => $w['id'], 'ticket_id' => $w['ticket_id'], 'ticket_url' => $w['ticket_url'],
        'state' => $state, 'handoff_pending' => !$retired && !$refused && $w['pending_payload'] !== null,
        'needs_operator' => !$retired && $state!=='ticket_handled' && (int)$w['attempts'] >= 10,
        'approval_policy' => 'Ordinary authorized work may proceed after review. Dangerous or disruptive actions require exact approval.'];
}

/** Read-only history projection. Execution callers keep the strict missing-ledger guard. */
function westy_workflow_snapshot(PDO $pdo,int $sid): ?array
{
    try{
        $w=westy_workflow_for_session($pdo,$sid);
    }
    catch(Throwable $unavailable){
        $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=?',[tenant_require(),$sid])->fetch(PDO::FETCH_ASSOC);
        if(!$s||!in_array($s['status'],['done','error','aborted'],true)||$s['closed_at']===null||empty($s['workflow_key']))throw $unavailable;
        $continued=westy_continuation_snapshot($pdo,$s);
        if($continued!==null)return $continued;
        if(!in_array($s['status'],['error','aborted'],true))throw $unavailable;
        // Only a verified reset archive establishes this disposition; missing storage alone does not.
        $headers=$pdo->prepare("SELECT detail FROM audit_log WHERE tenant_id=? AND action='westy_ticket_reset' ORDER BY id DESC LIMIT 20");
        $headers->execute([tenant_require()]);
        foreach($headers->fetchAll(PDO::FETCH_COLUMN) as $header){
            $parts=explode('|',$header);
            if(count($parts)!==5||$parts[0]!=='v1'||!preg_match('/^[a-f0-9]{64}$/D',$parts[1]))continue;
            $archive=westy_reset_archive_read($pdo,$parts[1]);
            foreach($archive['data']['workflows']??[] as $w){
                if($w['id']!==$s['workflow_key']||(int)$w['session_id']!==$sid||(int)$w['tenant_id']!==tenant_require()||(int)$w['agent_id']!==(int)$s['agent_id'])continue;
                // An inconsistent live row must not be hidden by an older archive.
                if(tenant_query($pdo,'SELECT id FROM westy_alert_workflows WHERE tenant_id=? AND (id=? OR session_id=?)',[tenant_require(),$w['id'],$sid])->fetchColumn()!==false)throw $unavailable;
                return ['id'=>$w['id'],'ticket_id'=>null,'ticket_url'=>null,'state'=>'reset','handoff_pending'=>false,'needs_operator'=>false,
                    'approval_policy'=>'Historical ticket handoff reset. Original session evidence is retained.'];
            }
        }
        throw $unavailable;
    }
    return westy_workflow_public($w);
}

/** Canonical reset evidence, never a transport payload. Row strings remain byte-identical. */
function westy_reset_json(array $value): string
{
    if (!array_is_list($value)) ksort($value);
    foreach ($value as &$child) if (is_array($child)) $child=json_decode(westy_reset_json($child),true,64,JSON_THROW_ON_ERROR);
    unset($child);
    return json_encode($value,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
}
function westy_reset_hash(array $value): string { return hash('sha256',westy_reset_json($value)); }

/** Only terminal exhausted original claims; real ticket workflows and retired history stay put. */
function westy_reset_target(PDO $pdo,int $sid,?array $archived=null,bool $locking=false): array
{
    $tid=tenant_require();$lock=$locking?westy_queue_lock_suffix($pdo):'';
    $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=?'.$lock,[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    $w=$archived??tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?'.$lock,[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    if (!$s||!$w||(int)$w['tenant_id']!==$tid||(int)$w['session_id']!==$sid||$s['workflow_key']!==$w['id']
        ||(int)$s['agent_id']!==(int)$w['agent_id']||!in_array($s['status'],['error','aborted'],true)||$s['closed_at']===null
        ||westy_workflow_operator_retired($w)||!is_string($w['pending_payload'])
        ||!westy_workflow_operator_retired(array_replace($w,['last_error'=>'operator_retired:'.hash('sha256',$w['pending_payload'])])))
        throw new RuntimeException('reset_target_ineligible');
    // These six stale first claims never executed. Evidence children are not deleted to satisfy a FK.
    foreach ([tenant_query($pdo,'SELECT p.id FROM westy_diag_probes p JOIN westy_diag_sessions s ON s.id=p.session_id WHERE s.tenant_id=? AND p.session_id=?'.$lock,[$tid,$sid])->fetchColumn(),
        tenant_query($pdo,'SELECT workflow_id FROM westy_repair_attempts WHERE tenant_id=? AND workflow_id=?'.$lock,[$tid,$w['id']])->fetchColumn(),
        tenant_query($pdo,'SELECT id FROM westy_queue_approvals WHERE tenant_id=? AND session_id=?'.$lock,[$tid,$sid])->fetchColumn(),
        tenant_query($pdo,'SELECT generation FROM repair_executions WHERE tenant_id=? AND session_id=?'.$lock,[$tid,$sid])->fetchColumn()] as $evidence) {
        if($evidence!==false)throw new RuntimeException('reset_execution_history_requires_review');
    }
    $items=tenant_query($pdo,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND session_id=? ORDER BY id'.$lock,[$tid,$sid])->fetchAll(PDO::FETCH_ASSOC);
    $queues=[];
    foreach($items as $i){
        $q=tenant_query($pdo,'SELECT * FROM westy_alert_queues WHERE tenant_id=? AND id=?'.$lock,[$tid,$i['queue_id']])->fetch(PDO::FETCH_ASSOC);
        if(!$q||$i['status']!=='needs_human'||$i['finished_at']===null||(int)$i['agent_id']!==(int)$w['agent_id']
            ||(int)$i['alert_id']!==(int)$w['alert_id']||!in_array($q['status'],['completed','stopped'],true)
            ||$q['active_tenant']!==null||$q['active_item_id']!==null)throw new RuntimeException('reset_queue_in_flight');
        $queues[]=$q;
    }
    return ['row'=>$w,'entry'=>['session_id'=>$sid,'workflow_id'=>$w['id'],'alert_id'=>(int)$w['alert_id'],
        'original_event_key'=>json_decode($w['pending_payload'],true,64,JSON_THROW_ON_ERROR)['event_key'],
        'pending_sha256'=>hash('sha256',$w['pending_payload']),'workflow_sha256'=>westy_reset_hash($w),
        'history_sha256'=>westy_reset_hash(['session'=>$s,'items'=>$items,'queues'=>$queues])]];
}

function westy_reset_actor(PDO $pdo,int $uid,bool $locking=false): void
{
    $tid=tenant_require();$lock=$locking?westy_queue_lock_suffix($pdo):'';
    $statement=$pdo->prepare("SELECT slug FROM tenants WHERE id=? AND status='active'".$lock);$statement->execute([$tid]);$t=$statement->fetchColumn();
    $a=tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role='admin'".$lock,[$tid,$uid])->fetchColumn();
    if($t!=='8west'||!$a)throw new RuntimeException('reset_actor_invalid');
}

/** Preview is SELECT-only; the CLI wraps it in a consistent read-only snapshot. */
function westy_reset_plan(PDO $pdo,int $uid,array $sessions,array $failures,string $authorization,bool $locking=false,array $svcIds=[],int $svcCutoff=0): array
{
    westy_reset_actor($pdo,$uid,$locking);
    if(!preg_match('/^[a-zA-Z0-9:_-]{1,100}$/D',$authorization)||!$sessions||count($sessions)>20||count($failures)>20||count($svcIds)>500||($svcIds&&$svcCutoff<1))
        throw new InvalidArgumentException('reset_selection_invalid');
    foreach([$sessions,$failures,$svcIds] as $ids){
        if(!array_is_list($ids)||count(array_unique($ids))!==count($ids))throw new InvalidArgumentException('reset_selection_invalid');
        foreach($ids as $id)if(!is_int($id)||$id<1)throw new InvalidArgumentException('reset_selection_invalid');
    }
    sort($sessions);sort($failures);sort($svcIds);
    $m=['contract'=>'westy-ticket-reset-milepost-v1','event'=>'WESTY-TICKET-RESET-20261102',
        'tenant_id'=>tenant_require(),'tenant_slug'=>'8west','administrator_id'=>$uid,'authorization'=>$authorization,'workflows'=>[],'failure_outbox'=>[],'svc_outbox'=>[],'svc_cutoff_id'=>$svcCutoff];
    foreach($sessions as $sid)$m['workflows'][]=westy_reset_target($pdo,$sid,null,$locking)['entry'];
    foreach($failures as $id){
        $r=tenant_query($pdo,'SELECT * FROM westy_failure_outbox WHERE tenant_id=? AND id=?',[tenant_require(),$id])->fetch(PDO::FETCH_ASSOC);
        if(!$r||$r['delivered_at']!==null||$r['dead_lettered_at']!==null||(int)$r['attempts']!==0
            ||!hash_equals($r['payload_sha256'],hash('sha256',$r['payload_json'])))throw new RuntimeException('reset_outbox_ineligible');
        $m['failure_outbox'][]=['id'=>$id,'event_id'=>$r['event_id'],'payload_sha256'=>$r['payload_sha256'],'row_sha256'=>westy_reset_hash($r)];
    }
    foreach($svcIds as $id){
        $r=tenant_query($pdo,'SELECT * FROM svc_outbox WHERE tenant_id=? AND id=?',[tenant_require(),$id])->fetch(PDO::FETCH_ASSOC);
        if($id>$svcCutoff||!$r||$r['delivered_at']!==null||(int)$r['attempts']!==0||$r['last_error']==='operator_ticket_reset'
            ||!in_array($r['event'],['opened','resolved'],true))throw new RuntimeException('reset_svc_ineligible');
        $m['svc_outbox'][]=['id'=>$id,'event'=>$r['event'],'alert_id'=>$r['alert_id']===null?null:(int)$r['alert_id'],'row_sha256'=>westy_reset_hash($r),'payload_sha256'=>hash('sha256',$r['payload_json'])];
    }
    return $m;
}

/** Protected owner receipt, not an invented signed remote-absence response. */
function westy_reset_evidence_ref(mixed $ref): bool
{
    return is_array($ref)&&count($ref)===2&&is_string($ref['path']??null)&&$ref['path']!==''&&strlen($ref['path'])<=2048
        &&is_string($ref['sha256']??null)&&preg_match('/^[a-f0-9]{64}$/D',$ref['sha256'])===1;
}
function westy_reset_utc(mixed $value): ?int
{
    if(!is_string($value)||!preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/D',$value))return null;
    try{$date=new DateTimeImmutable($value);$errors=DateTimeImmutable::getLastErrors();}
    catch(Throwable $ignored){return null;}
    return $errors!==false&&($errors['warning_count']||$errors['error_count'])?null:$date->getTimestamp();
}
function westy_reset_receipt(array $m,array $r): void
{
    if(($r['schema']??null)!=='westy-ticket-reset-safeharbor-v1'||($r['event']??null)!==$m['event']
        ||($r['tenant_id']??null)!==$m['tenant_id']||($r['tenant_slug']??null)!==$m['tenant_slug']
        ||($r['authorization_ref']??null)!==$m['authorization']||($r['completed']??null)!==true
        ||($r['protected_invariants_match']??null)!==true||!is_int($r['actor_user_id']??null)||$r['actor_user_id']<1
        ||!is_string($r['run_key']??null)||!preg_match('/^[a-f0-9]{32}$/D',$r['run_key'])||!is_string($r['captured_at_utc']??null)
        ||westy_reset_utc($r['captured_at_utc'])===null)throw new RuntimeException('reset_receipt_invalid');
    foreach(['deleted_ticket_ids','retained_ticket_ids'] as $key){
        if(!is_array($r[$key]??null)||!array_is_list($r[$key])||count(array_unique($r[$key]))!==count($r[$key]))throw new RuntimeException('reset_receipt_invalid');
        foreach($r[$key] as $id)if(!is_int($id)||$id<1)throw new RuntimeException('reset_receipt_invalid');
    }
    if(($r['deleted_count']??null)!==count($r['deleted_ticket_ids'])||array_intersect($r['deleted_ticket_ids'],$r['retained_ticket_ids']))throw new RuntimeException('reset_receipt_invalid');
    if(($r['scope']??null)!=='safeharbor_ticket_delete'||($r['stage']??null)!=='ticket_delete_verified_intake_held'
        ||($r['stock_delete_done']??null)!==true||!in_array($r['actor_role']??null,['owner','admin'],true)
        ||($r['scope_choice_ref']??null)!=='01a19f05-27b8-74a0-8990-0049455c3545'
        ||($r['authorization_ref']??null)!=='01a1488a-276e-7842-82d8-82fd83d4264e:01a19ef9-e444-7bc3-ac62-9e5576506b9e'
        ||($r['db_audit']['run_key']??null)!==$r['run_key']||($r['db_audit']['tenant_id']??null)!==$m['tenant_id']
        ||($r['db_audit']['actor_matches']??null)!==true||($r['db_audit']['approved_ids_equal_audit_ids']??null)!==true
        ||($r['db_audit']['approved_ids_remaining']??null)!==0||($r['db_audit']['protected_ids_in_audit']??null)!==0
        ||($r['execution']['unresolved_unknown_outcomes']??null)!==0||($r['window']['SH_intake_state']??null)!=='held_for_MP_reset')throw new RuntimeException('reset_receipt_incomplete');
    $retained=$r['retained_ticket_ids'];sort($retained);
    $deleted=$r['deleted_ticket_ids'];sort($deleted);
    // Public checksum of the approved ticket IDs, not a credential.
    $approvedDeletedDigest='ff47076a38d14d92dc0e209a82f91079c4aec420d128a2b2126c80b4cc04b492';
    if($deleted!==$r['deleted_ticket_ids']||$retained!==$r['retained_ticket_ids']
        ||westy_reset_hash($deleted)!==$approvedDeletedDigest
        ||($r['deleted_ids_sha256']??null)!==westy_reset_hash($deleted)
        ||($r['retained_ids_sha256']??null)!==westy_reset_hash($retained)||($r['retained_count']??null)!==18)throw new RuntimeException('reset_receipt_scope_changed');
    if(count($r['deleted_ticket_ids'])!==2929||$retained!==[141,433,434,614,618,768,769,781,787,788,796,800,802,811,812,814,819,821])throw new RuntimeException('reset_receipt_scope_changed');
    foreach(['source_commit','runtime_release'] as $field){
        if(!is_string($r[$field]??null)||!preg_match('/^[a-f0-9]{40}$/D',$r[$field]))throw new RuntimeException('reset_receipt_identity_missing');
    }
    $started=westy_reset_utc($r['delete_started_at_utc']??null);$completed=westy_reset_utc($r['delete_completed_at_utc']??null);
    $auditMin=westy_reset_utc($r['db_audit']['deleted_at_min_utc']??null);$auditMax=westy_reset_utc($r['db_audit']['deleted_at_max_utc']??null);
    if($started===null||$completed===null||$started>$completed||$completed>westy_reset_utc($r['captured_at_utc'])
        ||$auditMin===null||$auditMax===null||$auditMin>$auditMax)throw new RuntimeException('reset_receipt_time_invalid');
    if(($r['db_audit']['table']??null)!=='ticket_deletions'||!is_int($r['db_audit']['before_count']??null)||$r['db_audit']['before_count']<0
        ||!is_int($r['db_audit']['after_count']??null)||$r['db_audit']['after_count']-$r['db_audit']['before_count']!==2929
        ||!is_string($r['db_audit']['ordered_full_rows_sha256']??null)||!preg_match('/^[a-f0-9]{64}$/D',$r['db_audit']['ordered_full_rows_sha256']))throw new RuntimeException('reset_receipt_audit_invalid');
    if(!westy_reset_evidence_ref($r['execution']['evidence_ref']??null)||!is_int($r['execution']['request_count']??null)||$r['execution']['request_count']<1
        ||!is_int($r['execution']['retry_count']??null)||$r['execution']['retry_count']<0||($r['execution']['files_failed']??null)!==0)throw new RuntimeException('reset_receipt_execution_invalid');
    $effects=['messages_removed'=>3734,'retained_messages'=>72,'attachment_rows_removed'=>0,'attachment_files_removed'=>0,'csat_removed'=>1,
        'email_threads_removed'=>0,'unsent_mail_cancelled'=>0,'sent_mail_rows_preserved'=>2,'sent_mail_links_detached'=>1,'westy_report_pointers_cleared'=>1,'ticket_deletions_added'=>2929];
    foreach(['expected','observed'] as $field){
        if(!is_array($r['effects'][$field]??null)||westy_reset_hash($r['effects'][$field])!==westy_reset_hash($effects))throw new RuntimeException('reset_receipt_effects_invalid');
    }
    if(!westy_reset_evidence_ref($r['protected_invariants_ref']??null))throw new RuntimeException('reset_receipt_evidence_missing');
    foreach(['preflight','final_baseline','workflow_mapping','MP_pre_reset_inventory','MP_quiescence_receipt','accepted_recovery','scoped_POST'] as $field){
        if(!westy_reset_evidence_ref($r['bindings'][$field]??null))throw new RuntimeException('reset_receipt_binding_missing');
    }
    foreach(['actual_owner_pid_and_lock_receipt_ref','SH_writer_hold_receipt_ref'] as $field){
        if(!westy_reset_evidence_ref($r['window'][$field]??null))throw new RuntimeException('reset_receipt_window_missing');
    }
    if(!is_string($r['window']['global_lock_owner']??null)||$r['window']['global_lock_owner']===''||westy_reset_utc($r['window']['cutoff_utc']??null)===null)
        throw new RuntimeException('reset_receipt_window_missing');
    $history=$r['workflow_history']??null;
    if(!is_array($history)||!array_is_list($history)||count($history)!==15)throw new RuntimeException('reset_receipt_history_missing');
    $historyTickets=[];$historyKeys=[];
    foreach($history as $h){
        if(!is_array($h)||!westy_workflow_uuid_valid($h['workflow_key']??null)||!is_int($h['ticket_id']??null)
            ||!is_string($h['alert_key']??null)||!preg_match('/^alert:[1-9][0-9]*$/D',$h['alert_key'])
            ||!is_string($h['workflow_state']??null)||$h['workflow_state']===''||!is_int($h['version']??null)||$h['version']<1
            ||!is_string($h['ticket_status']??null)||$h['ticket_status']===''||($h['disposition']??null)!=='retain_immutable_history'
            ||($h['post_present']??null)!==true||($h['unchanged']??null)!==true)throw new RuntimeException('reset_receipt_history_invalid');
        $historyTickets[]=$h['ticket_id'];$historyKeys[]=$h['workflow_key'];
    }
    sort($historyTickets);
    if($historyTickets!==array_values(array_diff($retained,[141,433,434]))||count(array_unique($historyKeys))!==15)throw new RuntimeException('reset_receipt_history_invalid');
    $targets=$r['old_six']??null;
    if(!is_array($targets)||!array_is_list($targets)||count($targets)!==6||count($m['workflows'])!==6)throw new RuntimeException('reset_receipt_invalid');
    foreach($m['workflows'] as $e){
        $matches=array_values(array_filter($targets,static fn($t)=>is_array($t)&&($t['workflow_key']??null)===$e['workflow_id']));
        if(count($matches)!==1)throw new RuntimeException('reset_receipt_target_missing');
        $t=$matches[0];
        if(($t['session_id']??null)!==$e['session_id']||($t['pending_sha256_mp_attested']??null)!==$e['pending_sha256']
            ||($t['original_event_key']??null)!==$e['original_event_key']||!in_array($t['old_ticket_id']??null,$deleted,true)
            ||($t['workflow_rows_after']??null)!==0||($t['original_receipt_rows_after']??null)!==0||($t['old_ticket_rows_after']??null)!==0
            ||!is_string($t['evidence_kind']??null)||$t['evidence_kind']===''||westy_reset_utc($t['captured_at_utc']??null)===null)
            throw new RuntimeException('reset_receipt_target_invalid');
    }
}

/** Read internal archive bytes only; callers must never print this return value. */
function westy_reset_archive_read(PDO $pdo,string $manifestHash): ?array
{
    $prefix='v1|'.$manifestHash.'|';
    $query=$pdo->prepare("SELECT detail FROM audit_log WHERE tenant_id=? AND action='westy_ticket_reset' AND detail LIKE ? ORDER BY id");$query->execute([tenant_require(),$prefix.'%']);$headers=$query->fetchAll(PDO::FETCH_COLUMN);
    if(!$headers)return null;
    if(count($headers)!==1)throw new RuntimeException('reset_archive_ambiguous');
    $header=explode('|',$headers[0]);
    if(count($header)!==5)throw new RuntimeException('reset_archive_corrupt');
    $query=$pdo->prepare("SELECT detail FROM audit_log WHERE tenant_id=? AND action='westy_ticket_reset_data' AND detail LIKE ? ORDER BY id");$query->execute([tenant_require(),$prefix.'%']);$chunks=$query->fetchAll(PDO::FETCH_COLUMN);
    $encoded='';$count=count($chunks);
    foreach($chunks as $i=>$chunk){
        $parts=explode('|',$chunk,4);
        if(count($parts)!==4||$parts[2]!==($i+1).'/'.$count||strlen($chunk)>512)throw new RuntimeException('reset_archive_corrupt');
        $encoded.=$parts[3];
    }
    $raw=base64_decode($encoded,true);
    if($raw===false||!hash_equals($header[2],hash('sha256',$raw)))throw new RuntimeException('reset_archive_corrupt');
    return ['header'=>$header,'data'=>json_decode($raw,true,64,JSON_THROW_ON_ERROR)];
}

/** No network call. Caller owns the release window; this owns existing queue/session/tenant locks. */
function westy_reset_apply(PDO $pdo,array $m,string $manifestHash,string $receiptRaw,string $receiptHash,?array &$outcome=null): array
{
    $outcome=['state'=>'not_started','phase'=>'validation','lock_release_confirmed'=>true];
    if(PHP_SAPI!=='cli'||$pdo->inTransaction()||!preg_match('/^[a-f0-9]{64}$/D',$manifestHash)
        ||!hash_equals($manifestHash,westy_reset_hash($m))||!hash_equals($receiptHash,hash('sha256',$receiptRaw)))throw new RuntimeException('reset_binding_invalid');
    if(($m['contract']??null)!=='westy-ticket-reset-milepost-v1'||($m['event']??null)!=='WESTY-TICKET-RESET-20261102'
        ||($m['tenant_id']??null)!==tenant_require()||($m['tenant_slug']??null)!=='8west'
        ||!is_int($m['administrator_id']??null)||!is_string($m['authorization']??null)
        ||!preg_match('/^[a-zA-Z0-9:_-]{1,100}$/D',$m['authorization'])
        ||!is_array($m['workflows']??null)||!array_is_list($m['workflows'])||!$m['workflows']||count($m['workflows'])>20
        ||!is_array($m['failure_outbox']??null)||!array_is_list($m['failure_outbox'])||count($m['failure_outbox'])>20||!is_array($m['svc_outbox']??null)||!array_is_list($m['svc_outbox'])||count($m['svc_outbox'])>500||!is_int($m['svc_cutoff_id']??null))throw new RuntimeException('reset_manifest_invalid');
    westy_reset_receipt($m,json_decode($receiptRaw,true,64,JSON_THROW_ON_ERROR));
    $sids=array_column($m['workflows'],'session_id');$ids=array_column($m['failure_outbox'],'id');
    if(count($sids)!==count($m['workflows'])||count(array_unique($sids))!==count($sids)||count($ids)!==count($m['failure_outbox'])||count(array_unique($ids))!==count($ids))throw new RuntimeException('reset_manifest_invalid');
    foreach(array_merge($sids,$ids) as $id)if(!is_int($id)||$id<1)throw new RuntimeException('reset_manifest_invalid');
    $svcIds=array_column($m['svc_outbox'],'id');
    if(count($svcIds)!==count($m['svc_outbox'])||count(array_unique($svcIds))!==count($svcIds))throw new RuntimeException('reset_manifest_invalid');
    foreach($svcIds as $id)if(!is_int($id)||$id<1||$id>$m['svc_cutoff_id'])throw new RuntimeException('reset_manifest_invalid');
    sort($sids);$locks=[];$result=null;$failure=null;
    try{
        foreach(array_merge(['queue'],array_map(static fn($id)=>'session:'.$id,$sids)) as $scope){
            $l=diag_lock($pdo,$scope);if($l===null)throw new RuntimeException('reset_busy');$locks[]=$l;
        }
        if(!$pdo->beginTransaction())throw new RuntimeException('reset_transaction_unavailable');
        $outcome['phase']='transaction';
        $result=mp_active_tenant_write($pdo,tenant_require(),static function(PDO $pdo)use($m,$manifestHash,$receiptRaw,$receiptHash,$sids,$ids,$svcIds):array{
            $tid=tenant_require();$uid=$m['administrator_id'];westy_reset_actor($pdo,$uid,true);
            $engines=$pdo->query("SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('audit_log','westy_alert_workflows','westy_diag_sessions','westy_alert_queue_items','westy_alert_queues','westy_failure_outbox','svc_outbox')")->fetchAll(PDO::FETCH_ASSOC);
            if(count($engines)!==7||array_unique(array_column($engines,'ENGINE'))!==['InnoDB'])throw new RuntimeException('reset_storage_not_transactional');
            $rules=$pdo->query("SELECT DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME='westy_alert_workflows'")->fetchAll(PDO::FETCH_COLUMN);
            foreach($rules as $rule)if(!in_array($rule,['RESTRICT','NO ACTION'],true))throw new RuntimeException('reset_cascading_history_refused');
            $saved=westy_reset_archive_read($pdo,$manifestHash);
            if($saved){
                if($saved['header'][3]!==$receiptHash||$saved['header'][4]!==$m['authorization'])throw new RuntimeException('reset_replay_changed');
                foreach($saved['data']['workflows'] as $i=>$w){
                    if(tenant_query($pdo,'SELECT id FROM westy_alert_workflows WHERE tenant_id=? AND id=?',[$tid,$w['id']])->fetchColumn()!==false
                        ||westy_reset_hash(westy_reset_target($pdo,(int)$w['session_id'],$w,true)['entry'])!==westy_reset_hash($m['workflows'][$i]))throw new RuntimeException('reset_replay_changed');
                }
                foreach($saved['data']['outbox_after'] as $r){
                    $now=tenant_query($pdo,'SELECT * FROM westy_failure_outbox WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$r['id']])->fetch(PDO::FETCH_ASSOC);
                    if(!$now||westy_reset_hash($now)!==westy_reset_hash($r))throw new RuntimeException('reset_replay_changed');
                }
                foreach($saved['data']['svc_after'] as $r){
                    $now=tenant_query($pdo,'SELECT * FROM svc_outbox WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$r['id']])->fetch(PDO::FETCH_ASSOC);
                    if(!$now||westy_reset_hash($now)!==westy_reset_hash($r))throw new RuntimeException('reset_replay_changed');
                }
                return ['applied'=>false,'already_applied'=>true,'manifest_sha256'=>$manifestHash,'archive_sha256'=>$saved['header'][2]];
            }
            $fresh=westy_reset_plan($pdo,$uid,$sids,$ids,$m['authorization'],true,$svcIds,$m['svc_cutoff_id']);
            if(!hash_equals($manifestHash,westy_reset_hash($fresh)))throw new RuntimeException('reset_snapshot_changed');
            $archive=['workflows'=>[],'outbox_before'=>[],'outbox_after'=>[],'svc_before'=>[],'svc_after'=>[]];
            foreach($m['workflows'] as $e)$archive['workflows'][]=westy_reset_target($pdo,$e['session_id'],null,true)['row'];
            foreach($m['failure_outbox'] as $e){
                $r=tenant_query($pdo,'SELECT * FROM westy_failure_outbox WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$e['id']])->fetch(PDO::FETCH_ASSOC);
                if(!$r||!hash_equals($e['row_sha256'],westy_reset_hash($r)))throw new RuntimeException('reset_snapshot_changed');
                $archive['outbox_before'][]=$r;
                $archive['outbox_after'][]=array_replace($r,['dead_lettered_at'=>gmdate('Y-m-d H:i:s'),'last_error'=>'operator_ticket_reset']);
            }
            foreach($m['svc_outbox'] as $e){
                $r=tenant_query($pdo,'SELECT * FROM svc_outbox WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$e['id']])->fetch(PDO::FETCH_ASSOC);
                if(!$r||!hash_equals($e['row_sha256'],westy_reset_hash($r)))throw new RuntimeException('reset_snapshot_changed');
                $archive['svc_before'][]=$r;$archive['svc_after'][]=array_replace($r,['last_error'=>'operator_ticket_reset']);
            }
            $raw=westy_reset_json($archive);
            if(strlen($raw)>2097152)throw new RuntimeException('reset_archive_too_large');
            $archiveHash=hash('sha256',$raw);$chunks=str_split(base64_encode($raw),320);$prefix='v1|'.$manifestHash.'|';
            foreach($chunks as $i=>$chunk){
                $detail=$prefix.($i+1).'/'.count($chunks).'|'.$chunk;
                if(strlen($detail)>512)throw new RuntimeException('reset_archive_too_large');
                mp_audit_write($pdo,$tid,$uid,null,'westy_ticket_reset_data',$detail,'',true);
            }
            $header=$prefix.$archiveHash.'|'.$receiptHash.'|'.$m['authorization'];
            if(strlen($header)>512)throw new RuntimeException('reset_archive_too_large');
            mp_audit_write($pdo,$tid,$uid,null,'westy_ticket_reset',$header,'',true);
            $readback=westy_reset_archive_read($pdo,$manifestHash);
            if(!$readback||westy_reset_json($readback['data'])!==$raw)throw new RuntimeException('reset_archive_readback_failed');
            foreach($m['workflows'] as $e){
                $deleted=tenant_query($pdo,'DELETE FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=?',[$tid,$e['workflow_id'],$e['session_id']]);
                if($deleted->rowCount()!==1)throw new RuntimeException('reset_delete_changed');
            }
            foreach($archive['outbox_after'] as $r){
                $changed=tenant_query($pdo,'UPDATE westy_failure_outbox SET dead_lettered_at=?,last_error=? WHERE tenant_id=? AND id=? AND attempts=0 AND delivered_at IS NULL AND dead_lettered_at IS NULL',[$r['dead_lettered_at'],$r['last_error'],$tid,$r['id']]);
                if($changed->rowCount()!==1)throw new RuntimeException('reset_outbox_changed');
            }
            foreach($archive['svc_after'] as $r){
                $changed=tenant_query($pdo,"UPDATE svc_outbox SET last_error='operator_ticket_reset' WHERE tenant_id=? AND id=? AND attempts=0 AND delivered_at IS NULL AND (last_error IS NULL OR last_error<>'operator_ticket_reset')",[$tid,$r['id']]);
                if($changed->rowCount()!==1)throw new RuntimeException('reset_svc_changed');
            }
            return ['applied'=>true,'already_applied'=>false,'manifest_sha256'=>$manifestHash,'archive_sha256'=>$archiveHash,
                'workflows_reset'=>count($m['workflows']),'failures_retired'=>count($m['failure_outbox']),'svc_events_retired'=>count($m['svc_outbox'])];
        });
        // From the first COMMIT request onward, a lost acknowledgement cannot prove rollback.
        $outcome['state']='unknown';$outcome['phase']='commit_requested';
        if(!$pdo->commit())throw new RuntimeException('reset_commit_unconfirmed');
        $outcome['state']=$result['already_applied']?'already_applied':'committed';$outcome['phase']='committed';
    }catch(Throwable $e){
        $failure=$e;
        try{
            if($pdo->inTransaction()){
                $rolledBack=$pdo->rollBack();
                if($outcome['phase']!=='commit_requested')$outcome['state']=$rolledBack?'rolled_back':'unknown';
            }elseif($outcome['phase']==='transaction')$outcome['state']='unknown';
        }catch(Throwable $ignored){$outcome['state']='unknown';}
    }finally{
        foreach(array_reverse($locks) as $l){
            try{
                if($l!==null&&$l!=='fixture'){
                    $release=$pdo->prepare('SELECT RELEASE_LOCK(?)');$release->execute([$l]);
                    if((int)$release->fetchColumn()!==1)$outcome['lock_release_confirmed']=false;
                }
            }catch(Throwable $ignored){$outcome['lock_release_confirmed']=false;}
        }
    }
    if($failure)throw $failure;
    return $result+['outcome'=>$outcome['state'],'lock_release_confirmed'=>$outcome['lock_release_confirmed']];
}
