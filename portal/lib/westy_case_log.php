<?php
/** S5: an evidence index. Nothing in this file authorizes work or changes ticket ownership. */
declare(strict_types=1);
require_once __DIR__.'/westy_workflow.php';
require_once __DIR__.'/westy_workflow_learning.php';
require_once __DIR__.'/repair_recipes.php';

const WESTY_CASE_LOG_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR;
const WESTY_CASE_LOG_GAP_SUMMARY = 'A workflow update was sent before the log could record it.';
const WESTY_CASE_LOG_LOST_RETRY_CAP = 10;

final class WestyCaseLogTransactionLost extends PDOException
{
    public function __construct(Throwable $previous)
    {
        parent::__construct('case_log_transaction_lost', 0, $previous);
        // Queue and repair already propagate SQLSTATE 40001 to the owner. The cause keeps its native code.
        $this->code = '40001';
    }
}

function westy_case_log_json(mixed $value): string { return json_encode($value, WESTY_CASE_LOG_FLAGS); }
function westy_case_log_genesis(string $case): string { return hash('sha256', "milepost-westy-case-log-v1\n".$case); }

function westy_case_log_service_valid(mixed $service): bool
{
    return is_string($service) && preg_match('/\A[a-z][a-z0-9_]{0,63}\z/D',$service)===1;
}

function westy_case_log_ref(array $ids): ?string
{
    $parts=[];
    foreach (['alert','probe','job','repair_execution','ai_action','outcome'] as $key) {
        if (!isset($ids[$key])) continue;
        if (!is_int($ids[$key]) || $ids[$key]<1) throw new InvalidArgumentException('case_log_reference');
        $parts[]=$key.':'.$ids[$key];
    }
    if (array_key_exists('service',$ids)) {
        if (!westy_case_log_service_valid($ids['service'])) throw new InvalidArgumentException('case_log_reference');
        $parts[]='service:'.$ids['service'];
    }
    $value=implode(';',$parts);
    if (strlen($value)>255) throw new InvalidArgumentException('case_log_reference');
    return $value===''?null:$value;
}

function westy_case_log_time(string $time): string
{
    $format=str_contains($time,'T')?'Y-m-d\TH:i:s\Z':'Y-m-d H:i:s';
    $date=DateTimeImmutable::createFromFormat('!'.$format,$time,new DateTimeZone('UTC'));
    if (!$date || $date->format($format)!==$time) throw new InvalidArgumentException('case_log_time');
    return $date->format('Y-m-d\TH:i:s\Z');
}

/** Fixed positional preimage; no associative-array ordering or numeric/bool coercion ambiguity. */
function westy_case_log_hash(string $previous,array $entry): string
{
    return hash('sha256',$previous."\n".westy_case_log_json([
        (int)$entry['seq'],westy_case_log_time($entry['occurred_at']),$entry['actor_key'],$entry['kind'],
        $entry['summary'],$entry['cause_code'],$entry['evidence_sha256']??null,$entry['milepost_ref']??null,
        (bool)$entry['customer_visible'],
    ]));
}

/** S3 owns AI identities. Only these three forms have an actor type in the v4 contract. */
function westy_case_log_actor_key(mixed $key, ?string $expectedType = null): string
{
    $type = match (true) {
        $key === 'system:milepost' => 'system',
        is_string($key) && preg_match('/\Amilepost-user:[1-9][0-9]*\z/', $key) === 1 => 'user',
        is_string($key) && preg_match('/\Aai-staff:[a-z0-9_:-]{1,240}\z/', $key) === 1 => 'ai_staff',
        default => null,
    };
    if ($type === null || ($expectedType !== null && $expectedType !== $type)) {
        throw new InvalidArgumentException('case_log_actor_key');
    }
    return $key;
}

function westy_case_log_wire_cause(array $row):string
{
    return $row['kind']==='escalate'&&westy_workflow_escalation_valid($row['cause_code'])?'unknown':$row['cause_code'];
}

function westy_case_log_wire_entry(array $row): array
{
    return ['seq'=>(int)$row['seq'],'occurred_at'=>westy_case_log_time($row['occurred_at']),
        'actor_key'=>westy_case_log_actor_key($row['actor_key']??null,$row['actor_type']??null),'kind'=>$row['kind'],'summary'=>$row['summary'],
        'cause_code'=>westy_case_log_wire_cause($row),'evidence_sha256'=>$row['evidence_sha256']??null,
        'milepost_ref'=>$row['milepost_ref']??null,'customer_visible'=>(bool)$row['customer_visible'],
        'entry_sha256'=>$row['entry_sha256']];
}

function westy_case_log_verify(string $case,array $rows,?int $sealedSeq=null,?string $seal=null): bool
{
    $prev=westy_case_log_genesis($case);$n=0;$atSeal=null;
    try {
        foreach ($rows as $row) {
            if ((int)$row['seq']!==++$n) return false;
            $wireCause=westy_case_log_wire_cause($row);
            $refs=isset($row['evidence_ref'])?json_decode($row['evidence_ref'],true,32,JSON_THROW_ON_ERROR):[];
            if($wireCause!==$row['cause_code']||isset($refs['escalation_sha256'])){
                if($wireCause===$row['cause_code']||!is_string($refs['escalation_sha256']??null)
                    ||!hash_equals(westy_case_log_hash($prev,$row),$refs['escalation_sha256']))return false;
            }
            $prev=westy_case_log_hash($prev,array_replace($row,['cause_code'=>$wireCause]));
            if (!hash_equals($prev,(string)$row['entry_sha256'])) return false;
            if ($n===$sealedSeq) $atSeal=$prev;
        }
    } catch (WestyCaseLogTransactionLost $lost) {
        throw $lost;
    } catch (Throwable $invalidRow) { return false; }
    return $sealedSeq===null?$seal===null:($atSeal!==null && is_string($seal) && hash_equals($atSeal,$seal));
}

/** Scrub the full input before bounding. Logs are plain, single-line UTF-8, never executable text. */
function westy_case_log_summary(string $text): string
{
    if (!mb_check_encoding($text,'UTF-8')) return '[details removed]';
    try {
        $text = westy_case_text($text, max(4000, strlen($text)));
        // Removing controls can join pieces of an address or credential. Scrub before cutting it.
        $text = preg_replace('/[\p{Cc}\p{Cf}]+/u', ' ', $text) ?? '';
        $text = westy_case_text($text, max(4000, strlen($text)));
        $text = preg_replace('~(?<![\w:])/(?:[\w.-]+/)*[\w.-]+~u', '[redacted path]', $text) ?? '';
        $text = preg_replace('/(?<![\w:])(?:[a-f0-9]{0,4}:){2,}[a-f0-9:]{0,39}(?![\w:])/i', '[redacted address]', $text) ?? '';
        // Bounding can create a word boundary, so check the exact value we would store.
        for ($pass = 0; $pass < 3; $pass++) {
            $text = preg_replace('/\A\s+|\s+\z/u', '', $text) ?? '';
            $summary = preg_replace('/\s+\z/u', '', mb_substr($text, 0, 1000, 'UTF-8')) ?? '';
            if ($summary === '') break;
            $text = westy_case_text($summary, 4000);
            if ($text === $summary) return $summary;
        }
    } catch (TypeError $scrubFailure) {
        // The shared scrubber passes one PCRE result into the next string operation.
        // A null result there must discard the entire summary, including any unscreened text.
    }
    return '[details removed]';
}

/** Only fixed code templates can opt into customer visibility. Model arrays are never merged here. */
function westy_case_log_material(string $kind,string $summary,array $opts): array
{
    if (!in_array($kind,['detect','triage','hypothesis','probe','finding','decision','action','verify','rollback','escalate','handoff','note','qa'],true))
        throw new InvalidArgumentException('case_log_kind');
    if (($opts['customer_visible']??false) && !in_array($kind,['detect','action','verify','escalate'],true))
        throw new InvalidArgumentException('case_log_visibility');
    $templates=['claim'=>['detect','An alert came in for this computer and we started looking into it.'],
        'resolve'=>['verify','Monitoring confirmed the problem cleared.'],
        'escalate'=>['escalate','This needs a technician. We passed it to the team.'],
        'cleared_unverified'=>['escalate','The alert cleared on its own before we finished. No repair was needed.']];
    $template=$templates[$opts['template']??'']??null;
    $visible=$template!==null && $template[0]===$kind;
    $rule=$opts['recipe_rule']??'';
    $cause=is_string($rule) && isset(westy_repair_recipes()[$rule]) && preg_match('/^[A-Za-z][A-Za-z0-9_:.-]{0,63}$/D',$rule)?$rule:'unknown';
    if($kind==='escalate'&&isset($opts['escalation_cause'])){
        if(!westy_workflow_escalation_valid($opts['escalation_cause']))throw new InvalidArgumentException('case_log_escalation');
        $cause=$opts['escalation_cause'];
    }
    $sha=$opts['evidence_sha256']??null;
    if ($sha!==null && (!is_string($sha) || !preg_match('/^[a-f0-9]{64}$/D',$sha))) throw new InvalidArgumentException('case_log_evidence');
    return ['kind'=>$kind,'summary'=>westy_case_log_summary($visible?$template[1]:$summary),
        'cause_code'=>$cause,'customer_visible'=>$visible,'evidence_sha256'=>$sha];
}

/** Fixed codes only; never print database exception text, output, payloads or remote responses. */
function westy_case_log_error(string $operation): void
{
    static $seen=[];
    if (!isset($seen[$operation])) { $seen[$operation]=true; error_log('[milepost] case_log_'.$operation.'_unavailable'); }
}

/** Inside a transaction, let the savepoint decide whether a lock timeout was statement-only. */
function westy_case_log_check_failure(PDO $pdo, Throwable $error): void
{
    if ($error instanceof WestyCaseLogTransactionLost || !$pdo->inTransaction()
        || ($error instanceof PDOException && in_array((int)($error->errorInfo[1] ?? 0), [1205, 1213], true))) {
        throw $error;
    }
}

/** Also probe the additive columns: a partly applied migration must not affect real work. */
function westy_case_log_available(PDO $pdo): bool
{
    static $cache=null;$cache??=new WeakMap();
    if (isset($cache[$pdo])) return $cache[$pdo];
    $inTransaction = $pdo->inTransaction();
    try {
        tenant_query($pdo,'SELECT seq,entry_sha256 FROM westy_case_log_entries WHERE tenant_id=? LIMIT 0',[tenant_require()]);
        tenant_query($pdo,'SELECT payload FROM westy_case_log_outbox WHERE tenant_id=? LIMIT 0',[tenant_require()]);
        tenant_query($pdo,'SELECT log_sha256,log_sealed_seq,log_sealed_at,qa_state FROM westy_alert_workflows WHERE tenant_id=? LIMIT 0',[tenant_require()]);
        return $cache[$pdo]=true;
    } catch (PDOException $e) {
        if ($inTransaction) westy_case_log_check_failure($pdo, $e);
        if (in_array($e->errorInfo[1]??0,[1146,1054],true) || ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'
            && (str_contains($e->getMessage(),'no such table') || str_contains($e->getMessage(),'no such column')))) return $cache[$pdo]=false;
        westy_case_log_error('schema');
        return false; // Transient errors are retried on the same connection.
    }
}

function westy_case_log_lock(PDO $pdo): string { return $pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':''; }
function westy_case_log_case(PDO $pdo,string $case,bool $lock=false): ?array
{
    return tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=?'.($lock?westy_case_log_lock($pdo):''),
        [tenant_require(),$case])->fetch(PDO::FETCH_ASSOC)?:null;
}

/** Only a successful savepoint recovery allows the owner to keep using its transaction. */
function westy_case_log_atomic(PDO $pdo,string $operation,callable $fn): mixed
{
    $own = !$pdo->inTransaction();
    $save = null;
    try {
        if ($own) {
            if (!westy_case_log_available($pdo)) return null;
            if (!$pdo->beginTransaction()) throw new RuntimeException('case_log_begin');
            $result = $fn();
            if (!$pdo->commit()) throw new RuntimeException('case_log_commit');
            return $result;
        }

        static $next = 0;
        $name = 'westy_log_'.++$next;
        if ($pdo->exec('SAVEPOINT '.$name) === false) throw new RuntimeException('case_log_savepoint');
        $save = $name;
        $result = westy_case_log_available($pdo) ? $fn() : null;
        if ($pdo->exec('RELEASE SAVEPOINT '.$save) === false || !$pdo->inTransaction()) throw new RuntimeException('case_log_release');
        return $result;
    } catch (Throwable $error) {
        if ($error instanceof WestyCaseLogTransactionLost) {
            if (!$own) throw $error;
        } else {
            westy_case_log_error($operation);
        }
        if ($own) {
            try {
                if ($pdo->inTransaction()) $pdo->rollBack();
            } catch (Throwable) { /* The operation already emitted its fixed diagnostic. */ }
            return null;
        }

        // InnoDB has already rolled the whole transaction back on 1213, even if PDO still reports it open.
        $deadlock = $error instanceof PDOException && (int)($error->errorInfo[1] ?? 0) === 1213;
        try {
            if (!$deadlock && $save !== null && $pdo->inTransaction()
                && $pdo->exec('ROLLBACK TO SAVEPOINT '.$save) !== false
                && $pdo->exec('RELEASE SAVEPOINT '.$save) !== false && $pdo->inTransaction()) {
                return null;
            }
        } catch (Throwable) { /* Keep the original failure as the cause. */ }
        throw new WestyCaseLogTransactionLost($error);
    }
}

/** Protect a borrowed transaction during hook preflight reads. Standalone reads stay in autocommit. */
function westy_case_log_read(PDO $pdo, string $operation, callable $read): mixed
{
    if ($pdo->inTransaction()) return westy_case_log_atomic($pdo, $operation, $read);
    return westy_case_log_available($pdo) ? $read() : null;
}

/** Internal options come only from source rows or the current trusted scope, never model fields. */
function westy_case_log_actor(PDO $pdo,array $opts): array
{
    $system=['actor_type'=>'system','ai_staff_id'=>null,'user_id'=>null,'actor_key'=>'system:milepost'];
    if (($opts['system']??false)===true) return $system;
    $tid=tenant_require();
    try {
        if (isset($opts['user_id'])) {
            $id=tenant_query($pdo,'SELECT id FROM users WHERE tenant_id=? AND id=?',[$tid,$opts['user_id']])->fetchColumn();
            if ((int)$id < 1) return $system;
            return ['actor_type'=>'user','ai_staff_id'=>null,'user_id'=>(int)$id,'actor_key'=>'milepost-user:'.$id];
        }
        $memberId = $opts['ai_staff_id'] ?? (function_exists('ai_staff_stamp') ? ai_staff_stamp($pdo,$tid) : null);
        if ($memberId === null) return $system;
        $key = tenant_query($pdo,'SELECT actor_key FROM ai_staff_members WHERE tenant_id=? AND id=?',[$tid,$memberId])->fetchColumn();
        return ['actor_type'=>'ai_staff','ai_staff_id'=>(int)$memberId,'user_id'=>null,'actor_key'=>westy_case_log_actor_key($key,'ai_staff')];
    } catch (PDOException | InvalidArgumentException $unavailableIdentity) {
        westy_case_log_check_failure($pdo, $unavailableIdentity);
        return $system;
    }
}

/** The only entries INSERT. The locked case serializes both the tail read and duplicate check. */
function westy_case_log_step(PDO $pdo,string $caseId,string $stepKey,string $kind,string $summary,array $opts=[],bool $fromSync=false): ?array
{
    return westy_case_log_atomic($pdo,'step',static function()use($pdo,$caseId,$stepKey,$kind,$summary,$opts,$fromSync):?array {
        $w=westy_case_log_case($pdo,$caseId,true);
        if (!$w) return null;
        $tid=(int)$w['tenant_id'];
        if (!preg_match('/^[a-zA-Z0-9:_-]{1,96}$/D',$stepKey)) throw new InvalidArgumentException('case_log_step');
        if (tenant_query($pdo,'SELECT seq FROM westy_case_log_entries WHERE tenant_id=? AND case_id=? AND step_key=?'.westy_case_log_lock($pdo),[$tid,$caseId,$stepKey])->fetchColumn()!==false) return null;
        $tail=tenant_query($pdo,'SELECT seq,entry_sha256 FROM westy_case_log_entries WHERE tenant_id=? AND case_id=? ORDER BY seq DESC LIMIT 1'.westy_case_log_lock($pdo),[$tid,$caseId])->fetch(PDO::FETCH_ASSOC);
        $seq=(int)($tail['seq']??0)+1;
        if ($seq>501) return null;
        if ($seq===501) { $stepKey='log:full';$kind='note';$summary='The work log is full. Further evidence remains in the original records.';$opts=['system'=>true]; }
        $actor=westy_case_log_actor($pdo,$opts);
        // A failed identity read can end an InnoDB transaction. Never append after losing its case lock.
        if (!$pdo->inTransaction()) throw new RuntimeException('case_log_actor_transaction_ended');
        if ($kind==='decision' && $actor['actor_type']==='user' && isset($opts['named_summary'])) $summary=$opts['named_summary'];
        $entry=westy_case_log_material($kind,$summary,$opts)+$actor;
        westy_case_log_actor_key($entry['actor_key'],$entry['actor_type']);
        $ids=array_intersect_key($opts['evidence_ref']??[],array_flip(['alert','probe','job','repair_execution','ai_action','outcome']));
        $ids['alert']=(int)$w['alert_id'];
        if ($fromSync && $kind==='verify' && isset($ids['outcome'],$opts['evidence_ref']['service']) && $stepKey==='outcome:'.$ids['outcome']) {
            $ids['service']=$opts['evidence_ref']['service'];
        }
        $entry+=['seq'=>$seq,'occurred_at'=>westy_case_log_time($opts['occurred_at']??gmdate('Y-m-d H:i:s')),
            'milepost_ref'=>westy_case_log_ref($ids)];
        $previous=$tail['entry_sha256']??westy_case_log_genesis($caseId);
        $wireCause=westy_case_log_wire_cause($entry);
        // The v4 chain has a fixed preimage. Bind the private reason to that same predecessor
        // in local append-only evidence while preserving the receiver's original entry and seal.
        if($wireCause!==$entry['cause_code'])$ids['escalation_sha256']=westy_case_log_hash($previous,$entry);
        $entry['entry_sha256']=westy_case_log_hash($previous,array_replace($entry,['cause_code'=>$wireCause]));
        $entry['evidence_ref']=westy_case_log_json($ids);
        tenant_query($pdo,'INSERT INTO westy_case_log_entries (tenant_id,case_id,seq,step_key,occurred_at,actor_type,ai_staff_id,user_id,actor_key,kind,summary,cause_code,evidence_ref,milepost_ref,evidence_sha256,customer_visible,entry_sha256)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',[$tid,$caseId,$seq,$stepKey,str_replace(['T','Z'],[' ',''],$entry['occurred_at']),
            $entry['actor_type'],$entry['ai_staff_id'],$entry['user_id'],$entry['actor_key'],$entry['kind'],$entry['summary'],
            $entry['cause_code'],$entry['evidence_ref'],$entry['milepost_ref'],$entry['evidence_sha256'],(int)$entry['customer_visible'],$entry['entry_sha256']]);
        return $entry;
    });
}

function westy_case_log_event(PDO $pdo,array $w,array $request): void
{
    $kind=['claim'=>'detect','progress'=>'finding','escalate'=>'escalate','resolve'=>'verify'][$request['action']??'']??null;
    if ($kind===null || ($request['workflow_key']??null)!==$w['id']) return;
    $opts=['occurred_at'=>$request['occurred_at'],'template'=>$request['action'],
        'evidence_sha256'=>$request['evidence_sha256']??null,'evidence_ref'=>['job'=>isset($request['job_id'])?(int)$request['job_id']:null]];
    if($kind==='escalate'&&str_starts_with($request['summary'],WESTY_WORKFLOW_CLEARED_SUMMARY)){
        // The durable v1 event freezes the server's disposition even if monitoring changes before a retry.
        $opts['template']='cleared_unverified';$opts['escalation_cause']='escalation:cleared_unverified';
    }elseif($kind==='escalate'&&str_starts_with($request['summary'],WESTY_WORKFLOW_RECURRING_SUMMARY)){
        $opts['escalation_cause']='escalation:self_recovered_repeated';
    }elseif($kind==='escalate'&&$request['summary']===WESTY_WORKFLOW_UNKNOWN_SUMMARY){
        $opts['escalation_cause']='escalation:execution_unknown';
    }elseif($kind==='escalate'){
        $sid=(int)$w['session_id'];$prefix='session='.$sid.' cause=';
        $detail=tenant_query($pdo,"SELECT (SELECT CASE a.action WHEN 'assistant_diag_abort' THEN 'escalation:stopped'
            WHEN 'westy_queue_unknown' THEN 'escalation:execution_unknown' ELSE a.detail END FROM audit_log a
            WHERE a.tenant_id=s.tenant_id AND a.agent_id=s.agent_id AND (
                (a.action='westy_session_closed' AND a.detail LIKE ?) OR (a.action='assistant_diag_abort' AND a.detail LIKE ?)
                OR (a.action='westy_queue_unknown' AND a.detail LIKE ?)) ORDER BY a.id DESC LIMIT 1)
            FROM westy_diag_sessions s WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND s.workflow_key=?",
            [$prefix.'%','session='.$sid.' cancelled_pending=%','% workflow='.$w['id'].' session='.$sid.' jobs=%',
            tenant_require(),$sid,$w['agent_id'],$w['id']])->fetchColumn();
        $cause=is_string($detail)&&str_starts_with($detail,$prefix)?substr($detail,strlen($prefix)):$detail;
        $opts['escalation_cause']=westy_workflow_escalation_valid($cause)?$cause:'escalation:not_verified';
    }
    westy_case_log_step($pdo,$w['id'],'event:'.$request['event_key'],$kind,(string)$request['summary'],$opts);
}

/** Once the v1 slot is cleared, only this mutating receipt identifies the missed event. */
function westy_case_log_record_gap(PDO $pdo, array $w, array $receipt): void
{
    $event = $receipt['receipt_id'] ?? null;
    $version = (int)$w['remote_version'];
    if (($receipt['ok'] ?? null) !== true || !westy_workflow_uuid_valid($event) || $event !== ($receipt['event_key'] ?? null)
        || ($receipt['workflow_key'] ?? null) !== $w['id'] || ($receipt['version'] ?? null) !== $version
        || !in_array($receipt['action'] ?? null, ['claim','progress','escalate','resolve'], true)) return;

    westy_case_log_atomic($pdo,'gap_receipt',static function () use ($pdo,$w,$event,$version): void {
        $case = $w['id'];
        if (!westy_case_log_case($pdo,$case,true)) return;
        $gap = 'gap:'.$version;
        $seen = tenant_query($pdo,'SELECT 1 FROM westy_case_log_entries
            WHERE tenant_id=? AND case_id=? AND step_key IN (?,?,?) LIMIT 1'.westy_case_log_lock($pdo),
            [tenant_require(),$case,'event:'.$event,$gap,'log:full'])->fetchColumn();
        if ($seen === false) westy_case_log_step($pdo,$case,$gap,'note',WESTY_CASE_LOG_GAP_SUMMARY,
            ['system'=>true,'occurred_at'=>$w['updated_at']]);
    });
}

/** A bound pre-log case establishes at least its initial claim. A version alone proves nothing. */
function westy_case_log_gap_steps(array $w, array $logged): array
{
    $bound = (int)$w['ticket_id'] > 0 && $w['ticket_url'] === 'https://safeharbor.8westit.com/ticket.php?id='.(int)$w['ticket_id'];
    if (!$bound || (int)$w['remote_version'] === 0) return [];
    foreach ($logged as $key=>$_) {
        if (str_starts_with((string)$key,'event:') || str_starts_with((string)$key,'gap:')) return [];
    }
    return [[$w['created_at'],'gap:'.(int)$w['remote_version'],'note',WESTY_CASE_LOG_GAP_SUMMARY,['system'=>true]]];
}

/** Pull all retained sessions of the case, including predecessors after a continuation. */
function westy_case_log_sync(PDO $pdo,array $w): ?bool
{
    return westy_case_log_atomic($pdo,'sync',static function()use($pdo,$w):bool {
        $w=westy_case_log_case($pdo,(string)$w['id'],true);
        if (!$w) return false;
        $tid=tenant_require();
        $keys=tenant_query($pdo,'SELECT step_key FROM westy_case_log_entries WHERE tenant_id=? AND case_id=?'.westy_case_log_lock($pdo),[$tid,$w['id']]);
        $logged=array_fill_keys($keys->fetchAll(PDO::FETCH_COLUMN),true);
        if (isset($logged['log:full'])) return true;
        $steps=westy_case_log_gap_steps($w,$logged);
        $probes=tenant_query($pdo,'SELECT p.id,p.decision,p.decided_at,p.job_id,s.ai_staff_id,j.status,j.finished_at
            FROM westy_diag_sessions s JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id
            JOIN westy_diag_probes p ON p.session_id=s.id
            LEFT JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
            WHERE s.tenant_id=? AND s.workflow_key=? AND s.agent_id=? ORDER BY p.id LIMIT 501',[$tid,$w['id'],$w['agent_id']])->fetchAll(PDO::FETCH_ASSOC);
        $decisions=tenant_query($pdo,"SELECT a.id,a.kind,a.subject_id,a.status,a.decided_by,a.decided_at
            FROM westy_queue_approvals a JOIN westy_diag_sessions s ON s.id=a.session_id AND s.tenant_id=a.tenant_id
            WHERE a.tenant_id=? AND s.tenant_id=? AND s.workflow_key=? AND s.agent_id=? AND a.decided_at IS NOT NULL
            ORDER BY a.decided_at,a.id LIMIT 501",[$tid,$tid,$w['id'],$w['agent_id']])->fetchAll(PDO::FETCH_ASSOC);
        $byProbe=[];
        foreach ($decisions as $d) {
            if (!in_array($d['status'],['approved','consumed','denied'],true)) continue;
            $probe=$d['kind']==='probe';$key=$probe?'decision:probe:'.$d['subject_id']:'decision:repair:'.$d['id'];
            if ($probe) $byProbe[(int)$d['subject_id']]=true;
            if (isset($logged[$key])) continue;
            $subject = $probe ? 'Diagnostic probe' : 'Repair';
            $decision = $d['status']==='denied' ? 'denied' : 'approved';
            $summary = "$subject decision recorded as $decision without a named person.";
            $actor = $d['decided_by'] !== null ? ['user_id'=>(int)$d['decided_by'],'named_summary'=>"$subject $decision by a technician."] : ['system'=>true];
            $steps[]=[$d['decided_at'],$key,'decision',$summary,$actor+['evidence_ref'=>$probe?['probe'=>(int)$d['subject_id']]:[]]];
        }
        foreach ($probes as $p) {
            $probeKey='probe:'.$p['id'];
            if (!isset($logged[$probeKey]) && in_array($p['status']??'', ['done','error','expired'],true) && $p['finished_at']!==null) {
                if($p['status']==='expired')require_once __DIR__.'/repair_execution.php';
                if($p['status']!=='expired'||!repair_execution_not_started($pdo,(int)$w['agent_id'],(int)$p['job_id'])){
                    $actor=empty($p['ai_staff_id'])?['system'=>true]:['ai_staff_id'=>(int)$p['ai_staff_id']];
                    $steps[]=[$p['finished_at'],$probeKey,'probe','',$actor+['evidence_ref'=>['probe'=>(int)$p['id'],'job'=>(int)$p['job_id']]]];
                }
            }
            $decisionKey='decision:probe:'.$p['id'];
            if (!isset($logged[$decisionKey]) && !isset($byProbe[(int)$p['id']]) && in_array($p['decision'],['approved','denied'],true) && $p['decided_at']!==null) {
                // Legacy probe decisions have no deciding-user column. Cancellation also writes denied.
                // Keep that fact instead of falsely crediting the session owner with a human decision.
                $steps[]=[$p['decided_at'],$decisionKey,'decision','Diagnostic probe decision recorded as '.$p['decision'].' without a named person.',
                    ['system'=>true,'evidence_ref'=>['probe'=>(int)$p['id']]]];
            }
        }
        $attempts=tenant_query($pdo,'SELECT r.automation_run_id,r.script_sha256,r.created_at,r.ai_staff_id,ar.job_id,al.rule_key,ex.generation,
            o.outcome_state,o.reason_code,o.terminal_at,o.evidence_observed_at
            FROM westy_repair_attempts r JOIN automation_runs ar ON ar.id=r.automation_run_id
            JOIN agents ag ON ag.id=ar.agent_id AND ag.tenant_id=r.tenant_id
            JOIN alerts al ON al.id=ar.alert_id AND al.agent_id=ag.id
            LEFT JOIN repair_executions ex ON ex.job_id=ar.job_id AND ex.tenant_id=r.tenant_id AND ex.agent_id=ag.id
            LEFT JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
            WHERE r.tenant_id=? AND ag.tenant_id=? AND r.workflow_id=? AND ar.agent_id=? AND ar.alert_id=? ORDER BY r.created_at,ar.id LIMIT 501',
            [$tid,$tid,$w['id'],$w['agent_id'],$w['alert_id']])->fetchAll(PDO::FETCH_ASSOC);
        foreach ($attempts as $r) {
            $attemptKey='repair_attempt:'.$r['automation_run_id'];
            $outcomeKey='outcome:'.$r['automation_run_id'];
            $newOutcome=!isset($logged[$outcomeKey]) && $r['terminal_at']!==null && in_array($r['outcome_state'],['healed','not_healed','no_fresh_evidence','failed'],true);
            $updateAttempt=null;
            if ((westy_repair_recipe($r['rule_key'])['value_kind']??null)==='service_startable') {
                $updateAttempt=tenant_query($pdo,'SELECT r.state,r.verified_at,r.last_evidence_at,r.prestate_sha256,r.rollback_job_id,ar.automation_id
                    FROM westy_repair_attempts r JOIN automation_runs ar ON ar.id=r.automation_run_id
                    WHERE r.tenant_id=? AND r.workflow_id=? AND ar.agent_id=? AND r.automation_run_id=?',[$tid,$w['id'],$w['agent_id'],$r['automation_run_id']])->fetch(PDO::FETCH_ASSOC);
                if (!$updateAttempt) continue;
                // Keep the reviewed script's own words in staff history even when monitoring has no outcome yet.
                foreach (['fix'=>$r['job_id'],'undo'=>$updateAttempt['rollback_job_id']??null] as $operation=>$jobId) {
                    $key='service_output:'.$operation.':'.$r['automation_run_id'];
                    if (!$jobId || isset($logged[$key])) continue;
                    $job=tenant_query($pdo,"SELECT j.output,j.finished_at,ex.script_sha256 FROM repair_executions ex
                        JOIN jobs j ON j.id=ex.job_id AND j.agent_id=ex.agent_id AND SHA2(j.payload,256)=ex.script_sha256
                        WHERE ex.tenant_id=? AND ex.agent_id=? AND ex.session_id=? AND ex.subject_id=? AND ex.owner_kind=? AND ex.job_id=?
                        AND ex.delivered_at IS NOT NULL AND ex.refused_at IS NULL AND j.status IN ('done','error') AND j.finished_at IS NOT NULL",
                        [$tid,$w['agent_id'],$w['session_id'],$operation==='fix'?$updateAttempt['automation_id']:$r['automation_run_id'],
                            $operation==='fix'?'automation':'rollback',$jobId])->fetch(PDO::FETCH_ASSOC);
                    $name=substr($r['rule_key'],strlen('svc_running:'));
                    if (!$job || !hash_equals(hash('sha256',mp_catalog_update_service_body($name,$operation)),$job['script_sha256'])) continue;
                    $sentences=westy_update_service_output($job['script_sha256'],'',(string)$job['output']);
                    if ($sentences!=='') $steps[]=[$job['finished_at'],$key,$operation==='undo'?'rollback':'finding',$sentences,
                        ['system'=>true,'recipe_rule'=>$r['rule_key'],'evidence_ref'=>['job'=>(int)$jobId],'evidence_sha256'=>hash('sha256',$sentences)]];
                }
                $newOutcome=!isset($logged[$outcomeKey]) && $updateAttempt && (($updateAttempt['state']==='verified' && $updateAttempt['verified_at']!==null)
                    || ($updateAttempt['state']==='failed' && $r['terminal_at']!==null));
            }
            $refusalKey=$r['rule_key'].'_refusal:'.$r['automation_run_id'];
            $refusalSentence=null;
            $helperAttempt=null;
            if (isset(MP_DEVICE_WIDE_HELPERS[$r['rule_key']])) {
                $helperAttempt=tenant_query($pdo,'SELECT * FROM westy_repair_attempts WHERE tenant_id=? AND workflow_id=? AND automation_run_id=?',
                    [$tid,$w['id'],$r['automation_run_id']])->fetch(PDO::FETCH_ASSOC);
                if ($helperAttempt && $helperAttempt['state']==='failed') {
                    $noAction=westy_repair_no_action($pdo,$w,$helperAttempt);
                    if ($noAction!==null) {
                        $newOutcome=false;
                        if (!isset($logged[$refusalKey])) $refusalSentence=westy_repair_no_action_sentence($noAction);
                    } elseif (mp_catalog_device_wide_metric($r['rule_key'])==='cpu' && !isset($logged[$refusalKey])) {
                        $sentence=westy_repair_helper_failure_sentence($r['rule_key'],$helperAttempt,$refusalReason);
                        if ($refusalReason==='not_main_cause') $refusalSentence=$sentence;
                    }
                } elseif ($newOutcome && $helperAttempt && $r['outcome_state']==='failed'
                    && westy_repair_no_action_pending($pdo,$w,$helperAttempt)) {
                    $newOutcome=false;
                }
                if ($r['outcome_state']==='healed' && (!$helperAttempt || ($helperAttempt['verified_at']===null && $helperAttempt['state']!=='failed')))
                    $newOutcome=false;
            }
            if (isset($logged[$attemptKey]) && !$newOutcome && $refusalSentence===null) continue;
            $actor=empty($r['ai_staff_id'])?['system'=>true]:['ai_staff_id'=>(int)$r['ai_staff_id']];
            $refs=['job'=>empty($r['job_id'])?null:(int)$r['job_id'],'repair_execution'=>empty($r['generation'])?null:(int)$r['generation']];
            if ($refusalSentence!==null) {
                $steps[]=[gmdate('Y-m-d H:i:s'),$refusalKey,'finding',$refusalSentence,
                    $actor+['recipe_rule'=>$r['rule_key'],'evidence_ref'=>$refs,'evidence_sha256'=>$helperAttempt['prestate_sha256']]];
            }
            if (!isset($logged[$attemptKey])) $steps[]=[$r['created_at'],$attemptKey,'action','Reviewed repair attempt recorded.',
                $actor+['recipe_rule'=>$r['rule_key'],'evidence_ref'=>$refs,'evidence_sha256'=>$r['script_sha256']]];
            if ($newOutcome) {
                $healed=$r['outcome_state']==='healed';
                $outcomeAt=$r['terminal_at'];
                if ($healed && $helperAttempt) {
                    $healed=$helperAttempt['verified_at']!==null;
                    if ($healed) $outcomeAt=$helperAttempt['verified_at'];
                }
                if ($updateAttempt) {
                    $healed=$updateAttempt['state']==='verified' && $updateAttempt['verified_at']!==null;
                    $outcomeAt=$updateAttempt['verified_at']??$outcomeAt;
                }
                $refs['outcome']=(int)$r['automation_run_id'];
                if ($healed) {
                    $service=westy_repair_recipe($r['rule_key']??'')['service_code']??null;
                    if (westy_case_log_service_valid($service)) $refs['service']=$service;
                }
                $material=$updateAttempt && $healed
                    ? [(int)$r['automation_run_id'],$r['script_sha256'],$updateAttempt['prestate_sha256'],$updateAttempt['last_evidence_at'],$updateAttempt['verified_at']]
                    : [(int)$r['automation_run_id'],$r['outcome_state'],$r['reason_code'],$r['terminal_at'],$r['evidence_observed_at']];
                $steps[]=[$outcomeAt,$outcomeKey,$healed?'verify':'finding',
                    $healed?'Monitoring recorded recovery after the repair.':'Repair monitoring did not record recovery.',
                    $actor+['recipe_rule'=>$r['rule_key'],'evidence_ref'=>$refs,
                    'evidence_sha256'=>hash('sha256',westy_case_log_json($material))]];
            }
        }
        usort($steps,static fn(array $a,array $b):int=>[$a[0],$a[1]]<=>[$b[0],$b[1]]);
        foreach ($steps as [$at,$key,$kind,$summary,$opts]) {
            if (isset($logged[$key])) continue;
            if ($kind==='probe' && count($logged)<500) {
                $probe=tenant_query($pdo,'SELECT p.hypothesis,p.result_excerpt,j.output,j.payload,al.rule_key FROM westy_diag_sessions s
                    JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id
                    JOIN westy_diag_probes p ON p.session_id=s.id JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
                    LEFT JOIN alerts al ON al.agent_id=s.agent_id AND al.id=?
                    WHERE s.tenant_id=? AND s.workflow_key=? AND s.agent_id=? AND p.id=? AND j.id=?',
                    [$w['alert_id'],$tid,$w['id'],$w['agent_id'],$opts['evidence_ref']['probe'],$opts['evidence_ref']['job']])->fetch(PDO::FETCH_ASSOC);
                if (!$probe) return false;
                $summary=$probe['hypothesis'].' '.westy_case_step_result($probe['result_excerpt'],$probe['output'],$probe['payload']);
                if ((westy_repair_recipe($probe['rule_key']??'')['value_kind']??null)==='service_startable') {
                    $parsed=westy_case_check_parse('update_service',$probe['rule_key'],$probe['output']);
                    $summary=$parsed['state']==='captured'?'Reviewed service check. '.$parsed['json']:'The service check returned no usable evidence.';
                    $name=substr($probe['rule_key'],strlen('svc_running:'));
                    $digest=tenant_query($pdo,'SELECT p.script_sha256 FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
                        JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id AND SHA2(j.payload,256)=p.script_sha256
                        WHERE s.tenant_id=? AND s.workflow_key=? AND s.agent_id=? AND p.id=? AND j.id=?',
                        [$tid,$w['id'],$w['agent_id'],$opts['evidence_ref']['probe'],$opts['evidence_ref']['job']])->fetchColumn();
                    if (is_string($digest) && hash_equals(hash('sha256',mp_catalog_update_service_body($name,'check')),$digest)) {
                        $sentences=westy_update_service_output($digest,'',(string)$probe['output']);
                        if ($sentences!=='') $summary.=' '.$sentences;
                    }
                } elseif ($probe['rule_key']==='eventlog_error_count:System') {
                    require_once __DIR__.'/westy_case_verdict.php';
                    if (westy_case_eventlog_probe_owned($pdo,(int)$w['agent_id'],(int)$w['session_id'],$opts['evidence_ref']['probe'])) {
                        $parsed=westy_case_check_parse('eventlog_services',$probe['rule_key'],$probe['output']);
                        $summary=$parsed['state']==='captured'?'MP-CHECK-V1 '.$parsed['json']:westy_case_verdict_sentence('unreadable','eventlog_services');
                    }
                }
                $opts['evidence_sha256']=hash('sha256',(string)$probe['output']);
            }
            $entry=westy_case_log_step($pdo,$w['id'],$key,$kind,$summary,$opts+['occurred_at'=>$at],fromSync:true);
            if ($entry===null) return false;
            if ($entry['seq']===501) return true;
            $logged[$key]=true;
        }
        if (is_string($w['pending_payload']??null)) {
            $pending=json_decode($w['pending_payload'],true,32,JSON_THROW_ON_ERROR);
            if (!isset($logged['event:'.$pending['event_key']])) westy_case_log_event($pdo,$w,$pending);
        }
        return true;
    });
}

function westy_case_log_rows(PDO $pdo,string $case): array
{
    if (!westy_case_log_available($pdo)) return [];
    return tenant_query($pdo,'SELECT * FROM westy_case_log_entries WHERE tenant_id=? AND case_id=? ORDER BY seq LIMIT 501',[tenant_require(),$case])->fetchAll(PDO::FETCH_ASSOC);
}

/** A separate note makes the checkpoint's Scribe/system attribution part of the chain itself. */
function westy_case_log_seal(PDO $pdo,array $w): ?bool
{
    return westy_case_log_atomic($pdo,'seal',static function()use($pdo,$w):bool {
        $w=westy_case_log_case($pdo,(string)$w['id'],true);
        if (!$w || !in_array($w['remote_state'],['resolved','needs_human','human_owned','closed_no_action','closed_self_recovered'],true)) return false;
        if (westy_case_log_sync($pdo,$w)!==true) return false;
        $rows=westy_case_log_rows($pdo,$w['id']);
        if (!westy_case_log_verify($w['id'],$rows,isset($w['log_sealed_seq'])?(int)$w['log_sealed_seq']:null,$w['log_sha256'])) throw new RuntimeException('case_log_chain');
        $sourceSeq=0;foreach ($rows as $row) if (!str_starts_with($row['step_key'],'seal:')) $sourceSeq=(int)$row['seq'];
        $opts=['system'=>true];
        if (is_file(__DIR__.'/ai_staff.php')) require_once __DIR__.'/ai_staff.php';
        try {
            if (function_exists('ai_staff_installed') && ai_staff_installed($pdo)) {
                $scribe=ai_staff_member($pdo,'scribe');
                if ($scribe && $scribe['status']==='active') $opts=['ai_staff_id'=>(int)$scribe['id']];
            }
        } catch (PDOException $unavailableRoster) {
            // Keep the checkpoint as Milepost when its Scribe cannot be read.
            westy_case_log_check_failure($pdo, $unavailableRoster);
        }
        $checkpoint='seal:'.$w['remote_version'].':'.$sourceSeq;
        westy_case_log_step($pdo,$w['id'],$checkpoint,'note','Work log checkpoint recorded.',$opts);
        if (tenant_query($pdo,'SELECT seq FROM westy_case_log_entries WHERE tenant_id=? AND case_id=? AND step_key IN (?,?) LIMIT 1',
            [tenant_require(),$w['id'],$checkpoint,'log:full'])->fetchColumn()===false) return false;
        $rows=westy_case_log_rows($pdo,$w['id']);$tail=$rows?end($rows):null;
        if (!$tail || !westy_case_log_verify($w['id'],$rows)) throw new RuntimeException('case_log_chain');
        tenant_query($pdo,'UPDATE westy_alert_workflows SET log_sha256=?,log_sealed_seq=?,log_sealed_at=? WHERE tenant_id=? AND id=? AND (log_sealed_seq IS NULL OR log_sealed_seq<?)',
            [$tail['entry_sha256'],$tail['seq'],gmdate('Y-m-d H:i:s'),tenant_require(),$w['id'],$tail['seq']]);
        $w=westy_case_log_case($pdo,$w['id']);
        westy_case_log_freeze($pdo,$w,$rows);
        return true;
    });
}

/** Called only after a validated receipt has been cached; idempotent on repeated status receipts. */
function westy_case_log_received(PDO $pdo,array $w,?array $v1Receipt=null): void
{
    $fresh=westy_case_log_read($pdo,'received',static fn()=>westy_case_log_case($pdo,(string)$w['id']));
    if (!$fresh) return;
    if ($v1Receipt !== null) westy_case_log_record_gap($pdo,$fresh,$v1Receipt);
    if ($fresh['remote_state']==='human_owned') westy_case_log_step($pdo,$fresh['id'],'handoff:'.$fresh['remote_version'],'handoff','A technician owns this case.',
        ['system'=>true,'occurred_at'=>$fresh['updated_at']]);
    westy_case_log_seal($pdo,$fresh);
}

/** Five recent terminal workflows with actual missing evidence, a checkpoint or a batch. */
function westy_case_log_recovery_cases(PDO $pdo): array
{
    $tid=tenant_require();
    return tenant_query($pdo,"SELECT w.* FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.updated_at>=?
            AND w.remote_state IN ('resolved','needs_human','human_owned','closed_no_action','closed_self_recovered') AND (
            w.log_sealed_seq IS NULL
            OR EXISTS (SELECT 1 FROM westy_case_log_entries e WHERE e.tenant_id=? AND e.case_id=w.id AND e.seq>w.log_sealed_seq)
            OR NOT EXISTS (SELECT 1 FROM westy_case_log_entries e WHERE e.tenant_id=? AND e.case_id=w.id AND e.seq=w.log_sealed_seq
                AND (e.step_key='log:full' OR e.step_key LIKE CONCAT('seal:',w.remote_version,':%')))
            OR (w.ticket_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM westy_case_log_outbox o WHERE o.tenant_id=? AND o.case_id=w.id AND o.action='log' AND o.last_seq=w.log_sealed_seq))
            OR (NOT EXISTS (SELECT 1 FROM westy_case_log_entries full_log WHERE full_log.tenant_id=? AND full_log.case_id=w.id AND full_log.step_key='log:full') AND (
                EXISTS (SELECT 1 FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
                    JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
                    WHERE s.tenant_id=? AND s.workflow_key=w.id AND j.status IN ('done','error','expired') AND j.finished_at IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM westy_case_log_entries e WHERE e.tenant_id=? AND e.case_id=w.id AND e.step_key=CONCAT('probe:',p.id)))
                OR EXISTS (SELECT 1 FROM westy_repair_attempts a JOIN automation_run_outcomes o ON o.automation_run_id=a.automation_run_id
                    WHERE a.tenant_id=? AND a.workflow_id=w.id AND o.terminal_at IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM westy_case_log_entries e WHERE e.tenant_id=? AND e.case_id=w.id AND e.step_key=CONCAT('outcome:',a.automation_run_id)))
            ))) ORDER BY COALESCE(w.log_sealed_at,w.created_at),w.id LIMIT 5",
            [$tid,gmdate('Y-m-d H:i:s',time()-7*86400),...array_fill(0,8,$tid)])->fetchAll(PDO::FETCH_ASSOC);
}

/** Recovery and delivery run even when the normal diagnostic worker no longer selects the case. */
function westy_case_log_tick(PDO $pdo,int $limit=5,?callable $sender=null): int
{
    $sent=0;
    try {
        $cases=westy_case_log_read($pdo,'tick',static fn()=>westy_case_log_recovery_cases($pdo));
        if ($cases===null) return 0;
        $limit=max(0,min(5,$limit));
        foreach ($cases as $w) westy_case_log_received($pdo,$w);
        for ($i=0;$i<$limit;$i++) {
            if (westy_case_log_deliver($pdo,$sender)!==true) break;
            $sent++;
        }
    } catch (WestyCaseLogTransactionLost $lost) {
        throw $lost;
    } catch (Throwable $e) { westy_case_log_error('tick'); }
    return $sent;
}

function westy_case_log_request(array $w,array $entries,?int $sealed,?string $hash,?string $event=null,?string $at=null): array
{
    return ['schema_version'=>4,'action'=>'log','event_key'=>$event??westy_workflow_uuid(),'workflow_key'=>$w['id'],
        'tenant_slug'=>$w['tenant_slug'],'customer_id'=>$w['customer_id'],'alert_key'=>'alert:'.(int)$w['alert_id'],
        'occurred_at'=>$at??gmdate('Y-m-d\TH:i:s\Z'),'first_seq'=>(int)$entries[0]['seq'],
        'entries'=>array_map('westy_case_log_wire_entry',$entries),'sealed_seq'=>$sealed,'log_sha256'=>$hash];
}

/** Caller holds the case lock and owns the transaction. Payload bytes are never re-created on retry. */
function westy_case_log_freeze(PDO $pdo,array $w,array $rows): void
{
    if (empty($w['ticket_id']) || empty($w['log_sealed_seq'])) return;
    $tid=tenant_require();
    $through=(int)tenant_query($pdo,"SELECT COALESCE(MAX(last_seq),0) FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? AND action='log'",[$tid,$w['id']])->fetchColumn();
    $pending=array_values(array_filter($rows,static fn(array $r):bool=>(int)$r['seq']>$through && (int)$r['seq']<=(int)$w['log_sealed_seq']));
    while ($pending) {
        $batch=[];$body='';$event=westy_workflow_uuid();$at=gmdate('Y-m-d\TH:i:s\Z');
        foreach (array_slice($pending,0,20) as $row) {
            $candidate=[...$batch,$row];$last=(int)$row['seq'];$sealed=$last===(int)$w['log_sealed_seq'];
            $raw=westy_case_log_json(westy_case_log_request($w,$candidate,$sealed?$last:null,$sealed?$w['log_sha256']:null,$event,$at));
            if (strlen($raw)>16384) break;
            $body=$raw;$batch=$candidate;
        }
        if (!$batch) throw new RuntimeException('case_log_batch_size');
        tenant_query($pdo,'INSERT INTO westy_case_log_outbox (tenant_id,case_id,event_key,action,first_seq,last_seq,payload) VALUES (?,?,?,?,?,?,?)',
            [$tid,$w['id'],$event,'log',$batch[0]['seq'],end($batch)['seq'],$body]);
        $pending=array_slice($pending,count($batch));
    }
}

function westy_case_log_receipt_valid(array $q,array $r,int $ticket,?string $priorSeal=null): bool
{
    $keys=['schema_version','ok','action','event_key','workflow_key','tenant_slug','customer_id','alert_key','ticket_id','receipt_id','replayed'];
    $keys=array_merge($keys,$q['action']==='log'?['stored_through','log_sha256']:['qa_state']);
    $actual=array_keys($r);sort($actual);sort($keys);
    if ($actual!==$keys || ($r['schema_version']??null)!==4 || ($r['ok']??null)!==true || !is_bool($r['replayed']??null)
        || ($r['ticket_id']??null)!==$ticket || ($r['receipt_id']??null)!==$q['event_key']) return false;
    foreach (['action','event_key','workflow_key','tenant_slug','customer_id','alert_key'] as $key) if (($r[$key]??null)!==$q[$key]) return false;
    if ($q['action']==='qa') return $r['qa_state']===$q['verdict'];
    return ($r['stored_through']??null)===(int)end($q['entries'])['seq'] && $r['log_sha256']===($q['log_sha256']??$priorSeal);
}

/** Fixed destination, existing HMAC preimage, no redirects. Preserve only bounded refusal codes. */
function westy_case_log_send(string $body): array
{
    if (!function_exists('curl_init')) return ['ok'=>false,'error'=>'transport_unavailable','http_status'=>0];
    $ch=curl_init('https://safeharbor.8westit.com/api/svc/westy_workflow.php');
    curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>$body,CURLOPT_HTTPHEADER=>westy_workflow_headers($body),
        CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
        CURLOPT_CONNECTTIMEOUT=>4,CURLOPT_TIMEOUT=>12]);
    $raw=curl_exec($ch);$http=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE);curl_close($ch);
    $r=is_string($raw) && strlen($raw)<=16384?westy_continuation_json($raw):null;
    if ($http>=200 && $http<300 && is_array($r)) return $r;
    $code=is_array($r) && count($r)===2 && ($r['ok']??null)===false && is_string($r['error']??null)
        && preg_match('/^[a-z][a-z0-9_]{0,79}$/D',$r['error'])?$r['error']:'transport_failed';
    return ['ok'=>false,'error'=>$code,'http_status'=>$http];
}

/** One batch per call; earlier pending or refused rows block later events for that case. */
function westy_case_log_deliver(PDO $pdo,?callable $sender=null,?int $now=null): ?bool
{
    return westy_case_log_atomic($pdo,'deliver',static function()use($pdo,$sender,$now):bool {
        $tid=tenant_require();
        $at=gmdate('Y-m-d H:i:s',$now);
        $o=tenant_query($pdo,"SELECT o.* FROM westy_case_log_outbox o WHERE o.tenant_id=? AND o.state='pending'
            AND (o.next_attempt_at IS NULL OR o.next_attempt_at<=?) AND NOT EXISTS
            (SELECT 1 FROM westy_case_log_outbox p WHERE p.tenant_id=? AND p.case_id=o.case_id AND p.id<o.id AND p.state<>'sent') ORDER BY o.id LIMIT 1",
            [$tid,$at,$tid])->fetch(PDO::FETCH_ASSOC);
        if (!$o) return false;
        $w=westy_case_log_case($pdo,$o['case_id'],true);
        $o=tenant_query($pdo,'SELECT * FROM westy_case_log_outbox WHERE tenant_id=? AND id=?'.westy_case_log_lock($pdo),[$tid,$o['id']])->fetch(PDO::FETCH_ASSOC);
        if ($o['state']!=='pending' || ($o['next_attempt_at']!==null && $o['next_attempt_at']>$at)) return false;
        $q=json_decode($o['payload'],true,32,JSON_THROW_ON_ERROR);$r=[];
        try { $r=$w && $w['ticket_id']!==null?($sender??'westy_case_log_send')($o['payload']):['ok'=>false,'error'=>'workflow_not_found','http_status'=>409]; }
        catch (Throwable $transport) {
            westy_case_log_check_failure($pdo, $transport);
            $r=['ok'=>false,'error'=>'transport_failed'];
        }
        $prior=tenant_query($pdo,"SELECT receipt_json FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? AND id<? AND action='log' AND state='sent' ORDER BY id DESC LIMIT 1",[$tid,$o['case_id'],$o['id']])->fetchColumn();
        $seal=$prior?json_decode($prior,true,32,JSON_THROW_ON_ERROR)['log_sha256']:null;
        if ($w && is_array($r) && westy_case_log_receipt_valid($q,$r,(int)$w['ticket_id'],$seal)) {
            tenant_query($pdo,"UPDATE westy_case_log_outbox SET state='sent',receipt_json=?,last_error=NULL,updated_at=? WHERE tenant_id=? AND id=?",[westy_case_log_json($r),gmdate('Y-m-d H:i:s',$now),$tid,$o['id']]);
        } else {
            $now??=time();
            $attempt=(int)$o['attempts']+1;
            $code=is_array($r) && is_string($r['error']??null) && preg_match('/^[a-z][a-z0-9_]{0,79}$/D',$r['error'])?$r['error']:'receipt_invalid';
            $permanent=$code!=='log_sequence_gap' && (in_array($r['http_status']??0,[409,422],true) || in_array($code,
                ['receipt_invalid','active_customer_binding_required','event_key_conflict','workflow_not_found','workflow_scope_conflict','ticket_customer_conflict','log_chain_mismatch','log_seal_mismatch','workflow_not_resolved','qa_already_recorded'],true));
            $expired=!$permanent && strtotime($q['occurred_at']) < $now-23*3600;
            tenant_query($pdo,'UPDATE westy_case_log_outbox SET state=?,attempts=?,next_attempt_at=?,last_error=?,updated_at=? WHERE tenant_id=? AND id=?',
                [$permanent || $expired?'refused':'pending',$attempt,gmdate('Y-m-d H:i:s',$now+min(900,60*$attempt)),
                 $expired?'expired':$code,gmdate('Y-m-d H:i:s',$now),$tid,$o['id']]);
        }
        return true;
    });
}

function westy_case_qa_request(array $w,string $verdict,string $reason,string $evidence,?string $event=null,?string $at=null): array
{
    return ['schema_version'=>4,'action'=>'qa','event_key'=>$event??westy_workflow_uuid(),'workflow_key'=>$w['id'],
        'tenant_slug'=>$w['tenant_slug'],'customer_id'=>$w['customer_id'],'alert_key'=>'alert:'.(int)$w['alert_id'],
        'occurred_at'=>$at??gmdate('Y-m-d\TH:i:s\Z'),'verdict'=>$verdict,'reason_code'=>$reason,
        'log_sha256'=>$w['log_sha256'],'evidence_sha256'=>$evidence];
}

/** The Supervisor queues QA against the original sealed proof. */
function westy_case_qa_enqueue(PDO $pdo,array $w,string $verdict,string $reasonCode): ?bool
{
    return westy_case_log_atomic($pdo,'qa',static function()use($pdo,$w,$verdict,$reasonCode):bool {
        if (!in_array($verdict,['passed','fault_zero','void'],true) || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D',$reasonCode)) throw new InvalidArgumentException('case_qa_invalid');
        $w=westy_case_log_case($pdo,(string)$w['id'],true);
        if (!$w || $w['remote_state']!=='resolved' || !$w['ticket_id'] || !$w['log_sealed_seq']) return false;
        if ($w['qa_state']===$verdict) return true;
        if ($w['qa_state']!==null && $w['qa_state']!=='pending' && !($w['qa_state']==='passed' && $verdict==='void')) return false;
        $rows=westy_case_log_rows($pdo,$w['id']);
        if (!westy_case_log_verify($w['id'],$rows,(int)$w['log_sealed_seq'],$w['log_sha256']) || (int)end($rows)['seq']!==(int)$w['log_sealed_seq']) return false;
        // The v1 resolve proof is what Safeharbor stores as workflow evidence. Do not substitute
        // a probe-output or a later outcome hash merely because it is the last non-null hash.
        $evidence=null;
        foreach ($rows as $r) if ($r['kind']==='verify' && str_starts_with($r['step_key'],'event:') && $r['evidence_sha256']!==null) $evidence=$r['evidence_sha256'];
        if ($evidence===null) return false;
        westy_case_log_freeze($pdo,$w,$rows);
        $q=westy_case_qa_request($w,$verdict,$reasonCode,$evidence);
        tenant_query($pdo,'INSERT INTO westy_case_log_outbox (tenant_id,case_id,event_key,action,payload) VALUES (?,?,?,?,?)',
            [tenant_require(),$w['id'],$q['event_key'],'qa',westy_case_log_json($q)]);
        tenant_query($pdo,'UPDATE westy_alert_workflows SET qa_state=? WHERE tenant_id=? AND id=?',[$verdict,tenant_require(),$w['id']]);
        return true;
    });
}

/** The caller owns the session lock. Pre-S6 installations keep their existing retry behavior. */
function westy_case_log_lost_retries(PDO $pdo,int $sid,bool $lost,?int $now=null):int
{
    $tid=tenant_require();
    $key='session:'.$sid;
    try{
        // Probe the session key before using the S6 upsert. Older schemas have no counter table.
        $readCount=static fn()=>tenant_query($pdo,"SELECT retry_count FROM ai_supervisor_actions
            WHERE tenant_id=? AND kind='lost_retry' AND trigger_key=?",[$tid,$key])->fetchColumn();
        $count=$readCount();
        if(!$lost){
            if($count!==false){
                tenant_query($pdo,"DELETE FROM ai_supervisor_actions WHERE tenant_id=? AND kind='lost_retry' AND trigger_key=?",[$tid,$key]);
            }
            return 0;
        }
        // An older held session can re-enter the queue with its former capped counter.
        tenant_query($pdo,"INSERT INTO ai_supervisor_actions(tenant_id,kind,trigger_key,detail,retry_count,created_at)
            VALUES(?,'lost_retry',?,'{}',1,?) ON DUPLICATE KEY UPDATE retry_count=CASE WHEN retry_count>=? THEN 1 ELSE retry_count+1 END",
            [$tid,$key,gmdate('Y-m-d H:i:s',$now),WESTY_CASE_LOG_LOST_RETRY_CAP]);
        return (int)$readCount();
    }catch(PDOException $error){
        require_once __DIR__.'/westy_stop.php';
        if(westy_stop_missing_table($pdo,$error))return 0;
        error_log('[milepost] case_log_retry_counter_unavailable');
        return 0;
    }
}

/** Commit the tenth loss and its operator hold together. A failed hold leaves the previous count. */
function westy_case_log_hold_after_loss(PDO $pdo,int $sid,?int $now=null):bool
{
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$sid,$now):bool{
        if(westy_case_log_lost_retries($pdo,$sid,true,$now)<WESTY_CASE_LOG_LOST_RETRY_CAP)return false;
        westy_workflow_hold($pdo,$sid);
        return true;
    });
}

/** Read-only view also works for an archived session after the workflow row was reset away. */
function westy_case_log_timeline(PDO $pdo,int $session): ?array
{
    try {
        return westy_case_log_read($pdo,'timeline',static function()use($pdo,$session):?array {
            $s=tenant_query($pdo,'SELECT workflow_key FROM westy_diag_sessions WHERE tenant_id=? AND id=?',[tenant_require(),$session])->fetch(PDO::FETCH_ASSOC);
            if (!$s || !$s['workflow_key']) return null;
            $rows=westy_case_log_rows($pdo,$s['workflow_key']);$w=westy_case_log_case($pdo,$s['workflow_key']);
            $seq=isset($w['log_sealed_seq'])?(int)$w['log_sealed_seq']:null;$seal=$w['log_sha256']??null;
            if ($w===null) {
                $raw=tenant_query($pdo,"SELECT payload FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? AND action='log' ORDER BY last_seq DESC LIMIT 1",
                    [tenant_require(),$s['workflow_key']])->fetchColumn();
                if (is_string($raw)) {
                    $checkpoint=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
                    $seq=$checkpoint['sealed_seq'];$seal=$checkpoint['log_sha256'];
                }
            }
            return ['rows'=>$rows,'workflow_exists'=>$w!==null,'sealed_seq'=>$seq,'log_sha256'=>$seal,
                'matches'=>westy_case_log_verify($s['workflow_key'],$rows,$seq,$seal)];
        });
    } catch (WestyCaseLogTransactionLost $lost) {
        throw $lost;
    } catch (Throwable $e) { westy_case_log_error('timeline');return null; }
}

function westy_case_log_render(?array $view): string
{
    if ($view===null) return '';
    $html='<section class="card"><h3>Work log</h3>';
    if (!$view['rows']) $html.='<p class="muted">No work log entries yet.</p>';
    else $html.='<ol>';
    foreach ($view['rows'] as $r) {
        $actor=match($r['actor_type']){'user'=>'Technician','ai_staff'=>str_contains($r['actor_key'],':scribe:')?'Scribe':'AI staff',default=>'Milepost'};
        $html.='<li><p class="muted small">'.e($r['occurred_at']).' UTC · '.e(ucfirst($r['kind'])).' · '.e($actor).'</p><p>'.e($r['summary']).'</p></li>';
    }
    if ($view['rows']) $html.='</ol>';
    if ($view['sealed_seq']!==null) $html.='<p>Seal '.e($view['matches']?'matches':'does not match').'</p><p class="muted small">'.e((string)$view['sealed_seq']).' steps · '.e($view['log_sha256']).'</p>';
    elseif (!$view['matches']) $html.='<p>Work log does not match its recorded hashes.</p>';
    elseif ($view['workflow_exists']) $html.='<p class="muted">Not sealed yet. The log is sealed when the case ends.</p>';
    else $html.='<p class="muted">No retained seal is available for this session.</p>';
    return $html.'</section>';
}
