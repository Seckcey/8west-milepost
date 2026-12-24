<?php
/**
 * Milepost — alert delivery + offline sweep (Phase 2 Step 3).
 *
 * Three jobs, run every minute so MTTA stays low:
 *   1) Offline sweep — open an 'offline' alert for any non-archived agent unseen for >= the
 *      configured window, and resolve it when the agent checks back in. (Threshold breaches are
 *      detected in real time inside metrics_snapshot.php; "offline" has no sample, so it is swept
 *      here from agents.last_seen_at.)
 *   2) Drain the alert_deliveries outbox — send pending email notifications via lib/mailer.php,
 *      with exponential backoff and a per-delivery attempt cap. Detection only ENQUEUES; this is
 *      the only place mail is sent, so a slow mail server never touches the metrics hot path.
 *   3) Drain the separate SNMP network-alert outbox when its independent exact gate is on. These
 *      rows never inherit endpoint maintenance, reminder, dependency or automation hooks. Their
 *      `svc` channel is the only way a network incident becomes a helpdesk ticket, and it passes
 *      the same admission, pause and mute checks as their email and webhook channels.
 *
 * CLI-ONLY (refuses any web request) — it takes no auth and must never be reachable over HTTP.
 * Endpoint work is gated by config.php `alerts.enabled`; a disabled pass still terminalizes any
 * pending network-alert deliveries before returning so re-enablement cannot release stale work.
 *
 * cPanel cron (every minute):
 *    * * * * * /usr/local/bin/php /home/<acct>/public_html/8westit/webapp/portal/cron/alerts_dispatch.php >/dev/null 2>&1
 */
declare(strict_types=1);
$mpHeartbeat = null;
if (PHP_SAPI === 'cli' && !(defined('MP_ALERTS_DISPATCH_SEAM_ONLY') && MP_ALERTS_DISPATCH_SEAM_ONLY === true)
    && is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('alerts_dispatch', 60);
}

if (!defined('MP_ALERTS_DISPATCH_SEAM_ONLY')) {
    require_once __DIR__ . '/../lib/feature_customer_scope.php';
}

// The DB isolation harness copies this cron into a disposable portal tree and injects its own
// bootstrap. Keep that seam pure; production still loads the real workflow helper before dispatch.
if (!defined('MP_ALERTS_DISPATCH_SEAM_ONLY') && is_file(__DIR__ . '/../lib/alert_workflow.php')) {
    require_once __DIR__ . '/../lib/alert_workflow.php';
}
if (!function_exists('alert_workflow_mute_reason')) {
    function alert_workflow_mute_reason(PDO $pdo, int $tenantId, string $source, int $sourceId, string $now): ?string
    { return null; }
}

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Forbidden: this maintenance script is CLI-only.\n");
}

/**
 * Lock, send, and terminally update one pending alert delivery under the tenant lifecycle lock.
 * The two transport callables are injectable so the real InnoDB ordering can be proven without
 * making a network call or running the cron driver.
 *
 * @param array<string,mixed> $candidate
 * @param callable(string,string,string,?string&):bool $webhookSender
 * @param callable(array,string,string,?string&):bool $mailSender
 */
function mp_alert_dispatch_candidate(
    PDO $pdo,
    int $tenantId,
    array $candidate,
    string $now,
    int $nowTs,
    int $maxTry,
    string $base,
    callable $webhookSender,
    callable $mailSender
): ?string {
    return mp_active_tenant_write(
        $pdo,
        $tenantId,
        static function (PDO $transactionPdo) use (
            $tenantId,
            $candidate,
            $now,
            $nowTs,
            $maxTry,
            $base,
            $webhookSender,
            $mailSender
        ): ?string {
            $lock = tenant_prepare($transactionPdo,
                "SELECT id, attempts FROM alert_deliveries
                  WHERE id = ? AND tenant_id = ? AND status='pending'
                    AND (next_try_at IS NULL OR next_try_at <= ?)
                  FOR UPDATE",
                $tenantId
            );
            $lock->execute([(int)$candidate['id'], $tenantId, $now]);
            $current = $lock->fetch();
            if (!is_array($current)) return null;

            // A queued candidate can outlive archiving or a tenant/device reassignment. Read
            // current ownership under lock, before invoking either external transport.
            $device = tenant_prepare($transactionPdo,
                'SELECT ag.is_archived FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id
                   JOIN agents ag ON ag.id=a.agent_id
                  WHERE d.id=? AND d.tenant_id=? AND ag.tenant_id=? FOR UPDATE', $tenantId
            );
            $device->execute([(int)$candidate['id'], $tenantId, $tenantId]);
            $archived = $device->fetchColumn();
            if ($archived === false || (int)$archived !== 0) {
                $skip = tenant_prepare($transactionPdo,
                    "UPDATE alert_deliveries SET status='skipped',last_error=? WHERE id=? AND tenant_id=? AND status='pending'", $tenantId);
                $skip->execute(['Device retired or ownership changed', (int)$candidate['id'], $tenantId]);
                return 'skipped';
            }

            $muteReason = alert_workflow_mute_reason($transactionPdo, $tenantId, 'endpoint', (int)$candidate['alert_id'], $now);
            if ($muteReason !== null) {
                $skip = tenant_prepare($transactionPdo,
                    "UPDATE alert_deliveries SET status='skipped',last_error=? WHERE id=? AND tenant_id=? AND status='pending'",
                    $tenantId);
                $skip->execute([$muteReason,(int)$candidate['id'],$tenantId]);
                return 'skipped';
            }

            if (maintenance_active_for_agent((int)$candidate['agent_id'], $nowTs)) return 'held';

            [$subject, $body] = alert_email_render($candidate, (string)$candidate['event'], $base);
            $channel = (string)$candidate['channel'];
            $err = null; $ok = false;
            try {
                if ($channel === 'webhook') {
                    $ok = $webhookSender((string)$candidate['target'], $subject, $body, $err);
                } else {
                    $to = array_values(array_filter(
                        array_map('trim', explode(',', (string)$candidate['target'])),
                        'strlen'
                    ));
                    if (!$to) {
                        $skip = tenant_prepare($transactionPdo,
                            "UPDATE alert_deliveries SET status='skipped', last_error=?
                              WHERE id=? AND tenant_id=? AND status='pending'",
                            $tenantId
                        );
                        $skip->execute(['no recipients', (int)$candidate['id'], $tenantId]);
                        return 'skipped';
                    }
                    $ok = $mailSender($to, $subject, $body, $err);
                }
            } catch (Throwable $e) {
                $ok = false; $err = $e->getMessage();
            }

            if ($ok) {
                $mark = tenant_prepare($transactionPdo,
                    "UPDATE alert_deliveries
                        SET status='sent', sent_at=?, attempts=attempts+1, last_error=''
                      WHERE id=? AND tenant_id=? AND status='pending'",
                    $tenantId
                );
                $mark->execute([gmdate('Y-m-d H:i:s'), (int)$candidate['id'], $tenantId]);
                return 'sent';
            }

            $attempts = (int)$current['attempts'] + 1;
            if ($attempts >= $maxTry) {
                $mark = tenant_prepare($transactionPdo,
                    "UPDATE alert_deliveries
                        SET status='failed', attempts=attempts+1, last_error=?
                      WHERE id=? AND tenant_id=? AND status='pending'",
                    $tenantId
                );
                $mark->execute([mb_substr((string)$err, 0, 255), (int)$candidate['id'], $tenantId]);
                return 'failed';
            }

            $delay = min(1800, 60 * (2 ** min($attempts, 5)));
            $next = gmdate('Y-m-d H:i:s', time() + $delay);
            $mark = tenant_prepare($transactionPdo,
                "UPDATE alert_deliveries
                    SET attempts=attempts+1, last_error=?, next_try_at=?
                  WHERE id=? AND tenant_id=? AND status='pending'",
                $tenantId
            );
            $mark->execute([mb_substr((string)$err, 0, 255), $next, (int)$candidate['id'], $tenantId]);
            return 'retry';
        }
    );
}

/**
 * Deliver one admitted `svc` row. The incident's ticket event is frozen into the signed helpdesk
 * outbox and the delivery row is settled in the caller's tenant transaction, so neither can exist
 * without the other. "sent" means that outbox now owns the event: cron/svc_dispatch.php posts it
 * and retries from there. A ticket that cannot be built is settled as failed, never thrown: a
 * throw would roll back, leave the row pending, and stop this tenant's pass at it every minute.
 */
function mp_network_dispatch_ticket(
    PDO $pdo, int $tenantId, int $deliveryId, int $incidentId, string $event, bool $rules
): string {
    if (!$pdo->inTransaction() || $tenantId !== tenant_require())
        throw new TenantLifecycleInvalid('Network ticket delivery requires its tenant transaction');
    $settle = $rules
        ? tenant_prepare($pdo, "UPDATE network_rule_deliveries SET status=?,sent_at=?,attempts=attempts+?,last_error=?
              WHERE tenant_id=? AND id=? AND status='pending'", $tenantId)
        : tenant_prepare($pdo, "UPDATE network_alert_deliveries SET status=?,sent_at=?,attempts=attempts+?,last_error=?
              WHERE tenant_id=? AND id=? AND status='pending'", $tenantId);
    $finish = static function (string $status, string $error = '') use ($settle, $tenantId, $deliveryId): string {
        $settle->execute([$status, $status === 'sent' ? gmdate('Y-m-d H:i:s') : null,
            $status === 'skipped' ? 0 : 1, $error, $tenantId, $deliveryId]);
        if ($settle->rowCount() !== 1) throw new RuntimeException('Network ticket delivery lost its pending row');
        return $status;
    };
    if (!snmp_network_ticket_enabled($pdo)) return $finish('skipped', 'Ticket delivery is disabled');

    $query = $rules
        ? tenant_prepare($pdo, 'SELECT ra.id,ra.severity,ra.opened_at,ra.resolved_at,ra.rule_kind,ra.direction,ra.if_index,
                  ra.opened_value,ra.threshold_snapshot,nd.sys_name,c.name AS client_name,c.suite_customer_id,
                  (SELECT da.ip_address FROM network_device_addresses da
                    WHERE da.tenant_id=ra.tenant_id AND da.device_id=ra.device_id
                    ORDER BY da.is_primary DESC,da.id LIMIT 1) AS ip_address
             FROM network_rule_alerts ra
             JOIN network_devices nd ON nd.tenant_id=ra.tenant_id AND nd.id=ra.device_id
             JOIN clients c ON c.tenant_id=nd.tenant_id AND c.id=nd.client_id
            WHERE ra.tenant_id=? AND ra.id=?', $tenantId)
        : tenant_prepare($pdo, 'SELECT na.id,na.severity,na.opened_at,na.resolved_at,na.last_failure_code,
                  na.last_consecutive_failures,nd.sys_name,c.name AS client_name,c.suite_customer_id,
                  (SELECT nda.ip_address FROM network_device_addresses nda
                    WHERE nda.tenant_id=na.tenant_id AND nda.device_id=na.device_id
                    ORDER BY nda.is_primary DESC,nda.id LIMIT 1) AS ip_address
             FROM network_alerts na
             JOIN network_devices nd ON nd.tenant_id=na.tenant_id AND nd.id=na.device_id
             JOIN clients c ON c.tenant_id=nd.tenant_id AND c.id=nd.client_id
            WHERE na.tenant_id=? AND na.id=?', $tenantId);
    $query->execute([$tenantId, $incidentId]);
    $row = $query->fetch();
    $source = $rules ? 'network_rule_alert' : 'network_alert';
    $wireEvent = ['open' => 'opened', 'resolve' => 'resolved'][$event] ?? '';
    $payload = is_array($row) ? svc_build_network_payload($source, $row, $wireEvent) : null;
    $json = $payload === null ? false : json_encode($payload, JSON_UNESCAPED_SLASHES);
    if ($json === false) return $finish('failed', 'Ticket data was not valid');
    tenant_query($pdo,
        'INSERT INTO svc_outbox (tenant_id,source,alert_id,event,payload_json,max_attempts,next_attempt_at)
         VALUES (?,?,?,?,?,?,?)',
        [$tenantId, $source, $incidentId, $wireEvent, $json, SVC_MAX_ATTEMPTS_DEFAULT, gmdate('Y-m-d H:i:s')],
        $tenantId);
    return $finish('sent');
}

/** Lock, deliver, and update one SNMP network-alert outbox row under the tenant lifecycle lock. */
function mp_network_alert_dispatch_candidate(
    PDO $pdo,
    int $tenantId,
    array $candidate,
    string $now,
    int $maxTry,
    string $base,
    callable $webhookSender,
    callable $mailSender,
    ?array $admission = null
): ?string {
    $maxTry = max(1, min(1000, $maxTry));
    return mp_active_tenant_write(
        $pdo,
        $tenantId,
        static function (PDO $transactionPdo) use (
            $tenantId,$candidate,$now,$maxTry,$base,$webhookSender,$mailSender,$admission
        ): ?string {
            $lock = tenant_prepare(
                $transactionPdo,
                "SELECT d.id,d.attempts,d.network_alert_id,d.event,d.channel,d.target FROM network_alert_deliveries d
                  WHERE d.id=? AND d.tenant_id=? AND d.status='pending'
                    AND (d.next_try_at IS NULL OR d.next_try_at<=?) FOR UPDATE",
                $tenantId
            );
            $lock->execute([(int)$candidate['id'],$tenantId,$now]);
            $current=$lock->fetch();
            if(!is_array($current))return null;
            // The locked row, not the earlier unlocked scan, names the incident, event and channel.
            $candidate=$current+$candidate;

            $admitted=snmp_network_delivery_admitted($transactionPdo,$tenantId,(int)$candidate['network_alert_id'],
                (string)$candidate['event'],false,$admission,new DateTimeImmutable($now,new DateTimeZone('UTC')),
                (string)$candidate['channel']);
            if($admitted===null){
                $hold=tenant_prepare($transactionPdo,"UPDATE network_alert_deliveries SET next_try_at=?,
                    last_error=? WHERE tenant_id=? AND id=? AND status='pending'",$tenantId);
                $hold->execute([(new DateTimeImmutable($now,new DateTimeZone('UTC')))->modify('+60 seconds')->format('Y-m-d H:i:s'),
                    $candidate['channel']==='svc'?'Waiting for SNMP admission or for the ticket opening':'SNMP admission temporarily unreadable',
                    $tenantId,(int)$candidate['id']]);return 'held';
            }
            if($admitted===false){
                $skip=tenant_prepare($transactionPdo,"UPDATE network_alert_deliveries SET status='skipped',
                    last_error='Outside the current SNMP alerts admission' WHERE tenant_id=? AND id=? AND status='pending'",$tenantId);
                $skip->execute([$tenantId,(int)$candidate['id']]);return 'skipped';
            }

            $muteReason=alert_workflow_mute_reason($transactionPdo,$tenantId,'network',(int)$candidate['network_alert_id'],$now);
            if($muteReason!==null){$skip=tenant_prepare($transactionPdo,
                "UPDATE network_alert_deliveries SET status='skipped',last_error=? WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
                $skip->execute([$muteReason,(int)$candidate['id'],$tenantId]);return'skipped';}

            if($candidate['channel']==='svc')return mp_network_dispatch_ticket($transactionPdo,$tenantId,
                (int)$candidate['id'],(int)$candidate['network_alert_id'],(string)$candidate['event'],false);

            [$subject,$body]=snmp_network_alert_email_render($candidate,(string)$candidate['event'],$base);
            $channel=(string)$candidate['channel'];$err=null;$ok=false;
            try{
                if($channel==='webhook'){
                    $ok=$webhookSender((string)$candidate['target'],$subject,$body,$err);
                }else{
                    $to=array_values(array_filter(array_map('trim',explode(',',(string)$candidate['target'])),'strlen'));
                    if($to===[]){
                        $skip=tenant_prepare($transactionPdo,
                            "UPDATE network_alert_deliveries d SET d.status='skipped',d.last_error=?
                              WHERE d.id=? AND d.tenant_id=? AND d.status='pending'",$tenantId);
                        $skip->execute(['no recipients',(int)$candidate['id'],$tenantId]);
                        return'skipped';
                    }
                    $ok=$mailSender($to,$subject,$body,$err);
                }
            }catch(Throwable$e){$ok=false;$err=$e->getMessage();}

            if($ok){
                $mark=tenant_prepare($transactionPdo,
                    "UPDATE network_alert_deliveries d
                        SET d.status='sent',d.sent_at=?,d.attempts=LEAST(d.attempts+1,1000),d.last_error=''
                      WHERE d.id=? AND d.tenant_id=? AND d.status='pending'",$tenantId);
                $mark->execute([gmdate('Y-m-d H:i:s'),(int)$candidate['id'],$tenantId]);
                return'sent';
            }
            $attempts=(int)$current['attempts']+1;
            if($attempts>=$maxTry){
                $mark=tenant_prepare($transactionPdo,
                    "UPDATE network_alert_deliveries d
                        SET d.status='failed',d.attempts=LEAST(d.attempts+1,1000),d.last_error=?
                      WHERE d.id=? AND d.tenant_id=? AND d.status='pending'",$tenantId);
                $mark->execute([mb_substr((string)$err,0,255),(int)$candidate['id'],$tenantId]);
                return'failed';
            }
            $delay=min(1800,60*(2**min($attempts,5)));
            $next=gmdate('Y-m-d H:i:s',time()+$delay);
            $mark=tenant_prepare($transactionPdo,
                "UPDATE network_alert_deliveries d
                    SET d.attempts=LEAST(d.attempts+1,1000),d.last_error=?,d.next_try_at=?
                  WHERE d.id=? AND d.tenant_id=? AND d.status='pending'",$tenantId);
            $mark->execute([mb_substr((string)$err,0,255),$next,(int)$candidate['id'],$tenantId]);
            return'retry';
        }
    );
}

/** Apply the independent SNMP-alert kill switch to already-enqueued network deliveries. */
function mp_network_alert_dispatch_disabled_sweep(PDO $pdo, int $tenantId): int
{
    return mp_active_tenant_write(
        $pdo,
        $tenantId,
        static function (PDO $transactionPdo) use ($tenantId): int {
            $skip = tenant_prepare(
                $transactionPdo,
                "UPDATE network_alert_deliveries d
                    SET d.status='skipped',d.last_error='Stopped because SNMP network alerts are disabled'
                  WHERE d.tenant_id=? AND d.status='pending'",
                $tenantId
            );
            $skip->execute([$tenantId]);
            return $skip->rowCount();
        }
    );
}

/** Lock, deliver, and update one typed SNMP network-rule outbox row. */
function mp_network_rule_dispatch_candidate(
    PDO$pdo,int$tenantId,array$candidate,string$now,int$maxTry,string$base,
    callable$webhookSender,callable$mailSender,?array$admission=null
): ?string {
    $maxTry=max(1,min(1000,$maxTry));
    return mp_active_tenant_write($pdo,$tenantId,
        static function(PDO$tx)use($tenantId,$candidate,$now,$maxTry,$base,$webhookSender,$mailSender,$admission):?string{
            $lock=tenant_prepare($tx,"SELECT id,attempts,network_rule_alert_id,event,channel,target FROM network_rule_deliveries
                WHERE id=? AND tenant_id=? AND status='pending'
                  AND (next_try_at IS NULL OR next_try_at<=?) FOR UPDATE",$tenantId);
            $lock->execute([(int)$candidate['id'],$tenantId,$now]);$current=$lock->fetch();
            if(!is_array($current))return null;
            // The locked row, not the earlier unlocked scan, names the incident, event and channel.
            $candidate=$current+$candidate;
            $admitted=snmp_network_delivery_admitted($tx,$tenantId,(int)$candidate['network_rule_alert_id'],
                (string)$candidate['event'],true,$admission,new DateTimeImmutable($now,new DateTimeZone('UTC')),
                (string)$candidate['channel']);
            if($admitted===null){
                $hold=tenant_prepare($tx,"UPDATE network_rule_deliveries SET next_try_at=?,
                    last_error=? WHERE tenant_id=? AND id=? AND status='pending'",$tenantId);
                $hold->execute([(new DateTimeImmutable($now,new DateTimeZone('UTC')))->modify('+60 seconds')->format('Y-m-d H:i:s'),
                    $candidate['channel']==='svc'?'Waiting for SNMP admission or for the ticket opening':'SNMP admission temporarily unreadable',
                    $tenantId,(int)$candidate['id']]);return 'held';
            }
            if($admitted===false){
                $skip=tenant_prepare($tx,"UPDATE network_rule_deliveries SET status='skipped',
                    last_error='Outside the current SNMP rules admission' WHERE tenant_id=? AND id=? AND status='pending'",$tenantId);
                $skip->execute([$tenantId,(int)$candidate['id']]);return 'skipped';
            }
            $muteReason=alert_workflow_mute_reason($tx,$tenantId,'network_rule',(int)$candidate['network_rule_alert_id'],$now);
            if($muteReason!==null){$skip=tenant_prepare($tx,"UPDATE network_rule_deliveries SET status='skipped',last_error=?
                WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
                $skip->execute([$muteReason,(int)$candidate['id'],$tenantId]);return'skipped';}
            if($candidate['channel']==='svc')return mp_network_dispatch_ticket($tx,$tenantId,
                (int)$candidate['id'],(int)$candidate['network_rule_alert_id'],(string)$candidate['event'],true);
            [$subject,$body]=snmp_network_rule_email_render($candidate,(string)$candidate['event'],$base);
            $channel=(string)$candidate['channel'];$err=null;$ok=false;
            try{
                if($channel==='webhook')$ok=$webhookSender((string)$candidate['target'],$subject,$body,$err);
                else{
                    $to=array_values(array_filter(array_map('trim',explode(',',(string)$candidate['target'])),'strlen'));
                    if($to===[]){$skip=tenant_prepare($tx,"UPDATE network_rule_deliveries
                        SET status='skipped',last_error='no recipients'
                        WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
                        $skip->execute([(int)$candidate['id'],$tenantId]);return'skipped';}
                    $ok=$mailSender($to,$subject,$body,$err);
                }
            }catch(Throwable$e){$ok=false;$err=$e->getMessage();}
            if($ok){$mark=tenant_prepare($tx,"UPDATE network_rule_deliveries SET status='sent',sent_at=?,
                    attempts=LEAST(attempts+1,1000),last_error=''
                WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
                $mark->execute([gmdate('Y-m-d H:i:s'),(int)$candidate['id'],$tenantId]);return'sent';}
            $attempts=(int)$current['attempts']+1;
            if($attempts>=$maxTry){$mark=tenant_prepare($tx,"UPDATE network_rule_deliveries
                    SET status='failed',attempts=LEAST(attempts+1,1000),last_error=?
                WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
                $mark->execute([mb_substr((string)$err,0,255),(int)$candidate['id'],$tenantId]);return'failed';}
            $delay=min(1800,60*(2**min($attempts,5)));$next=gmdate('Y-m-d H:i:s',time()+$delay);
            $mark=tenant_prepare($tx,"UPDATE network_rule_deliveries SET attempts=LEAST(attempts+1,1000),
                    last_error=?,next_try_at=? WHERE id=? AND tenant_id=? AND status='pending'",$tenantId);
            $mark->execute([mb_substr((string)$err,0,255),$next,(int)$candidate['id'],$tenantId]);return'retry';
        }
    );
}

function mp_network_rule_dispatch_disabled_sweep(PDO$pdo,int$tenantId): int
{
    return mp_active_tenant_write($pdo,$tenantId,
        static function(PDO$tx)use($tenantId):int{
            $skip=tenant_prepare($tx,"UPDATE network_rule_deliveries SET status='skipped',
                last_error='Stopped because SNMP network rules are disabled'
                WHERE tenant_id=? AND status='pending'",$tenantId);
            $skip->execute([$tenantId]);return$skip->rowCount();
        }
    );
}

/** Recheck due-ness after acquiring the same lock as enqueue; overlapping cron runs remind once. */
function mp_alert_remind_candidate(PDO $pdo, int $tenantId, int $alertId, array $rcfg, int $nowTs): bool
{
    return mp_active_tenant_write($pdo, $tenantId, static function (PDO $tx) use ($tenantId, $alertId, $rcfg, $nowTs): bool {
        $st = $tx->prepare("SELECT a.id,a.agent_id,a.severity,UNIX_TIMESTAMP(a.opened_at) AS opened_ts
            FROM alerts a JOIN agents ag ON ag.id=a.agent_id
            WHERE a.id=? AND a.status='open' AND ag.tenant_id=? AND ag.is_archived=0 FOR UPDATE");
        $st->execute([$alertId, $tenantId]);
        $alert = $st->fetch(PDO::FETCH_ASSOC);
        if (!$alert || !mp_reminder_severity_match((string)$alert['severity'], $rcfg)) return false;
        if (maintenance_active_for_agent((int)$alert['agent_id'], $nowTs)
            || alert_dependency_reason($tx, (int)$alert['agent_id']) !== null) return false;
        $last = tenant_prepare($tx, "SELECT UNIX_TIMESTAMP(MAX(d.created_at)) FROM alert_deliveries d
            JOIN alerts a ON a.id=d.alert_id WHERE d.alert_id=? AND d.tenant_id=? AND d.event='open'
              AND d.created_at > DATE_ADD(a.opened_at, INTERVAL 2 MINUTE)", $tenantId);
        $last->execute([$alertId, $tenantId]);
        $lastTs = $last->fetchColumn();
        if (!mp_reminder_due((int)$alert['opened_ts'], $lastTs === null || $lastTs === false ? null : (int)$lastTs, $rcfg, $nowTs)) return false;
        alert_enqueue($tx, $alertId, 'open', mp_reminder_tier_recipients((int)$alert['opened_ts'], $nowTs, $rcfg));
        return true;
    });
}

if (defined('MP_ALERTS_DISPATCH_SEAM_ONLY') && MP_ALERTS_DISPATCH_SEAM_ONLY === true) return;

require_once __DIR__ . '/../lib/alerts.php';
require_once __DIR__ . '/../lib/mailer.php';
require_once __DIR__ . '/../lib/webhook.php';
require_once __DIR__ . '/../lib/alert_reminders.php';   // pure reminder decisions (DEFAULT OFF)
require_once __DIR__ . '/../lib/baseline.php';          // pure baseline statistics (Phase 2.3)
require_once __DIR__ . '/../lib/baseline_alerts.php';   // pure baseline-alert decisions (DEFAULT OFF)
require_once __DIR__ . '/../lib/snmp_network_alerts.php';
require_once __DIR__ . '/../lib/snmp_network_rules.php';

$line = static function (string $s): void { fwrite(STDOUT, '[' . gmdate('Y-m-d H:i:s') . "Z] $s\n"); };

$alertsOn = alerts_enabled();
if (!$alertsOn) {
    $line('alerts disabled — endpoint work skipped; network outbox cleanup only.');
}

try {
    $pdo = db();
} catch (Throwable $e) {
    $line('tenant fan-out FAILED: internal_error=1');
    $mpHeartbeat?->finish(1); exit(1);
}
$now = gmdate('Y-m-d H:i:s');

$a     = cfg('alerts', []);
$nowTs = strtotime($now . ' UTC');

/* ── Phase 7 / Slice B: the per-tenant loop. Every sweep below runs once per ACTIVE tenant,
      bound via tenant_scope(), with its driving reads bounded to that tenant — a suspended or
      closed tenant gets no cron work at all (the suspension semantics pinned on
      mp_active_tenants()). With exactly one active tenant the loop visits tenant 1 once and every
      predicate matches every row: today's run, byte-identical. Engine tuning (max_attempts,
      reminder/baseline config) stays GLOBAL config; only recipients are per-tenant (resolved at
      enqueue time from the alert's lineage tenant — see mp_alert_recipients). ─────────────────── */
try {
$tenantRun = mp_run_active_tenants($pdo, function () use ($pdo, $now, $a, $nowTs, $line, $alertsOn): void {
$tenantFailures = 0;
$networkSchemaAvailable = snmp_network_alerts_schema_available($pdo);
$networkAlertsOn = $networkSchemaAvailable && snmp_network_alerts_enabled();
/* Unlike presentation probes, an outbox drain must distinguish genuine pre-migration absence from
   partial schema or metadata failure. The latter aborts this tenant pass instead of reporting a
   successful cleanup that never happened. */
$networkRuleSchemaAvailable = snmp_network_rules_lifecycle_schema_present($pdo);
$networkRulesOn = $networkRuleSchemaAvailable && snmp_network_rules_enabled();

/* Apply the independent SNMP kill switch before endpoint work. A failure in the endpoint engine
   must never leave disabled network deliveries eligible for a later send. */
if ($networkSchemaAvailable && !$networkAlertsOn) {
    $networkSkipped = mp_network_alert_dispatch_disabled_sweep($pdo, tenant_require());
    $line("network outbox: disabled skipped={$networkSkipped}");
}
if ($networkRuleSchemaAvailable && !$networkRulesOn) {
    $networkRuleSkipped=mp_network_rule_dispatch_disabled_sweep($pdo,tenant_require());
    $line("network rule outbox: disabled skipped={$networkRuleSkipped}");
}

if (!$alertsOn) {
    if (!$networkSchemaAvailable) $line('disabled cleanup: network schema unavailable');
    if (!$networkRuleSchemaAvailable) $line('disabled cleanup: network rule schema unavailable');
    return;
}

/* ── 1) Offline sweep. ───────────────────────────────────────────────────────────────────────── */
try {
    $sw = alerts_sweep_offline($pdo, $now);
    $line("offline sweep: opened={$sw['opened']} resolved={$sw['resolved']}");
} catch (Throwable $e) {
    if ($tenantFailures < 9999) $tenantFailures++;
}

try {
    if (isset(cfg('frontera', [])['staff_tunnel_v2']['fleet'])) {
        require_once __DIR__ . '/../lib/frontera_alerts.php';
        $health = mp_fleet_alerts_sweep($pdo, $now);
        $line("remote support: opened={$health['opened']} resolved={$health['resolved']}");
    }
} catch (Throwable $e) {
    if ($tenantFailures < 9999) $tenantFailures++;
}

/* ── 1b) Unacked-alert reminder chain (DEFAULT OFF — `alerts.escalation` absent = byte-identical
          behaviour). Re-enqueues the standard 'open' notification through the SAME outbox
          (recipients, channels, retry/backoff, maintenance hold all unchanged) for alerts that
          stay OPEN and unacknowledged past the configured age. Acknowledging stops reminders.
          The last reminder time is derived from the outbox itself: an event='open' delivery row
          created >2 minutes after opened_at can only be a reminder (the original open enqueue
          lands in the same detection second), so no schema change is needed. */
try {
    $rcfg = mp_reminder_config(is_array($a) ? $a : []);
    $reminderClients = $rcfg === null ? [] : mp_feature_scoped_clients($pdo, mp_feature_config_scope($a['escalation']), tenant_require());
    if ($rcfg !== null && $reminderClients !== []) {
        $reminderPredicate = $reminderClients === null ? '' : ' AND ag.client_id IN (' . implode(',', array_fill(0, count($reminderClients), '?')) . ')';
        // Slice B: the candidate sweep is bounded to the bound tenant's devices (agents.tenant_id,
        // ruling R3) — the alert_deliveries join is lineage-consistent already, so the agents join
        // is the one predicate needed. Routed through the seam (the join touches alert_deliveries).
        $cand = tenant_prepare($pdo,
            "SELECT a.id, a.agent_id, a.severity,
                    UNIX_TIMESTAMP(a.opened_at) AS opened_ts,
                    UNIX_TIMESTAMP(MAX(CASE WHEN d.event='open'
                          AND d.created_at > DATE_ADD(a.opened_at, INTERVAL 2 MINUTE)
                          THEN d.created_at END)) AS last_reminder_ts
               FROM alerts a
               JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
               LEFT JOIN alert_deliveries d ON d.alert_id = a.id AND d.tenant_id = ?
              WHERE a.status='open' AND ag.is_archived=0 AND a.opened_at <= ? {$reminderPredicate}
           GROUP BY a.id, a.agent_id, a.severity, a.opened_at
           ORDER BY a.opened_at
              LIMIT 200"
        );
        $cand->execute(array_merge([tenant_require(), tenant_require(), gmdate('Y-m-d H:i:s', $nowTs - $rcfg['after_min'] * 60)], $reminderClients ?? []));
        $reminded = 0;
        foreach ($cand->fetchAll() as $al) {
            if (!mp_reminder_severity_match((string)$al['severity'], $rcfg)) continue;
            // Detection and reminders both pause during the computer's quiet hours.
            if (maintenance_active_for_agent((int)$al['agent_id'], $nowTs)) continue;
            // Symmetric with delivery: no reminder while notifications for this device are
            // dependency-suppressed (its policy-declared gateway is offline — Phase 2.3 slice 3).
            if (alert_dependency_reason($pdo, (int)$al['agent_id']) !== null) continue;
            $lastTs = $al['last_reminder_ts'] !== null ? (int)$al['last_reminder_ts'] : null;
            if (!mp_reminder_due((int)$al['opened_ts'], $lastTs, $rcfg, $nowTs)) continue;
            // Escalation tiers (v2): an aged unacked alert ADDS the reached tiers' recipients to
            // this reminder — the audience only ever widens, the base recipients stay included.
            if (mp_alert_remind_candidate($pdo, tenant_require(), (int)$al['id'], $rcfg, $nowTs)) $reminded++;
        }
        $line("reminders: enqueued={$reminded} (after={$rcfg['after_min']}m repeat={$rcfg['repeat_min']}m sev={$rcfg['severity']})");
    }
} catch (Throwable $e) {
    if ($tenantFailures < 9999) $tenantFailures++;
}

/* ── 1c) Baseline-anomaly sweep (DEFAULT OFF — `alerts.baseline` absent = byte-identical
          behaviour; when off, no rollup row is ever read for it). Every 15 minutes it compares
          each device's recent behaviour with its OWN learned baseline (the same pure
          baseline_stats/baseline_assess the read-only Baselines page uses) and applies the pure
          mp_baseline_alert_decisions() through the EXISTING engine primitives: alert_insert +
          alert_enqueue on 'anomalous', alert_resolve on 'normal'. 'elevated' holds an open alert
          open (hysteresis); 'insufficient'/'no_data' decide nothing — a missing signal is never
          presented as recovery. Same outbox, same reminder chain, same maintenance and
          dependency-suppression semantics as every other alert. No new schema, channel, or
          sender. Approved activation slice of the Phase 2.3 baseline work; see
          docs/PHASE_2_3_2_BASELINE_ALERTING.md. */
try {
    $bcfg = mp_baseline_alert_config(is_array($a) ? $a : []);
    if ($bcfg !== null && ((int)gmdate('i', $nowTs) % 15) === 0) {
        $mkPh = implode(',', array_fill(0, count($bcfg['metrics']), '?'));

        $st = $pdo->prepare(
            "SELECT r.agent_id, r.metric_key, HOUR(r.bucket_at) AS hod, r.avg_v AS v
               FROM agent_metric_rollup r
               JOIN agents ag ON ag.id = r.agent_id AND ag.is_archived = 0 AND ag.tenant_id = ?
              WHERE r.bucket = 'hour' AND r.bucket_at >= ? AND r.avg_v IS NOT NULL
                AND r.metric_key IN ($mkPh)"
        );
        $st->execute(array_merge([tenant_require(), gmdate('Y-m-d H:i:s', $nowTs - 14 * 86400)], $bcfg['metrics']));
        $profileRows = $st->fetchAll();

        $recent = [];
        $st = $pdo->prepare(
            "SELECT s.agent_id, s.metric_key, AVG(s.value) AS av
               FROM agent_metric_samples s
               JOIN agents ag ON ag.id = s.agent_id AND ag.is_archived = 0 AND ag.tenant_id = ?
              WHERE s.sampled_at >= ? AND s.value IS NOT NULL AND s.metric_key IN ($mkPh)
           GROUP BY s.agent_id, s.metric_key"
        );
        $st->execute(array_merge([tenant_require(), gmdate('Y-m-d H:i:s', $nowTs - MP_BASELINE_RECENT_WINDOW_MIN * 60)], $bcfg['metrics']));
        foreach ($st->fetchAll() as $r) {
            $recent[(int)$r['agent_id']][(string)$r['metric_key']] = (float)$r['av'];
        }

        $active = [];
        $actSt = $pdo->prepare("SELECT a.id, a.agent_id, a.rule_key FROM alerts a
                                 JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                                WHERE a.rule_key LIKE 'baseline:%' AND a.status IN('open','acked')");
        $actSt->execute([tenant_require()]);
        foreach ($actSt as $r) {
            $active[(int)$r['agent_id']][(string)$r['rule_key']] = (int)$r['id'];
        }

        $assess = baseline_assess(baseline_stats($profileRows), $recent, (int)gmdate('G', $nowTs));
        $dec    = mp_baseline_alert_decisions($assess, $active, $bcfg);

        require_once __DIR__.'/../lib/baseline_repair.php';
        $bOpened = 0; $bResolved = 0; $bHeld = 0;
        foreach ($dec['open'] as $o) {
            // Maintenance = full suppression, symmetric with threshold evaluation: no open at all.
            if (maintenance_active_for_agent($o['agent_id'], $nowTs)) { $bHeld++; continue; }
            if (mp_baseline_alert_open($pdo, $o, $bcfg['severity'], $now)) $bOpened++;
            else $bHeld++;
        }
        $sweepResolved = [];
        foreach ($dec['resolve'] as $r) {
            if (maintenance_active_for_agent($r['agent_id'], $nowTs)) { $bHeld++; continue; }
            if (!mp_baseline_alert_resolve($pdo, $r['agent_id'], $r['alert_id'], $r['current'], $now)) continue;
            $sweepResolved[$r['alert_id']] = true;
            alert_enqueue($pdo, $r['alert_id'], 'resolve', [], alert_dependency_reason($pdo, $r['agent_id']));
            svc_notify_alert_event($pdo, (int)$r['alert_id'], 'resolved');
            $bResolved++;
        }
        foreach (baseline_repair_targets($pdo) as $agentId=>$metrics) {
            foreach (array_intersect($metrics,$bcfg['metrics']) as $metric) {
                $m=$assess[$agentId]['metrics'][$metric]??null;
                if (!$m) continue;
                try {
                    if (maintenance_active_for_agent((int)$agentId,$nowTs)) continue;
                    $id=$active[$agentId][MP_BASELINE_ALERT_PREFIX.$metric]??null;
                    baseline_repair_observe($pdo,(int)$agentId,$metric,$m['status'],$m['current'],$now,
                        isset($sweepResolved[$id]) ? $id : null);
                } catch (Throwable $e) {
                    if ($tenantFailures < 9999) $tenantFailures++;
                }
            }
        }
        $line("baseline sweep: opened={$bOpened} resolved={$bResolved} held={$bHeld} (sev={$bcfg['severity']} metrics=" . implode(',', $bcfg['metrics']) . ')');
    }
} catch (Throwable $e) {
    if ($tenantFailures < 9999) $tenantFailures++;
}

/* ── 2) Drain the delivery outbox (email + webhook). ─────────────────────────────────────────── */
$maxTry  = max(1, (int)($a['max_attempts'] ?? 5));
$base    = rtrim((string)cfg('base_url', ''), '/');

// Slice B: the drain reads only the bound tenant's rows (alert_deliveries.tenant_id is the T-5
// lineage stamp), so the per-tick LIMIT is per tenant — with one active tenant, today's global cap.
$sel = tenant_prepare($pdo,
    "SELECT d.id, d.alert_id, d.event, d.channel, d.target, d.attempts,
            a.agent_id, a.severity, a.message, a.opened_at, a.resolved_at,
            a.metric_key, a.instance, ag.client_id, ag.hostname, ag.display_name
       FROM alert_deliveries d
       JOIN alerts a  ON a.id  = d.alert_id
       JOIN agents ag ON ag.id = a.agent_id
      WHERE d.tenant_id = ? AND d.status='pending'
        AND (d.next_try_at IS NULL OR d.next_try_at <= ?)
      ORDER BY d.id
      LIMIT 100"
);
$sel->execute([tenant_require(), $now]);
$rows = $sel->fetchAll();

$sent = 0; $failed = 0; $retry = 0; $held = 0; $skipped = 0;
$tenantId = tenant_require();

foreach ($rows as $candidate) {
    // The initial list may be stale. Lock and re-check the exact pending row while holding the same
    // active-tenant registry lock used by suspend/close. A lifecycle transition therefore happens
    // wholly before this send (which refuses) or wholly after its terminal update.
    $outcome = mp_alert_dispatch_candidate(
        $pdo,
        $tenantId,
        $candidate,
        $now,
        $nowTs,
        $maxTry,
        $base,
        static function (string $target, string $subject, string $body, ?string &$err): bool {
            return webhook_send($target, $subject, $body, $err);
        },
        static function (array $to, string $subject, string $body, ?string &$err): bool {
            return mailer_send($to, $subject, $body, $err);
        }
    );

    if ($outcome === 'sent') $sent++;
    elseif ($outcome === 'failed') $failed++;
    elseif ($outcome === 'retry') $retry++;
    elseif ($outcome === 'held') $held++;
    elseif ($outcome === 'skipped') $skipped++;
}
$line("outbox: sent={$sent} retry={$retry} failed={$failed} held={$held} skipped={$skipped} (scanned=" . count($rows) . ')');

/* ── 2b) Drain the separate SNMP network-device delivery outbox. No agent maintenance,
          dependency or automation semantics are inherited here. A helpdesk ticket is written
          only for an admitted `svc` row, never from evaluation or incident insert. ─────────── */
if ($networkAlertsOn) {
    $networkSel=tenant_prepare($pdo,
        "SELECT d.id,d.network_alert_id,d.event,d.channel,d.target,d.attempts,
                na.device_id,na.severity,na.message,na.opened_at,na.resolved_at,
                nd.sys_name,nd.vendor,nd.model,c.name AS client_name,s.name AS site_name,
                (SELECT nda.ip_address FROM network_device_addresses nda
                  WHERE nda.tenant_id=d.tenant_id AND nda.device_id=na.device_id
                  ORDER BY nda.is_primary DESC,nda.id LIMIT 1) AS ip_address
           FROM network_alert_deliveries d
           JOIN network_alerts na
             ON na.tenant_id=d.tenant_id AND na.id=d.network_alert_id
           JOIN network_devices nd
             ON nd.tenant_id=d.tenant_id AND nd.id=na.device_id
           JOIN clients c ON c.tenant_id=d.tenant_id AND c.id=nd.client_id
           LEFT JOIN sites s ON s.id=nd.site_id AND s.client_id=c.id
          WHERE d.tenant_id=? AND na.tenant_id=? AND nd.tenant_id=? AND c.tenant_id=?
            AND d.status='pending' AND (d.next_try_at IS NULL OR d.next_try_at<=?)
          ORDER BY d.id LIMIT 100",tenant_require());
    $networkSel->execute([tenant_require(),tenant_require(),tenant_require(),tenant_require(),$now]);
    $networkRows=$networkSel->fetchAll();
    $networkSent=0;$networkFailed=0;$networkRetry=0;$networkSkipped=0;$networkHeld=0;
    foreach($networkRows as$networkCandidate){
        $outcome=mp_network_alert_dispatch_candidate(
            $pdo,tenant_require(),$networkCandidate,$now,$maxTry,$base,
            static function(string$target,string$subject,string$body,?string&$err):bool{
                return webhook_send($target,$subject,$body,$err);
            },
            static function(array$to,string$subject,string$body,?string&$err):bool{
                return mailer_send($to,$subject,$body,$err);
            }
        );
        if($outcome==='sent')$networkSent++;
        elseif($outcome==='failed')$networkFailed++;
        elseif($outcome==='retry')$networkRetry++;
        elseif($outcome==='skipped')$networkSkipped++;
        elseif($outcome==='held')$networkHeld++;
    }
    $line("network outbox: sent={$networkSent} retry={$networkRetry} failed={$networkFailed} held={$networkHeld} skipped={$networkSkipped} (scanned=".count($networkRows).')');
}

/* ── 2c) Drain typed exact-interface rule deliveries. This family is directly tenant-owned and
          deliberately inherits no endpoint maintenance, dependency or automation path. Its
          admitted `svc` rows are the only way a rule incident becomes a helpdesk ticket. ──────── */
if($networkRulesOn){
    $ruleSel=tenant_prepare($pdo,"SELECT rd.id,rd.network_rule_alert_id,rd.event,rd.channel,rd.target,rd.attempts,
            ra.device_id,ra.if_index,ra.rule_kind,ra.direction,ra.severity,ra.message,ra.opened_at,ra.resolved_at,
            nd.sys_name,nd.vendor,nd.model,ni.if_name,ni.if_alias,c.name AS client_name,s.name AS site_name,
            (SELECT da.ip_address FROM network_device_addresses da
              WHERE da.tenant_id=rd.tenant_id AND da.device_id=ra.device_id
              ORDER BY da.is_primary DESC,da.id LIMIT 1) AS ip_address
        FROM network_rule_deliveries rd
        JOIN network_rule_alerts ra ON ra.tenant_id=rd.tenant_id AND ra.id=rd.network_rule_alert_id
        JOIN network_devices nd ON nd.tenant_id=rd.tenant_id AND nd.id=ra.device_id
        JOIN network_interfaces ni ON ni.tenant_id=rd.tenant_id AND ni.device_id=ra.device_id AND ni.if_index=ra.if_index
        JOIN clients c ON c.tenant_id=rd.tenant_id AND c.id=nd.client_id
        LEFT JOIN sites s ON s.id=nd.site_id AND s.client_id=c.id
        WHERE rd.tenant_id=? AND ra.tenant_id=? AND nd.tenant_id=? AND c.tenant_id=?
          AND rd.status='pending' AND (rd.next_try_at IS NULL OR rd.next_try_at<=?)
        ORDER BY rd.id LIMIT 100",tenant_require());
    $ruleSel->execute([tenant_require(),tenant_require(),tenant_require(),tenant_require(),$now]);
    $ruleRows=$ruleSel->fetchAll();$ruleSent=0;$ruleFailed=0;$ruleRetry=0;$ruleSkipped=0;$ruleHeld=0;
    foreach($ruleRows as$ruleCandidate){$outcome=mp_network_rule_dispatch_candidate(
        $pdo,tenant_require(),$ruleCandidate,$now,$maxTry,$base,
        static function(string$target,string$subject,string$body,?string&$err):bool{return webhook_send($target,$subject,$body,$err);},
        static function(array$to,string$subject,string$body,?string&$err):bool{return mailer_send($to,$subject,$body,$err);}
    );if($outcome==='sent')$ruleSent++;elseif($outcome==='failed')$ruleFailed++;
      elseif($outcome==='retry')$ruleRetry++;elseif($outcome==='skipped')$ruleSkipped++;elseif($outcome==='held')$ruleHeld++;}
    $line("network rule outbox: sent={$ruleSent} retry={$ruleRetry} failed={$ruleFailed} held={$ruleHeld} skipped={$ruleSkipped} (scanned=".count($ruleRows).')');
}

if ($tenantFailures > 0) {
    throw new RuntimeException('tenant work failed');
}
});
} catch (Throwable $e) {
    $line('tenant fan-out FAILED: internal_error=1');
    $mpHeartbeat?->finish(1); exit(1);
}

if ($tenantRun['exit_code'] !== 0) {
    $line("tenant fan-out FAILED: attempted={$tenantRun['attempted']} failed={$tenantRun['failed']}");
    $mpHeartbeat?->finish($tenantRun['exit_code']); exit($tenantRun['exit_code']);
}

$line('done.');

/** Build [subject, body] for one delivery row (alert joined to agent). */
function alert_email_render(array $r, string $event, string $base): array
{
    $device = ($r['display_name'] !== '' ? $r['display_name'] : ($r['hostname'] !== '' ? $r['hostname'] : ('agent#' . $r['agent_id'])));
    $sev    = strtoupper((string)$r['severity']);
    $tag    = ['open' => $sev, 'escalate' => 'ESCALATED', 'resolve' => 'RESOLVED', 'ack' => 'ACK'][$event] ?? $sev;
    $verb   = ['open' => 'opened', 'escalate' => 'escalated to CRITICAL', 'resolve' => 'resolved', 'ack' => 'acknowledged'][$event] ?? $event;

    $subject = "[Milepost {$tag}] {$device} — " . (string)$r['message'];

    $lines = [];
    $lines[] = "A Milepost alert was {$verb}.";
    $lines[] = '';
    $lines[] = 'Device:    ' . $device . ($r['hostname'] !== '' ? " ({$r['hostname']})" : '');
    $lines[] = 'Severity:  ' . $sev;
    $lines[] = 'Condition: ' . (string)$r['message'];
    $lines[] = 'Opened:    ' . (string)$r['opened_at'] . ' UTC';
    if ($event === 'resolve' && !empty($r['resolved_at'])) {
        $lines[] = 'Resolved:  ' . (string)$r['resolved_at'] . ' UTC';
    }
    if ($base !== '') {
        $page = null;
        if (($r['metric_key'] ?? '') === 'bitdefender_threat') {
            require_once __DIR__ . '/../lib/operator_language.php';
            $page = mp_operator_alert_page($r);
        }
        $lines[] = '';
        $lines[] = 'Open in Milepost: ' . $base . '/' . ($page ?? 'alerts.php');
    }
    $lines[] = '';
    $lines[] = '— Milepost, an 8 West IT product';
    return [$subject, implode("\n", $lines)];
}

/** Build a secret-free notification for one SNMP network-device incident. */
function snmp_network_alert_email_render(array$r,string$event,string$base):array
{
    $device=trim((string)($r['sys_name']??''));
    if($device==='')$device=trim((string)($r['vendor']??'').' '.(string)($r['model']??''));
    if($device==='')$device='network-device#'.(int)($r['device_id']??0);
    $tag=$event==='resolve'?'RESOLVED':'CRITICAL';
    $verb=$event==='resolve'?'resolved after a successful check':'opened';
    $subject="[Milepost {$tag}] {$device} — ".(string)($r['message']??'SNMP device unavailable');
    $lines=["A Milepost network availability alert was {$verb}.",'',
        'Device:    '.$device,
        'Client:    '.(string)($r['client_name']??''),
        'Site:      '.((string)($r['site_name']??'')!==''?(string)$r['site_name']:'(no site)'),
        'IP:        '.((string)($r['ip_address']??'')!==''?(string)$r['ip_address']:'Not reported'),
        'Severity:  CRITICAL',
        'Condition: '.(string)($r['message']??''),
        'Opened:    '.(string)($r['opened_at']??'').' UTC'];
    if($event==='resolve'&&!empty($r['resolved_at']))$lines[]='Resolved:  '.(string)$r['resolved_at'].' UTC';
    if($base!==''){$lines[]='';$lines[]='Open in Milepost: '.$base.'/alerts.php';}
    $lines[]='';$lines[]='— Milepost, an 8 West IT product';
    return[$subject,implode("\n",$lines)];
}

/** Build a secret-free typed interface-rule notification. */
function snmp_network_rule_email_render(array$r,string$event,string$base):array
{
    $device=trim((string)($r['sys_name']??''));
    if($device==='')$device=trim((string)($r['vendor']??'').' '.(string)($r['model']??''));
    if($device==='')$device='network-device#'.(int)($r['device_id']??0);
    $interface=trim((string)($r['if_name']??''));if($interface==='')$interface=trim((string)($r['if_alias']??''));
    if($interface==='')$interface='ifIndex '.(int)($r['if_index']??0);
    $sev=strtoupper((string)($r['severity']??'warning'));$tag=$event==='resolve'?'RESOLVED':$sev;
    $verb=$event==='resolve'?'resolved from valid clear evidence':'opened after its sustained condition';
    $subject="[Milepost {$tag}] {$device} / {$interface} — ".(string)($r['message']??'network rule');
    $lines=["A Milepost network interface alert was {$verb}.",'','Device:    '.$device,
        'Interface: '.$interface,'Client:    '.(string)($r['client_name']??''),
        'Site:      '.((string)($r['site_name']??'')!==''?(string)$r['site_name']:'(no site)'),
        'IP:        '.((string)($r['ip_address']??'')!==''?(string)$r['ip_address']:'Not reported'),
        'Severity:  '.$sev,'Condition: '.(string)($r['message']??''),
        'Opened:    '.(string)($r['opened_at']??'').' UTC'];
    if($event==='resolve'&&!empty($r['resolved_at']))$lines[]='Resolved:  '.(string)$r['resolved_at'].' UTC';
    if($base!==''){$lines[]='';$lines[]='Open in Milepost: '.$base.'/alerts.php';}
    $lines[]='';$lines[]='— Milepost, an 8 West IT product';return[$subject,implode("\n",$lines)];
}
