<?php
/**
 * Milepost — Phase 8.1 (Path B): signed alert lifecycle emission to Safeharbor.
 *
 * Detection paths (threshold engine in alerts_apply, the offline sweep, the
 * baseline sweep) call svc_notify_alert_event() at GENUINE open/resolve
 * transitions only — never for reminders or escalations. Enqueue is all that
 * happens in the hot path: one frozen payload row into svc_outbox. The signed
 * POST happens only in cron/svc_dispatch.php via svc_dispatch_due().
 *
 * One direction: Milepost sends, Safeharbor receives. No write-back, no
 * remote commands, no remediation. DEFAULT OFF (`svc.enabled` absent/false):
 * the hooks enqueue nothing and production behaviour is byte-identical.
 *
 * The signature MUST match Safeharbor's verifier (lib/svc_auth.php there)
 * byte-for-byte: hex HMAC-SHA256 over "{timestamp}\n{raw_body}", sent as
 * X-8W-Service / X-8W-Timestamp / X-8W-Signature.
 */
declare(strict_types=1);
if (is_file(__DIR__ . '/alert_ignore.php')) require_once __DIR__ . '/alert_ignore.php';
require_once __DIR__ . '/bootstrap.php';
/* Phase 7 / T-5: the outbox INSERT routes through the seam with its lineage-derived tenant.
   Tolerant for the same hermetic-fixture reason as alerts.php — a fixture that actually reaches
   the INSERT without tenancy.php fails LOUDLY on the undefined function, the correct direction. */
if (is_file(__DIR__ . '/tenancy.php')) {
    require_once __DIR__ . '/tenancy.php';
}

const SVC_BACKOFF_MINUTES     = [1, 5, 15];   /* then 15 until max_attempts (dead-letter) */
const SVC_MAX_ATTEMPTS_DEFAULT = 10;

function svc_enabled(): bool
{
    $s = cfg('svc', []);   /* Milepost cfg() is a flat top-level lookup — no dot paths */
    return is_array($s) && !empty($s['enabled']);
}

/** Older databases contain only endpoint events. MySQL hides the new column from legacy SELECT *. */
function svc_outbox_has_source(PDO $pdo): bool
{
    $column = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
        ? $pdo->query("SELECT 1 FROM pragma_table_info('svc_outbox') WHERE name='source'")
        : $pdo->query("SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
            AND TABLE_NAME='svc_outbox' AND COLUMN_NAME='source'");
    return $column->fetchColumn() !== false;
}

/** The historical Westy reset accepts endpoint outbox row ids within the bound tenant. */
function svc_require_endpoint_reset_rows(PDO $pdo, array $ids): void
{
    if (!$ids) return;
    if (count($ids)>500) throw new RuntimeException('reset_selection_invalid');
    foreach ($ids as $id) if (!is_int($id) || $id<1) throw new RuntimeException('reset_selection_invalid');
    if (!svc_outbox_has_source($pdo)) return;
    $tenantId = tenant_require();
    $marks = implode(',',array_fill(0,count($ids),'?'));
    $found = tenant_query($pdo,"SELECT COUNT(*) FROM svc_outbox WHERE tenant_id=? AND source='alert' AND id IN ($marks)",
        array_merge([$tenantId],$ids),$tenantId)->fetchColumn();
    if ((int)$found !== count($ids)) throw new RuntimeException('reset_svc_ineligible');
}

/**
 * Enqueue one frozen payload for an alert lifecycle transition. NEVER throws —
 * a broken emission path must never take the alert engine down with it — with
 * ONE deliberate exception: a tenancy-scope or lifecycle refusal re-throws,
 * because it means the caller is mis-scoped or no longer active and a
 * swallowed refusal would silently stop the outbox instead of naming the bug.
 */
function svc_notify_alert_event(PDO $pdo, int $alertId, string $event): void
{
    if (!svc_enabled()) return;
    if (!in_array($event, ['opened', 'resolved'], true)) return;
    try {
        $boundTenantId = tenant_require();
        $row = svc_alert_join_row($pdo, $alertId);
        if (!$row) return;
        // Phase 7 / T-5: the outbox row's tenant comes from DATA LINEAGE — svc_alert_join_row()
        // already joined alerts → agents for this exact alert, so ag.tenant_id (the R3 owner) is in
        // hand at zero extra cost. Never the bound/session tenant: this runs from cron and the svc
        // ingest path, where the bound tenant is absent or someone else's.
        $tenantId = (int)($row['tenant_id'] ?? 0);
        if ($tenantId <= 0) {
            throw new TenantScopeMissing('svc_notify: no device lineage for alert ' . $alertId);
        }
        if ($tenantId !== $boundTenantId) {
            throw new TenantLifecycleInvalid('svc enqueue lineage is outside the bound tenant');
        }
        // Serialize the final lineage read and INSERT with suspend/close. The first read only finds
        // the tenant row to lock; after waiting, ownership and active status are proven again.
        mp_active_tenant_write($pdo, $tenantId, static function (PDO $transactionPdo) use (
            $tenantId, $boundTenantId, $alertId, $event
        ): void {
            $lockedRow = svc_alert_join_row($transactionPdo, $alertId);
            if (!is_array($lockedRow) || (int)($lockedRow['tenant_id'] ?? 0) !== $tenantId
                || $tenantId !== $boundTenantId) {
                throw new TenantLifecycleInvalid('svc enqueue lineage changed');
            }
            if ($event === 'opened' && function_exists('alert_ignore_reason') && alert_ignore_reason($transactionPdo,$tenantId,$alertId) !== null) return;
            // S11: an offline computer cannot be asked anything, so its ticket carries what the
            // server already knows. The note is optional; the ticket is not. A failed read sends
            // the alert without it. A tenancy refusal still stops the enqueue, as below.
            $triage = [];
            if ($event === 'opened' && $lockedRow['rule_key'] === 'offline') {
                try {
                    require_once __DIR__.'/svc_triage.php';
                    $triage = svc_triage_read($transactionPdo, $lockedRow);
                } catch (TenantScopeMissing|TenantNotScoped|TenantLifecycleInvalid $e) {
                    throw $e;
                } catch (Throwable $e) {
                    error_log('svc_notify: offline triage unavailable (alert ' . $alertId . '): ' . $e->getMessage());
                }
            }
            $payload = svc_build_payload($lockedRow, $event, $triage);
            if ($payload === null) return;
            tenant_query($transactionPdo,
                'INSERT INTO svc_outbox (tenant_id, alert_id, event, payload_json, max_attempts, next_attempt_at)
                 VALUES (?,?,?,?,?,?)',
                [
                    $tenantId,
                    $alertId,
                    $event,
                    json_encode($payload, JSON_UNESCAPED_SLASHES),
                    SVC_MAX_ATTEMPTS_DEFAULT,
                    gmdate('Y-m-d H:i:s'),
                ],
                $tenantId
            );
        });
    } catch (TenantScopeMissing|TenantNotScoped|TenantLifecycleInvalid $e) {
        // The ONE exception to never-throws: a tenancy refusal means the caller is mis-scoped, and
        // swallowing it here is exactly how the outbox would silently stop delivering (the failure
        // the R2 write guard's ledger singles this file out for). Loud beats wrong-tenant.
        throw $e;
    } catch (Throwable $e) {
        error_log('svc_notify enqueue failed (alert ' . $alertId . ' ' . $event . '): ' . $e->getMessage());
    }
}

/** Alert + endpoint + client, exactly as stored — no re-derivation. ag.tenant_id rides along so
 *  the T-5 outbox stamp derives from lineage already in hand (alert → device owner, ruling R3). */
function svc_alert_join_row(PDO $pdo, int $alertId): ?array
{
    $q = tenant_prepare($pdo,
        'SELECT a.id, a.agent_id, a.rule_key, a.metric_key, a.instance, a.severity, a.message,
                a.opened_at, a.resolved_at,
                ag.hostname, ag.display_name, ag.tenant_id, c.name AS client_name, c.suite_customer_id
           FROM alerts a
           JOIN agents  ag ON ag.id = a.agent_id
           JOIN clients c  ON c.id  = ag.client_id AND c.tenant_id = ?
          WHERE a.id = ?'
    );
    $q->execute([tenant_require(), $alertId]);
    return $q->fetch() ?: null;
}

/** Pure payload builder (hermetically tested). Null when the event is out of contract. */
function svc_build_payload(array $row, string $event, array $triage = []): ?array
{
    if (!in_array($event, ['opened', 'resolved'], true)) return null;
    $when = ($event === 'resolved') ? ($row['resolved_at'] ?? null) : ($row['opened_at'] ?? null);
    $ts   = $when ? strtotime($when . ' UTC') : time();
    // S11: Safeharbor routes the ticket by this id, not by the client's name. Anything that is not
    // a lowercase UUIDv4 is sent as null, which Safeharbor reads as "no id": it then matches the
    // name as before. A malformed id would instead send the ticket to its intake client.
    $id = $row['suite_customer_id'] ?? null;
    $customer = is_string($id) && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $id) === 1 ? $id : null;
    $payload = [
        'event'        => $event,
        'external_key' => 'alert:' . (int)$row['id'],
        'occurred_at'  => gmdate('c', $ts),
        'client'       => ['name' => (string)($row['client_name'] ?? ''), 'customer_id'=>$customer],
        'endpoint'     => [
            'hostname'     => (string)($row['hostname'] ?? ''),
            'display_name' => (string)($row['display_name'] ?? ''),
        ],
        'alert' => [
            'rule_key'   => (string)($row['rule_key'] ?? ''),
            'metric_key' => (string)($row['metric_key'] ?? ''),
            'instance'   => (string)($row['instance'] ?? ''),
            'severity'   => (string)($row['severity'] ?? ''),
            'message'    => (string)($row['message'] ?? ''),
        ],
    ];
    // The helpdesk makes the ticket's subject from the rule key. The key of a threat is a reference nobody can read.
    if ($payload['alert']['metric_key'] === 'bitdefender_threat') $payload['alert'] = array_replace($payload['alert'], ['rule_key' => 'bitdefender_threat', 'instance' => '']);
    if ($event === 'opened' && $payload['alert']['rule_key'] === 'offline' && $triage !== []) {
        $payload['alert']['triage'] = $triage;
    }
    return $payload;
}

/** Project a saved network incident onto the same wire contract as an endpoint alert. */
function svc_build_network_payload(string $source, array $row, string $event): ?array
{
    if (!in_array($source, ['network_alert', 'network_rule_alert'], true)
        || !in_array($event, ['opened', 'resolved'], true)
        || !filter_var($row['id'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]])) return null;
    $stamp = $row[$event === 'opened' ? 'opened_at' : 'resolved_at'] ?? null;
    if (!is_string($stamp) || !preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $stamp)) return null;
    $time = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $stamp, new DateTimeZone('UTC'));
    if (!$time || $time->format('Y-m-d H:i:s') !== $stamp) return null;

    $instance = '';
    if ($source === 'network_alert') {
        require_once __DIR__.'/snmp_network_alerts.php';
        $failures = filter_var($row['last_consecutive_failures'] ?? null, FILTER_VALIDATE_INT,
            ['options'=>['min_range'=>3,'max_range'=>65535]]);
        if (($row['severity'] ?? null) !== 'critical' || $failures === false
            || !is_string($row['last_failure_code'] ?? null)) return null;
        $key = 'snmp_availability';
        $prefix = 'netalert:';
        $message = snmp_network_alert_message($failures, $row['last_failure_code']);
    } else {
        require_once __DIR__.'/snmp_network_rules.php';
        $kind = $row['rule_kind'] ?? null;
        $index = filter_var($row['if_index'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1,'max_range'=>2147483647]]);
        $value = snmp_network_rule_decimal6($row['opened_value'] ?? null);
        if ($index === false || $value === null || !in_array($kind, MP_SNMP_NETWORK_RULE_KINDS, true)
            || !in_array($row['direction'] ?? null, MP_SNMP_NETWORK_RULE_DIRECTIONS, true)
            || !in_array($row['severity'] ?? null, MP_SNMP_NETWORK_RULE_SEVERITIES, true)
            || ($kind !== 'link_down' && snmp_network_rule_decimal6($row['threshold_snapshot'] ?? null) === null)) return null;
        $key = 'snmp_rule:'.$kind;
        $prefix = 'netrule:';
        $instance = (string)$index;
        // The stored message can contain an interface name or alias supplied by the device.
        // Use the same formatter with the saved opening measurement and its numeric interface.
        $message = snmp_network_rule_message(['rule_kind'=>$kind, 'if_index'=>$index, 'direction'=>$row['direction'],
            'threshold_value'=>$row['threshold_snapshot'] ?? null], [], $value);
    }
    $row['rule_key'] = $row['metric_key'] = $key;
    $row['instance'] = $instance;
    $row['message'] = $message;
    // sysName is the device's own text: control and formatting characters are removed and it is
    // capped. Many switches report no name, and names repeat, so the ticket also carries the
    // address Milepost polls. That value is sent only when it parses as an IP address.
    $name = preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', '', (string)($row['sys_name'] ?? ''));
    $name = mb_substr(trim($name ?? ''), 0, 128);
    $address = $row['ip_address'] ?? null;
    $address = is_string($address) && filter_var($address, FILTER_VALIDATE_IP) !== false ? $address : '';
    $row['hostname'] = $name !== '' ? $name : $address;
    $row['display_name'] = $name !== '' ? $address : '';
    $payload = svc_build_payload($row, $event);
    $payload['external_key'] = $prefix.(int)$row['id'];
    return $payload;
}

/** Pure signing (hermetically tested against the Safeharbor verifier's algorithm). */
function svc_sign_request(string $rawBody, string $secret, ?int $ts = null): array
{
    $ts = $ts ?? time();
    return [
        'timestamp' => (string)$ts,
        'signature' => hash_hmac('sha256', $ts . "\n" . $rawBody, $secret),
    ];
}

/** Pure retry schedule: 1, 5, then 15 minutes between attempts. */
function svc_backoff_minutes(int $attemptsAfterFailure): int
{
    if ($attemptsAfterFailure < 1) return SVC_BACKOFF_MINUTES[0];
    return SVC_BACKOFF_MINUTES[min($attemptsAfterFailure, 3) - 1];
}

/** POST one signed payload to Safeharbor. 2xx = delivered. Mirrors webhook_curl conventions. */
function svc_post(string $rawBody, ?string &$err = null): bool
{
    $sc       = cfg('svc', []);   /* flat lookup: cfg() returns the whole block */
    $s        = is_array($sc) ? $sc : [];
    $endpoint = (string)($s['endpoint'] ?? '');
    $service  = (string)($s['service'] ?? 'milepost');
    $secret   = (string)($s['hmac_secret'] ?? '');
    if ($endpoint === '' || !preg_match('#^https://#i', $endpoint)) { $err = 'invalid svc endpoint'; return false; }
    if ($secret === '')   { $err = 'svc secret not configured'; return false; }
    if (!function_exists('curl_init')) { $err = 'cURL not available'; return false; }
    $sig = svc_sign_request($rawBody, $secret);
    $ch = curl_init($endpoint);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $rawBody,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'X-8W-Service: ' . $service,
            'X-8W-Timestamp: ' . $sig['timestamp'],
            'X-8W-Signature: ' . $sig['signature'],
        ],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 12,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_FOLLOWLOCATION => false,
    ]);
    $resp = curl_exec($ch);
    if ($resp === false) { $err = 'curl: ' . curl_error($ch); curl_close($ch); return false; }
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($code >= 200 && $code < 300) return true;
    $err = 'http ' . $code . ': ' . mb_substr((string)$resp, 0, 180);
    return false;
}

/**
 * Drain due outbox rows FOR THE TENANT IN SCOPE. Returns ['due','sent','failed','dead']; rows that
 * exhaust max_attempts stay undelivered (dead-letter) and are counted in
 * 'dead' so the cron can surface them to operators.
 *
 * Slice B: the driving read is bounded to the bound tenant (the per-tenant cron loop's visit).
 * Lifecycle suspension/close dead-letters retryable undelivered rows; each actual send holds the
 * same active-tenant row lock so a stale fan-out snapshot cannot send or overwrite that decision.
 * The per-call LIMIT remains per tenant per tick.
 * $sender is injectable for hermetic tests: fn(string $rawBody, ?string &$err): bool
 */
function svc_dispatch_due(PDO $pdo, int $limit = 10, ?callable $sender = null): array
{
    $sender = $sender ?? static function (string $rawBody, ?string &$err): bool {
        return svc_post($rawBody, $err);
    };
    $now = gmdate('Y-m-d H:i:s');
    $st = tenant_prepare($pdo,
        'SELECT * FROM svc_outbox
          WHERE tenant_id = ? AND delivered_at IS NULL AND next_attempt_at <= ? AND attempts < max_attempts AND (last_error IS NULL OR last_error <> "operator_ticket_reset")
          ORDER BY id ASC LIMIT ' . max(1, $limit)
    );
    $st->execute([tenant_require(), $now]);
    $due = $st->fetchAll();
    $sourceColumn = $due && svc_outbox_has_source($pdo) ? ', source' : '';

    $attempted = 0; $sent = 0; $failed = 0; $dead = 0;
    $tenantId = tenant_require();
    foreach ($due as $candidate) {
        $outcome = mp_active_tenant_write(
            $pdo,
            $tenantId,
            static function (PDO $transactionPdo) use ($candidate, $tenantId, $now, $sender, $sourceColumn): ?array {
                $lock = (string)$transactionPdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
                    ? tenant_prepare(
                        $transactionPdo,
                        'SELECT *'.$sourceColumn.' FROM svc_outbox
                          WHERE id = ? AND tenant_id = ? AND delivered_at IS NULL
                            AND next_attempt_at <= ? AND attempts < max_attempts AND (last_error IS NULL OR last_error <> "operator_ticket_reset")',
                        $tenantId
                    )
                    : tenant_prepare(
                        $transactionPdo,
                        'SELECT *'.$sourceColumn.' FROM svc_outbox
                          WHERE id = ? AND tenant_id = ? AND delivered_at IS NULL
                            AND next_attempt_at <= ? AND attempts < max_attempts AND (last_error IS NULL OR last_error <> "operator_ticket_reset") FOR UPDATE',
                        $tenantId
                    );
                $lock->execute([(int)$candidate['id'], $tenantId, $now]);
                $row = $lock->fetch();
                if (!is_array($row)) return null;

                $source = $row['source'] ?? 'alert'; // A pre-migration row can only be an endpoint alert.
                if ($source === 'alert' && ($row['event'] ?? '') === 'opened' && function_exists('alert_ignore_reason') && alert_ignore_reason($transactionPdo,$tenantId,(int)$row['alert_id']) !== null) {
                    tenant_query($transactionPdo,'UPDATE svc_outbox SET attempts=max_attempts,last_error=? WHERE id=? AND tenant_id=? AND delivered_at IS NULL',
                        ['Ignored by operator',(int)$row['id'],$tenantId],$tenantId);
                    return null;
                }

                // A later recovery can become due while its opening is still retrying. Keep
                // network events in receiver order, including when multiple cron passes overlap.
                if ($source !== 'alert' && $row['event'] === 'resolved') {
                    $opening = tenant_query($transactionPdo,
                        "SELECT delivered_at,attempts,max_attempts,next_attempt_at,last_error FROM svc_outbox
                          WHERE tenant_id=? AND source=? AND alert_id=? AND event='opened' AND id<? ORDER BY id DESC LIMIT 1",
                        [$tenantId,$source,$row['alert_id'],$row['id']],$tenantId)->fetch();
                    if (!$opening || $opening['delivered_at'] === null) {
                        if (!$opening || (int)$opening['attempts'] >= (int)$opening['max_attempts'] || $opening['last_error'] === 'operator_ticket_reset') {
                            tenant_query($transactionPdo,'UPDATE svc_outbox SET attempts=max_attempts,last_error=? WHERE tenant_id=? AND id=?',
                                ['Opening event was not delivered',$tenantId,$row['id']],$tenantId);
                            return ['sent'=>false,'dead'=>true];
                        }
                        tenant_query($transactionPdo,'UPDATE svc_outbox SET next_attempt_at=? WHERE tenant_id=? AND id=?',
                            [max($opening['next_attempt_at'],gmdate('Y-m-d H:i:s', time()+60)),$tenantId,$row['id']],$tenantId);
                        return null;
                    }
                }

                $err = null;
                if ($sender((string)$row['payload_json'], $err)) {
                    tenant_query(
                        $transactionPdo,
                        'UPDATE svc_outbox SET delivered_at = ?, last_error = ""
                          WHERE id = ? AND tenant_id = ? AND delivered_at IS NULL AND attempts < max_attempts',
                        [gmdate('Y-m-d H:i:s'), (int)$row['id'], $tenantId],
                        $tenantId
                    );
                    return ['sent' => true, 'dead' => false];
                }

                $attempts = (int)$row['attempts'] + 1;
                $next = gmdate('Y-m-d H:i:s', time() + svc_backoff_minutes($attempts) * 60);
                tenant_query(
                    $transactionPdo,
                    'UPDATE svc_outbox SET attempts = ?, last_error = ?, next_attempt_at = ?
                      WHERE id = ? AND tenant_id = ? AND delivered_at IS NULL AND attempts < max_attempts',
                    [$attempts, mb_substr((string)$err, 0, 255), $next, (int)$row['id'], $tenantId],
                    $tenantId
                );
                return ['sent' => false, 'dead' => $attempts >= (int)$row['max_attempts']];
            }
        );
        if ($outcome === null) continue;
        $attempted++;
        if ($outcome['sent']) {
            $sent++;
        } else {
            $failed++;
            if ($outcome['dead']) $dead++;
        }
    }
    return ['due' => $attempted, 'sent' => $sent, 'failed' => $failed, 'dead' => $dead];
}
