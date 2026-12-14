<?php
/**
 * Phase 6.1c — governed host isolation (portal chain, i1): hermetic pure suite. CLI only.
 *
 *   php portal/tests/isolation_test.php
 *
 * DB-FREE: the alert/audit lifecycle functions are STUBBED before the library loads (the library
 * has no requires of its own — it calls them as globals), and the one PDO-injected writer is
 * exercised against a capture double. No config.php, no database, no network, no email.
 *
 * Load-bearing proofs:
 *   (a) the capability map + offline decision table — INCLUDING the founder-ruled lift carve-out
 *       (queued lift allowed audibly; queued isolation to a dark machine stays refused);
 *   (b) the heartbeat sanitizers are closed-world (only documented values pass);
 *   (c) the silent predicate honors the ruled 900s window, including the never-seen case;
 *   (d) agent-reported events open a LATCHED critical alert exactly once with the full
 *       choreography — the ALERT latches but the LEDGER never does: a repeat under a held
 *       latch still writes its audit row (latched_repeat=1) — and unknown events are inert;
 *   (e) the ISOLATED badge is measured-state-only and never claims "safe"/"clean".
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

/* ── Lifecycle stubs (captured, not executed). Defined BEFORE the library loads. ── */
$GLOBALS['calls'] = [];
function alert_insert(PDO $pdo, int $agentId, string $ruleKey, string $mk, string $inst, string $sev,
                      string $op, ?float $thr, ?float $val, string $msg, string $now): int {
    $GLOBALS['calls'][] = ['insert', $agentId, $ruleKey, $mk, $inst, $sev, $op, $thr, $val, $msg];
    return 555;
}
function alert_enqueue(PDO $pdo, int $alertId, string $event, array $extraEmailTo = [], ?string $suppressReason = null): void {
    $GLOBALS['calls'][] = ['enqueue', $alertId, $event];
}
function svc_notify_alert_event(PDO $pdo, int $alertId, string $event): void {
    $GLOBALS['calls'][] = ['svc', $alertId, $event];
}
function audit($uid, $agentId, $action, $detail): void {
    $GLOBALS['calls'][] = ['audit', $uid, $agentId, $action, $detail];
}

require_once dirname(__DIR__) . '/lib/isolation.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/* ── Capture PDO double (the SigPdo pattern): records prepares/executes; serves scripted fetch. ── */
final class IsoStmt extends PDOStatement
{
    public array $rec;
    private IsoPdo $pdo;
    public function __construct(IsoPdo $pdo, string $sql)
    {
        $this->pdo = $pdo;
        $this->rec = ['sql' => $sql, 'params' => null];
    }
    public function execute(?array $params = null): bool
    {
        $this->rec['params'] = $params;
        $this->pdo->executed[] = $this->rec;
        return true;
    }
    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        return array_shift($this->pdo->fetchQueue);
    }
}
final class IsoPdo extends PDO
{
    /** @var list<array{sql:string,params:?array}> */
    public array $executed = [];
    /** @var list<mixed> */ public array $fetchQueue = [];
    public function __construct() {}   // never a real connection
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        return new IsoStmt($this, $query);
    }
}

/* ── 1. The capability map: exactly the two governed actions, one capability, keyed by job type. ── */
$map = mp_isolation_actions();
foreach (['host_isolate' => ['isolate', 'This computer is not isolated yet.'],
          'host_isolate_lift' => ['lift', 'Network access is not restored yet.']] as $id => [$verb, $ending]) {
    t("$verb queued behind", mp_isolation_wait_notice($id, 'queued_behind') ===
        "Waiting. Another isolation action for this computer is not finished yet, so this one will run after it, at the computer's next check-in. This $verb has not run yet.");
    foreach (['poll', 'rt_fallback'] as $path) {
        t("$verb $path", mp_isolation_wait_notice($id, $path) === "Waiting for this computer's next check-in. $ending");
    }
    t("$verb pushed", mp_isolation_wait_notice($id, 'realtime') === '');
}
t('no notice for other actions', mp_isolation_wait_notice('restart', 'poll') === '');
t('A: exactly the two governed actions are mapped', array_keys($map) === ['host_isolate', 'host_isolate_lift']);
t('B: both require action_host_isolate', $map['host_isolate'] === 'action_host_isolate' && $map['host_isolate_lift'] === 'action_host_isolate');
t('C: job types map to the capability', mp_isolation_required_capability('host_isolate') === 'action_host_isolate'
    && mp_isolation_required_capability('host_isolate_lift') === 'action_host_isolate');
t('D: ordinary job types require nothing', mp_isolation_required_capability('powershell') === null
    && mp_isolation_required_capability('cmd') === null && mp_isolation_required_capability('patch_install') === null);

/* ── 2. The offline/destructive decision table (the founder-ruled carve-out). ────────────────── */
$online = mp_isolation_offline_decision('host_isolate', 'destructive', true);
t('E: online + destructive proceeds, no note', $online === ['deny' => false, 'reason' => '', 'note' => '']);
$readOff = mp_isolation_offline_decision('ipconfig-all', 'read', false);
t('F: offline + read tier proceeds (existing queue behavior preserved)', $readOff === ['deny' => false, 'reason' => '', 'note' => '']);
$stdOff = mp_isolation_offline_decision('flush-dns', 'standard', false);
t('G: offline + standard tier proceeds', $stdOff === ['deny' => false, 'reason' => '', 'note' => '']);
$isoOff = mp_isolation_offline_decision('host_isolate', 'destructive', false);
t('H: offline + host_isolate is REFUSED (queueing isolation to a dark machine stays a denial)',
    $isoOff === ['deny' => true, 'reason' => 'offline_destructive', 'note' => '']);
$genOff = mp_isolation_offline_decision('some-future-destructive', 'destructive', false);
t('I: offline + any other destructive action is refused', $genOff['deny'] === true && $genOff['reason'] === 'offline_destructive');
$liftOff = mp_isolation_offline_decision('host_isolate_lift', 'destructive', false);
t('J: THE CARVE-OUT — offline + host_isolate_lift proceeds QUEUED with the audible note',
    $liftOff === ['deny' => false, 'reason' => '', 'note' => 'queued_offline_lift']);
$liftOn = mp_isolation_offline_decision('host_isolate_lift', 'destructive', true);
t('K: online lift carries no note (the carve-out only marks the queued path)', $liftOn['note'] === '');

/* ── 3. Heartbeat sanitizers are closed-world. ───────────────────────────────────────────────── */
t('L: state accepts booleans and 1/0', mp_isolation_sanitize_state(true) === 1 && mp_isolation_sanitize_state(false) === 0
    && mp_isolation_sanitize_state(1) === 1 && mp_isolation_sanitize_state(0) === 0
    && mp_isolation_sanitize_state('1') === 1 && mp_isolation_sanitize_state('0') === 0);
t('M: state rejects everything else (absent/garbage => null => CASE guard keeps stored value)',
    mp_isolation_sanitize_state(null) === null && mp_isolation_sanitize_state(2) === null
    && mp_isolation_sanitize_state('yes') === null && mp_isolation_sanitize_state('') === null
    && mp_isolation_sanitize_state([]) === null);
t('N: events whitelist the documented kinds (the two originals + the three i4 self-lift safeguards)',
    mp_isolation_sanitize_event('self_lift_deadman') === 'self_lift_deadman'
    && mp_isolation_sanitize_event('lift_external') === 'lift_external'
    && mp_isolation_sanitize_event('self_lift_unreportable') === 'self_lift_unreportable'
    && mp_isolation_sanitize_event('self_lift_apply_wedged') === 'self_lift_apply_wedged'
    && mp_isolation_sanitize_event('self_lift_orphan_rules') === 'self_lift_orphan_rules');
t('O: invented/oversized/non-string events are dropped',
    mp_isolation_sanitize_event('self_destruct') === null && mp_isolation_sanitize_event('') === null
    && mp_isolation_sanitize_event(42) === null && mp_isolation_sanitize_event(null) === null
    && mp_isolation_sanitize_event('self_lift_deadman' . str_repeat('x', 100)) === null);

/* ── 4. The silent predicate honors the ruled window. ────────────────────────────────────────── */
$nowTs = strtotime('2026-07-31 12:00:00 UTC');
t('P: the ruled window is 900s (three 5-minute windows)', mp_isolation_silent_secs() === 900);
t('Q: never-seen isolated device is silent', mp_isolation_silent(null, $nowTs) === true && mp_isolation_silent('', $nowTs) === true);
t('R: 15 minutes dark is silent; 14 is not',
    mp_isolation_silent('2026-07-31 11:45:00', $nowTs) === true
    && mp_isolation_silent('2026-07-31 11:46:01', $nowTs) === false);
t('S: a fresh heartbeat is not silent', mp_isolation_silent('2026-07-31 11:59:30', $nowTs) === false);
t('T: garbage timestamps fail toward silent (the probe, not complacency)', mp_isolation_silent('not-a-date', $nowTs) === true);

/* ── 5. Event alerts: critical, latched, full choreography, inert on the unknown. ────────────── */
t('U: both event kinds map to CRITICAL latched alert specs',
    mp_isolation_event_alert('self_lift_deadman')['rule_key'] === 'host_isolation_self_lift'
    && mp_isolation_event_alert('lift_external')['rule_key'] === 'host_isolation_lift_external');
t('V: unknown events have no spec', mp_isolation_event_alert('nonsense') === null);

$reset = static function (): IsoPdo { $GLOBALS['calls'] = []; return new IsoPdo(); };

$pdo = $reset();
$pdo->fetchQueue = [false];   // no active alert
isolation_record_event($pdo, 7, 'self_lift_deadman', '2026-07-31 12:00:00');
$c = $GLOBALS['calls'];
t('W: a self-lift opens CRITICAL with the event identity',
    ($c[0] ?? null) !== null && $c[0][0] === 'insert' && $c[0][1] === 7 && $c[0][2] === 'host_isolation_self_lift'
    && $c[0][3] === 'host_isolation' && $c[0][5] === 'critical');
t('X: open choreography = insert → enqueue(open) → svc(opened) → audit(self_lift)',
    ($c[1] ?? null) === ['enqueue', 555, 'open'] && ($c[2] ?? null) === ['svc', 555, 'opened']
    && ($c[3] ?? null) === ['audit', null, 7, 'host_isolation_self_lift', 'window_min=15'] && count($c) === 4);

$pdo = $reset();
$pdo->fetchQueue = [['id' => 42]];   // already latched
isolation_record_event($pdo, 7, 'self_lift_deadman', '2026-07-31 12:05:00');
t('Y: the ALERT latch holds (no repeat page) — but the LEDGER records the repeat (F1)',
    $GLOBALS['calls'] === [['audit', null, 7, 'host_isolation_self_lift', 'window_min=15 latched_repeat=1']]
    && count($pdo->executed) === 1);

$pdo = $reset();
$pdo->fetchQueue = [false];
isolation_record_event($pdo, 7, 'lift_external', '2026-07-31 12:10:00');
$c = $GLOBALS['calls'];
t('Z: external removal opens with the honest break-glass/tamper wording + audit',
    ($c[0] ?? null) !== null && $c[0][2] === 'host_isolation_lift_external'
    && str_contains((string)$c[0][9], 'break-glass')
    && ($c[3] ?? null) === ['audit', null, 7, 'host_isolation_lift_external', 'source=agent_verify']);

$pdo = $reset();
isolation_record_event($pdo, 7, 'nonsense', '2026-07-31 12:15:00');
t('AA: an unknown event is inert (not even a latch read)', $GLOBALS['calls'] === [] && $pdo->executed === []);

/* ── 6. The badge: measured-state-only, honest wording. ──────────────────────────────────────── */
t('AB: no stored 1 => no badge (0, null, absent, garbage)', mp_isolation_badge(0, null) === null
    && mp_isolation_badge(null, null) === null && mp_isolation_badge('yes', null) === null);
$bare = mp_isolation_badge(1, null);
t('AC: isolated with no invocation still badges (bare)', $bare !== null && $bare['label'] === 'ISOLATED'
    && str_contains($bare['title'], 'Break-glass'));
$full = mp_isolation_badge(1, ['requested_by' => 'frankie', 'decided_at' => '2026-07-31 11:00:00',
    'params_json' => '{"reason":"ransomware canary tripped"}']);
t('AD: the tooltip carries operator + UTC time + reason + break-glass line',
    $full !== null && str_contains($full['title'], 'frankie') && str_contains($full['title'], '2026-07-31 11:00:00 UTC')
    && str_contains($full['title'], 'ransomware canary tripped') && str_contains($full['title'], 'Milepost Isolation'));
t('AE: the badge NEVER claims safe/clean/contained (the false-comfort rule)',
    $full !== null && !preg_match('/\b(safe|clean|contained)\b/i', $full['label'] . ' ' . $full['title']));
$badJson = mp_isolation_badge(1, ['requested_by' => 'frankie', 'params_json' => '{broken']);
t('AF: a corrupt params_json degrades to no-reason (never fatal)', $badJson !== null && !str_contains($badJson['title'], 'Reason:'));

/* ── 7. i4 take-five repairs (2026-08-01): the three new self-lift safeguards page CRITICAL. ──── */
t('AG: all three i4 self-lift kinds map to the shared self-lift rule (one latched alert per device)',
    mp_isolation_event_alert('self_lift_unreportable')['rule_key'] === 'host_isolation_self_lift'
    && mp_isolation_event_alert('self_lift_apply_wedged')['rule_key'] === 'host_isolation_self_lift'
    && mp_isolation_event_alert('self_lift_orphan_rules')['rule_key'] === 'host_isolation_self_lift');
t('AH: each i4 spec names its mechanism honestly (no false comfort, no guessing)',
    str_contains(mp_isolation_event_alert('self_lift_unreportable')['msg'], 'could not report')
    && str_contains(mp_isolation_event_alert('self_lift_apply_wedged')['msg'], 'wedged')
    && str_contains(mp_isolation_event_alert('self_lift_orphan_rules')['msg'], 'fail-open')
    && mp_isolation_event_alert('self_lift_unreportable')['audit_detail'] === 'mechanism=unreportable'
    && mp_isolation_event_alert('self_lift_apply_wedged')['audit_detail'] === 'mechanism=apply_wedged'
    && mp_isolation_event_alert('self_lift_orphan_rules')['audit_detail'] === 'mechanism=orphan_rules');

$pdo = $reset();
$pdo->fetchQueue = [false];   // no active alert
isolation_record_event($pdo, 7, 'self_lift_unreportable', '2026-08-01 19:35:00');
$c = $GLOBALS['calls'];
t('AI: an unreportable self-lift opens CRITICAL with the full choreography + mechanism audit',
    ($c[0] ?? null) !== null && $c[0][0] === 'insert' && $c[0][2] === 'host_isolation_self_lift' && $c[0][5] === 'critical'
    && ($c[1] ?? null) === ['enqueue', 555, 'open']
    && ($c[3] ?? null) === ['audit', null, 7, 'host_isolation_self_lift', 'mechanism=unreportable']);

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL ? 1 : 0);
