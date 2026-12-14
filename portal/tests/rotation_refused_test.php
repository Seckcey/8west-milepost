<?php
declare(strict_types=1);

/**
 * A token rotation the portal refused (lib/rt_hello.php, the second half).
 *
 *   php portal/tests/rotation_refused_test.php
 *
 * Some computers can never rotate: their enrollment key is a one-time customer-portal key, has
 * expired, was turned off, or the computer was moved. This file proves, with no database:
 *   - a re-enrollment counts as a rotation only when it presents the bearer token the portal holds
 *     for that agent_uid; anything else is an ordinary enrollment;
 *   - refusals are counted and read per computer and per tenant, by time;
 *   - the computer page gets a plain reason, only while a rotation is still owed.
 * enroll.php and heartbeat.php themselves run against MySQL in rt_hello_mysql_test.php (CI).
 */

require_once __DIR__ . '/../lib/rt_hello.php';

$count = 0;
function refused_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

final class RefusedStmt extends PDOStatement
{
    private array $params = [];
    public function __construct(private RefusedPdo $pdo, private string $sql) {}
    public function execute(?array $params = null): bool
    {
        if ($this->pdo->fail) throw new PDOException('synthetic read failure');
        $this->params = $params ?? [];
        $this->pdo->executed[] = ['sql' => trim((string)preg_replace('/\s+/', ' ', $this->sql)), 'params' => $this->params];
        return true;
    }
    public function fetchAll(int $mode = PDO::FETCH_DEFAULT, mixed ...$args): array
    {
        if (!str_contains($this->sql, 'FROM agents WHERE agent_uid = ? AND is_archived = 0')) return [];
        return array_values(array_filter($this->pdo->agents,
            fn(array $a): bool => $a['agent_uid'] === $this->params[0] && empty($a['is_archived'])));
    }
    /** audit_log rows for (tenant, agent, action) at or after the given time, newest first. */
    private function refusals(): array
    {
        [$tenant, $agent, $action, $since] = $this->params;
        $rows = array_values(array_filter($this->pdo->audit, static fn(array $r): bool => (int)$r['tenant_id'] === (int)$tenant
            && (int)$r['agent_id'] === (int)$agent && $r['action'] === $action && strcmp($r['created_at'], (string)$since) >= 0));
        usort($rows, static fn(array $x, array $y): int => [$y['created_at'], $y['id']] <=> [$x['created_at'], $x['id']]);
        return $rows;
    }
    public function fetchColumn(int $column = 0): mixed
    {
        return str_contains($this->sql, 'SELECT COUNT(*) FROM audit_log') ? count($this->refusals()) : false;
    }
    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        if (!str_contains($this->sql, 'SELECT detail, created_at FROM audit_log')) return false;
        $rows = $this->refusals();
        return $rows === [] ? false : ['detail' => $rows[0]['detail'], 'created_at' => $rows[0]['created_at']];
    }
}
final class RefusedPdo extends PDO
{
    public array $agents = [];
    public array $audit = [];
    public array $executed = [];
    public bool $fail = false;
    public function __construct() {}
    public function prepare(string $query, array $options = []): PDOStatement|false { return new RefusedStmt($this, $query); }
}

$NOW = 1794000000;
$at = static fn(int $secondsAgo): string => gmdate('Y-m-d H:i:s', $NOW - $secondsAgo);
$tokenA = implode('-', ['synthetic', 'credential', 'for', 'computer', 'a']);   // assembled: not a real value
$tokenB = implode('-', ['synthetic', 'credential', 'for', 'computer', 'b']);
$uidA = '00000000-0000-4000-8000-0000000005a1';
$uidB = '00000000-0000-4000-8000-0000000005b2';
$uidGone = '00000000-0000-4000-8000-0000000005c3';
$pdo = new RefusedPdo();
$pdo->agents = [
    ['id' => 51, 'tenant_id' => 7, 'agent_uid' => $uidA, 'auth_token_hash' => hash('sha256', $tokenA), 'is_archived' => 0],
    ['id' => 52, 'tenant_id' => 7, 'agent_uid' => $uidB, 'auth_token_hash' => hash('sha256', $tokenB), 'is_archived' => 0],
    ['id' => 53, 'tenant_id' => 7, 'agent_uid' => $uidGone, 'auth_token_hash' => hash('sha256', $tokenA), 'is_archived' => 1],
];

/* ── reasons ── */
refused_check(mp_rotation_refusal_reason('expired_key') === 'expired_key' && mp_rotation_refusal_reason(' Customer_Mismatch ') === 'customer_mismatch',
    'a known refusal code is kept');
refused_check(mp_rotation_refusal_reason('') === 'not_accepted' && mp_rotation_refusal_reason('drop table') === 'not_accepted'
    && mp_rotation_refusal_reason('ok') === 'not_accepted', 'anything else is stored as not_accepted');
refused_check(mp_rotation_refusal_reason_from_detail('reason=bad_key') === 'bad_key' && mp_rotation_refusal_reason_from_detail('reason=nonsense') === 'not_accepted'
    && mp_rotation_refusal_reason_from_detail(null) === 'not_accepted' && mp_rotation_refusal_reason_from_detail("reason=bad_key\nx") === 'not_accepted'
    && mp_rotation_refusal_reason_from_detail('rejected bad key host=X') === 'not_accepted', 'the reason is read back only from the exact stored form');
refused_check(mp_rotation_refusal_reason_from_detail('reason=not_rotation') === 'not_rotation', 'rotation-only refusal is recognized');
$texts = array_map('mp_rotation_refusal_text', mp_rotation_refusal_reasons());
refused_check(count(array_filter($texts, static fn(string $t): bool => $t === '' || !str_ends_with($t, '.'))) === 0,
    'every reason has a sentence for the computer page');
refused_check(count(array_filter($texts, static fn(string $t): bool => preg_match('/reason=|_|\btenant\b|\bagent\b|\btoken\b/i', $t) === 1)) === 0,
    'and none of them shows a code or an internal word');
refused_check(str_contains(mp_rotation_refusal_text('customer_enrollment_authority'), 'one-time key from the client portal')
    && str_contains(mp_rotation_refusal_text('expired_key'), 'has expired') && str_contains(mp_rotation_refusal_text('bad_key'), 'turned off')
    && str_contains(mp_rotation_refusal_text('customer_mismatch'), 'moved to a different client')
    && mp_rotation_refusal_text('whatever') === mp_rotation_refusal_text('not_accepted'), 'each cause is named in plain words, with one general sentence for the rest');

/* ── is this a rotation by the computer itself? ── */
refused_check(mp_enroll_rotation_agent($pdo, $uidA, $tokenA) === ['id' => 51, 'tenant_id' => 7],
    'the token the portal holds for that agent_uid proves a rotation');
refused_check(mp_enroll_rotation_agent($pdo, $uidA, $tokenB) === null, 'another computer\'s token is not proof for this one');
refused_check(mp_enroll_rotation_agent($pdo, $uidA, 'not-the-token') === null && mp_enroll_rotation_agent($pdo, $uidA, '') === null
    && mp_enroll_rotation_agent($pdo, $uidA, null) === null, 'a wrong, empty or missing token is not proof');
refused_check(mp_enroll_rotation_agent($pdo, $uidGone, $tokenA) === null, 'an archived computer cannot prove a rotation');
refused_check(mp_enroll_rotation_agent($pdo, '00000000-0000-4000-8000-00000000ffff', $tokenA) === null, 'an unknown agent_uid is not a rotation');
$before = count($pdo->executed);
refused_check(mp_enroll_rotation_agent($pdo, 'not a uid', $tokenA) === null && mp_enroll_rotation_agent($pdo, $uidA, str_repeat('x', 513)) === null
    && count($pdo->executed) === $before, 'a malformed uid or an over-long token is refused before any lookup');
$twins = new RefusedPdo();
$twins->agents = [$pdo->agents[0], ['id' => 99, 'tenant_id' => 8] + $pdo->agents[0]];
refused_check(mp_enroll_rotation_agent($twins, $uidA, $tokenA) === null, 'two rows for one agent_uid prove nothing');
$blank = new RefusedPdo();
$blank->agents = [['auth_token_hash' => ''] + $pdo->agents[0]];
refused_check(mp_enroll_rotation_agent($blank, $uidA, '') === null && mp_enroll_rotation_agent($blank, $uidA, $tokenA) === null,
    'a computer with no stored token cannot be matched');
$lookup = $pdo->executed[0];
refused_check($lookup['sql'] === 'SELECT id, tenant_id, auth_token_hash FROM agents WHERE agent_uid = ? AND is_archived = 0' && $lookup['params'] === [$uidA]
    && !str_contains(json_encode($pdo->executed), $tokenA), 'the lookup is by agent_uid only; the token never goes into a query');
refused_check(mp_enroll_rotation_agent($pdo, $uidA, $tokenA, 7) === ['id' => 51, 'tenant_id' => 7]
    && end($pdo->executed) === ['sql' => $lookup['sql'] . ' AND tenant_id = ?', 'params' => [$uidA, 7]],
    'a rotation-only lookup is bound to the enrollment tenant');

/* ── counting and reading refusals ── */
$pdo->audit = [
    ['id' => 1, 'tenant_id' => 7, 'agent_id' => 51, 'action' => 'token_rotation_refused', 'detail' => 'reason=expired_key', 'created_at' => $at(90000)],
    ['id' => 2, 'tenant_id' => 7, 'agent_id' => 51, 'action' => 'token_rotation_refused', 'detail' => 'reason=bad_key', 'created_at' => $at(3600)],
    ['id' => 3, 'tenant_id' => 7, 'agent_id' => 51, 'action' => 'token_rotation_refused', 'detail' => 'reason=customer_enrollment_authority', 'created_at' => $at(60)],
    ['id' => 4, 'tenant_id' => 7, 'agent_id' => 52, 'action' => 'token_rotation_refused', 'detail' => 'reason=expired_key', 'created_at' => $at(30)],
    ['id' => 5, 'tenant_id' => 8, 'agent_id' => 51, 'action' => 'token_rotation_refused', 'detail' => 'reason=expired_key', 'created_at' => $at(10)],
    ['id' => 6, 'tenant_id' => 7, 'agent_id' => 51, 'action' => 'enroll', 'detail' => 'rejected bad key host=X', 'created_at' => $at(5)],
];
refused_check(mp_rotation_refusals_since($pdo, 7, 51, $NOW - 600) === 1 && mp_rotation_refusals_since($pdo, 7, 51, $NOW - 86400) === 2
    && mp_rotation_refusals_since($pdo, 7, 51, $NOW - 100000) === 3, 'refusals are counted for one computer, in one tenant, since a time');
refused_check(mp_rotation_refusals_since($pdo, 7, 52, $NOW - 600) === 1 && mp_rotation_refusals_since($pdo, 8, 51, $NOW - 600) === 1
    && mp_rotation_refusals_since($pdo, 9, 51, $NOW - 600) === 0, 'another computer and another tenant are counted apart');
refused_check(mp_rotation_last_refusal($pdo, 7, 51, $NOW - 86400) === ['reason' => 'customer_enrollment_authority', 'at' => $at(60)],
    'the newest refusal is the one read back');
refused_check(mp_rotation_last_refusal($pdo, 7, 51, $NOW - 30) === null && mp_rotation_last_refusal($pdo, 7, 99, $NOW - 86400) === null,
    'none in the window means none');
$last = end($pdo->executed);
refused_check(str_starts_with($last['sql'], 'SELECT detail, created_at FROM audit_log WHERE tenant_id = ? AND agent_id = ? AND action = ? AND created_at >= ?')
    && $last['params'][0] === 7 && $last['params'][2] === 'token_rotation_refused', 'every read carries the tenant and the action');

/* ── the windows ── */
refused_check(MP_ROTATION_REFUSED_SHOW_SECS === 172800 && MP_ROTATION_REFUSED_BURST_SECS === 600 && MP_ROTATION_REFUSED_BURST_MAX === 6,
    'the page shows a refusal for two days; six refusals in ten minutes is the burst limit');
refused_check(!function_exists('mp_rotation_directive') && !defined('MP_ROTATION_REFUSED_QUIET_SECS'),
    'a refusal on record never silences the heartbeat\'s rotate request (there is no such rule)');

/* ── the notice on the computer page ── */
$owes = ['id' => 51, 'tenant_id' => 7, 'os_name' => 'Windows', 'agent_version' => '1.27.0', 'capabilities_json' => '["terminal"]'];
$notice = mp_rotation_refusal_notice($pdo, $owes, $NOW);
refused_check($notice === ['reason' => 'customer_enrollment_authority', 'text' => mp_rotation_refusal_text('customer_enrollment_authority'), 'at' => $at(60)],
    'a computer that still owes a rotation and was refused shows the newest reason');
refused_check(mp_rotation_refusal_notice($pdo, ['capabilities_json' => '["terminal","token_rotated_v2"]'] + $owes, $NOW) === null,
    'once it has rotated the notice is gone');
refused_check(mp_rotation_refusal_notice($pdo, ['agent_version' => '1.26.24'] + $owes, $NOW) === null
    && mp_rotation_refusal_notice($pdo, ['agent_version' => ''] + $owes, $NOW) === null, 'an older version owes nothing and shows nothing');
refused_check(mp_rotation_refusal_notice($pdo, ['id' => 99] + $owes, $NOW) === null, 'no refusal on record shows nothing');
$old = new RefusedPdo();
$old->audit = [['id' => 1, 'tenant_id' => 7, 'agent_id' => 51, 'action' => 'token_rotation_refused', 'detail' => 'reason=expired_key', 'created_at' => $at(172801)]];
refused_check(mp_rotation_refusal_notice($old, $owes, $NOW) === null, 'a refusal older than two days is no longer shown');
$old->audit[0]['created_at'] = $at(172800);
refused_check((mp_rotation_refusal_notice($old, $owes, $NOW)['reason'] ?? null) === 'expired_key', 'one exactly two days old still is');
$old->fail = true;
refused_check(mp_rotation_refusal_notice($old, $owes, $NOW) === null, 'a read problem shows nothing instead of breaking the page');

echo "Rotation refused: $count checks passed\n";
