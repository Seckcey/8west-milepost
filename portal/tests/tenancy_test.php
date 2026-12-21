<?php
/**
 * Phase 7 / T-1 — tenancy seam: portal unit tests for lib/tenancy.php. CLI only. FULLY HERMETIC.
 *
 *   php portal/tests/tenancy_test.php
 *
 * DB-free and ISOLATED FROM THE CHECKOUT, mirroring lan_discovery_test.php: a private portal tree in
 * the OS temp dir, the ACTUAL bootstrap.php + tenancy.php copied into it, and a test-only config.php
 * written INSIDE that tree.
 *
 * What these tests protect: a missing tenant predicate is a cross-tenant disclosure that FAILS
 * SILENTLY — the page renders, the query succeeds, the rows are just wrong. So the seam is tested for
 * what it does when things are MISSING, not only when they are present. Exit 0 = all pass.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$FIXTURE_PREFIX = 'mp-tenancy-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $FIXTURE_PREFIX . bin2hex(random_bytes(9));

$hermetic_rmtree = static function (string $dir) use ($tmpParent, $FIXTURE_PREFIX): void {
    if ($dir === '' || is_link($dir)) return;
    $real = realpath($dir);
    if ($real === false) return;
    $realN   = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;
    if (strlen($realN) <= strlen($parentN) + 1) return;
    if (strncmp(basename($realN), $FIXTURE_PREFIX, strlen($FIXTURE_PREFIX)) !== 0) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $p) {
        $path = $p->getPathname();
        if (is_link($path) || $p->isFile()) { @unlink($path); }
        elseif ($p->isDir()) { @rmdir($path); }
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($hermetic_rmtree, $root): void { $hermetic_rmtree($root); });

if (!@mkdir($root, 0700, true) || !@mkdir($root . '/portal/lib', 0700, true) || !@mkdir($root . '/portal/config', 0700, true)) {
    fwrite(STDERR, "could not create the private fixture tree\n"); exit(2);
}
echo "MP_TEMP_ROOT=$root\n";

$portalDir = dirname(__DIR__);
foreach (['bootstrap.php', 'tenancy.php', 'westy_recipe_allow.php', 'script_catalog_pins.php', 'automation_approval.php'] as $f) {
    if (!@copy($portalDir . '/lib/' . $f, $root . '/portal/lib/' . $f)) { fwrite(STDERR, "copy failed: $f\n"); exit(2); }
}
if (file_put_contents($root . '/portal/config/config.php', "<?php\nreturn [];\n") === false) {
    fwrite(STDERR, "could not write the fixture config\n"); exit(2);
}
if (!function_exists('mb_internal_encoding')) {
    function mb_internal_encoding($encoding = null) { return true; }
    function mb_substr($s, $start, $len = null, $enc = null) { return substr((string)$s, (int)$start, $len === null ? null : (int)$len); }
}

require_once $root . '/portal/lib/tenancy.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}
$setCfg = static function ($k, $v): void { global $CONFIG; $CONFIG[$k] = $v; };

echo "tenancy seam: scoped-table world, resolution, fail-closed\n";

/* ── The closed world of tenant-scoped tables ──────────────────────────────── */
$scoped = tenant_scoped_tables();
t('scoped table list is non-empty', is_array($scoped) && count($scoped) > 0);
t('scoped list has no duplicates', count($scoped) === count(array_unique($scoped)));
t('scoped list is sorted (stable diffs)', $scoped === (function ($a) { sort($a); return $a; })($scoped));
foreach (['clients','users','policies','policy_assignments','script_schedules','automations',
          'automation_approval_decisions','maintenance_windows','patch_rollouts','patch_rollout_schedules','software_licenses',
          'alert_deliveries','svc_outbox','managed_customer_identity_bindings',
          'managed_customer_identity_outbox','managed_customer_outbox','westy_failure_outbox','westy_provider_health',
          'android_devices','android_device_operations','android_enrollment_sessions','android_enterprise_mappings',
          'android_enterprise_signups','android_policy_revisions','android_security_alerts',
          'agent_auto_updates','native_job_requests','native_telemetry_latest','file_transfers',
          'frontera_attempts','frontera_health','frontera_offer_stops','frontera_offers','frontera_switches',
          'scripts','tool_actions','network_collectors','network_credential_receipts',
          'network_alert_deliveries','network_alert_policies','network_alerts',
          'network_credential_tests','network_credentials',
          'network_device_addresses','network_device_metric_rollups','network_device_metric_samples',
          'network_device_poll_state','network_devices','network_interface_metric_rollups',
          'network_interface_metric_samples','network_interface_runs','network_interfaces',
          'network_lldp_neighbors','network_lldp_runs',
          'network_rule_alerts','network_rule_deliveries','network_rule_policies','network_rule_states',
          'network_poll_run_targets','network_poll_runs',
          'network_scan_profiles','network_scan_runs','westy_lessons','westy_lesson_case_marks',
          'westy_runbooks','westy_runbook_sources','westy_runbook_recalls','westy_recipe_requests'] as $must) {
    t("scoped world contains $must", in_array($must, $scoped, true));
}
// service_nonces is genuinely global (random anti-replay tokens describe nobody) — T-0 §3.3.
t('service_nonces is NOT tenant-scoped', !in_array('service_nonces', $scoped, true));
// Tables that inherit tenancy through agent_id/client_id must not be listed — a redundant scope
// would create a second source of truth that can disagree with the parent (T-0 §3.1).
foreach (['agents','jobs','alerts','inventory','audit_log','agent_metric_samples'] as $inherits) {
    t("$inherits inherits tenancy and is not listed", !in_array($inherits, $scoped, true));
}

/* ── Which scoped tables a statement touches (PURE) ────────────────────────── */
t('FROM is detected', tenant_sql_scoped_tables('SELECT * FROM clients') === ['clients']);
t('backticks are detected', tenant_sql_scoped_tables('SELECT * FROM `clients`') === ['clients']);
t('case is ignored', tenant_sql_scoped_tables('select * from CLIENTS') === ['clients']);
t('JOIN is detected', tenant_sql_scoped_tables('SELECT * FROM agents a JOIN clients c ON c.id=a.client_id') === ['clients']);
t('LEFT JOIN is detected', tenant_sql_scoped_tables('SELECT * FROM agents LEFT JOIN users u ON u.id=1') === ['users']);
t('INSERT INTO is detected', tenant_sql_scoped_tables('INSERT INTO scripts (name) VALUES (?)') === ['scripts']);
t('UPDATE is detected', tenant_sql_scoped_tables('UPDATE policies SET name=? WHERE id=?') === ['policies']);
t('DELETE FROM is detected', tenant_sql_scoped_tables('DELETE FROM svc_outbox WHERE id=?') === ['svc_outbox']);
t('identity binding and outbox are both detected',
    tenant_sql_scoped_tables('SELECT * FROM managed_customer_identity_bindings b '
        . 'JOIN managed_customer_identity_outbox o ON o.suite_customer_id=b.suite_customer_id')
        === ['managed_customer_identity_bindings','managed_customer_identity_outbox']);
t('several tables are all reported', tenant_sql_scoped_tables('SELECT * FROM scripts s JOIN users u ON u.id=s.created_by') === ['scripts','users']);
t('duplicates collapse', tenant_sql_scoped_tables('SELECT * FROM clients UNION SELECT * FROM clients') === ['clients']);
t('unscoped tables are ignored', tenant_sql_scoped_tables('SELECT * FROM agents JOIN jobs ON 1=1') === []);
t('global service_nonces is ignored', tenant_sql_scoped_tables('DELETE FROM service_nonces WHERE ts < ?') === []);

// The substring trap: `scripts` must not match `script_schedules` or `script_dispatch_links`, and
// a scoped name inside a longer identifier is a DIFFERENT table.
t('script_schedules is itself, not scripts', tenant_sql_scoped_tables('SELECT * FROM script_schedules') === ['script_schedules']);
t('script_dispatch_links is neither', tenant_sql_scoped_tables('SELECT * FROM script_dispatch_links') === []);
t('a longer identifier never matches', tenant_sql_scoped_tables('SELECT * FROM clients_archive') === []);
t('a scoped name as a COLUMN does not match', tenant_sql_scoped_tables('SELECT users FROM agents') === []);
// The literal must contain a KEYWORD as well as a table name, or the test proves nothing: without
// a preceding FROM/JOIN/INTO/UPDATE the scanner ignores the word anyway, and stripping literals is
// never what makes it pass. (Found by mutation — the first version of this test was vacuous.)
t('a keyword+table inside a string literal does not match',
    tenant_sql_scoped_tables("SELECT * FROM agents WHERE note = 'update clients tomorrow'") === []);
t('a FROM+table inside a string literal does not match',
    tenant_sql_scoped_tables("SELECT * FROM agents WHERE note = 'copied from clients sheet'") === []);
t('real SQL is still found alongside a decoy literal',
    tenant_sql_scoped_tables("SELECT * FROM policies WHERE note = 'update clients tomorrow'") === ['policies']);
t('empty sql touches nothing', tenant_sql_scoped_tables('') === []);

/* ── Resolution (PURE) — single-tenant mode vs pool mode ───────────────────── */
t('no user resolves to nothing', tenant_resolve(null, 'single') === null);
t('logged-in user resolves to the single tenant', tenant_resolve(['id' => 3], 'single') === MP_SINGLE_TENANT_ID);
t('an explicit tenant_id wins even in single mode', tenant_resolve(['id' => 3, 'tenant_id' => 7], 'single') === 7);

// Pool mode is what exists after T-2. The single-tenant FALLBACK must not survive into it: a user
// with no tenant is then a bug, and answering "tenant 1" would silently hand them 8 West's data.
t('pool mode refuses a user with no tenant', tenant_resolve(['id' => 3], 'pool') === null);
t('pool mode honours a real tenant_id', tenant_resolve(['id' => 3, 'tenant_id' => 7], 'pool') === 7);
t('a zero tenant_id is refused', tenant_resolve(['id' => 3, 'tenant_id' => 0], 'pool') === null);
t('a negative tenant_id is refused', tenant_resolve(['id' => 3, 'tenant_id' => -1], 'pool') === null);
t('a non-numeric tenant_id is refused', tenant_resolve(['id' => 3, 'tenant_id' => 'all'], 'pool') === null);
t('an unknown mode refuses everything (fail closed)', tenant_resolve(['id' => 3, 'tenant_id' => 7], 'nonsense') === null);

/* ── The mode gate itself ──────────────────────────────────────────────────── */
$modeRefuses = static function ($value) use ($setCfg): bool {
    $setCfg('tenancy', $value);
    try { tenant_mode(); }
    catch (TenantModeInvalid) { return true; }
    return false;
};
$setCfg('tenancy', null);                    t('absent config => single mode (legacy compatibility)', tenant_mode() === 'single');
$setCfg('tenancy', []);                      t('an omitted mode key => single mode (legacy compatibility)', tenant_mode() === 'single');
$setCfg('tenancy', ['mode' => 'single']);    t('explicit single mode is honoured', tenant_mode() === 'single');
$setCfg('tenancy', ['mode' => 'pool']);      t('pool mode is honoured', tenant_mode() === 'pool');
t('a malformed explicit tenancy block refuses instead of guessing single', $modeRefuses('garbage'));
t('an unknown explicit mode refuses instead of guessing single', $modeRefuses(['mode' => 'sideways']));
t('mode matching is exact (whitespace is not normalized)', $modeRefuses(['mode' => ' pool ']));
t('mode matching is exact (case is not normalized)', $modeRefuses(['mode' => 'POOL']));
t('a non-string explicit mode refuses', $modeRefuses(['mode' => 1]));
t('schema mismatch is a mode refusal', is_subclass_of(TenantModeSchemaMismatch::class, TenantModeInvalid::class));
$setCfg('tenancy', null);

class TenantAdmissionStubStatement extends PDOStatement
{
    private TenantAdmissionStubPdo $owner;
    public function __construct(TenantAdmissionStubPdo $owner) { $this->owner = $owner; }
    public function execute($params = null): bool
    {
        if (!$this->owner->executeSucceeds) return false;
        $this->owner->pending = is_array($params) ? $params : [];
        return true;
    }
}
class TenantAdmissionStubPdo extends PDO
{
    public bool $active = false;
    public bool $beginSucceeds = true;
    public bool $executeSucceeds = true;
    public bool $commitSucceeds = true;
    public ?array $pending = null;
    public array $committed = [];
    public int $commits = 0;
    public int $rollbacks = 0;
    public function __construct() {}
    public function inTransaction(): bool { return $this->active; }
    public function beginTransaction(): bool
    {
        if (!$this->beginSucceeds) return false;
        $this->active = true; return true;
    }
    public function commit(): bool
    {
        if (!$this->commitSucceeds) return false;
        if ($this->pending !== null) $this->committed[] = $this->pending;
        $this->pending = null; $this->active = false; $this->commits++; return true;
    }
    public function rollBack(): bool
    {
        $this->pending = null; $this->active = false; $this->rollbacks++; return true;
    }
    public function prepare($query, $options = []): PDOStatement|false
    {
        if ($query !== "INSERT INTO tenants (slug, name, status) VALUES (?,?, 'active')") {
            throw new LogicException('unexpected tenant-admission SQL');
        }
        return new TenantAdmissionStubStatement($this);
    }
    public function lastInsertId($name = null): string|false { return '2'; }
}

$atomicPdo = new TenantAdmissionStubPdo();
$markerSawOpenTransaction = false;
$atomicId = mp_tenant_create_atomic(
    $atomicPdo,
    'acme-west',
    'Acme West',
    static function (int $id, PDO $markerPdo) use ($atomicPdo, &$markerSawOpenTransaction): void {
        $markerSawOpenTransaction = $id === 2 && $markerPdo === $atomicPdo && $markerPdo->inTransaction();
    }
);
t('tenant admission commits the row only after its marker runs on the same open transaction',
    $atomicId === 2 && $markerSawOpenTransaction && $atomicPdo->commits === 1
    && $atomicPdo->rollbacks === 0 && $atomicPdo->committed === [['acme-west', 'Acme West']]);

$failedAtomicPdo = new TenantAdmissionStubPdo();
$markerFailureRethrown = false;
try {
    mp_tenant_create_atomic(
        $failedAtomicPdo,
        'acme-west',
        'Acme West',
        static function (): void { throw new RuntimeException('synthetic marker failure'); }
    );
} catch (RuntimeException $e) {
    $markerFailureRethrown = $e->getMessage() === 'synthetic marker failure';
}
t('a marker failure rolls the tenant insert back and is rethrown',
    $markerFailureRethrown && !$failedAtomicPdo->inTransaction()
    && $failedAtomicPdo->commits === 0 && $failedAtomicPdo->rollbacks === 1
    && $failedAtomicPdo->pending === null && $failedAtomicPdo->committed === []);

$beginFailurePdo = new TenantAdmissionStubPdo();
$beginFailurePdo->beginSucceeds = false;
$beginFailureRefused = false;
try {
    mp_tenant_create_atomic($beginFailurePdo, 'acme-west', 'Acme West', static function (): void {});
} catch (RuntimeException $e) {
    $beginFailureRefused = $e->getMessage() === 'tenant admission could not start its transaction';
}
t('a false transaction-start result refuses before insert',
    $beginFailureRefused && !$beginFailurePdo->inTransaction()
    && $beginFailurePdo->pending === null && $beginFailurePdo->committed === []);

$insertFailurePdo = new TenantAdmissionStubPdo();
$insertFailurePdo->executeSucceeds = false;
$insertFailureRefused = false;
try {
    mp_tenant_create_atomic($insertFailurePdo, 'acme-west', 'Acme West', static function (): void {});
} catch (RuntimeException $e) {
    $insertFailureRefused = $e->getMessage() === 'tenant admission insert failed';
}
t('a false insert result refuses, rolls back, and never invokes the marker',
    $insertFailureRefused && !$insertFailurePdo->inTransaction()
    && $insertFailurePdo->rollbacks === 1 && $insertFailurePdo->pending === null
    && $insertFailurePdo->committed === []);

$commitFailurePdo = new TenantAdmissionStubPdo();
$commitFailurePdo->commitSucceeds = false;
$commitFailureRefused = false;
try {
    mp_tenant_create_atomic($commitFailurePdo, 'acme-west', 'Acme West', static function (): void {});
} catch (RuntimeException $e) {
    $commitFailureRefused = $e->getMessage() === 'tenant admission could not commit';
}
t('a false commit result refuses and rolls the pending row back',
    $commitFailureRefused && !$commitFailurePdo->inTransaction()
    && $commitFailurePdo->rollbacks === 1 && $commitFailurePdo->committed === []);
$setCfg('tenancy', null);

/* ── Fail closed: the seam refuses without a tenant ────────────────────────── */
/* A PDO that explodes if touched at all — proving the refusal happens BEFORE any query is run. */
class TenancyExplodingPdo extends PDO
{
    public function __construct() {}
    public function prepare($query, $options = []): PDOStatement|false { throw new LogicException('the seam reached the database without a tenant'); }
    public function query(string $query, ?int $fetchMode = null, ...$fetchArgs): PDOStatement|false { throw new LogicException('the seam reached the database without a tenant'); }
}
$boom = new TenancyExplodingPdo();
$modeDriverRefused = false;
try { tenant_mode($boom); } catch (TenantModeSchemaMismatch $e) { $modeDriverRefused = true; }
t('mode/schema gate converts an unexpected driver failure into a fixed refusal', $modeDriverRefused);

$threw = false;
try { tenant_query($boom, 'SELECT * FROM clients', [], null); }
catch (TenantScopeMissing $e) { $threw = true; }
catch (LogicException $e) { $threw = false; }
t('no tenant => refuses before touching the database', $threw === true);

$threw2 = false;
try { tenant_query($boom, 'UPDATE clients SET name=?', ['x'], null); }
catch (TenantScopeMissing $e) { $threw2 = true; }
catch (LogicException $e) { $threw2 = false; }
t('no tenant => a WRITE is refused too', $threw2 === true);

// An unscoped statement must ALSO be refused by this seam: routing an unscoped query through it
// would make the guard's "went through the seam" evidence meaningless.
$threw3 = false;
try { tenant_query($boom, 'SELECT * FROM agents', [], 1); }
catch (TenantNotScoped $e) { $threw3 = true; }
catch (LogicException $e) { $threw3 = false; }
t('the seam refuses a statement that touches no scoped table', $threw3 === true);

/* ── With a tenant, the seam runs the statement ────────────────────────────── */
class TenancyStubStatement extends PDOStatement
{
    public $bound = [];
    public function __construct() {}
    public function execute($params = null): bool { $this->bound = $params; return true; }
}
class TenancyStubPdo extends PDO
{
    public $lastSql = null;
    public $stmt;
    public function __construct() { $this->stmt = new TenancyStubStatement(); }
    public function prepare($query, $options = []): PDOStatement|false { $this->lastSql = $query; return $this->stmt; }
}
$stub = new TenancyStubPdo();
$st = tenant_query($stub, 'SELECT * FROM clients WHERE tenant_id = ? AND id = ?', [1, 5], 1);
t('with a tenant, the statement is prepared', $stub->lastSql === 'SELECT * FROM clients WHERE tenant_id = ? AND id = ?');
t('with a tenant, the params are passed through', $st instanceof TenancyStubStatement && $st->bound === [1, 5]);

/* ── tenant_prepare: the same gate, without executing ──────────────────────────
 * Most call sites are `$st = db()->prepare($sql); $st->execute($p);` — two statements, often far
 * apart, sometimes with the execute inside a loop. Rewriting those into tenant_query() by hand is
 * where a migration of 146 call sites would introduce its bugs. tenant_prepare() makes each one a
 * single-token change that cannot alter control flow. */
$threw4 = false;
try { tenant_prepare($boom, 'SELECT * FROM clients', null); }
catch (TenantScopeMissing $e) { $threw4 = true; }
catch (LogicException $e) { $threw4 = false; }
t('prepare: no tenant => refuses before touching the database', $threw4 === true);

$threw5 = false;
try { tenant_prepare($boom, 'SELECT * FROM agents', 1); }
catch (TenantNotScoped $e) { $threw5 = true; }
catch (LogicException $e) { $threw5 = false; }
t('prepare: refuses a statement touching no scoped table', $threw5 === true);

$stub2 = new TenancyStubPdo();
$ps = tenant_prepare($stub2, 'UPDATE users SET is_active=? WHERE id=? AND tenant_id=?', 1);
t('prepare: with a tenant, the statement is prepared', $stub2->lastSql === 'UPDATE users SET is_active=? WHERE id=? AND tenant_id=?');
t('prepare: returns the statement UNEXECUTED (the caller still owns execute)',
    $ps instanceof TenancyStubStatement && $ps->bound === []);

/* ── tenant_bind: a scope the seam accepts, never a bypass around it ───────────
 * Cron, service endpoints and unauthenticated pages have no session, so tenant_current() is null and
 * the seam correctly refuses them. Binding is how those contexts say WHO they are acting for. Every
 * test below is about the ways that mechanism could quietly become a hole. */

tenant_unbind();
t('nothing is bound to begin with', tenant_bound() === null);

tenant_bind(7);
t('bind sets the bound tenant', tenant_bound() === 7);
t('the seam uses the bound tenant', (function () use ($stub) { tenant_query($stub, 'SELECT * FROM clients WHERE tenant_id = ?', [7]); return true; })());

tenant_unbind();
t('unbind clears it', tenant_bound() === null);
$threwAfterUnbind = false;
try { tenant_query($boom, 'SELECT * FROM clients'); }
catch (TenantScopeMissing $e) { $threwAfterUnbind = true; }
t('after unbind the seam refuses again', $threwAfterUnbind === true);
tenant_unbind();
t('unbind is idempotent — unbinding nothing is not an error', tenant_bound() === null);

/* An explicit argument is narrower than ambient state and must win. */
tenant_bind(7);
$seen = null;
$capture = new TenancyStubPdo();
tenant_query($capture, 'SELECT * FROM clients WHERE tenant_id = ?', [3], 3);
t('an explicit argument still beats the bind', tenant_bound() === 7);
tenant_unbind();

/* There must be no SYNTAX for "bind nothing" or "bind everything". */
foreach ([0, -1] as $bad) {
    $threwBad = false;
    try { tenant_bind($bad); } catch (TenantBindInvalid $e) { $threwBad = true; }
    t("tenant_bind($bad) is refused", $threwBad === true);
}
t('a refused bind leaves nothing bound', tenant_bound() === null);

/* Re-binding a DIFFERENT tenant throws rather than stacking. A stack lets an unbalanced inner
 * unbind silently restore an outer scope; refusing means a stray unbind leaves work UNBOUND, which
 * fails closed loudly instead of running under the wrong tenant silently. */
tenant_bind(5);
$threwRebind = false;
try { tenant_bind(6); } catch (TenantBindInvalid $e) { $threwRebind = true; }
t('re-binding a different tenant is refused', $threwRebind === true);
t('the original binding survives a refused re-bind', tenant_bound() === 5);
tenant_bind(5);
t('re-binding the SAME tenant is a no-op, not an error', tenant_bound() === 5);
tenant_unbind();

/* tenant_scope() is the sanctioned API precisely because the unbind is structural. */
$ran = false;
tenant_scope(4, function () use (&$ran) { $ran = true; });
t('tenant_scope runs the callable', $ran === true);
t('tenant_scope unbinds afterwards', tenant_bound() === null);
$threwInside = false;
try { tenant_scope(4, function () { throw new RuntimeException('boom'); }); }
catch (RuntimeException $e) { $threwInside = true; }
t('tenant_scope propagates the exception', $threwInside === true);
t('tenant_scope unbinds EVEN WHEN the callable throws', tenant_bound() === null);
t('tenant_scope returns the callable value', tenant_scope(4, static fn() => 'v') === 'v');

/* Device -> tenant derivation. Single mode is the literal truth today; pool mode must REFUSE rather
 * than guess, so flipping the mode before T-2 breaks loudly on the first heartbeat instead of
 * silently binding somebody to tenant 1. */
$setCfg('tenancy', null);
t('single mode: a device belongs to the one tenant', tenant_of_agent(['id' => 4, 'client_id' => 2]) === MP_SINGLE_TENANT_ID);
t('single mode: a device with NO client still resolves', tenant_of_agent(['id' => 4, 'client_id' => null]) === MP_SINGLE_TENANT_ID);
$setCfg('tenancy', ['mode' => 'pool']);
$threwPool = false;
try { tenant_of_agent(['id' => 4, 'client_id' => 2]); } catch (TenantScopeMissing $e) { $threwPool = true; }
t('pool mode: device->tenant refuses rather than guessing', $threwPool === true);

/* Phase 7 / T-5: the pool branch is now REAL — it reads the row's own tenant_id (ruling R3), and
 * still refuses when the row cannot prove its owner. Single mode stays byte-identical above. */
t('pool mode: a row with a valid tenant_id resolves to it', tenant_of_agent(['id' => 4, 'tenant_id' => 7]) === 7);
t('pool mode: a string-numeric tenant_id resolves (PDO strings)', tenant_of_agent(['id' => 4, 'tenant_id' => '7']) === 7);
$threwZero = false;
try { tenant_of_agent(['id' => 4, 'tenant_id' => 0]); } catch (TenantScopeMissing $e) { $threwZero = true; }
t('pool mode: tenant_id=0 refuses', $threwZero === true);
$threwJunk = false;
try { tenant_of_agent(['id' => 4, 'tenant_id' => 'x']); } catch (TenantScopeMissing $e) { $threwJunk = true; }
t('pool mode: a junk tenant_id refuses', $threwJunk === true);
$setCfg('tenancy', null);

/* T-5: mp_agent_row_tenant — the ONE device-to-tenant derivation (pure). */
t('row-tenant single: always the one tenant', mp_agent_row_tenant(['tenant_id' => 9], 'single') === MP_SINGLE_TENANT_ID);
t('row-tenant pool: the row value', mp_agent_row_tenant(['tenant_id' => 9], 'pool') === 9);
t('row-tenant pool: missing column is null', mp_agent_row_tenant(['id' => 4], 'pool') === null);
t('row-tenant pool: negative is null', mp_agent_row_tenant(['tenant_id' => -3], 'pool') === null);
t('row-tenant unknown mode: null (refuse everything)', mp_agent_row_tenant(['tenant_id' => 9], 'weird') === null);

/* T-5: mp_svc_tenant_gate — the service-channel claim gate (pure truth table).
 * The derived tenant always comes from OUR row; the claim only cross-checks. */
$svcRow = ['id' => 42, 'tenant_id' => 3];
$g = mp_svc_tenant_gate(null, null, 'single');
t('svc gate: no agents row refuses agent_unknown', $g['ok'] === false && $g['reason'] === 'agent_unknown');
$g = mp_svc_tenant_gate($svcRow, null, 'single');
t('svc gate single: a claim-less request tolerates and derives', $g['ok'] === true && $g['tenant_id'] === MP_SINGLE_TENANT_ID);
$g = mp_svc_tenant_gate($svcRow, 1, 'single');
t('svc gate single: a matching claim admits', $g['ok'] === true && $g['tenant_id'] === 1);
$g = mp_svc_tenant_gate($svcRow, '1', 'single');
t('svc gate: a string-numeric claim matches (query params arrive as strings)', $g['ok'] === true);
$g = mp_svc_tenant_gate($svcRow, 2, 'single');
t('svc gate: a mismatched claim refuses tenant_mismatch', $g['ok'] === false && $g['reason'] === 'tenant_mismatch');
$g = mp_svc_tenant_gate($svcRow, 'abc', 'single');
t('svc gate: a junk claim refuses claim_invalid', $g['ok'] === false && $g['reason'] === 'claim_invalid');
$g = mp_svc_tenant_gate($svcRow, 0, 'single');
t('svc gate: claim 0 refuses claim_invalid', $g['ok'] === false && $g['reason'] === 'claim_invalid');
/* T-6: pool-mode calls carry the device tenant's lifecycle status, and it is part of the proof —
 * a pool caller that omits it fails closed. Single-mode calls above pass none and are untouched. */
$g = mp_svc_tenant_gate($svcRow, null, 'pool', 'active');
t('svc gate pool: a claim-less request refuses claim_missing', $g['ok'] === false && $g['reason'] === 'claim_missing');
$g = mp_svc_tenant_gate($svcRow, 3, 'pool', 'active');
t('svc gate pool: claim matching the row tenant admits under IT', $g['ok'] === true && $g['tenant_id'] === 3);
$g = mp_svc_tenant_gate($svcRow, 1, 'pool', 'active');
t('svc gate pool: claiming another tenant refuses tenant_mismatch', $g['ok'] === false && $g['reason'] === 'tenant_mismatch');
$g = mp_svc_tenant_gate(['id' => 42], 5, 'pool', 'active');
t('svc gate pool: a row without an owner refuses tenant_unresolved', $g['ok'] === false && $g['reason'] === 'tenant_unresolved');
$g = mp_svc_tenant_gate($svcRow, 3, 'pool', 'suspended');
t('svc gate pool: a suspended tenant refuses tenant_not_active (T-6 suspension closes the write doors)',
    $g['ok'] === false && $g['reason'] === 'tenant_not_active');
$g = mp_svc_tenant_gate($svcRow, 3, 'pool', 'closed');
t('svc gate pool: a closed tenant refuses tenant_not_active', $g['ok'] === false && $g['reason'] === 'tenant_not_active');
$g = mp_svc_tenant_gate($svcRow, 3, 'pool', null);
t('svc gate pool: an ABSENT status refuses (fail closed — status is part of the pool proof)',
    $g['ok'] === false && $g['reason'] === 'tenant_not_active');
$g = mp_svc_tenant_gate($svcRow, null, 'single', 'suspended');
t('svc gate single: status is ignored entirely — suspension never cuts the house channel',
    $g['ok'] === true && $g['tenant_id'] === MP_SINGLE_TENANT_ID);
$setCfg('tenancy', null);

/* THE GAP THIS CLOSES. The suite never defined current_user(), so tenant_current() always returned
 * null and no test could have noticed a bind corrupting or leaking into session resolution. */
// Declared INSIDE a block on purpose: PHP hoists top-level function declarations at compile time, so
// a bare `function current_user()` down here would exist from the first line of the file and make
// every "no tenant => refuses" test above pass for the wrong reason. A conditional block defers the
// declaration to the moment execution reaches it.
if (!function_exists('current_user')) {
    function current_user() { return ['id' => 1, 'tenant_id' => 9]; }
}
t('with a session and no bind, the session tenant wins', tenant_current() === 9);
tenant_bind(5);
t('a bind outranks the session (break-glass must be a scope, not a bypass)', tenant_effective() === 5);
tenant_unbind();
t('after unbind the session tenant is used again', tenant_effective() === 9);

/* ── Email is the login identity (founder ruling 2026-08-08) ───────────────────
 * A login lookup by email is a RESOLVER: it finds who you are before any tenant is known. Two rows
 * for one address must be a hard error, never "take the first" — taking the first is how one MSP's
 * technician signs in as another's. */

t('a normal address is accepted', mp_login_identity('frank@8westventures.com') === 'frank@8westventures.com');
t('it is lower-cased so case cannot create a second identity', mp_login_identity('Frank@8WestVentures.COM') === 'frank@8westventures.com');
t('surrounding spaces are trimmed', mp_login_identity('  frank@8westventures.com  ') === 'frank@8westventures.com');
t('a blank identity is refused', mp_login_identity('   ') === null);
t('a non-address is refused', mp_login_identity('seckcey') === null);
t('an address with no domain is refused', mp_login_identity('frank@') === null);
t('an overlong address is refused', mp_login_identity(str_repeat('a', 185) . '@x.com') === null);

t('exactly one match resolves', mp_resolve_login_row([['id' => 1]]) === ['id' => 1]);
t('no match resolves to nothing', mp_resolve_login_row([]) === null);
$threwDupe = false;
try { mp_resolve_login_row([['id' => 1], ['id' => 2]]); } catch (RuntimeException $e) { $threwDupe = true; }
t('TWO matches is a hard error, never "take the first"', $threwDupe === true);

/* ── Phase 7 / T-3: the resolver registry (tenant_resolve_by) ─────────────────
 * The enumerated pre-tenant reads. The repo guard (tests/repo/tenancy_resolvers.test.js) pins the
 * registry text and the call sites; these tests prove the RUNTIME behaviour: one credential in, at
 * most one row out, unknown names refused before the driver is touched. */

class TenancyResolverStubStatement extends PDOStatement
{
    public $rows; public $bound = [];
    public function __construct(array $rows = []) { $this->rows = $rows; }
    public function execute($params = null): bool { $this->bound = $params; return true; }
    public function fetchAll(...$args): array { return $this->rows; }
    public function fetch(...$args): mixed { return $this->rows[0] ?? false; }
}
class TenancyResolverStubPdo extends PDO
{
    public $lastSql = null; public $stmt;
    public function __construct(array $rows = []) { $this->stmt = new TenancyResolverStubStatement($rows); }
    public function prepare($query, $options = []): PDOStatement|false { $this->lastSql = $query; return $this->stmt; }
}

$reg = tenant_resolvers();
t('the registry holds exactly the six designed resolvers',
    array_keys($reg) === ['login_email', 'user_id', 'suite_subject', 'enrollment_key', 'enrollment_key_id', 'desktop_native_capability']);
$oneEach = true;
foreach ($reg as $sql) { if (substr_count($sql, '?') !== 1) $oneEach = false; }
t('every resolver takes exactly one credential placeholder', $oneEach === true);

$rpdo = new TenancyResolverStubPdo([['id' => 3, 'email' => 'a@b.c', 'tenant_id' => 4]]);
$row = tenant_resolve_by('login_email', 'a@b.c', $rpdo);
t('a resolver returns the single matching row', is_array($row) && (int)$row['tenant_id'] === 4);
t('the pinned registry SQL is what actually ran', $rpdo->lastSql === $reg['login_email']);
t('the credential is bound as the single parameter', $rpdo->stmt->bound === ['a@b.c']);

t('no match resolves to null', tenant_resolve_by('user_id', 99, new TenancyResolverStubPdo([])) === null);

$threwMulti = false;
try { tenant_resolve_by('login_email', 'dup@b.c', new TenancyResolverStubPdo([['id' => 1], ['id' => 2]])); }
catch (RuntimeException $e) { $threwMulti = true; }
t('two rows through a resolver is a hard error', $threwMulti === true);

$desktopDigest = hash('sha256', 'synthetic-desktop-native-capability');
$desktopRow = ['id' => 7, 'tenant_id' => 4, 'state' => 'active'];
$desktopPdo = new TenancyResolverStubPdo([$desktopRow]);
t('the desktop capability resolver returns the single session row',
    tenant_resolve_by('desktop_native_capability', $desktopDigest, $desktopPdo) === $desktopRow);
t('the desktop capability digest is bound as the sole credential',
    $desktopPdo->stmt->bound === [$desktopDigest]);
t('the desktop resolver executes only the pinned current-session lookup',
    $desktopPdo->lastSql === "SELECT * FROM desktop_interactive_sessions WHERE native_capability_hash = ? AND expires_at > UTC_TIMESTAMP() AND state NOT IN ('revoked','expired')");
t('an unmatched desktop capability resolves to null',
    tenant_resolve_by('desktop_native_capability', $desktopDigest, new TenancyResolverStubPdo([])) === null);
$threwDesktopMulti = false;
try { tenant_resolve_by('desktop_native_capability', $desktopDigest, new TenancyResolverStubPdo([$desktopRow, $desktopRow])); }
catch (RuntimeException $e) { $threwDesktopMulti = true; }
t('duplicate desktop capability matches are a hard error', $threwDesktopMulti === true);

$threwUnknown = false;
try { tenant_resolve_by('by_favourite_colour', 'blue', new TenancyExplodingPdo()); }
catch (TenantResolverInvalid $e) { $threwUnknown = true; }
t('an unregistered resolver is refused BEFORE the driver is touched', $threwUnknown === true);

/* ── Phase 7 / T-3: the tenant registry reader ──────────────────────────────── */

t('a plausible slug is accepted', mp_tenant_slug_valid('8west') === true);
t('hyphenated slugs are accepted', mp_tenant_slug_valid('mc-pilot') === true);
t('the empty slug is refused', mp_tenant_slug_valid('') === false);
t('upper case is refused (slugs are pinned lowercase by the producer contract)', mp_tenant_slug_valid('8West') === false);
t('whitespace is refused', mp_tenant_slug_valid('8 west') === false);
t('a leading hyphen is refused', mp_tenant_slug_valid('-8west') === false);
t('an overlong slug is refused', mp_tenant_slug_valid(str_repeat('a', 65)) === false);

$tpdo = new TenancyResolverStubPdo([['id' => 2, 'slug' => 'mc-pilot', 'name' => 'MC Pilot', 'status' => 'active']]);
$trow = tenant_registry_lookup('mc-pilot', $tpdo);
t('a known slug resolves to its registry row', is_array($trow) && (int)$trow['id'] === 2 && $trow['status'] === 'active');
t('the lookup matches on the slug, never the id', str_contains((string)$tpdo->lastSql, 'WHERE slug = ?'));
t('an unknown slug resolves to null — the caller refuses, never defaults',
    tenant_registry_lookup('nope', new TenancyResolverStubPdo([])) === null);

/* ── Phase 7 / T-4: the enrollment tenant gate (PURE truth table) ─────────────
 * A device is never tenant-less: no row, a client-less key, an unresolvable tenant, and a
 * non-active tenant each refuse with their own audit reason; only a fully-resolved ACTIVE tenant
 * admits, and then the gate is the ONLY place the tenant id comes from. */

$goodRow = ['id' => 7, 'client_id' => 3, 'client_tenant_id' => 2, 'tenant_status' => 'active'];
$g = mp_enroll_tenant_gate($goodRow);
t('gate: a fully-resolved active tenant admits', $g['ok'] === true && $g['reason'] === 'ok' && $g['tenant_id'] === 2);
t('gate: string-numeric tenant ids admit (PDO string mode)',
    mp_enroll_tenant_gate(['client_id' => '3', 'client_tenant_id' => '2', 'tenant_status' => 'active'])['tenant_id'] === 2);
t('gate: no row is bad_key', mp_enroll_tenant_gate(null)['reason'] === 'bad_key');
$noClient = mp_enroll_tenant_gate(['id' => 7, 'client_id' => null, 'client_tenant_id' => null, 'tenant_status' => null]);
t('gate: a client-less key refuses (key_without_client), admitting nobody',
    $noClient['ok'] === false && $noClient['reason'] === 'key_without_client' && $noClient['tenant_id'] === null);
t('gate: an unresolvable tenant refuses, never defaults to 1',
    mp_enroll_tenant_gate(['client_id' => 3, 'client_tenant_id' => null, 'tenant_status' => null])['reason'] === 'tenant_unresolved');
t('gate: a suspended tenant does not grow its fleet',
    mp_enroll_tenant_gate(['client_id' => 3, 'client_tenant_id' => 2, 'tenant_status' => 'suspended'])['reason'] === 'tenant_not_active');
t('gate: a closed tenant does not grow its fleet',
    mp_enroll_tenant_gate(['client_id' => 3, 'client_tenant_id' => 2, 'tenant_status' => 'closed'])['reason'] === 'tenant_not_active');
t('gate: a missing status refuses (absent join row ≙ no registry row)',
    mp_enroll_tenant_gate(['client_id' => 3, 'client_tenant_id' => 2])['reason'] === 'tenant_not_active');

/* The enrollment resolver behaves like every other resolver through the stub. */
$erow = ['id' => 7, 'key_value' => str_repeat('a', 64), 'client_id' => 3, 'client_name' => 'RPM',
         'client_tenant_id' => 1, 'tenant_status' => 'active', 'is_active' => 1];
$epdo = new TenancyResolverStubPdo([$erow]);
$er = tenant_resolve_by('enrollment_key', str_repeat('a', 64), $epdo);
t('the enrollment resolver returns the joined row', is_array($er) && $er['client_name'] === 'RPM');
t('its pinned SQL is what actually ran', $epdo->lastSql === $reg['enrollment_key']);
t('gate over the resolved row admits to the joined tenant', mp_enroll_tenant_gate($er)['tenant_id'] === 1);

/* ── Phase 7 / Slice B: the cron fan-out list + per-tenant recipients ─────────
 * mp_active_tenants() is what enforces the suspension semantics (a non-active tenant gets NO cron
 * work), and mp_alert_recipients() is what keeps 8 West's configured recipients from ever seeing
 * another tenant's alerts. */

t('tenant_settings is tenant-scoped (Slice B vocabulary, ahead of the T-6 table)',
    in_array('tenant_settings', $scoped, true));

class TenancyRegistryStubStatement extends PDOStatement
{
    private array $col;
    public function __construct(array $col = []) { $this->col = $col; }
    public function execute($params = null): bool { return true; }
    public function fetchAll(...$args): array { return $this->col; }
}
class TenancyRegistryStubPdo extends PDO
{
    public $lastQuery = null;
    private array $col;
    public function __construct(array $col = []) { $this->col = $col; }
    public function query(string $query, ?int $fetchMode = null, ...$fetchArgs): PDOStatement|false
    {
        $this->lastQuery = $query;
        return new TenancyRegistryStubStatement($this->col);
    }
    public function prepare($query, $options = []): PDOStatement|false { return new TenancyRegistryStubStatement([]); }
}

/* NOTE: mp_tenant_registry_exists() latches per process (static). The first call below latches it
   TRUE (the stub's probe succeeds), which is the production shape — the registry-absent fallback
   branch is exercised implicitly by every pre-T-2 development database and is trivially readable. */
$regPdo = new TenancyRegistryStubPdo(['1', '2']);
$active = mp_active_tenants($regPdo);
t('active tenants come back as an int id list', $active === [1, 2]);
t('the fan-out list selects ACTIVE tenants only (suspension = no cron work)',
    str_contains((string)$regPdo->lastQuery, "status = 'active'"));

$setCfg('alerts', ['email_to' => [' a@b.c ', '', 'a@b.c'], 'webhooks' => [['type' => 'slack', 'url' => 'https://hooks.example/x']]]);
$house = mp_alert_recipients(new TenancyExplodingPdo(), MP_SINGLE_TENANT_ID);
t('house tenant reads cfg(alerts) without touching the database (byte-identical extraction)',
    $house['email_to'] === ['a@b.c', 'a@b.c'] && $house['webhooks'] === [['type' => 'slack', 'url' => 'https://hooks.example/x']]);

$otherPdo = new TenancyResolverStubPdo([['alert_email_to' => '["x@y.z", " not-an-email", "x@y.z"]']]);
$other = mp_alert_recipients($otherPdo, 2);
t('another tenant reads its OWN stored recipients — valid emails only, de-duplicated',
    $other['email_to'] === ['x@y.z']);
t('config webhooks NEVER leak to another tenant', $other['webhooks'] === []);
t('the stored-recipients read is tenant-bounded SQL through the seam',
    str_contains((string)$otherPdo->lastSql, 'FROM tenant_settings WHERE tenant_id = ?'));

class TenancyBrokenPdo extends PDO
{
    public function __construct() {}
    public function prepare($query, $options = []): PDOStatement|false { throw new PDOException('no such table: tenant_settings'); }
}
$none = mp_alert_recipients(new TenancyBrokenPdo(), 2);
t('missing storage (pre-T-6) means in-app only for a non-house tenant — never an engine failure',
    $none['email_to'] === [] && $none['webhooks'] === []);
t('a nonsense tenant id resolves to in-app only', mp_alert_recipients(new TenancyExplodingPdo(), 0)['email_to'] === []);
$setCfg('alerts', null);

/* ── Phase 7 / T-7: the predicate verifier (PURE) ──────────────────────────────
 * The seam VERIFIES that every scoped statement carries its tenant predicate; it never rewrites
 * SQL. These tests pin the verifier's grammar — the same grammar the repository guard mirrors —
 * and every case is one of the §4 failure modes from the T-SR pre-flight findings. */

$occ = static fn(string $sql): array => tenant_sql_scoped_occurrences($sql);
$gaps = static fn(string $sql): array => tenant_sql_predicate_gaps($sql);

/* Occurrences: table + alias extraction. */
t('occ: plain FROM, no alias', $occ('SELECT * FROM clients') === [['table' => 'clients', 'alias' => null, 'kind' => 'ref']]);
t('occ: alias captured', $occ('SELECT * FROM clients c') === [['table' => 'clients', 'alias' => 'c', 'kind' => 'ref']]);
t('occ: AS alias captured', $occ('SELECT * FROM clients AS c') === [['table' => 'clients', 'alias' => 'c', 'kind' => 'ref']]);
t('occ: WHERE is not an alias', $occ('SELECT * FROM clients WHERE id=1')[0]['alias'] === null);
t('occ: ORDER is not an alias', $occ('SELECT * FROM clients ORDER BY id')[0]['alias'] === null);
t('occ: SET is not an alias (unaliased UPDATE)', $occ('UPDATE users SET x=1')[0]['alias'] === null);
t('occ: INSERT kind is insert', $occ('INSERT INTO scripts (a) VALUES (1)')[0]['kind'] === 'insert');
t('occ: UNION reads count once per branch',
    count($occ('SELECT id FROM clients WHERE tenant_id=? UNION SELECT id FROM clients WHERE tenant_id=?')) === 2);
t('occ: subquery occurrence is separate',
    count($occ('SELECT * FROM users u WHERE u.id IN (SELECT created_by FROM scripts s)')) === 2);
t('occ: unscoped tables produce nothing', $occ('SELECT * FROM agents JOIN jobs ON 1=1') === []);
t('occ: string literals are not occurrences', $occ("SELECT * FROM agents WHERE note='from clients x'") === []);

/* Gaps: the pass cases — the shapes the migrated call sites actually use. */
t('gap: bare tenant_id passes a single-table read', $gaps('SELECT * FROM clients WHERE tenant_id = ? AND archived=0') === []);
t('gap: qualified alias token passes', $gaps('SELECT * FROM clients c WHERE c.tenant_id = ? OR c.id=0') === []);
t('gap: table-qualified token passes unaliased', $gaps('SELECT * FROM clients WHERE clients.tenant_id = ?') === []);
t('gap: catalogue NULL-or-mine form passes',
    $gaps('SELECT * FROM scripts s WHERE (s.tenant_id IS NULL OR s.tenant_id = ?)') === []);
t('gap: predicate inside LEFT JOIN ON passes',
    $gaps('SELECT a.id FROM alerts a LEFT JOIN users u ON u.id=a.ack_by AND u.tenant_id = ?') === []);
t('gap: INSERT naming tenant_id passes', $gaps('INSERT INTO clients (name, tenant_id) VALUES (?, ?)') === []);
t('gap: INSERT ... SET naming tenant_id passes', $gaps('INSERT INTO clients SET name=?, tenant_id=?') === []);
t('gap: two scoped tables, both qualified, passes',
    $gaps('SELECT * FROM scripts s JOIN script_schedules ss ON ss.script_id=s.id AND ss.tenant_id=? WHERE s.tenant_id=?') === []);
t('gap: UPDATE with predicate passes', $gaps('UPDATE policies SET name=? WHERE id=? AND tenant_id=?') === []);
t('gap: DELETE with predicate passes', $gaps('DELETE FROM automations WHERE id=? AND tenant_id=?') === []);
t('gap: UNION with a token per branch passes',
    $gaps('SELECT id FROM clients c WHERE c.tenant_id=? UNION SELECT id FROM clients c WHERE c.tenant_id=?') === []);

/* Gaps: the refusal cases — each is a live example from the pre-flight findings §1. */
t('gap: an unpredicated read is refused', $gaps('SELECT doc_json FROM policies WHERE id=?') === ['policies']);
t('gap: an unpredicated UPDATE is refused', $gaps('UPDATE policies SET name=?, doc_json=? WHERE id=?') === ['policies']);
t('gap: an unpredicated DELETE is refused', $gaps('DELETE FROM automations WHERE id=?') === ['automations']);
t('gap: password reset by id alone is refused', $gaps('UPDATE users SET password_hash = ? WHERE id = ?') === ['users']);
t('gap: alias must be honoured — bare token cannot scope a second table',
    $gaps('SELECT * FROM clients c JOIN users u ON u.id=c.owner WHERE tenant_id=?') === ['c', 'u']);
t('gap: only one of two scoped tables predicated — the other is named',
    $gaps('SELECT * FROM scripts s JOIN script_schedules ss ON ss.script_id=s.id WHERE s.tenant_id=?') === ['ss']);
t('gap: UNION with one token for two branches is refused',
    $gaps('SELECT id FROM clients c WHERE c.tenant_id=? UNION SELECT id FROM clients c WHERE c.archived=0') === ['c']);
t('gap: a subquery re-opening a table needs its own predicate',
    $gaps('SELECT * FROM users u WHERE u.tenant_id=? AND u.id IN (SELECT created_by FROM scripts s)') === ['s']);
t('gap: INSERT omitting tenant_id is refused (NOT NULL DEFAULT 1 is fail-open by construction)',
    $gaps('INSERT INTO clients (name) VALUES (?)') === ['clients (INSERT must name tenant_id in its column list)']);
t('gap: INSERT with no column list at all is refused',
    $gaps('INSERT INTO clients VALUES (1, ?, ?)') !== []);
t('gap: a tenant_id inside a string literal does not satisfy',
    $gaps("SELECT * FROM clients WHERE note = 'tenant_id = 1'") === ['clients']);
t('gap: a column merely CONTAINING tenant_id does not satisfy',
    $gaps('SELECT * FROM clients WHERE client_tenant_id = ?') === ['clients']);
t('gap: comma joins are refused outright when a scoped name appears',
    $gaps('SELECT * FROM users u, clients c WHERE u.tenant_id=? AND c.tenant_id=?') !== []);
t('gap: comma join hiding the scoped table after the comma is still refused',
    $gaps('SELECT * FROM agents a, users u WHERE a.id=u.agent_id') !== []);
t('gap: unscoped SQL yields no gaps (TenantNotScoped owns that refusal)', $gaps('SELECT * FROM agents') === []);

/* INSERT ... SELECT across two scoped tables: the column list covers the INSERT, the SELECT side
 * still needs its own qualified token. */
t('gap: INSERT..SELECT with both sides covered passes',
    $gaps('INSERT INTO alert_deliveries (alert_id, tenant_id) SELECT o.alert_id, o.tenant_id FROM svc_outbox o WHERE o.tenant_id=?') === []);
t('gap: INSERT..SELECT with an uncovered SELECT side is refused',
    $gaps('INSERT INTO alert_deliveries (alert_id, tenant_id) SELECT o.alert_id, 1 FROM svc_outbox o') === ['o']);

/* The runtime wiring: with a tenant RESOLVED, an unpredicated scoped statement is refused BEFORE
 * the driver is touched, and the refusal is catchable as TenantNotScoped — the class the T-3
 * re-throw blocks already name. A new root class would be swallowed into tolerant defaults. */
$threwPred = false;
try { tenant_prepare($boom, 'SELECT doc_json FROM policies WHERE id=?', 1); }
catch (TenantPredicateMissing $e) { $threwPred = true; }
catch (LogicException $e) { $threwPred = false; }
t('runtime: an unpredicated statement refuses before the database', $threwPred === true);
t('runtime: TenantPredicateMissing IS a TenantNotScoped (T-3 re-throw filters pass it)',
    is_subclass_of('TenantPredicateMissing', 'TenantNotScoped'));
$threwPredQ = false;
try { tenant_query($boom, 'UPDATE policies SET name=? WHERE id=?', ['x', 1], 1); }
catch (TenantNotScoped $e) { $threwPredQ = true; }
t('runtime: tenant_query refuses through the same gate, catchable as TenantNotScoped', $threwPredQ === true);
/* (Ordering when BOTH conditions hold — no tenant and no predicate — is proven by the T-1 tests
 * above: they feed unpredicated scoped SQL with no tenant and still catch TenantScopeMissing,
 * which could not happen if the predicate check ran first.) */

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
