<?php
/** Exercise the database-only basis and the selected computer's review without a live portal. */
declare(strict_types=1);
require_once __DIR__ . '/agent_update_core_fixture.php';

$app = core_test_root();
$seams = ['security_gateway.php' => ['mp_security_gateway_transport', 'mp_security_gateway_protection_transport'],
    'customer_portal.php' => ['mp_cp_authorized']];
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    $source = file_get_contents($file);
    foreach ($seams[basename($file)] ?? [] as $fn) {
        $source = str_replace("function $fn(", "function unused_$fn(", $source, $count);
        if ($count !== 1) throw new RuntimeException("Missing fixture boundary $fn");
    }
    core_test_put("$app/lib/" . basename($file), $source);
}
core_test_put("$app/config/config.php", '<?php return ["tenancy" => ["mode" => "pool"]];');
require_once "$app/lib/bitdefender_deploy_store.php";
require_once "$app/lib/bitdefender_workspace.php";
require_once "$app/lib/bitdefender_customer_install_view.php";
function csrf_token(): string { return str_repeat('a', 64); }
function mp_cp_authorized(): void { unexpected_remote(); }
function mp_security_gateway_transport(): array { unexpected_remote(); }
function mp_security_gateway_protection_transport(): array { unexpected_remote(); }
function unexpected_remote(): never {
    $GLOBALS['remoteCalls']++;
    throw new RuntimeException('unexpected feed or Gateway call');
}
$remoteCalls = $pass = $fail = 0;
function direct_case(string $label, callable $test): void {
    global $pass, $fail;
    try {
        if ($test()) { echo "PASS  $label\n"; $pass++; return; }
    } catch (Throwable $e) { $label .= ' - ' . $e->getMessage(); }
    echo "FAIL  $label\n";
    $fail++;
}

$pdo = new PDO('sqlite::memory:');
$pdo->exec("CREATE TABLE tenants(id INTEGER, slug TEXT, status TEXT);
    INSERT INTO tenants VALUES (1,'8west','active'), (2,'another','active');
    CREATE TABLE managed_customer_identity_bindings(tenant_id INTEGER, suite_customer_id TEXT, identity_tenant_slug TEXT);
    INSERT INTO managed_customer_identity_bindings VALUES (1,'sample','sample-id'),(2,'sample','other-id');
    CREATE TABLE customer_benefit_owner_requests(tenant_id INTEGER,client_id INTEGER,customer_id TEXT,
        agent_id INTEGER,identity_tenant TEXT,superseded_at TEXT);
    INSERT INTO customer_benefit_owner_requests VALUES
        (1,3,'sample',10,'sample-id','2026-12-01'),(1,3,'sample',11,'sample-id',NULL),
        (1,3,'sample',12,'other-id',NULL),(2,3,'sample',9,'sample-id',NULL),
        (1,4,'sample',9,'sample-id',NULL),(1,3,'another',9,'sample-id',NULL)");
$CONFIG['customer_protection'] = ['enabled' => true, 'bridge_key' => bin2hex(random_bytes(32)),
    'gateway' => ['origin' => 'https://gateway.example.invalid', 'key_id' => 'milepost-customer-allocations',
        'secret' => bin2hex(random_bytes(32))]];
$basis = static fn(int $id, string $customer = 'sample') => mp_cbp_install_basis($pdo, ['id' => $id],
    ['client_id' => 3, 'binding' => ['customer_id' => $customer]]);
$unavailable = static function () use ($basis): bool {
    try { $basis(9); } catch (MpCbpRefused $e) { return $e->reason === 'protection_unavailable' && $e->status === 503; }
    return false;
};
// Storage readiness is cached per process. Check the missing table in its own process.
if (($argv[1] ?? '') === '--missing-storage') {
    tenant_bind(1);
    direct_case('missing storage refuses', $unavailable);
    exit($fail ? 1 : 0);
}
$child = proc_open([PHP_BINARY, __FILE__, '--missing-storage'], [], $pipes);
if (!is_resource($child) || proc_close($child) !== 0) $fail++;
else $pass++;
$pdo->exec('CREATE TABLE customer_benefit_protection_intents(id INTEGER)');
direct_case('another provider is ordinary', fn() => tenant_scope(2, fn() => $basis(11)) === 'ordinary');
tenant_bind(1);
$CONFIG['customer_protection']['enabled'] = false;
direct_case('disabled protection is ordinary', fn() => $basis(11) === 'ordinary');
$CONFIG['customer_protection']['enabled'] = true;
direct_case('unbound customer is ordinary', fn() => $basis(11, 'unbound') === 'ordinary');
direct_case('no request in this tenant, client and customer', fn() => $basis(9) === 'staff_direct');
direct_case('superseded only', fn() => $basis(10) === 'staff_direct');
direct_case('current request', fn() => $basis(11) === 'included');
direct_case('different identity tenant still requires included checks', fn() => $basis(12) === 'included');
unset($CONFIG['customer_protection']['gateway']);
direct_case('invalid settings refuse', $unavailable);
direct_case('no feed or Gateway calls', fn() => $remoteCalls === 0);

$notice = "This client uses 8 West ID, and the customer has not asked for included protection on this computer. This is a staff installation. It does not use the customer's included protection.";
foreach (['ordinary', 'staff_direct', 'included'] as $kind) {
    direct_case("$kind review and notice", static function () use ($kind, $notice): bool {
        $session = [];
        $token = bd_customer_review($session, [], [], [], null, $kind);
        $model = ['basis' => $kind, 'installationReview' => $token, 'client' => ['name' => 'Sample'],
            'installationAgent' => ['id' => 9, 'display_name' => 'Sample', 'os_name' => 'Windows'],
            'installationContext' => ['deployment' => null, 'provider_endpoint' => null,
                'eligibility' => ['ok' => true], 'may_request' => true, 'packages' => []]];
        ob_start();
        try { bd_customer_install_render($model); } finally { $html = ob_get_clean(); }
        $text = html_entity_decode($html, ENT_QUOTES);
        $field = strpos($html, 'id="bd-customer-confirm"');
        if ($field === false || (bd_customer_live_review($session, $token, null)['basis'] ?? null) !== $kind) return false;
        if ($kind !== 'staff_direct') return !str_contains($html, 'data-bd-basis') && !str_contains($text, $notice);
        return substr_count($text, $notice) === 1
            && preg_match('/<p role="note" data-bd-basis="staff_direct">([^<]+)<\/p>/', substr($html, 0, $field), $match)
            && html_entity_decode($match[1], ENT_QUOTES) === $notice;
    });
}
direct_case('a legacy review is ordinary', static function (): bool {
    $session = [];
    $token = bd_customer_review($session, [], [], []);
    unset($session['bd_customer_reviews'][$token]['basis']);
    return (bd_customer_live_review($session, $token, null)['basis'] ?? null) === 'ordinary';
});
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
