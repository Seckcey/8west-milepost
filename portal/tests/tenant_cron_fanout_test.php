<?php
/**
 * Executable fault-isolation contract for mp_run_active_tenants().
 *
 * DB-free and isolated from the checkout: the production tenancy seam is copied into a private
 * temporary portal tree and exercised through a PDO stub. No application config or database is read.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$passes = 0;
$failures = 0;

function check(bool $condition, string $name): void
{
    global $passes, $failures;
    if ($condition) {
        $passes++;
        echo "PASS $name\n";
        return;
    }
    $failures++;
    echo "FAIL $name\n";
}

$tempParent = realpath(sys_get_temp_dir());
if ($tempParent === false || $tempParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$prefix = 'milepost-tenant-fanout-test-';
$fixture = $tempParent . DIRECTORY_SEPARATOR . $prefix . bin2hex(random_bytes(8));

$removeFixture = static function (string $root) use ($tempParent, $prefix): void {
    $real = realpath($root);
    if ($real === false || is_link($root) || !str_starts_with(basename($real), $prefix)) return;
    $parent = str_replace('\\', '/', $tempParent);
    $normalized = str_replace('\\', '/', $real);
    if (!str_starts_with($normalized, $parent . '/') || strlen($normalized) <= strlen($parent) + 1) return;
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST,
    );
    foreach ($iterator as $entry) {
        $path = $entry->getPathname();
        if (is_link($path) || $entry->isFile()) @unlink($path);
        elseif ($entry->isDir()) @rmdir($path);
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($removeFixture, $fixture): void { $removeFixture($fixture); });

$repoRoot = dirname(__DIR__, 2);
$libDir = $fixture . DIRECTORY_SEPARATOR . 'portal' . DIRECTORY_SEPARATOR . 'lib';
$configDir = $fixture . DIRECTORY_SEPARATOR . 'portal' . DIRECTORY_SEPARATOR . 'config';
if (!mkdir($libDir, 0700, true) || !mkdir($configDir, 0700, true)) {
    fwrite(STDERR, "could not create fixture\n"); exit(2);
}
foreach (['bootstrap.php', 'tenancy.php'] as $file) {
    if (!copy($repoRoot . DIRECTORY_SEPARATOR . 'portal' . DIRECTORY_SEPARATOR . 'lib' . DIRECTORY_SEPARATOR . $file,
              $libDir . DIRECTORY_SEPARATOR . $file)) {
        fwrite(STDERR, "could not copy fixture library\n"); exit(2);
    }
}
$configSource = "<?php\nreturn [];\n";
if (file_put_contents($configDir . DIRECTORY_SEPARATOR . 'config.php', $configSource) !== strlen($configSource)) {
    fwrite(STDERR, "could not write fixture config\n"); exit(2);
}
if (!function_exists('mb_internal_encoding')) {
    function mb_internal_encoding($encoding = null) { return true; }
    function mb_substr($value, $start, $length = null, $encoding = null) {
        return substr((string)$value, (int)$start, $length === null ? null : (int)$length);
    }
}

require_once $libDir . DIRECTORY_SEPARATOR . 'tenancy.php';

final class TenantFanoutStatement extends PDOStatement
{
    public function __construct(private array $rows) {}
    public function fetchAll(int $mode = PDO::FETCH_DEFAULT, mixed ...$args): array { return $this->rows; }
}

final class TenantFanoutPdo extends PDO
{
    public function __construct(private array $tenantIds) {}
    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        if (str_contains($query, 'LIMIT 0')) return new TenantFanoutStatement([]);
        if (str_contains($query, "status = 'active'")) {
            return new TenantFanoutStatement(array_map('strval', $this->tenantIds));
        }
        throw new RuntimeException('unexpected fixture query');
    }
}

$secret = 'tenant=1 sql=SELECT-sensitive stack=never-print';
$visited = [];
ob_start();
$forward = mp_run_active_tenants(new TenantFanoutPdo([1, 2]), static function () use (&$visited, $secret): void {
    $tenantId = tenant_require();
    $visited[] = $tenantId;
    if ($tenantId === 1) throw new RuntimeException($secret);
});
$forwardOutput = (string)ob_get_clean();

check($visited === [1, 2], 'first tenant throws and the later tenant still executes');
check($forward === ['attempted' => 2, 'succeeded' => 1, 'failed' => 1, 'exit_code' => 1],
      'failure returns bounded counts and a nonzero status');
check(tenant_bound() === null, 'scope is clear after the forward failure pass');
check($forwardOutput === '' && !str_contains(json_encode($forward) ?: '', $secret),
      'the helper emits and returns no tenant id, exception message, or stack');

$visited = [];
ob_start();
$reverse = mp_run_active_tenants(new TenantFanoutPdo([2, 1]), static function () use (&$visited, $secret): void {
    $tenantId = tenant_require();
    $visited[] = $tenantId;
    if ($tenantId === 2) throw new Error($secret);
});
$reverseOutput = (string)ob_get_clean();

check($visited === [2, 1], 'reversed order still runs the tenant after the failure');
check($reverse['attempted'] === 2 && $reverse['succeeded'] === 1
      && $reverse['failed'] === 1 && $reverse['exit_code'] === 1,
      'reversed Throwable pass retains the same bounded failure status');
check(tenant_bound() === null, 'scope is clear after the reversed failure pass');
check($reverseOutput === '', 'reversed failure also produces no exception output');

$visited = [];
$clean = mp_run_active_tenants(new TenantFanoutPdo([3, 4]), static function () use (&$visited): void {
    $visited[] = tenant_require();
});
check($visited === [3, 4] && $clean['attempted'] === 2 && $clean['succeeded'] === 2
      && $clean['failed'] === 0 && $clean['exit_code'] === 0,
      'clean fan-out preserves zero status and visits every tenant');
check(tenant_bound() === null, 'scope is clear after the clean pass');

$visited = [];
$chosen = mp_run_active_tenants(new TenantFanoutPdo([1, 2, 3]), static function () use (&$visited): void {
    $visited[] = tenant_require();
}, static fn(array $tenants): array => [$tenants[2], 9, $tenants[0]]);
check($visited === [3, 1] && $chosen['attempted'] === 2 && $chosen['succeeded'] === 2 && $chosen['exit_code'] === 0,
      'a job may leave tenants out and say who goes first, but not add one that is not active');

$secret = 'agent=71 tenant=22 PDO-password=/private/path';
$visited = [];
ob_start();
$continued = mp_run_active_tenants(new TenantFanoutPdo([1, 2]), static function () use (&$visited, $secret): void {
    $tenantFailures = 0;
    foreach ([1, 2] as $item) {
        try {
            $visited[] = [tenant_require(), $item];
            if (tenant_require() === 1 && $item === 1) throw new RuntimeException($secret);
        } catch (Throwable $e) {
            if ($tenantFailures < 9999) $tenantFailures++;
        }
    }
    if ($tenantFailures > 0) throw new RuntimeException('tenant work failed');
});
$continuedOutput = (string)ob_get_clean();
check($visited === [[1, 1], [1, 2], [2, 1], [2, 2]],
      'a failed item does not stop later items or later tenants');
check($continued['attempted'] === 2 && $continued['succeeded'] === 1
      && $continued['failed'] === 1 && $continued['exit_code'] === 1,
      'an internally-contained item failure marks its tenant failed and returns nonzero');
check($continuedOutput === '' && !str_contains(json_encode($continued) ?: '', $secret),
      'internally-contained failures expose no item, tenant, exception, path, or stack detail');
check(tenant_bound() === null, 'scope is clear after internally-contained item failures');

$drivers = [
    'alerts_dispatch.php', 'automation_run.php', 'script_dispatch.php',
    'patch_rollout.php', 'svc_dispatch.php', 'isolation_watch.php',
    'managed_customer_dispatch.php',
];
foreach ($drivers as $driver) {
    $source = file_get_contents($repoRoot . DIRECTORY_SEPARATOR . 'portal' . DIRECTORY_SEPARATOR . 'cron'
        . DIRECTORY_SEPARATOR . $driver);
    check(is_string($source) && substr_count($source, 'mp_run_active_tenants(') === 1,
          "$driver uses the central fan-out helper exactly once");
    check(is_string($source) && !str_contains($source, 'foreach (mp_active_tenants('),
          "$driver has no second uncontained active-tenant loop");
    check(is_string($source) && str_contains($source, "['exit_code']"),
          "$driver consumes the helper failure status");
}

$failureAwareDrivers = [
    'alerts_dispatch.php' => ['offline sweep FAILED:', 'reminders FAILED:', 'baseline sweep FAILED:'],
    'patch_rollout.php' => ['probe error:', "target {\$t['agent_id']} error:", '->getMessage()'],
    'isolation_watch.php' => ['probe error:', '->getMessage()'],
];
foreach ($failureAwareDrivers as $driver => $forbiddenFragments) {
    $source = file_get_contents($repoRoot . DIRECTORY_SEPARATOR . 'portal' . DIRECTORY_SEPARATOR . 'cron'
        . DIRECTORY_SEPARATOR . $driver);
    check(is_string($source) && str_contains($source, "throw new RuntimeException('tenant work failed')"),
          "$driver promotes contained item failures to a tenant failure");
    check(is_string($source) && str_contains($source, 'tenant fan-out FAILED: internal_error=1'),
          "$driver bounds global database and tenant-list failures");
    foreach ($forbiddenFragments as $fragment) {
        check(is_string($source) && !str_contains($source, $fragment),
              "$driver does not emit the forbidden failure detail $fragment");
    }
}

echo "\n$passes passed, $failures failed\n";
exit($failures === 0 ? 0 : 1);
