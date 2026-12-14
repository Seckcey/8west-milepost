<?php
/** Render the real settings page in a child request with synthetic staff, clients and schedules. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

function zone_page_check(bool $ok, string $label): void { if (!$ok) throw new RuntimeException($label); }
function db(): PDO { return $GLOBALS['fixtureDb']; }
function tenant_require(): int { return 1; }
function tenant_query(PDO $pdo, string $sql, array $params=[]): PDOStatement {
    $st = $pdo->prepare($sql); $st->execute($params); return $st;
}
function enforce_https(): void {}
function require_login(): array { return $GLOBALS['fixtureUser']; }
function current_user(): array { return require_login(); }
function csrf_token(): string { return 'fixture-csrf'; }
function csrf_check(): void { zone_page_check(($_POST['csrf'] ?? null) === csrf_token(), 'Missing CSRF'); }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function layout_header(...$args): void {}
function layout_footer(): void {}
function cfg(string $key, mixed $default=null): mixed { return $default; }
function mp_tab_family(...$args): array { return []; }
function mp_page_head(...$args): void {}
function mp_help_link(...$args): string { return ''; }
function mp_help_link_action(...$args): array { return []; }
function westy_stop_lock(PDO $pdo): string { return ''; }
function westy_stop_retryable_database_error(Throwable $e): bool { return false; }
function westy_client_policy_row(PDO $pdo, int $client): array {
    if ($GLOBALS['fixtureAutonomy'] === 'unreadable') throw new PDOException('Synthetic autonomy read failure');
    return ['installed'=>$GLOBALS['fixtureAutonomy'] === 'installed','row'=>null];
}
function westy_sponsor_active(PDO $pdo): ?array { return null; }
function westy_autonomy_classes(): array { return array_keys(client_autonomy_labels()); }
function westy_autonomy_columns(): array { return array_combine(westy_autonomy_classes(),westy_autonomy_classes()); }
function westy_autonomy_defaults(): array { return array_fill_keys(westy_autonomy_classes(),'off'); }
function westy_autonomy_levels(): array { return array_keys(client_autonomy_level_labels()); }
function westy_autonomy_client_limits(...$args): array { return ['client'=>'off']; }
function westy_autonomy_tenant_limits(...$args): array { return []; }
function westy_autonomy_min(array $limits): string { return 'off'; }
function westy_stop_config(): bool { return false; }
function mp_active_tenant_write(PDO $pdo, int $tenant, callable $fn): mixed {
    $pdo->beginTransaction();
    try { $result = $fn($pdo); $pdo->commit(); return $result; }
    catch (Throwable $e) { $pdo->rollBack(); throw $e; }
}
function mp_audit_write(PDO $pdo, int $tenant, int $user, ?int $agent, string $action, string $detail, string $ip, bool $strict): void {
    tenant_query($pdo, 'INSERT INTO audit_log(action) VALUES(?)', [$action]);
}

if ($argc > 1) {
    [$script,$fixture,$raw,$role,$stored,$method,$fixtureAutonomy] = $argv;
    $fixtureUser = ['role'=>$role,'id'=>1,'tenant_id'=>1];
    $fixtureDb = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $fixtureDb->exec("CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INT,name TEXT,update_time_zone TEXT);
        INSERT INTO clients VALUES(1,1,'Office',NULL),(2,1,'Workshop',NULL),(3,2,'Foreign client',NULL),(4,1,'No schedules',NULL);
        CREATE TABLE users(id INT,tenant_id INT,role TEXT,is_active INT);
        CREATE TABLE audit_log(action TEXT);
        CREATE TABLE client_autonomy_consents(id INT,tenant_id INT,client_id INT);
        CREATE TABLE sites(id INT,client_id INT); INSERT INTO sites VALUES(10,1);
        CREATE TABLE device_groups(id INT,client_id INT); INSERT INTO device_groups VALUES(20,1);
        CREATE TABLE agents(id INT,client_id INT,tenant_id INT); INSERT INTO agents VALUES(30,1,1),(31,1,2);
        CREATE TABLE patch_rollout_schedules(id INT,tenant_id INT,name TEXT,scope_type TEXT,scope_id INT,is_enabled INT,
            recurrence TEXT DEFAULT 'weekly',dow INT DEFAULT 3,at_time TEXT DEFAULT '18:00:00');
        INSERT INTO patch_rollout_schedules(id,tenant_id,name,scope_type,scope_id,is_enabled) VALUES
            (1,1,'<Standard>','client',1,1),(2,1,'Site plan','site',10,1),(3,1,'Group plan','group',20,0),
            (4,1,'Device plan','device',30,1),(5,1,'Different client plan','client',2,1),(6,1,'Global plan','global',NULL,1),
            (7,2,'Foreign tenant plan','client',1,1),(8,1,'Reassigned device plan','device',31,1)");
    tenant_query($fixtureDb, 'INSERT INTO users VALUES(1,1,?,1)', [$role]);
    tenant_query($fixtureDb, 'UPDATE clients SET update_time_zone=? WHERE id=1 AND tenant_id=1', [$stored ?: null]);
    parse_str($raw, $_GET); $_SESSION = [];
    $_SERVER['QUERY_STRING'] = $raw; $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $method === 'POST' ? ['csrf'=>csrf_token(),'action'=>'update_time_zone','update_time_zone'=>'Australia/Sydney'] : [];
    if ($method === 'GET') $fixtureDb->exec('PRAGMA query_only=ON');
    register_shutdown_function(static function (): void {
        echo "\n__ZONE_STATE__".json_encode([http_response_code() ?: 200,
            db()->query('SELECT update_time_zone FROM clients WHERE tenant_id=1 AND id=1')->fetchColumn(),
            (int)db()->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()], JSON_THROW_ON_ERROR);
    });
    require $fixture.'/public/client_autonomy.php';
    exit;
}

$root = sys_get_temp_dir().'/mp-zone-page-'.bin2hex(random_bytes(6));
mkdir($root.'/public',0700,true); mkdir($root.'/lib',0700);
register_shutdown_function(static function () use ($root): void {
    foreach (['public','lib'] as $dir) {
        foreach (glob($root.'/'.$dir.'/*.php') as $file) unlink($file);
        rmdir($root.'/'.$dir);
    }
    rmdir($root);
});
copy(__DIR__.'/../public/client_autonomy.php', $root.'/public/client_autonomy.php');
foreach (['client_autonomy','client_dashboard','patch_schedule','patch_outcome','patch_stop','patch'] as $lib) copy(__DIR__.'/../lib/'.$lib.'.php', $root.'/lib/'.$lib.'.php');
foreach (['render','help_page','westy_autonomy','bootstrap','tenancy','policy','winget','capabilities','patch_health_gate','patch_hold','patch_restart_gate'] as $lib) {
    file_put_contents($root.'/lib/'.$lib.'.php', '<?php');
}
file_put_contents($root.'/lib/script_catalog.php', '<?php function mp_builtin_script_catalog(): array { return []; }');
$run = static function (string $query, string $role='admin', string $saved='America/New_York', string $method='GET', string $autonomy='installed') use ($root): array {
    $errors = tmpfile();
    $proc = proc_open([PHP_BINARY,'-d','display_errors=stderr',__FILE__,$root,$query,$role,$saved,$method,$autonomy], [STDIN,['pipe','w'],$errors], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Cannot render fixture');
    $output = stream_get_contents($pipes[1]); fclose($pipes[1]);
    $exit = proc_close($proc);
    rewind($errors);
    $diagnostic = trim(stream_get_contents($errors)); fclose($errors);
    zone_page_check($exit === 0 && $diagnostic === '' && str_contains($output,'__ZONE_STATE__'),
        "Settings request failed (exit $exit)\n".$diagnostic);
    [$html,$state] = explode('__ZONE_STATE__',$output,2);
    return [$html,json_decode($state,true,8,JSON_THROW_ON_ERROR)];
};
$query = 'id=1&preview_zone=Australia%2FSydney';
[$initial,$state] = $run('id=1');
zone_page_check(str_contains($initial,'Update time zone') && str_contains($initial,'method="get"') && str_contains($initial,'UTC (current default)'),
    'an administrator can choose a canonical zone or the UTC default and preview it');
zone_page_check($state === [200,'America/New_York',0] && str_contains($initial,'Save levels')
    && !str_contains($initial, 'restart an overdue computer')
    && !str_contains($initial,'Fixes that may run by themselves') && !str_contains($initial,'value="recipe_allow"')
    && !str_contains($initial,'value="recipe_stop"') && !str_contains($initial,'These settings could not be read'),
    'an empty recipe catalog leaves the other settings available and creates no decisions');
foreach (['missing','unreadable'] as $autonomy) {
    [$unavailable,$state] = $run($query, autonomy:$autonomy);
    zone_page_check(preg_match('~<section class="card"><h2>Update time zone</h2>(.*?)</section>~s', $unavailable, $card) === 1
        && str_contains($card[1],'preview is unavailable') && !str_contains($card[1],'no recurring update schedules')
        && !str_contains($card[1],'<table') && !str_contains($card[1],'<form') && $state === [200,'America/New_York',0],
        "when autonomy is $autonomy the card reports an unavailable preview without offering Save or claiming an empty list");
}
[$legacyUtc] = $run('id=1', saved:'UTC');
zone_page_check(str_contains($legacyUtc,'<option value="" selected>UTC (current default)</option>') && !str_contains($legacyUtc,'<option value="UTC"'),
    'a previously stored UTC selects the single UTC default option');
[$empty] = $run('id=4&preview_zone=UTC');
zone_page_check(str_contains($empty,'This client has no recurring update schedules.') && str_contains($empty,'name="action" value="update_time_zone"'),
    'an administrator can save the time zone after a successful preview of an empty schedule list');
[$html,$state] = $run($query);
zone_page_check($state === [200,'America/New_York',0], 'preview is a read-only GET');
[$default,$defaultState] = $run('id=1&preview_zone=');
zone_page_check($defaultState === $state && str_contains($default,'18:00:00 UTC') && str_contains($default,'name="update_time_zone" value=""'),
    'previewing the empty choice shows the UTC clock and posts the default value only on Save');
foreach (['&lt;Standard&gt;','Site plan','Group plan','Device plan'] as $name) zone_page_check(str_contains($html,$name), 'missing affected schedule '.$name);
foreach (['<Standard>','Different client plan','Global plan','Foreign tenant plan','Reassigned device plan'] as $name) {
    zone_page_check(!str_contains($html,$name), 'unexpected markup or scope '.$name);
}
foreach (['America/New_York','Australia/Sydney'] as $zone) {
    zone_page_check(preg_match('~(\d{4}-\d\d-\d\d 18:00:00) '.preg_quote($zone,'~').'~',$html,$m) === 1, 'local occurrence for '.$zone);
    $utc = (new DateTimeImmutable($m[1], new DateTimeZone($zone)))->setTimezone(new DateTimeZone('UTC'));
    zone_page_check(str_contains($html,$utc->format('Y-m-d H:i:s').' UTC'), 'matching UTC occurrence for '.$zone);
}
zone_page_check(preg_match('~<form method="post"[^>]*>[^<]*(?:(?!</form>).)*name="action" value="update_time_zone"(?:(?!</form>).)*</form>~s',$html,$m) === 1
    && str_contains($m[0],'fixture-csrf') && str_contains($m[0],'name="update_time_zone" value="Australia/Sydney"'), 'Save posts the previewed choice and a CSRF token');
[$tech] = $run($query,'tech');
zone_page_check(!str_contains($tech,'value="update_time_zone"') && str_contains($tech,'Site plan'), 'a technician can preview without a Save action');
[$invalid,$state] = $run('id=1&preview_zone=US%2FEastern');
zone_page_check(stripos($invalid,'time zone not recognised') !== false && !str_contains($invalid,'value="update_time_zone"') && $state[2] === 0,
    'an unrecognised proposed zone cannot be saved');
[$invalid] = $run($query,'admin','Mars/Olympus');
zone_page_check(stripos($invalid,'time zone not recognised') !== false && str_contains($invalid,'18:00:00 Australia/Sydney'), 'a corrupt current zone can be previewed for correction');
foreach (['id=3&preview_zone=UTC','id=2&id=1&preview_zone=UTC','id=1&preview_zone=UTC&extra=1','id=1&preview_zone=UTC&preview_zone='] as $badQuery) {
    [, $state] = $run($badQuery);
    zone_page_check($state === [404,'America/New_York',0], 'missing or ambiguous client refused: '.$badQuery);
}
[, $state] = $run('id=1','admin','America/New_York','POST');
zone_page_check($state[1] === 'Australia/Sydney' && $state[2] === 1, 'admin POST reaches the audited setter');
[, $state] = $run('id=1','tech','America/New_York','POST');
zone_page_check($state[1] === 'America/New_York' && $state[2] === 0, 'forged technician POST cannot change the zone');
echo "Client update time zone page checks passed\n";
