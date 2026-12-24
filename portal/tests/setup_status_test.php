<?php
/**
 * The status check behind "Keep checking for me" on step 3 of Add a computer. CLI only and HERMETIC.
 *
 *   php portal/tests/setup_status_test.php
 *
 * Runs the real public/setup_status.php and the real public/deploy.php with the real
 * lib/computer_setup.php and lib/enrollment_evidence.php against a small SQLite database. Sign-in, the
 * page shell and the tenancy seam are stand-ins. Each request is its own PHP process.
 *
 * What it proves:
 *   - signed out: 401; anything but GET: 405;
 *   - the whole answer is {"checked_in": true|false}: no key, token, address, name or client;
 *   - another workspace's link, a switched-off link, an expired link, a number that is no link and no
 *     number at all are one and the same 404, byte for byte;
 *   - a technician is answered only about the one link they made in this session, by the same rule
 *     (person, workspace, age) as deploy.php?resume=: for every session note tried here, the status
 *     check says 200 exactly when deploy.php opens step 3, and 404 exactly when it refuses;
 *   - "checked in" means a computer that came through this exact link was heard from after it
 *     enrolled: not a computer that only enrolled, not an archived one, not another link's or another
 *     workspace's;
 *   - it reads only: the database and the session are the same after every request.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/page_head_standin.php';

require dirname(__DIR__) . '/lib/enrollment_evidence.php';   // for mp_enrollment_receipt_detail(): pure functions only
require_once dirname(__DIR__) . '/lib/installer_delivery.php';

$failed = 0; $passed = 0;
function status_check(string $label, bool $ok): void {
    global $failed, $passed;
    if ($ok) { $passed++; echo "ok $label\n"; } else { $failed++; fwrite(STDERR, "FAIL $label\n"); }
}

$root = sys_get_temp_dir() . '/mp-setup-status-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700); mkdir($root . '/resources/views', 0700, true);
$real = ['public/setup_status.php', 'public/deploy.php', 'lib/computer_setup.php', 'lib/enrollment_evidence.php', 'lib/installer_delivery.php',
    'lib/linux_installer.php', 'resources/views/setup_not_showing.php'];
foreach ($real as $file) copy(dirname(__DIR__) . '/' . $file, $root . '/' . $file);
$standIns = ['lib/render.php', 'lib/tenancy.php', 'lib/managed_customer.php', 'lib/onboarding.php', 'run.php', 'test.sqlite'];
$standIns[] = install_page_help_fixture($root);
register_shutdown_function(static function () use ($root, $real, $standIns): void {
    foreach (array_merge($real, $standIns) as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root . '/resources/views'); @rmdir($root . '/resources'); @rmdir($root);
});

file_put_contents($root . '/lib/render.php', <<<'PHP'
<?php
const MP_ASSET_VER = 'synthetic';
function enforce_https(): void {}
function current_user(): ?array { return $GLOBALS['test_user']; }
function require_login(): array { return $GLOBALS['test_user']; }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function cfg(string $key, mixed $default = null): mixed {
    $config = ['base_url' => 'https://milepost.example.test', 'app_secret' => str_repeat('s', 64),
        'installer_delivery' => ['mode' => 'immutable']];
    return $config[$key] ?? $default;
}
function db(): PDO {
    static $p;
    if ($p) return $p;
    $p = new PDO('sqlite:' . dirname(__DIR__) . '/test.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $p->sqliteCreateFunction('UTC_TIMESTAMP', static fn(): string => gmdate('Y-m-d H:i:s'));
    return $p;
}
function json_out($data, int $code = 200): void { http_response_code($code); echo json_encode($data, JSON_UNESCAPED_SLASHES); exit; }
function json_err(string $msg, int $code = 400): void { json_out(['ok' => false, 'error' => $msg], $code); }
function csrf_check(): void { if (($_POST['csrf'] ?? '') !== 'synthetic-csrf') { http_response_code(403); exit('CSRF'); } }
function csrf_token(): string { return 'synthetic-csrf'; }
function audit(...$args): void { $GLOBALS['audits'][] = $args[2] . ' ' . ($args[3] ?? ''); }
// What the page asks the shell for is written into the page, so the test can read it: [alert count, sensitive
// page, extra origin to connect to, may connect to this same origin].
function layout_header(string $title, ?array $user, ...$rest): void { echo '<title>' . e($title) . '</title><!--shell ' . json_encode($rest) . '-->'; }
function layout_footer(...$rest): void {}
PHP . "\n" . page_head_source());
file_put_contents($root . '/lib/tenancy.php', <<<'PHP'
<?php
const MP_SINGLE_TENANT_ID = 1;
class TenantLifecycleInvalid extends RuntimeException {}
function tenant_require(): int { return (int)$GLOBALS['test_user']['tenant_id']; }
function tenant_sql(string $sql): string { return preg_replace('/\s+FOR UPDATE\b/i', '', $sql); }
function tenant_prepare(PDO $p, string $sql, ?int $tenantId = null): PDOStatement { return $p->prepare(tenant_sql($sql)); }
function tenant_query(PDO $p, string $sql, array $args = [], ?int $tenantId = null): PDOStatement { $s = $p->prepare(tenant_sql($sql)); $s->execute($args); return $s; }
function mp_house_reclaim_client_row_reserved(array $row): bool { return false; }
function mp_active_tenant_write(PDO $p, int $tenantId, callable $write): mixed { return $write($p); }
PHP);
file_put_contents($root . '/lib/managed_customer.php', "<?php\n");
file_put_contents($root . '/lib/onboarding.php', <<<'PHP'
<?php
function mp_onboarding_snapshot(PDO $p, int $tenantId): array { return ['eligible' => false, 'client_created' => false, 'deployment_created' => false, 'agent_seen' => false, 'complete' => false]; }
function mp_onboarding_tutorial_default_state(): array { return ['status' => 'active', 'last_scene' => 'welcome', 'persisted' => false]; }
function mp_onboarding_presentation(PDO $p, int $tenantId, int $userId): array { return mp_onboarding_tutorial_default_state(); }
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode(base64_decode($argv[1]), true, 16, JSON_THROW_ON_ERROR);
$GLOBALS['test_user'] = $input['user'];
$GLOBALS['audits'] = [];
$_SESSION = $input['session']; $_GET = $input['get']; $_POST = $input['post'];
$_SERVER['REQUEST_METHOD'] = $input['method'];
ob_start();
register_shutdown_function(static function (): void {
    $body = (string)ob_get_clean();
    echo json_encode(['status' => http_response_code() ?: 200, 'body' => $body, 'session' => $_SESSION, 'audits' => $GLOBALS['audits']], JSON_THROW_ON_ERROR);
});
require __DIR__ . '/public/' . $input['page'];
PHP);

$pdo = new PDO('sqlite:' . $root . '/test.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$past = static fn(int $seconds): string => gmdate('Y-m-d H:i:s', time() - $seconds);
// Workspace 7 is the one under test; workspace 8 is somebody else's. Every key below is a made-up word.
$pdo->exec("
CREATE TABLE tenants (id INTEGER PRIMARY KEY, slug TEXT, name TEXT, status TEXT);
CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, notes TEXT);
CREATE TABLE enrollment_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INTEGER, label TEXT, site TEXT, name_prefix TEXT, tags TEXT,
    bundle_rustdesk INTEGER, expires_at TEXT, use_count INTEGER DEFAULT 0, key_value TEXT, is_active INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, display_name TEXT, hostname TEXT, site TEXT, os_name TEXT, agent_version TEXT,
    last_seen_at TEXT, heartbeat_secs INTEGER, is_archived INTEGER DEFAULT 0);
CREATE TABLE inventory (agent_id INTEGER, updated_at TEXT);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, tenant_id INTEGER, user_id INTEGER, agent_id INTEGER, action TEXT, detail TEXT, created_at TEXT);
INSERT INTO tenants VALUES (7, 'example-msp', 'Example MSP', 'active'), (8, 'other-msp', 'Other MSP', 'active');
INSERT INTO clients VALUES (70, 7, 'Example Dental', ''), (71, 7, 'Example Bakery', ''), (80, 8, 'Their Client', '');
INSERT INTO enrollment_keys (id, client_id, label, site, key_value, is_active, expires_at) VALUES
    (301, 70, 'Front office', 'Front-office-site', 'made-up-key-three-zero-one', 1, NULL),
    (302, 70, 'Old link', 'Switched-off-site', 'made-up-key-three-zero-two', 0, NULL),
    (303, 70, 'Expired link', 'Expired-site', 'made-up-key-three-zero-three', 1, '2020-01-01 00:00:00'),
    (304, 71, 'Bakery', 'Bakery-site', 'made-up-key-three-zero-four', 1, NULL),
    (801, 80, 'Theirs', 'Their-site', 'made-up-key-eight-zero-one', 1, NULL);
");
$fingerprint = static fn(): string => hash('sha256', json_encode(array_map(
    static fn(string $table): array => $pdo->query("SELECT * FROM $table ORDER BY 1")->fetchAll(),
    ['tenants', 'clients', 'enrollment_keys', 'agents', 'inventory', 'audit_log'])));

$admin = ['id' => 3, 'tenant_id' => 7, 'role' => 'admin', 'username' => 'avery'];
$tech = ['id' => 5, 'tenant_id' => 7, 'role' => 'tech', 'username' => 'tess'];
$otherTech = ['id' => 6, 'tenant_id' => 7, 'role' => 'tech', 'username' => 'omar'];
$theirAdmin = ['id' => 9, 'tenant_id' => 8, 'role' => 'admin', 'username' => 'their-admin'];
$run = static function (string $page, ?array $user, array $get = [], array $session = [], array $post = [], ?string $method = null) use ($root): array {
    $method ??= $post === [] ? 'GET' : 'POST';
    $arg = base64_encode(json_encode(compact('page', 'user', 'get', 'post', 'session', 'method'), JSON_THROW_ON_ERROR));
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php', $arg], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fclose($pipes[0]); $out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    $decoded = json_decode((string)$out, true);
    if ($err !== '' || !is_array($decoded)) throw new RuntimeException($page . ' failed: ' . $err . $out);
    return $decoded;
};
$ask = static fn(?array $user, mixed $link, array $session = []): array => $run('setup_status.php', $user, $link === null ? [] : ['link' => $link], $session);
/** deploy.php opened step 3 for this link: the screen that has the installer on it. */
$opensStep3 = static fn(array $user, int $link, array $session): bool => str_contains($run('deploy.php', $user, ['resume' => (string)$link], $session)['body'], 'data-setup-download');
$notFound = '{"ok":false,"error":"Not found"}';
$no = '{"checked_in":false}';
$yes = '{"checked_in":true}';

// ── Signed out, and anything but a read ────────────────────────────────────────────────────────────
$before = $fingerprint();
$r = $ask(null, '301');
status_check('signed out: 401, and nothing about the link', $r['status'] === 401 && $r['body'] === '{"ok":false,"error":"Unauthorized"}');
$r = $run('setup_status.php', $admin, ['link' => '301'], [], ['link' => '301']);
status_check('a POST is refused (405)', $r['status'] === 405 && !str_contains($r['body'], 'checked_in'));
$r = $run('setup_status.php', $admin, ['link' => '301'], [], [], 'DELETE');
status_check('any other method is refused too', $r['status'] === 405);

// ── An administrator: their own workspace's live links, and one boolean ────────────────────────────
$r = $ask($admin, '301');
status_check('administrator, a live link with no computer yet: 200 and exactly {"checked_in":false}', $r['status'] === 200 && $r['body'] === $no);
foreach ([
    '801' => 'another workspace\'s link', '302' => 'a switched-off link', '303' => 'an expired link', '999' => 'a number that is no link',
    '0' => 'zero', '-1' => 'a negative number', 'abc' => 'a word', '301 OR 1=1' => 'an attempt at SQL', '0301' => 'a number with a leading zero',
] as $link => $which) {
    $r = $ask($admin, (string)$link);
    status_check("administrator: $which is the one 404, byte for byte", $r['status'] === 404 && $r['body'] === $notFound);
}
status_check('administrator: no number at all is the same 404', ($r = $ask($admin, null))['status'] === 404 && $r['body'] === $notFound);
status_check('administrator: a list where a number belongs is the same 404', ($r = $ask($admin, ['301']))['status'] === 404 && $r['body'] === $notFound);
status_check('the other workspace\'s administrator is answered about their own link', ($r = $ask($theirAdmin, '801'))['status'] === 200 && $r['body'] === $no);
status_check('and not about this workspace\'s', ($r = $ask($theirAdmin, '301'))['status'] === 404 && $r['body'] === $notFound);

// ── A technician: only the link they made in this session ──────────────────────────────────────────
foreach (['301' => 'a live link of their own workspace', '302' => 'a switched-off link', '801' => 'another workspace\'s link', '999' => 'no link'] as $link => $which) {
    $r = $ask($tech, (string)$link);
    status_check("technician with no link of their own: $which is the same 404", $r['status'] === 404 && $r['body'] === $notFound);
}
// They make a link, through the real page, as on the screen.
$made = $run('deploy.php', $tech, [], [], ['csrf' => 'synthetic-csrf', 'action' => 'create', 'client_id' => '70', 'system' => 'windows', 'site' => 'Reception']);
$own = (int)($made['session']['mp_deploy_newkey'] ?? 0);
$session = $made['session'];
status_check('technician: Create setup link made a link and noted it in the session', $own > 0 && (int)($session['mp_deploy_own']['id'] ?? 0) === $own);
$before = $fingerprint();
$r = $ask($tech, (string)$own, $session);
status_check('technician: their own link is answered', $r['status'] === 200 && $r['body'] === $no);
status_check('technician: asking leaves the session exactly as it was', $r['session'] === $session);
foreach (['301', '304', '801', '302'] as $link) {
    $r = $ask($tech, $link, $session);
    status_check("technician: having made a link, link $link is still the same 404", $r['status'] === 404 && $r['body'] === $notFound);
}
status_check('another technician with the same session contents is refused', ($r = $ask($otherTech, (string)$own, $session))['status'] === 404 && $r['body'] === $notFound);
status_check('an administrator needs no note: the technician\'s link is answered', ($r = $ask($admin, (string)$own))['status'] === 200 && $r['body'] === $no);

// The same rule as deploy.php?resume=, note by note: 200 exactly when the page opens step 3.
$notes = [
    'the note as it was made' => $session['mp_deploy_own'],
    'a note 3 hours 59 minutes old' => ['at' => time() - 14340] + $session['mp_deploy_own'],
    'a note older than four hours' => ['at' => time() - 14401] + $session['mp_deploy_own'],
    'a note dated in the future' => ['at' => time() + 3600] + $session['mp_deploy_own'],
    'a note whose time is text' => ['at' => (string)time()] + $session['mp_deploy_own'],
    'a note made by another person' => ['uid' => 6] + $session['mp_deploy_own'],
    'a note from another workspace' => ['tenant' => 8] + $session['mp_deploy_own'],
    'a note for another link' => ['id' => 301] + $session['mp_deploy_own'],
    'a note with only a number' => ['id' => $own],
    'a note that is a word' => 'yes',
    'no note' => null,
];
$expected = ['the note as it was made' => true, 'a note 3 hours 59 minutes old' => true];
foreach ($notes as $which => $note) {
    $withNote = $note === null ? [] : ['mp_deploy_own' => $note];
    $status = $ask($tech, (string)$own, $withNote);
    $page = $opensStep3($tech, $own, $withNote);
    status_check("technician, $which: the status check and deploy.php?resume= agree", ($status['status'] === 200) === $page);
    status_check("technician, $which: " . (isset($expected[$which]) ? 'answered' : 'the same 404'),
        isset($expected[$which]) ? ($status['status'] === 200 && $status['body'] === $no) : ($status['status'] === 404 && $status['body'] === $notFound));
}
foreach ([[$admin, 301, true], [$admin, 801, false], [$admin, 302, false], [$admin, 303, false], [$tech, 301, false]] as [$who, $link, $opens]) {
    $page = $opensStep3($who, $link, []);
    $status = $ask($who, (string)$link);
    status_check("{$who['role']}, link $link: the status check and deploy.php?resume= agree", $page === $opens && ($status['status'] === 200) === $opens);
}
status_check('none of those requests changed the database', $fingerprint() === $before);

// ── What "checked in" means ────────────────────────────────────────────────────────────────────────
$computer = static function (int $id, int $tenant, int $client, int $link, int $enrolledAgo, ?int $seenAgo, int $archived = 0) use ($pdo, $past): void {
    $pdo->prepare('INSERT INTO agents (id, tenant_id, client_id, display_name, hostname, site, os_name, agent_version, last_seen_at, heartbeat_secs, is_archived)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 60, ?)')->execute([$id, $tenant, $client, 'Made-up computer ' . $id, 'MADE-UP-' . $id, '', 'Microsoft Windows 11 Pro', '1.25.2',
            $seenAgo === null ? $past($enrolledAgo) : $past($seenAgo), $archived]);
    $pdo->prepare('INSERT INTO audit_log (tenant_id, user_id, agent_id, action, detail, created_at) VALUES (?, NULL, ?, ?, ?, ?)')
        ->execute([$tenant, $id, 'enrollment_receipt', mp_enrollment_receipt_detail($link, $client), $past($enrolledAgo)]);
};
$computer(901, 7, 70, 301, 120, null);            // enrolled two minutes ago, not heard from since
status_check('a computer that only enrolled has not checked in', $ask($admin, '301')['body'] === $no);
$computer(902, 7, 70, 301, 600, 20, 1);           // heard from, but archived
status_check('an archived computer does not count', $ask($admin, '301')['body'] === $no);
$computer(903, 7, 71, 304, 600, 20);              // heard from, through another link of this workspace
status_check('a computer that came through another link does not count for this one', $ask($admin, '301')['body'] === $no);
status_check('and does count for its own link', $ask($admin, '304')['body'] === $yes);
$computer(904, 8, 80, 801, 600, 20);              // another workspace's computer
status_check('another workspace\'s computer changes nothing here', $ask($admin, '301')['body'] === $no && $ask($theirAdmin, '801')['body'] === $yes);
status_check('the technician\'s own link is still waiting', $ask($tech, (string)$own, $session)['body'] === $no);
$computer(905, 7, 70, $own, 300, 15);             // the technician's computer arrives
$r = $ask($tech, (string)$own, $session);
status_check('the technician\'s computer checks in: exactly {"checked_in":true}', $r['status'] === 200 && $r['body'] === $yes);
status_check('link 301 still has none', $ask($admin, '301')['body'] === $no);
$pdo->exec("UPDATE agents SET last_seen_at = '" . $past(30) . "' WHERE id = 901");   // the first computer is heard from
status_check('once the enrolled computer is heard from, the link has checked in', $ask($admin, '301')['body'] === $yes);
$pdo->exec("UPDATE agents SET last_seen_at = '" . $past(86400) . "' WHERE id = 905"); // enrolled 5 minutes ago, "seen" a day ago: before enrolling
status_check('a time before the enrolment is not a check-in', $ask($tech, (string)$own, $session)['body'] === $no);

// ── Nothing secret, ever ───────────────────────────────────────────────────────────────────────────
$bodies = [];
foreach ([[$admin, '301', []], [$admin, '304', []], [$admin, '801', []], [$tech, (string)$own, $session], [$tech, '301', $session], [null, '301', []]] as [$who, $link, $with]) {
    $bodies[] = $ask($who, $link, $with)['body'];
}
$all = implode("\n", $bodies);
status_check('every answer is one of four fixed texts', array_diff($bodies, [$yes, $no, $notFound, '{"ok":false,"error":"Unauthorized"}']) === []);
status_check('no key, token, address, site, client or computer name in any answer',
    !preg_match('/made-up|download|http|token|Example|Their|site|MADE-UP|Reception|client|key/i', $all));
$deployPage = $run('deploy.php', $admin, ['resume' => '301'])['body'];
$share = id_make_share_token(id_derive_subkey(str_repeat('s', 64)), 301);
status_check('(the page itself does show the link, so the check above would catch a leak)',
    str_contains($deployPage, 'download.php?t=' . $share) && !str_contains($deployPage, 'made-up-key-three-zero-one') && !str_contains($all, $share));
status_check('a link that has checked in, and an expired one, give the script nothing to ask',
    str_contains($deployPage, 'data-setup-check-url="setup_status.php?link=301"') === false   // link 301 has checked in by now: nothing to check
    && str_contains($run('deploy.php', $admin, ['resume' => '303'])['body'], 'data-setup-check') === false);
$waitingPage = $run('deploy.php', $tech, ['resume' => (string)$own], $session)['body'];
status_check('a link still waiting: the page carries the status address (a row number), the line and the hidden button',
    str_contains($waitingPage, 'data-setup-check-url="setup_status.php?link=' . $own . '"')
    && str_contains($waitingPage, '<p class="setup-checking-line" role="status" aria-live="polite" data-setup-check-line>Checked when this page opened.</p>')
    && str_contains($waitingPage, 'data-setup-check-toggle hidden>Keep checking for me</button>')
    && str_contains($waitingPage, 'assets/js/setup_status.js'));
status_check('a link that has checked in: no checking is offered, and the script is not loaded',
    !str_contains($deployPage, 'data-setup-check-toggle') && !str_contains($deployPage, 'setup_status.js') && str_contains($deployPage, 'Checked when this page opened.'));
// Step 3 shows a setup link, so no script on it may connect anywhere, except to its one status file while it waits.
$shell = static function (string $page): ?array { return preg_match('/<!--shell (.*?)-->/', $page, $m) ? json_decode($m[1], true) : null; };
status_check('step 3 while waiting: a sensitive page that names the one file it may ask, and nothing wider', $shell($waitingPage) === [true, true, '', 'setup_status.php']);
status_check('step 3 once a computer has checked in: a sensitive page that may connect nowhere', $shell($deployPage) === [true, true, '', false]);
status_check('steps 1 and 2 ask for nothing extra', $shell($run('deploy.php', $admin)['body']) === [true, false, '', false]
    && $shell($run('deploy.php', $admin, ['client_id' => '70'])['body']) === [true, false, '', false]);
status_check('a technician refused a link gets step 1, with nothing extra', $shell($run('deploy.php', $tech, ['resume' => '301'])['body']) === [true, false, '', false]);

// What the shell turns that file name into: one address on this portal's own origin, taken from
// configuration and never from the request. The real function, cut out of the real lib/render.php.
$shellSource = str_replace("\r\n", "\n", (string)file_get_contents(dirname(__DIR__) . '/lib/render.php'));
$ruleStart = strpos($shellSource, '/** The read-only status addresses');
$ruleEnd = strpos($shellSource, 'function layout_header(');
status_check('the rule is where the shell is', $ruleStart !== false && $ruleEnd !== false && $ruleStart < $ruleEnd);
eval(substr($shellSource, (int)$ruleStart, (int)$ruleEnd - (int)$ruleStart));
$src = static fn(string $file, string $base, string $host, bool $https = true): string => mp_sensitive_poll_source($file, $base, $host, $https);
status_check('the one address: this origin and that file', $src('setup_status.php', 'https://support.8westit.com', 'support.8westit.com') === 'https://support.8westit.com/setup_status.php');
status_check('a trailing slash, capitals and the default port change nothing',
    $src('setup_status.php', 'https://Support.8WestIT.com/', 'SUPPORT.8westit.com:443') === 'https://support.8westit.com/setup_status.php'
    && $src('setup_status.php', 'https://support.8westit.com:443', 'support.8westit.com') === 'https://support.8westit.com/setup_status.php');
status_check('a port and a folder are kept', $src('setup_status.php', 'https://portal.example.test:8443/milepost', 'portal.example.test:8443') === 'https://portal.example.test:8443/milepost/setup_status.php');
status_check('plain http names itself only when the request is plain http', $src('setup_status.php', 'http://127.0.0.1:18984', '127.0.0.1:18984', false) === 'http://127.0.0.1:18984/setup_status.php'
    && $src('setup_status.php', 'http://127.0.0.1:18984', '127.0.0.1:18984', true) === '' && $src('setup_status.php', 'https://support.8westit.com', 'support.8westit.com', false) === '');
foreach (['other.example.test', 'support.8westit.com:8443', 'support.8westit.com.evil.example', 'evil.example/support.8westit.com', '', "support.8westit.com; script-src *",
    "support.8westit.com\r\nX-Injected: 1", 'support.8westit.com *', "support.8westit.com 'unsafe-inline'"] as $i => $host) {
    status_check("a request for another address ($i) gets no named address, so the shell keeps what it had", $src('setup_status.php', 'https://support.8westit.com', $host) === '');
}
foreach (['', 'support.8westit.com', '//support.8westit.com', 'ftp://support.8westit.com', 'https://user:pw@support.8westit.com', 'https://support.8westit.com/?x=1',
    'https://support.8westit.com/#x', 'https://support.8westit.com/a b', "https://support.8westit.com; script-src *", 'https://*.8westit.com', 'https://support.8westit.com/..',
    "https://support.8westit.com/x'y", 'https://support.8westit.com:99999999', "https://support.8westit.com\n"] as $i => $base) {
    $host = (string)parse_url($base, PHP_URL_HOST);
    status_check("a configured address that is not a plain origin ($i) names nothing", $src('setup_status.php', $base, $host !== '' ? $host : 'support.8westit.com') === '');
}
foreach (['palette_data.php', 'deploy.php', '', '*', 'setup_status.php?x', '/setup_status.php', '../setup_status.php', "setup_status.php; script-src *", 'SETUP_STATUS.PHP'] as $i => $file) {
    status_check("a file that is not on the short list ($i) is never named", $src($file, 'https://support.8westit.com', 'support.8westit.com') === '');
}
status_check('only the setup-status, script-run and Bitdefender review and threat addresses may be named', MP_SENSITIVE_POLL_ENDPOINTS === ['setup_status.php', 'api/script_runs.php', 'bitdefender_review.php', 'bitdefender_threat.php']);
status_check('script runs name only their own API', $src('api/script_runs.php', 'https://support.8westit.com', 'support.8westit.com') === 'https://support.8westit.com/api/script_runs.php');
status_check('script-run API keeps the configured subdirectory', $src('api/script_runs.php', 'https://portal.example.test:8443/milepost', 'portal.example.test:8443') === 'https://portal.example.test:8443/milepost/api/script_runs.php');
status_check('script-run API works on the gallery origin', $src('api/script_runs.php', 'http://127.0.0.1:18984', '127.0.0.1:18984', false) === 'http://127.0.0.1:18984/api/script_runs.php');
status_check('script-run API never trusts a different Host', $src('api/script_runs.php', 'https://support.8westit.com', 'other.example.test') === '');
foreach (['api/', 'api/jobs.php', '../api/script_runs.php', '/api/script_runs.php', 'api/script_runs.php?x', 'api/script_runs.php; connect-src *'] as $file) {
    status_check('the run API allowance is exact: ' . $file, $src($file, 'https://support.8westit.com', 'support.8westit.com') === '');
}
$every = [];
foreach (['https://support.8westit.com', 'http://127.0.0.1:18984/', 'https://a.example.test:8443/x/y'] as $base) {
    $every[] = $src('setup_status.php', $base, strtolower((string)parse_url($base, PHP_URL_HOST)) . (parse_url($base, PHP_URL_PORT) ? ':' . parse_url($base, PHP_URL_PORT) : ''), str_starts_with($base, 'https'));
}
status_check('whatever it answers is one source with no space, quote or semicolon',
    count(array_filter($every, static fn(string $s): bool => preg_match('#^https?://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*/setup_status\.php$#D', $s) === 1)) === 3);
status_check('the page no longer reloads itself: an old address with watch= opens the same page and asks for no reload',
    str_contains($run('deploy.php', $admin, ['resume' => '304', 'watch' => '30'])['body'], 'data-setup-download')
    && !str_contains($run('deploy.php', $admin, ['resume' => '304', 'watch' => '30'])['body'], 'http-equiv'));

echo $failed === 0 ? "SETUP STATUS TESTS: $passed passed, 0 failed\n" : "SETUP STATUS TESTS: $passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
