/**
 * Enrollment keys on the secret-page shell, in a real browser.
 *
 * Serves the REAL public/enroll-keys.php inside the REAL shell: layout_header(), layout_footer() and
 * security_headers() are lifted out of lib/render.php and lib/bootstrap.php unchanged, so the browser
 * gets the self-only Content-Security-Policy the page sends in production (connect-src 'none',
 * form-action 'self', no other origin). Sign-in, the tenancy seam and the database are stand-ins over a
 * small SQLite file with made-up clients.
 *
 * It proves what reading the source cannot: under that policy Reveal puts the key on screen and hides it
 * again, Copy copies it, the Create key and Turn off / Turn on forms post and come back, nothing is asked
 * of another origin, and the browser reports no policy violation and no script error.
 *
 * Run: NODE_PATH=<dir>/node_modules MP_REQUIRE_PLAYWRIGHT=1 node portal/tests/secret_pages_browser_test.mjs
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, copyFile, cp, writeFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require('playwright')); } catch (error) {
  if (process.env.MP_REQUIRE_PLAYWRIGHT === '1' || process.env.GITHUB_ACTIONS === 'true') throw error;
  console.log('SKIP secret pages browser: Playwright is not installed');
  process.exit(0);
}
const portal = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = await mkdtemp(path.join(os.tmpdir(), 'mp-secret-browser-'));
const PORT = 18993;
const base = 'http://127.0.0.1:' + PORT;
const KEY = 'a1b2c3d4'.repeat(8);   // a made-up 64-character key
const SELF_ONLY_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
  + "connect-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
let server, browser, stderr = '';
const problems = [];
const php = (p) => JSON.stringify(p);

// The page's own lib/render.php: stand-ins for sign-in and the rest of the app, then the REAL shell.
const shell = `<?php
session_start();
define('MP_ASSET_VER', 'fixture');
define('MP_SINGLE_TENANT_ID', 1);
const MP_SENSITIVE_POLL_ENDPOINTS = ['setup_status.php', 'bitdefender_review.php', 'bitdefender_threat.php'];
require_once ${php(path.join(portal, 'lib', 'settings_access.php'))};
require_once ${php(path.join(portal, 'lib', 'screens.php'))};
require_once ${php(path.join(portal, 'lib', 'suite_preferences.php'))};
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function cfg(string $key, $default = null) { return ['base_url' => 'https://portal.example.test'][$key] ?? $default; }
function enforce_https(): void {}
function current_user(): ?array { return ['id' => 8, 'tenant_id' => 2, 'role' => 'admin', 'username' => 'maya', 'full_name' => 'Maya Reyes']; }
function require_admin(): array { return current_user(); }
function csrf_token(): string { return $_SESSION['csrf'] ??= 'fixture-csrf'; }
function csrf_check(): void { if (($_POST['csrf'] ?? '') !== ($_SESSION['csrf'] ?? '')) { http_response_code(403); exit('CSRF'); } }
function ai_enabled(): bool { return true; }   // Westy is configured, so the normal shell would draw it
function mp_brand_descriptor(?array $u): array { return ['src' => 'assets/w365/missing-logo.png', 'alt' => 'Milepost']; }
function alerts_attention_count(): int { return 0; }
function alerts_open_count(): int { return 0; }
function time_ago(?string $utc): string { return $utc ? 'a while ago' : 'never'; }
function db(): PDO {
    static $p; if ($p) return $p;
    $file = __DIR__ . '/../keys.sqlite'; $new = !is_file($file);
    $p = new PDO('sqlite:' . $file, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    if ($new) {
        $p->exec("CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, notes TEXT);
          CREATE TABLE enrollment_keys (id INTEGER PRIMARY KEY, client_id INTEGER, label TEXT, key_value TEXT,
            is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
          INSERT INTO clients (id, tenant_id, name) VALUES (5, 2, 'Harbor Dental'), (6, 2, 'Cedar Books'), (7, 3, 'Elsewhere Ltd');
          INSERT INTO enrollment_keys (id, client_id, label, key_value, is_active, created_at)
            VALUES (1, 5, 'Front desk', '${KEY}', 1, '2026-11-01 09:00:00');");
    }
    return $p;
}
$mpRender = str_replace("\\r\\n", "\\n", (string)file_get_contents(${php(path.join(portal, 'lib', 'render.php'))}));
$mpLift = static function (string $src, string $name): string {
    $at = strpos($src, "function $name(");
    if ($at === false) throw new RuntimeException("no longer defined: $name()");
    $open = strpos($src, '{', $at);
    for ($i = $open, $depth = 0, $n = strlen($src); $i < $n; $i++) {
        if ($src[$i] === '{') $depth++;
        elseif ($src[$i] === '}' && --$depth === 0) break;
    }
    return substr($src, $at, $i - $at + 1) . "\\n";
};
$mpShell = '';
foreach (['mp_nav_icon', 'mp_nav_chevron', 'mp_nav_active', 'mp_nav_link', 'mp_account_menu', 'mp_name_initials', 'mp_app_drawer',
    'mp_shell_root_for', 'mp_shell_root', 'mp_shell_rebase', 'mp_sensitive_poll_source', 'layout_header', 'layout_footer',
    'mp_crumbs', 'mp_page_head'] as $fn) $mpShell .= $mpLift($mpRender, $fn);
$mpShell .= $mpLift(str_replace("\\r\\n", "\\n", (string)file_get_contents(${php(path.join(portal, 'lib', 'bootstrap.php'))})), 'security_headers');
$mpShell .= $mpLift(str_replace("\\r\\n", "\\n", (string)file_get_contents(${php(path.join(portal, 'lib', 'westy.php'))})), 'westy_bubble_render');
eval(str_replace(
    ["__DIR__ . '/suite_apps.php'", "dirname(__DIR__) . '/public'", "__DIR__ . '/westy.php'"],
    [var_export(${php(path.join(portal, 'lib', 'suite_apps.php'))}, true), var_export(dirname(__DIR__) . '/public', true), var_export(__DIR__ . '/no-westy.php', true)],
    $mpShell));
unset($mpRender, $mpLift, $mpShell);
`;

// The tenancy seam the page requires, over SQLite. Two statements are MySQL-only and are written the
// SQLite way: the row lock (FOR UPDATE) and the joined UPDATE that turns a key off.
const tenancy = `<?php
class TenantLifecycleInvalid extends RuntimeException {}
function tenant_require(): int { return 2; }
function tenant_query(PDO $pdo, string $sql, array $params = []): PDOStatement { $st = $pdo->prepare($sql); $st->execute($params); return $st; }
function tenant_prepare(PDO $pdo, string $sql, int $tenant = 0): PDOStatement {
    $sql = str_replace(' FOR UPDATE', '', $sql);
    if (str_contains($sql, 'UPDATE enrollment_keys k LEFT JOIN clients c')) {
        $sql = 'UPDATE enrollment_keys SET is_active = 0 WHERE id = ? AND (client_id IS NULL OR client_id IN (SELECT id FROM clients WHERE tenant_id = ?))';
    }
    return $pdo->prepare($sql);
}
function mp_active_tenant_write(PDO $pdo, int $tenant, callable $write): void { $write($pdo); }
function mp_house_reclaim_client_row_reserved(array $row): bool { return false; }
function mp_enrollment_key_activate_atomic(PDO $pdo, int $tenant, int $id): void {
    $pdo->prepare('UPDATE enrollment_keys SET is_active = 1 WHERE id = ? AND client_id IN (SELECT id FROM clients WHERE tenant_id = ?)')->execute([$id, $tenant]);
}
`;

try {
  await mkdir(path.join(root, 'public', 'assets'), { recursive: true });
  await mkdir(path.join(root, 'lib'));
  await copyFile(path.join(portal, 'public', 'enroll-keys.php'), path.join(root, 'public', 'enroll-keys.php'));
  for (const dir of ['js', 'css', 'w365']) await cp(path.join(portal, 'public', 'assets', dir), path.join(root, 'public', 'assets', dir), { recursive: true });
  await writeFile(path.join(root, 'lib', 'render.php'), shell);
  await writeFile(path.join(root, 'lib', 'tenancy.php'), tenancy);

  server = spawn(process.env.MP_PHP_BINARY || 'php', ['-S', '127.0.0.1:' + PORT, '-t', path.join(root, 'public')], { stdio: ['ignore', 'ignore', 'pipe'] });
  server.stderr.on('data', (chunk) => { stderr += chunk; });
  for (let i = 0; i < 50; i++) { try { if ((await fetch(base + '/enroll-keys.php')).ok) break; } catch { /* not up yet */ } await new Promise((r) => setTimeout(r, 100)); }

  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base });
  const page = await context.newPage();
  const elsewhere = [];
  page.on('request', (request) => { if (!request.url().startsWith(base + '/') && !request.url().startsWith('data:')) elsewhere.push(request.url()); });
  page.on('pageerror', (error) => problems.push('script error: ' + error.message));
  page.on('console', (message) => { if (/Content Security Policy/i.test(message.text())) problems.push('policy: ' + message.text()); });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (event) => console.error('Content Security Policy violation: '
      + event.violatedDirective + ' blocked ' + event.blockedURI));
  });

  // The page as the browser gets it.
  const response = await page.goto(base + '/enroll-keys.php');
  assert.equal(response.status(), 200, stderr);
  const headers = response.headers();
  assert.equal(headers['content-security-policy'], SELF_ONLY_CSP, 'the browser gets the self-only policy');
  assert.match(headers['cache-control'] || '', /^no-store/, 'the page is not stored');
  assert.equal(headers['referrer-policy'], 'no-referrer');
  assert.equal(await page.locator('[data-mp-palette-open]').count(), 0, 'no search on a page that holds secrets');
  assert.equal(await page.locator('#westy-root, script[src*="westy"]').count(), 0, 'no Westy');
  assert.equal(await page.locator('script[src*="assets/js/app.js"]').count(), 1, 'app.js, which holds Reveal and Copy, still loads');
  console.log('  ok  the page arrives on the secret-page shell: self-only policy, not stored, no referrer, no search, no Westy');

  // No search means no search keys either (D10): Ctrl/Cmd-K, "/", "?" and "g h" leave the page alone.
  await page.locator('body').click({ position: { x: 2, y: 2 } });
  for (const key of ['Control+k', 'Meta+k', 'Slash', 'Shift+Slash']) await page.keyboard.press(key);
  await page.keyboard.press('g'); await page.keyboard.press('h');
  await page.waitForTimeout(200);
  assert.equal(await page.locator('.mp-palette, .mp-keys, [data-mp-shortcuts-open]').count(), 0, 'no search panel, no list of keys, no rail item for them');
  assert.equal(new URL(page.url()).pathname, '/enroll-keys.php', 'g then h did not leave the page');
  console.log('  ok  the search keys open nothing on a page that holds secrets');

  // Reveal, then Hide.
  const row = page.locator('tr', { hasText: 'Front desk' });
  const code = row.locator('#k1');
  const reveal = row.getByRole('button', { name: 'Reveal' });
  assert.equal(await code.textContent(), '••••••••', 'the key starts masked');
  await reveal.click();
  assert.equal(await code.textContent(), KEY, 'Reveal puts the key on screen');
  assert.equal(await row.locator('[data-reveal="k1"]').textContent(), 'Hide');
  await row.getByRole('button', { name: 'Hide' }).click();
  assert.equal(await code.textContent(), '••••••••', 'Hide masks it again');
  console.log('  ok  Reveal shows the key and Hide masks it again');

  // Copy.
  const copy = row.getByRole('button', { name: 'Copy' });
  await copy.click();
  await page.waitForFunction(() => document.querySelector('[data-copy="kv1"]').textContent !== 'Copy');
  assert.equal(await row.locator('[data-copy="kv1"]').textContent(), 'Copied');
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), KEY, 'Copy puts the exact key on the clipboard');
  console.log('  ok  Copy puts the key on the clipboard');

  // Create key: the form posts back to the page and the redirect brings the new key.
  await page.getByLabel('Label').fill('Reception');
  await page.getByLabel('Client').selectOption({ label: 'Cedar Books' });
  await Promise.all([page.waitForURL(base + '/enroll-keys.php'), page.waitForNavigation(), page.getByRole('button', { name: 'Create key' }).click()]);
  assert.equal(await page.locator('.alert.alert-ok').textContent(), 'Key created.', stderr);
  const created = page.locator('tr', { hasText: 'Reception' });
  assert.equal(await created.locator('td').nth(1).textContent(), 'Cedar Books');
  const createdKey = await created.locator('code.key').getAttribute('data-secret');
  assert.match(createdKey || '', /^[0-9a-f]{64}$/, 'the new key is in the row, masked');
  await created.getByRole('button', { name: 'Reveal' }).click();
  assert.equal(await created.locator('code.key').textContent(), createdKey, 'Reveal works on the new key too');
  console.log('  ok  Create key posts, comes back with "Key created." and the new key, which Reveal shows');

  // Turn off, then Turn on.
  await Promise.all([page.waitForNavigation(), row.getByRole('button', { name: 'Turn off' }).click()]);
  assert.equal(await page.locator('tr', { hasText: 'Front desk' }).locator('.tag').textContent(), 'Off');
  await Promise.all([page.waitForNavigation(), page.locator('tr', { hasText: 'Front desk' }).getByRole('button', { name: 'Turn on' }).click()]);
  assert.equal(await page.locator('tr', { hasText: 'Front desk' }).locator('.tag').textContent(), 'On');
  console.log('  ok  Turn off and Turn on post and come back with the new status');

  assert.deepEqual(elsewhere, [], 'nothing was asked of another origin');
  console.log('  ok  nothing was asked of another origin');
  assert.deepEqual(problems, [], 'no policy violation and no script error');
  console.log('  ok  no policy violation and no script error');

  // Control: the policy is in force in this browser and the listener above hears a refusal. A
  // connection from the page itself is refused (connect-src 'none') and reported.
  assert.equal(await page.evaluate(() => fetch('enroll-keys.php').then(() => 'answered', () => 'refused')), 'refused',
    'a connection from the page is refused');
  for (let i = 0; i < 40 && !problems.some((p) => /connect-src/.test(p)); i++) await new Promise((r) => setTimeout(r, 50));
  assert.ok(problems.some((p) => /connect-src/.test(p)), 'and the browser reports it, so the check above would have seen one');
  console.log('  ok  control: a connection from the page is refused and reported');
  console.log('\nSecret pages browser: all checks passed');
} finally {
  if (browser) await browser.close();
  if (server) { server.kill(); await new Promise((resolve) => server.once('exit', resolve)); }
  await rm(root, { recursive: true, force: true });
}
