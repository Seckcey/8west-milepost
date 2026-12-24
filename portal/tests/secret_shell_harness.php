<?php
/**
 * Milepost — the harness behind the secret-page shell tests. CLI only. HERMETIC and DB-FREE.
 *
 * Required by android_secret_pages_test.php and secret_review_pages_test.php; it does nothing alone.
 *
 * A page that shows a secret (a one-time token, an enrollment key, a review token that approves
 * exactly what was shown) asks layout_header() for its $sensitiveResponse and layout_footer() for the
 * matching footer, as step 3 of Add a computer does: a self-only Content-Security-Policy, no Westy (so
 * no script from westy.8westit.com), no search, the account menu's initials instead of the 8 West ID
 * picture, and a response that is not stored and sends no referrer.
 *
 * This file lifts the REAL shell out of lib/render.php (security_headers() out of bootstrap.php, the
 * Westy bubble out of westy.php), redirects header() to a recorder so the policy the browser would get
 * can be read, and draws a page's own layout_header() and layout_footer() arguments around a placeholder
 * body. secret_shell_control() draws the normal shell, to show the harness sees each of those things
 * when they are there; secret_shell_checks() holds one page to the secret-page shell.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

error_reporting(E_ALL);
set_error_handler(static function (int $no, string $str, string $file, int $line): bool {
    throw new ErrorException($str, 0, $no, $file, $line);
});

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/** Print the tally and end the run: exit 0 only when nothing failed. */
function secret_shell_finish(): never
{
    global $PASS, $FAIL;
    echo "\n$PASS passed, $FAIL failed\n";
    exit($FAIL === 0 ? 0 : 1);
}

define('MP_ASSET_VER', 'test');
define('MP_SINGLE_TENANT_ID', 1);   // the house tenant; the user below belongs to another MSP
const MP_SENSITIVE_POLL_ENDPOINTS = ['setup_status.php', 'bitdefender_review.php', 'bitdefender_threat.php'];

$portal = dirname(__DIR__);
$webRoot = $portal . '/public';
require_once $portal . '/lib/settings_access.php';
require_once $portal . '/lib/screens.php';   // the one list of screens the rail reads
require_once $portal . '/lib/suite_preferences.php';

/* ── Stand-ins for what the shell reads from the rest of the app. ───────────────────────────────── */
function e($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function cfg(string $key, $default = null) { return $default; }
function csrf_token(): string { return 'synthetic-csrf'; }
function ai_enabled(): bool { return true; }   // Westy is configured, so the bubble would be drawn where allowed
function current_user(): ?array { return $GLOBALS['test_user'] ?? null; }
function mp_brand_descriptor(?array $u): array { return ['src' => 'assets/brand/milepost.png', 'alt' => 'Milepost']; }
function alerts_attention_count(): int { return 0; }
function alerts_open_count(): int { return 0; }

/** Every header the shell sends, by name; a later header with the same name replaces it, as header() does. */
function mp_test_header(string $line, bool $replace = true): void
{
    [$name] = explode(':', $line, 2);
    $GLOBALS['test_headers'][strtolower(trim($name))] = trim(substr($line, strlen($name) + 1));
}
function mp_test_headers_sent(): bool { return false; }

/** Lift one top-level function's source out of a file by brace matching. */
function lift_function(string $src, string $name): string
{
    $at = strpos($src, "function $name(");
    if ($at === false) { throw new RuntimeException("no longer defined: $name()"); }
    $open = strpos($src, '{', $at);
    $depth = 0;
    for ($i = $open, $n = strlen($src); $i < $n; $i++) {
        if ($src[$i] === '{') { $depth++; }
        elseif ($src[$i] === '}' && --$depth === 0) { break; }
    }
    return substr($src, $at, $i - $at + 1);
}

/** header() and headers_sent() go to the recorder; nothing else in the lifted code changes. */
function record_headers(string $code): string
{
    return (string)preg_replace(['/(?<![A-Za-z0-9_>$:])header\(/', '/(?<![A-Za-z0-9_>$:])headers_sent\(/'],
        ['mp_test_header(', 'mp_test_headers_sent('], $code);
}

/** A file under portal/, with Windows line endings read as plain newlines. */
function secret_shell_read(string $file): string
{
    return str_replace("\r\n", "\n", (string)file_get_contents($GLOBALS['portal'] . '/' . $file));
}

$render = secret_shell_read('lib/render.php');
$bubbleFile = tempnam(sys_get_temp_dir(), 'mp-westy-');   // layout_footer() requires lib/westy.php by path
register_shutdown_function(static function () use ($bubbleFile): void { @unlink($bubbleFile); });

$lifted = '';
foreach (['mp_nav_icon', 'mp_nav_chevron', 'mp_nav_active', 'mp_nav_link', 'mp_account_menu', 'mp_name_initials', 'mp_app_drawer',
    'mp_shell_root_for', 'mp_shell_root', 'mp_shell_rebase', 'mp_sensitive_poll_source', 'layout_header', 'layout_footer'] as $fn) {
    $lifted .= lift_function($render, $fn) . "\n";
}
$lifted .= lift_function(secret_shell_read('lib/bootstrap.php'), 'security_headers') . "\n";
$lifted .= lift_function(secret_shell_read('lib/westy.php'), 'westy_bubble_render') . "\n";
$lifted = str_replace(
    ["__DIR__ . '/suite_apps.php'", "dirname(__DIR__) . '/public'", "__DIR__ . '/westy.php'"],
    [var_export($portal . '/lib/suite_apps.php', true), var_export($webRoot, true), var_export($bubbleFile, true)],
    record_headers($lifted));
eval($lifted);
unset($lifted, $render);

/** Draw the page's shell around a placeholder body, exactly as the page calls it. */
function draw(string $script, string $headerArgs, string $footerArgs): string
{
    global $webRoot;
    $_SERVER['SCRIPT_FILENAME'] = $webRoot . '/' . $script;
    $_SERVER['SCRIPT_NAME'] = '/' . $script;
    $_SERVER['HTTPS'] = 'on';
    $GLOBALS['test_headers'] = [];
    // An 8 West ID session with a profile picture on id.8westit.com, which the normal shell shows.
    $_SESSION = ['suite_products' => ['milepost', 'safeharbor'], 'suite_name' => 'Maya Reyes', 'suite_email' => 'maya@example.test',
        'suite_avatar' => 'https://id.8westit.com/avatars/maya.png'];
    $user = $GLOBALS['test_user'] = ['id' => 8, 'tenant_id' => 2, 'role' => 'admin', 'username' => 'maya', 'full_name' => 'Maya Reyes'];
    ob_start();
    $title = 'Old commands on Sample computer';
    eval('layout_header(' . $headerArgs . ');');
    echo '<section class="card">one-time token</section>';
    eval('layout_footer(' . $footerArgs . ');');
    return (string)ob_get_clean();
}

const SELF_ONLY_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    . "connect-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/** Control: a page drawn with the arguments it used before. The harness sees each thing when it is there. */
function secret_shell_control(string $script, string $headerArgs): void
{
    $before = draw($script, $headerArgs, '');
    $beforeCsp = (string)($GLOBALS['test_headers']['content-security-policy'] ?? '');
    t('control: the normal shell allows script from westy.8westit.com and pictures from id.8westit.com',
        str_contains($beforeCsp, 'https://westy.8westit.com') && str_contains($beforeCsp, 'https://id.8westit.com'));
    t('control: the normal shell loads westy-layout.js beside the page', str_contains($before, 'https://westy.8westit.com/v1/westy-layout.js'));
    t('control: the normal shell offers search', str_contains($before, 'data-mp-palette-open'));
    t('control: the normal shell shows the 8 West ID picture', str_contains($before, '<img class="w365-avatar" src="https://id.8westit.com/avatars/maya.png"'));
}

/**
 * Hold one page to the secret-page shell, drawn with that page's own arguments. Returns what was drawn.
 *
 * @param string $file       the name the results print
 * @param string $script     the page's path under public/, which decides how far up the shell's links go
 */
function secret_shell_checks(string $file, string $script, string $headerArgs, string $footerArgs): string
{
    $html = draw($script, $headerArgs, $footerArgs);
    $sent = $GLOBALS['test_headers'];
    $csp = (string)($sent['content-security-policy'] ?? '');
    t("$file: the browser gets a self-only Content-Security-Policy", $csp === SELF_ONLY_CSP);
    t("$file: no other origin is named anywhere in that policy",
        !str_contains($csp, 'westy.8westit.com') && !str_contains($csp, 'id.8westit.com'));
    t("$file: the response is not stored and sends no referrer",
        str_starts_with($sent['cache-control'] ?? '', 'no-store') && ($sent['referrer-policy'] ?? '') === 'no-referrer');
    t("$file: no Westy bubble and no westy-layout.js",
        !str_contains($html, 'westy-layout.js') && !str_contains($html, 'id="westy-root"') && !str_contains($html, 'assets/js/westy.js'));
    t("$file: no search", !str_contains($html, 'data-mp-palette-open') && str_contains($html, 'mp-search-gap'));
    t("$file: the account menu shows initials, not the 8 West ID picture",
        str_contains($html, '<span class="w365-avatar" aria-hidden="true">MR</span>') && !str_contains($html, '<img class="w365-avatar"')
        && !str_contains($html, 'id.8westit.com/avatars'));
    t("$file: no guided-tour scripts", !str_contains($html, 'driver.js.iife.js') && !str_contains($html, 'onboarding-tour.js'));
    $depth = substr_count($script, '/');
    $up = str_repeat('../', $depth);
    $where = $depth === 0 ? 'the shell still loads its own stylesheet and app.js'
        : "the shell's own files are still found from " . (['one', 'two', 'three'][$depth - 1] ?? (string)$depth)
            . ' folder' . ($depth === 1 ? '' : 's') . ' down';
    t("$file: $where",
        str_contains($html, 'href="' . $up . 'assets/css/app.css?v=test-lan2"') && str_contains($html, 'src="' . $up . 'assets/js/app.js?v=test"'));
    return $html;
}
