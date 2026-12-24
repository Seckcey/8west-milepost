<?php
/**
 * Milepost — four more pages that hold a secret draw the secret-page shell, and every page that prints
 * one is held to it. CLI only. HERMETIC and DB-FREE.
 *
 *   php portal/tests/secret_review_pages_test.php
 *
 * enroll-keys.php has every enrollment key in its markup (Reveal only puts one on screen).
 * automation_approvals.php, repair_reconciliation.php and bitdefender_provision_review.php each carry a
 * one-time review_token that approves exactly what the person was shown. Each asks layout_header() for
 * its $sensitiveResponse and layout_footer() for the matching footer, as the Android result pages do;
 * secret_shell_harness.php draws those calls through the REAL shell: a self-only Content-Security-
 * Policy, no Westy (so no script from westy.8westit.com beside the secret), no search, the account
 * menu's initials, and a response that is not stored and sends no referrer.
 *
 * That policy also refuses every connection (connect-src 'none') and every form post to another origin
 * (form-action 'self'). So the test shows what each page does still works under it: its forms post to
 * this portal, it has no script of its own and loads nothing from another origin, and Reveal and Copy
 * are app.js click handlers (app.js still loads) that connect nowhere.
 *
 * Last, coverage. A page in public/ whose own source prints a review token (name="review_token") or a
 * masked secret (data-secret=), or that includes a view in lib/ that does, asks for the secret-page
 * shell in every layout_header() and layout_footer() call, apart from the branches named below, each
 * with its reason. The calls are found with PHP's tokenizer, so a call over several lines counts too.
 */
declare(strict_types=1);

require __DIR__ . '/secret_shell_harness.php';

/* ── Control: Enrollment keys as it was drawn before. The harness sees each thing when it is there. */
secret_shell_control('enroll-keys.php', "'Enrollment keys', \$user");

/* ── The four pages, each with the arguments it now passes. ─────────────────────────────────────── */
$pages = [
    'execution_review.php' => '$title, $user, false, true',
    'enroll-keys.php' => "'Enrollment keys', \$user, false, true",
    'automation_approvals.php' => "'Automation Approvals', \$user, false, true",
    'repair_reconciliation.php' => "'Historical task closeout', \$user, false, true",
    'bitdefender_provision_review.php' => "'Review existing Bitdefender package',\$user,false,true",
];
$sources = [];
foreach ($pages as $file => $headerArgs) {
    $source = $sources[$file] = secret_shell_read('public/' . $file);
    $headers = preg_match_all('~layout_header\(([^;]*?)\);~', $source, $h);
    $footers = preg_match_all('~layout_footer\(([^;]*?)\);~', $source, $f);
    t("$file: draws the shell once, with one header and one footer call", $headers === 1 && $footers === 1);
    if ($headers !== 1 || $footers !== 1) continue;
    t("$file: asks for the secret-page shell", $h[1][0] === $headerArgs && $f[1][0] === 'true');
    secret_shell_checks($file, $file, $h[1][0], $f[1][0]);
}

/* ── What each page does still works under that policy. ─────────────────────────────────────────── */
foreach ($sources as $file => $source) {
    $forms = preg_match_all('~<form\b[^>]*>~i', $source, $tags);
    $toPortal = $forms > 0;
    foreach ($tags[0] as $tag) {
        // form-action 'self': no action posts back to this page; a relative one stays on this portal
        $action = preg_match('~\baction="([^"]*)"~i', $tag, $a) === 1 ? $a[1] : '';
        $toPortal = $toPortal && preg_match('~\bmethod="post"~i', $tag) === 1
            && preg_match('~^(?:[a-z][a-z0-9+.-]*:|//)~i', $action) !== 1;
    }
    t("$file: every form posts to this portal ($forms)", $toPortal);
    // the only script on the page is the shell's own app.js (checked above, and its two handlers below)
    t("$file: no script of its own, so nothing on the page needs a connection", preg_match('~<script\b~i', $source) !== 1);
    // default-src 'self' and img-src 'self' data:: a stylesheet, picture or frame from elsewhere would not load
    t("$file: loads nothing from another origin",
        preg_match('~<(?:link|img|iframe|source|video|audio)\b[^>]*\b(?:href|src)="(?:[a-z][a-z0-9+.-]*:|//)~i', $source) !== 1);
}

$appJs = secret_shell_read('public/assets/js/app.js');
/** The click handler in app.js that answers one data- attribute, by brace matching from its listener. */
$handler = static function (string $selector) use ($appJs): string {
    $at = strpos($appJs, "closest('[$selector]')");
    if ($at === false) return '';
    $start = strrpos(substr($appJs, 0, $at), "document.addEventListener('click'");
    if ($start === false) return '';
    $open = strpos($appJs, '{', $start);
    for ($i = $open, $depth = 0, $n = strlen($appJs); $i < $n; $i++) {
        if ($appJs[$i] === '{') $depth++;
        elseif ($appJs[$i] === '}' && --$depth === 0) break;
    }
    return substr($appJs, $start, $i - $start + 1);
};
$keys = $sources['enroll-keys.php'];
t('enroll-keys.php: each key is masked with Reveal, and has a Copy button',
    str_contains($keys, 'data-secret="<?= e($k[\'key_value\']) ?>"') && str_contains($keys, 'data-reveal="k<?= (int)$k[\'id\'] ?>"')
    && str_contains($keys, 'data-copy="kv<?= (int)$k[\'id\'] ?>"'));
foreach (['data-reveal' => 'Reveal', 'data-copy' => 'Copy'] as $selector => $button) {
    $code = $handler($selector);
    t("app.js: $button is a click handler that connects nowhere", $code !== ''
        && preg_match('~\b(?:fetch|XMLHttpRequest|EventSource|WebSocket|sendBeacon|import)\s*\(~', $code) !== 1);
}
t('app.js: Reveal puts the key on screen as text, never as markup',
    str_contains($handler('data-reveal'), "code.textContent = code.getAttribute('data-secret') || '';")
    && !str_contains($handler('data-reveal'), 'innerHTML'));

/* ── Protection: the secret-page shell while one computer is chosen, and only then. Its script puts the live
      review, with the review's token, into the open page, so the shell is already that of a secret page. ── */
$bd = secret_shell_read('public/bitdefender.php');
$bdView = secret_shell_read('lib/bitdefender_customer_install_view.php');
$bdReview = secret_shell_read('public/bitdefender_review.php');
$flagAt = strpos($bd, '$secretPage = $chosen > 0;');
$bdHeaders = preg_match_all('~layout_header\(([^;]*?)\);~', $bd, $bh);
$bdFooters = preg_match_all('~layout_footer\(([^;]*?)\);~', $bd, $bf);
t('bitdefender.php: one flag, set from the chosen computer before the shell is drawn, and one address its script may ask',
    substr_count($bd, '$secretPage =') === 1 && $flagAt !== false && strpos($bd, 'layout_header(') > $flagAt
    && $bdHeaders === 1 && $bh[1][0] === "'Protection', \$user, false, \$secretPage, '', \$secretPage ? 'bitdefender_review.php' : false"
    && $bdFooters === 1 && $bf[1][0] === '$secretPage');
preg_match_all('~name="review_token" value="<\?= e\(([^)]*)\) \?>"~', $bdView, $printed);
t('bitdefender_review.php: every review_token its install view prints is the open review, printed only when it is set',
    $printed[1] !== [] && array_unique($printed[1]) === ["\$m['installationReview']"]
    && substr_count($bdView, "!empty(\$m['installationReview'])") === count($printed[1])
    && str_contains($bdReview, "'installationReview' => \$review") && !str_contains($bd, 'installationReview'));
secret_shell_checks('bitdefender_review.php', 'bitdefender_review.php', "'Protection', \$user, false, true", 'true');
secret_shell_checks('bitdefender_threat.php', 'bitdefender_threat.php', "'Threat', \$user, false, true", 'true');
secret_shell_checks('bitdefender.php with a chosen computer', 'bitdefender.php', "'Protection', \$user, false, true", 'true');
draw('bitdefender.php', str_replace('$secretPage', 'true', $bh[1][0] ?? ''), 'true');
// The harness has no configured address, so the one address becomes this origin (setup_status_test.php names it).
t('bitdefender.php with a chosen computer: the policy differs only in where a script may ask',
    ($GLOBALS['test_headers']['content-security-policy'] ?? '') === str_replace("connect-src 'none'", "connect-src 'self'", SELF_ONLY_CSP));
$html = draw('bitdefender.php', str_replace('$secretPage', 'false', $bh[1][0] ?? ''), 'false');
$csp = (string)($GLOBALS['test_headers']['content-security-policy'] ?? '');
t('bitdefender.php without one: the normal shell, as Protection had before (Westy, search, the 8 West ID picture)',
    str_contains($csp, 'https://westy.8westit.com') && str_contains($html, 'https://westy.8westit.com/v1/westy-layout.js')
    && str_contains($html, 'data-mp-palette-open') && str_contains($html, '<img class="w365-avatar"'));

/* ── Coverage: every page that prints a secret asks for the secret-page shell. ───────────────────── */
/**
 * Each layout_header() or layout_footer() call in a PHP file, with its arguments as written (spacing
 * folded). Definitions (function layout_header(...)) and method calls are not calls of the shell.
 *
 * @return list<array{line:int, args:list<string>}>
 */
function shell_calls(string $src, string $fn): array
{
    $tokens = token_get_all($src);
    $skip = [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT];
    $calls = [];
    for ($i = 0, $n = count($tokens); $i < $n; $i++) {
        if (!is_array($tokens[$i]) || $tokens[$i][0] !== T_STRING || $tokens[$i][1] !== $fn) continue;
        $p = $i - 1;
        while ($p >= 0 && is_array($tokens[$p]) && in_array($tokens[$p][0], $skip, true)) $p--;
        if ($p >= 0 && is_array($tokens[$p]) && in_array($tokens[$p][0], [T_FUNCTION, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) continue;
        $j = $i + 1;
        while ($j < $n && is_array($tokens[$j]) && in_array($tokens[$j][0], $skip, true)) $j++;
        if ($j >= $n || $tokens[$j] !== '(') continue;
        $args = []; $arg = ''; $depth = 0;
        for ($k = $j; $k < $n; $k++) {
            $tk = $tokens[$k];
            $text = is_array($tk) ? $tk[1] : $tk;
            if (is_array($tk) && in_array($tk[0], [T_COMMENT, T_DOC_COMMENT], true)) continue;
            if ($tk === '(' || $tk === '[' || $tk === '{' || (is_array($tk) && in_array($tk[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) {
                if (++$depth === 1) continue;
            } elseif ($tk === ')' || $tk === ']' || $tk === '}') {
                if (--$depth === 0) break;
            } elseif ($tk === ',' && $depth === 1) {
                $args[] = trim((string)preg_replace('/\s+/', ' ', $arg)); $arg = ''; continue;
            }
            $arg .= $text;
        }
        if (trim($arg) !== '') $args[] = trim((string)preg_replace('/\s+/', ' ', $arg));
        $calls[] = ['line' => (int)$tokens[$i][2], 'args' => $args];
    }
    return $calls;
}

/** Whether a file's own source prints a review token or a masked secret. */
$printsSecret = static fn(string $src): bool => str_contains($src, 'name="review_token"') || str_contains($src, 'data-secret=');

// Every PHP file under public/ and lib/, and the files each one requires by a path beside __DIR__.
$files = [];
foreach (['public', 'lib'] as $dir) {
    $walk = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($portal . '/' . $dir, FilesystemIterator::SKIP_DOTS));
    foreach ($walk as $entry) {
        if (!$entry->isFile() || $entry->getExtension() !== 'php') continue;
        $rel = str_replace('\\', '/', substr($entry->getPathname(), strlen($portal) + 1));
        if (str_starts_with($rel, 'public/assets/')) continue;   // vendored files, never a page
        $files[$rel] = secret_shell_read($rel);
    }
}
$requires = [];
foreach ($files as $rel => $src) {
    preg_match_all('~\b(?:require|include)(?:_once)?\s*\(?\s*__DIR__\s*\.\s*[\'"]([^\'"]+)[\'"]~', $src, $m);
    foreach ($m[1] as $path) {
        $parts = [];
        foreach (explode('/', dirname($rel) . '/' . $path) as $part) {
            if ($part === '' || $part === '.') continue;
            if ($part === '..') array_pop($parts); else $parts[] = $part;
        }
        $requires[$rel][] = implode('/', $parts);
    }
}
/** The lib/ views a page reaches through its requires that print a secret themselves. */
$views = static function (string $page) use ($files, $requires, $printsSecret): array {
    $seen = [$page => true]; $queue = [$page]; $found = [];
    while ($queue !== []) {
        foreach ($requires[array_shift($queue)] ?? [] as $next) {
            if (isset($seen[$next]) || !isset($files[$next])) continue;
            $seen[$next] = true; $queue[] = $next;
            if (str_starts_with($next, 'lib/') && $printsSecret($files[$next])) $found[] = $next;
        }
    }
    return $found;
};

// Branches that draw the normal shell on purpose, by the first argument of their layout_header() call,
// and how many plain layout_footer() calls close them.
$plainBranches = [
    'public/remote.php' => [
        'headers' => ["'Remote access not ready'"],
        'footers' => 1,
        'why' => 'the not-ready answer says what has to pass first and keeps the remote ID, the password and the launch link off the page',
    ],
];

// Pages that still draw the normal shell while they print a secret, each with what is left. The check
// prints each one on every run, and fails once the page is fixed so the entry is taken out. None now.
$knownGaps = [];

// A page that prints a secret only in one state draws the secret-page shell exactly in that state: each
// layout_header() and layout_footer() call passes the page's one flag, which it sets once from that state.
$conditional = [
    // Protection holds a one-time review_token only while a computer is chosen for installation (?agent_id=).
    'public/bitdefender.php' => '$secretPage',
];

$secretPages = [];
foreach ($files as $rel => $src) {
    if (!str_starts_with($rel, 'public/')) continue;
    $through = $views($rel);
    if (!$printsSecret($src) && $through === []) continue;
    $secretPages[$rel] = $through;
}
ksort($secretPages);
// The scan must find the pages this test already knows about; otherwise it is reading the wrong files.
foreach (['public/enroll-keys.php', 'public/automation_approvals.php', 'public/repair_reconciliation.php',
    'public/execution_review.php',
    'public/bitdefender_provision_review.php', 'public/bitdefender_review.php', 'public/remote.php', 'public/script_library.php'] as $known) {
    t("coverage: the scan finds $known", isset($secretPages[$known]));
}
foreach ($secretPages as $rel => $through) {
    $src = $files[$rel];
    $branch = $plainBranches[$rel] ?? ['headers' => [], 'footers' => 0];
    $headers = shell_calls($src, 'layout_header');
    $footers = shell_calls($src, 'layout_footer');
    $how = $through === [] ? 'prints a secret' : 'includes ' . implode(', ', $through) . ', which prints a secret';
    $secret = ['true', $conditional[$rel] ?? 'true'];   // the literal, or this page's own flag
    $open = [];
    foreach ($headers as $call) {
        if (in_array($call['args'][3] ?? 'false', $secret, true) || in_array($call['args'][0] ?? '', $branch['headers'], true)) continue;
        $open[] = 'line ' . $call['line'];
    }
    $plainFooters = count(array_filter($footers, static fn(array $call): bool => !in_array($call['args'][0] ?? 'false', $secret, true)));
    if (isset($knownGaps[$rel])) {
        echo "  gap  $rel: " . $knownGaps[$rel] . "\n";
        t("coverage: $rel is still a known gap (take it out of \$knownGaps once it draws the secret-page shell)",
            $open !== [] || $plainFooters !== $branch['footers']);
        continue;
    }
    t("coverage: $rel $how, and every layout_header() asks for the secret-page shell"
        . ($branch['headers'] !== [] ? ' apart from its named branch' : '') . ($open !== [] ? ' (not at ' . implode(', ', $open) . ')' : ''),
        $headers !== [] && $open === []);
    t("coverage: $rel: every layout_footer() matches" . ($branch['footers'] > 0 ? ', apart from the named branch' : ''),
        $footers !== [] && $plainFooters === $branch['footers']);
}
foreach (array_keys($knownGaps) as $rel) {
    t("coverage: the known gap $rel is a page the scan finds", isset($secretPages[$rel]));
}
foreach ($plainBranches as $rel => $branch) {
    $firsts = array_map(static fn(array $call): string => $call['args'][0] ?? '', shell_calls($files[$rel] ?? '', 'layout_header'));
    t("coverage: the named branch in $rel is still there (" . $branch['why'] . ')',
        isset($secretPages[$rel]) && array_diff($branch['headers'], $firsts) === []);
}

secret_shell_finish();
