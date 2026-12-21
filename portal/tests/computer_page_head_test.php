<?php
/**
 * The computer head (mp_computer_head() in lib/computer_head.php), in the states a browser test cannot
 * reach with the gallery's data: the classic layout (workspace switched off), a workspace with no saved
 * script, a computer whose platform is unknown, and the Mac and Linux page's own actions.
 *
 * Hermetic: the REAL closure source is taken from agent.php (it hands the page's facts to the shared
 * head) and run, with the real lib/computer_head.php and the real mp_crumbs() from lib/render.php, with
 * stand-ins for the handful of helpers they call. No database, no configuration. Names are made up.
 *
 * What it proves:
 *   - the tabbed page: Run a tool, Restart and More actions, each a link the page script turns into a
 *     tab and a section; "Run a saved script" only when there is a saved script;
 *   - the classic layout: none of those three (their script is not on that page), so nothing in the head
 *     reloads the page or lands at its top; Connect, Wake, the facts and the callout are still there, and
 *     the callout's repair link is a place on the same page;
 *   - a computer of an unknown platform: Rename and Remove point at the Overview, a tab it has, never at
 *     Details, which it does not;
 *   - remote access not ready: the callout with its reasons, online and offline alike;
 *   - a technician: the tools menu when tools are on, with no command, saved script, Restart, Remove or
 *     repair link; no menu when tools are off;
 *   - the Mac and Linux page: the same way back up, name and facts; Connect from the central decision on a
 *     Mac and none on Linux; "Run a tool" with the page's read-only checks and its review drawers; Restart
 *     and the record's actions for an administrator only; links that stay on that page.
 *
 *   php portal/tests/computer_page_head_test.php
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

$checks = 0;
function head_check(bool $ok, string $why): void { global $checks; if (!$ok) throw new RuntimeException($why); ++$checks; }

// ── stand-ins for what the closure calls ──
$GLOBALS['t_workspace'] = true;
$GLOBALS['t_scripts'] = [['id' => 1, 'name' => 'Clear print queue', 'language' => 'powershell']];
$GLOBALS['t_lan'] = true;
$GLOBALS['t_transfer'] = [];
function cfg(string $key, mixed $default = null): mixed {
    return $key === 'file_transfer' ? $GLOBALS['t_transfer'] : $default;
}
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function workspace_enabled(): bool { return $GLOBALS['t_workspace']; }
function scripts_list(): array { return $GLOBALS['t_scripts']; }
function lan_enabled(): bool { return $GLOBALS['t_lan']; }
function lan_wake_verdict_text(array $v): string { return 'Wake result: ' . $v['state']; }
function time_ago(?string $utc): string { return $utc ? '3m ago' : 'never'; }
require_once __DIR__ . '/../lib/remote_readiness.php';

// ── the real head: mp_crumbs() as lib/render.php defines it, and lib/computer_head.php ──
require_once __DIR__ . '/page_head_standin.php';
eval(page_head_source());
require_once __DIR__ . '/../lib/computer_head.php';
require_once __DIR__ . '/../lib/file_transfer.php';

// ── the real closure, from the real page ──
$page = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/agent.php'));
$from = strpos($page, '$render_pagehead = function () use (');
$to = strpos($page, '$render_flash = function (?array $rotationNotice = null) use (');
head_check($from !== false && $to !== false && $to > $from, 'agent.php defines the page-head closure before the flash closure');
$source = rtrim(substr($page, $from + strlen('$render_pagehead = '), $to - $from - strlen('$render_pagehead = ')));
head_check(str_ends_with($source, '};'), 'the closure ends where the flash closure begins');
head_check(preg_match('/^function \(\) use \(([^)]*)\): void \{/', $source, $m) === 1, 'the closure names what it uses');
$uses = array_map(static fn(string $v): string => ltrim(trim($v), '$'), explode(',', $m[1]));

/** Render the head for one state. Every value the closure uses is given here, so a new one fails loudly. */
function head(array $over = []): string
{
    global $source, $uses;
    $vars = array_replace([
        'online' => true, 'id' => 7, 'csrf' => 'tok', 'isoBadge' => null, 'canWake' => false, 'wolMac' => '', 'wolSender' => null,
        'wolVerdict' => ['state' => 'none', 'seconds' => null], 'agentPlatform' => 'windows', 'isWindows' => true,
        'remoteDecision' => ['launch_allowed' => false, 'reason_codes' => ['remote_service_not_running']],
        'user' => ['id' => 3, 'role' => ($over['isAdmin'] ?? true) ? 'admin' : 'tech'],
        'isAdmin' => true, 'toolsOn' => true, 'liveUptime' => 3700, 'liveUser' => 'maria.lopez',
        'rdRepairAgentOk' => true, 'curVer' => '1.26.0',
        'canTerminal' => false,
        'agent' => ['id' => 7, 'client_id' => 3, 'client_name' => 'Cedar Ridge Dental', 'display_name' => 'Front desk 1', 'hostname' => 'CRD-FRONT-01',
                    'os_name' => 'Microsoft Windows 11 Pro', 'os_version' => '10.0.26100', 'local_ip' => '192.168.10.20', 'last_seen_at' => '2026-11-11 10:00:00'],
    ], $over);
    foreach ($uses as $name) {
        if (!array_key_exists($name, $vars)) throw new RuntimeException("the page head uses \$$name, which this test does not supply");
    }
    extract($vars, EXTR_SKIP);
    $render = eval('return ' . $source);
    ob_start();
    $render();
    return (string)ob_get_clean();
}
$lockedComputer = ['id' => 7, 'client_id' => 3, 'client_name' => 'Sample', 'display_name' => 'Desk',
    'hostname' => 'TEST', 'os_name' => 'Windows', 'os_version' => '10', 'local_ip' => '', 'last_seen_at' => '2026-11-11 10:00:00',
    'frontera' => ['version' => 2, 'state' => 'locked', 'target' => null]];
// ── RustDesk is the normal way in and Frontera is the fallback ──
$has = static fn(string $html, string ...$all): bool => array_reduce($all, static fn(bool $ok, string $s): bool => $ok && str_contains($html, $s), true);
$none = static fn(string $html, string ...$all): bool => array_reduce($all, static fn(bool $ok, string $s): bool => $ok && !str_contains($html, $s), true);
$fronteraHead = static function (array $frontera, bool $rustDesk, array $over = []) use ($lockedComputer): string {
    $agent = $lockedComputer;
    $agent['frontera'] = $frontera + ['version' => 2, 'state' => 'ready', 'target' => str_repeat('f', 64), 'requires_id' => false, 'sign_in_ready' => true, 'request_open' => false];
    return head($over + ['agent' => $agent, 'remoteDecision' => $rustDesk
        ? ['launch_allowed' => true, 'credential_allowed' => true, 'reason_codes' => []]
        : ['launch_allowed' => false, 'credential_allowed' => false, 'reason_codes' => ['remote_service_not_running']]]);
};
$rustDeskPrimary = '<a class="btn-primary ep-button ep-button-primary" href="remote.php?id=7" title="Connect to this computer\'s screen.">Connect</a>';
$launch = 'action="/frontera-v2.php"';
$refreshLink = '<a href="agent.php?id=7&amp;frontera_check=1" aria-describedby="cp-frontera-state">Refresh status</a>';
$notAvailable = 'Frontera is not available on this computer right now.';
$filled = static fn(string $html): int => substr_count(explode('<div class="cp-callout"', $html)[0], 'ep-button-primary');

$html = $fronteraHead([], true);
head_check($has($html, $rustDeskPrimary, "RustDesk didn't connect?", $launch, 'aria-describedby="cp-frontera-state">Connect with Frontera</button>', 'Use this instead of RustDesk.', $refreshLink)
    && $none($html, '>Frontera</button>', 'cp-callout') && $filled($html) === 1 && substr_count($html, $launch) === 1,
    'RustDesk ready: Connect opens RustDesk and Frontera waits behind one quiet question');
$html = $fronteraHead([], false);
head_check($has($html, '<form id="cp-frontera-open" class="cp-connect" method="post" action="/frontera-v2.php">',
    '<button type="submit" class="btn-primary ep-button ep-button-primary">Connect with Frontera</button>', 'name="csrf" value="tok"', 'name="id" value="7"',
    'name="target" value="' . str_repeat('f', 64) . '"', 'name="action" value="open"', "RustDesk isn't ready on this computer", 'You can connect with Frontera instead.',
    e(mp_remote_reason_text('remote_service_not_running')), '>See how to fix it</a>', 'Repair RustDesk',
    '<a class="btn-sm btn-ghost" href="agent.php?id=7&amp;frontera_check=1">Refresh status</a>')
    && $none($html, $rustDeskPrimary, "RustDesk didn't connect?") && $filled($html) === 1 && substr_count($html, $launch) === 1,
    'RustDesk not ready: Frontera is the one filled button, with the RustDesk reason and repair kept in view');
head_check($has($fronteraHead([], false, ['remoteDecision' => ['launch_allowed' => false, 'reason_codes' => ['remote_session_may_be_active']]]),
    'Connect with Frontera</button>', e(mp_remote_reason_text('remote_session_may_be_active'))), 'A RustDesk session that may still be active is said beside the fallback');
$html = $fronteraHead([], false, ['remoteDecision' => ['launch_allowed' => false,
    'reason_codes' => ['device_id_missing', 'remote_status_stale', 'remote_service_not_running', 'remote_session_may_be_active']]]);
head_check(strpos($html, e(mp_remote_reason_text('remote_session_may_be_active'))) < strpos($html, e(mp_remote_reason_text('device_id_missing')))
    && substr_count($html, e(mp_remote_reason_text('remote_session_may_be_active'))) === 1 && $has($html, '<summary>1 more reason</summary>'),
    'With many reasons, a RustDesk session that may be in use is still said first');

$html = $fronteraHead(['requires_id' => true], false);
$signInLabel = '>Connect with Frontera (8 West ID sign-in)</button>';
head_check($has($html, $signInLabel, $launch) && $none($html, 'Connect with Frontera</button>'), 'A password sign-in is sent to 8 West ID first');
head_check($has($fronteraHead(['requires_id' => true], true), $rustDeskPrimary, $signInLabel, 'Frontera needs your 8 West ID sign-in.'), 'The same holds behind the quiet question');

foreach ([true, false] as $rustDesk) {
    $html = $fronteraHead(['requires_id' => true, 'sign_in_ready' => false], $rustDesk);
    head_check($has($html, 'Frontera needs an 8 West ID sign-in, which is not turned on here.') && $none($html, $launch, '8 West ID sign-in)')
        && str_contains($html, $rustDesk ? $rustDeskPrimary : '>RustDesk setup</a>'), 'A sign-in this site cannot do is explained, not offered');
    $html = $fronteraHead(['request_open' => true], $rustDesk);
    head_check($has($html, 'A Frontera request is still open.', $refreshLink, '<button type="button" disabled') && $none($html, $launch)
        && str_contains($html, $rustDeskPrimary) === $rustDesk, 'One Frontera request at a time, and RustDesk stays available');
    foreach (['locked' => 'Windows is locked. Frontera on this computer needs it unlocked first.', 'waiting' => 'Waiting for Frontera to check in', 'unavailable' => $notAvailable . ($rustDesk ? ' Use RustDesk.' : '')] as $state => $text) {
        $html = $fronteraHead(['state' => $state, 'target' => null], $rustDesk);
        head_check($has($html, $text . '</span>') && $none($html, $launch) && str_contains($html, $rustDeskPrimary) === $rustDesk
            && $has($html, $refreshLink)
            && ($rustDesk || $has($html, 'Remote access ', '>RustDesk setup</a>')), "Frontera $state is explained and cannot be started");
    }
    // A computer whose Frontera sessions follow the Windows screen says what that screen allows.
    foreach (['Checking Windows session.', "Frontera shows only the computer's own screen."] as $text) {
        foreach ([false, true] as $busy) {
            $html = $fronteraHead(['state' => 'waiting', 'target' => null, 'notice' => $text, 'request_open' => $busy], $rustDesk);
            head_check($has($html, '<button type="button" disabled aria-describedby="cp-frontera-state">Frontera</button>', e($text) . '</span>', 'frontera_check=1')
                && $none($html, $launch, 'Waiting for Frontera to check in', 'request is still open') && str_contains($html, $rustDeskPrimary) === $rustDesk, "The page says: $text");
        }
    }
    $html = $fronteraHead(['state' => 'unavailable', 'target' => null, 'notice' => $notAvailable], $rustDesk);
    head_check($has($html, $notAvailable . ($rustDesk ? ' Use RustDesk.' : '') . '</span>', $refreshLink), 'RustDesk is named only where it is ready');
    $notice = 'Windows is locked. You unlock it in the viewer.';
    $html = $fronteraHead(['notice' => $notice], $rustDesk);
    head_check($has($html, $launch, $notice) && substr_count($html, $launch) === 1 && substr_count($html, $notice) === 1 && $filled($html) === 1
        && str_contains($html, $rustDeskPrimary) === $rustDesk && $has($html, 'Connect with Frontera</button>', 'Refresh status</a>')
        && str_contains($html, 'You can connect with Frontera instead. ' . $notice) === !$rustDesk, 'A locked screen that may be shown has one Frontera button, and RustDesk stays first');
    head_check($has($fronteraHead(['notice' => $notice, 'request_open' => true], $rustDesk), 'A Frontera request is still open.')
        && $none($fronteraHead(['notice' => $notice, 'request_open' => true], $rustDesk), $launch), 'One request at a time there too');
    head_check($has($fronteraHead(['notice' => $notice, 'requires_id' => true], $rustDesk), $signInLabel)
        && $none($fronteraHead(['notice' => $notice, 'requires_id' => true], $rustDesk), $notice), 'and the 8 West ID sign-in comes first');
    $html = $fronteraHead(['target' => 'invalid'], $rustDesk);
    head_check($none($html, $launch) && $has($html, $notAvailable), 'An invalid target is never offered');
}
$html = $fronteraHead([], false, ['online' => false, 'canWake' => true, 'wolMac' => 'AA:BB:CC:DD:EE:FF', 'wolSender' => ['id' => 9, 'hostname' => 'CRD-SERVER']]);
head_check($has($html, 'Computer offline', '>Wake</button>') && $has($html, $refreshLink) && $none($html, $launch, $rustDeskPrimary, 'Use RustDesk.'), 'Offline, a stale ready status starts nothing and Wake stays');

// The older viewer keeps its menu.
head_check($has($fronteraHead(['version' => 1], true), 'aria-describedby="cp-frontera-state">Frontera</button>', 'Connect with Frontera instead.') && $none($fronteraHead(['version' => 1], true), 'Refresh status'), 'and its words');
$html = $fronteraHead(['version' => 1], false);
head_check($has($html, 'action="frontera.php"', 'name="action" value="connect"', 'Connect with Frontera <', '>RustDesk setup</a>') && $filled($html) === 1, 'The older viewer is the fallback from its menu');
$beforeGet = $_GET;
$beforeMethod = $_SERVER['REQUEST_METHOD'] ?? null;
$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['id' => '7', 'frontera_check' => '1'];
head_check($has($fronteraHead(['state' => 'waiting', 'target' => null], true), 'data-cp-menu open>'), 'Refresh status keeps the menu open');
$_GET = $beforeGet;
if ($beforeMethod === null) unset($_SERVER['REQUEST_METHOD']);
else $_SERVER['REQUEST_METHOD'] = $beforeMethod;


// ── the tabbed page, an administrator, online, remote access not ready ──
$html = head();
head_check($has($html, '>Set up remote access</a>', 'Run a tool', 'data-cp-tools', 'data-cp-go="actions">All tools</a>', 'data-cp-go="console">Run a command</a>',
    'data-cp-go="scripts">Run a saved script</a>', 'data-cp-go="console" data-cp-restart>Restart</a>', 'More actions'), 'The tabbed page offers Run a tool, Restart and More actions');
head_check($has($html, 'href="agent.php?id=7&amp;tab=details#rename" data-cp-go="details" data-cp-target="rename">Rename or move</a>',
    'href="agent.php?id=7&amp;tab=details#remove-computer" data-cp-go="details" data-cp-target="remove-computer">Remove this computer</a>'), 'Rename and Remove open Details on a Windows computer');
head_check($none($html, 'ep-button-primary', 'btn-primary'), 'Nothing is filled while remote access is not ready');
head_check($has($html, "Remote access isn't ready on this computer", '<li>' . e(mp_remote_reason_text('remote_service_not_running')) . '</li>', '>See how to fix it</a>',
    'href="agent.php?id=7&amp;tab=details#remote-repair" data-cp-go="details" data-cp-target="remote-repair">Repair remote access</a>'), 'The callout says why, with the next step');
head_check($has($html, '<dt>Signed in</dt><dd><span data-metric="user">maria.lopez</span>', '<dt>Up for</dt><dd><span data-metric="uptime">1h 1m</span>', '<dt>Last report</dt>', '<dt>Agent</dt><dd>1.26.0</dd>'), 'The facts are under the name');
head_check(str_starts_with($html, '<nav class="mp-crumbs" aria-label="Breadcrumb"><ol><li><a href="clients.php">Clients &amp; computers</a></li><li><span class="mp-crumb-sep" aria-hidden="true">/</span><a href="client.php?id=3">Cedar Ridge Dental</a></li></ol></nav>'),
    'The way back up is the shared trail, first');
head_check(str_contains($page, "mp_computer_head(['page' => 'agent', 'agent' => \$agent, 'platform' => \$agentPlatform,"), 'agent.php hands its facts to the shared head');

// ── no saved script: the entry is not offered; the command form still is ──
$GLOBALS['t_scripts'] = [];
$html = head();
head_check($none($html, 'Run a saved script', 'data-cp-go="scripts"') && $has($html, 'data-cp-go="console">Run a command</a>'), 'With no saved script, "Run a saved script" is not in the menu');
$GLOBALS['t_scripts'] = [['id' => 1, 'name' => 'Clear print queue', 'language' => 'powershell']];

// ── the terminal: a link in More actions, only where the page says this person may open one here ──
head_check($none(head(), 'terminal.php'), 'No terminal link unless the page says so');
$html = head(['canTerminal' => true]);
head_check($has($html, '<a href="terminal.php#computer-7">Open terminal</a>') && substr_count($html, 'terminal.php') === 1, 'One link, to the terminal page with this computer chosen');
head_check(strpos($html, 'More actions') < strpos($html, '>Open terminal</a>') && strpos($html, '>Open terminal</a>') < strpos($html, '>Rename or move</a>'), 'It is the first entry in More actions');
head_check($none($html, 'terminal_open.php', 'data-term-open'), 'The link opens nothing by itself: the session button is on the terminal page');
$GLOBALS['t_workspace'] = false;
$html = head(['canTerminal' => true]);
head_check($has($html, '<a class="ep-button" href="terminal.php#computer-7">Open terminal</a>') && $none($html, 'More actions'), 'The classic layout has it as a plain link');
$GLOBALS['t_workspace'] = true;
// what the page decides it from: the terminal page's own gate and filter, the live channel, and online
$decides = substr($page, (int)strpos($page, '$canTerminal = '), 260);
head_check(str_contains($decides, "\$canTerminal = \$isWindows && \$online && rt_enabled()\n    && mp_term_allowed_modes((string)(\$user['role'] ?? '')) !== []\n    && mp_agent_supports_capability(\$agent, 'terminal');"), 'A role that may open some shell (an administrator: the SYSTEM shell), a computer that can open a terminal, the live channel set up, and online');
// a technician may open no shell yet, so the page never offers them the link (Frank, 2026-11-15)
require_once __DIR__ . '/../lib/terminal_grant.php';
head_check(mp_term_allowed_modes('admin') === ['system'] && mp_term_allowed_modes('tech') === [], 'Only an administrator gets the terminal link; a technician gets none');
$html = head(['canTerminal' => false]);
head_check($none($html, 'terminal.php#computer-7', 'Open terminal'), 'Without canTerminal (a technician) there is no terminal link in the head');

foreach ([true, false] as $workspace) {
    $GLOBALS['t_workspace'] = $workspace;
    foreach ([null, [], [1 => [7]], [2 => [8]], [2 => [7]], [2 => ['bad']]] as $legacy) {
        $GLOBALS['t_transfer'] = $legacy === null ? [] : ['pilot_computers' => $legacy];
        $html = head();
        head_check($has($html, 'href="file_transfer.php?id=7">Files</a>') && substr_count($html, 'file_transfer.php') === 1,
            'A Windows computer offers its administrator one Files link regardless of obsolete settings');
        head_check($none(head(['isAdmin' => false]), 'file_transfer.php'), 'No Files link for a technician');
        head_check($none(head(['agentPlatform' => 'unknown', 'isWindows' => false]), 'file_transfer.php'), 'Files requires Windows');
    }
    $GLOBALS['t_transfer'] = ['enabled' => false];
    head_check($none(head(), 'file_transfer.php'), 'No Files link while switched off');
}
$GLOBALS['t_transfer'] = [];

// ── the classic layout: nothing in the head that needs the tabbed page's script ──
$GLOBALS['t_workspace'] = false;
$html = head();
head_check($none($html, 'data-cp-go', 'data-cp-menu', 'data-cp-restart', 'Run a tool', '>Restart</a>', 'More actions', 'tab='), 'The classic layout has no Run a tool, Restart or More actions, and no link to a tab');
head_check($has($html, '>Set up remote access</a>', "Remote access isn't ready on this computer", '>See how to fix it</a>', '<dt>Signed in</dt>', '<dt>Client</dt>'), 'It keeps the remote access button, the callout and the facts');
head_check($has($html, 'href="#remote-repair">Repair remote access</a>'), 'Its repair link is a place on the same page');
$html = head(['remoteDecision' => ['launch_allowed' => true]]);
head_check($has($html, 'href="remote.php?id=7" title="Connect to this computer\'s screen.">Connect</a>') && $none($html, 'cp-callout'), 'Connect is there when remote access is ready');
$html = head(['online' => false, 'canWake' => true, 'wolMac' => 'AA:BB:CC:DD:EE:FF', 'wolSender' => ['id' => 9, 'hostname' => 'CRD-SERVER']]);
head_check($has($html, '<input type="hidden" name="action" value="wol_send">', '>Wake</button>') && $none($html, 'data-cp-go', 'data-cp-menu'), 'Wake is the same one-click form');
$html = head(['agent' => ['id' => 7, 'client_id' => 3, 'client_name' => 'Cedar Ridge Dental', 'display_name' => 'Spare PC', 'hostname' => 'CRD-SPARE', 'os_name' => 'Microsoft Windows 11 Pro', 'os_version' => '', 'local_ip' => '', 'last_seen_at' => null], 'online' => false]);
head_check($has($html, '<a class="ep-button" href="remote.php?id=7">Remote access</a>', 'This computer has not reported yet.') && $none($html, 'cp-callout', 'More actions'), 'A computer that has not reported keeps its Remote access link');
$GLOBALS['t_workspace'] = true;
// the page script is the tabbed page's own: the classic layout is the one that must not depend on it
head_check(str_contains((string)file_get_contents(__DIR__ . '/../lib/agent_workspace.php'), "document.querySelectorAll('[data-cp-go]')")
    && !str_contains($page, "querySelectorAll('[data-cp-go]')"), 'The handlers for those links live in the tabbed page only, which is why the classic head has none');

// ── a computer of an unknown platform: its record is on the Overview, the tab it has ──
$html = head(['agentPlatform' => 'unknown', 'isWindows' => false, 'remoteDecision' => ['launch_allowed' => false, 'reason_codes' => ['unknown_platform']]]);
head_check($has($html, 'href="agent.php?id=7&amp;tab=overview#rename" data-cp-go="overview" data-cp-target="rename">Rename or move</a>',
    'href="agent.php?id=7&amp;tab=overview#remove-computer" data-cp-go="overview" data-cp-target="remove-computer">Remove this computer</a>'), 'Rename and Remove open the Overview on a computer of another kind');
head_check($none($html, 'tab=details', 'Run a tool', '>Restart</a>', 'cp-callout', '>Connect</a>', 'Set up remote access'), 'And it is offered nothing that needs a Windows computer');
head_check(preg_match('/\$isRestrictedPlatform\) \$WS_TAB_ALLOW = \[\'overview\', \'timeline\'\];/', $page) === 1, 'Overview is a tab such a computer has; Details is not');
head_check(preg_match('/<\?php else: \$C\[\'system\'\]\(\); \$C\[\'inventory\'\]\(\); \$C\[\'archive\'\]\(\); endif; \?>/', (string)file_get_contents(__DIR__ . '/../lib/agent_workspace.php')) === 1, 'And its rename and remove forms are on that tab');
head_check(substr_count($page, 'id="remove-computer"') === 1 && substr_count($page, 'id="rename"') === 1
    && !str_contains((string)file_get_contents(__DIR__ . '/../lib/agent_workspace.php'), 'id="remove-computer"'), 'Each of those places exists once, on the form itself, in either layout');

// ── offline, remote access not ready: the reasons are still said ──
$html = head(['online' => false, 'remoteDecision' => ['launch_allowed' => false, 'reason_codes' => ['agent_offline', 'remote_status_stale']]]);
head_check($has($html, "Remote access isn't ready on this computer", '<li>The device is not currently online.</li>', '<li>' . e(mp_remote_reason_text('remote_status_stale')) . '</li>', '>Set up remote access</a>'), 'Offline, the callout still lists the reasons');
head_check($none($html, 'Run a tool', '>Restart</a>', '<dt>Up for</dt>') && $has($html, '<dt>Last seen</dt>', 'data-cp-when'), 'And nothing that needs the computer to be on is offered');
$html = head(['remoteDecision' => ['launch_allowed' => false, 'reason_codes' => ['a', 'b', 'c', 'd', 'e']]]);
head_check(substr_count(substr($html, (int)strpos($html, '<div class="cp-callout"')), '<li>') === 5 && $has($html, '<summary>2 more reasons</summary>'), 'A long list keeps three reasons in view and the rest behind one line');

// ── a technician ──
$html = head(['isAdmin' => false]);
head_check($has($html, 'Run a tool', 'data-cp-tools', 'data-cp-go="actions">All tools</a>'), 'A technician with tools on has the tools menu');
head_check($none($html, 'Run a command', 'Run a saved script', '>Restart</a>', 'Remove this computer', 'Repair remote access', 'Rename or move') && $has($html, '>Rename</a>'), 'With nothing an administrator alone may do');
$html = head(['isAdmin' => false, 'toolsOn' => false]);
head_check($none($html, 'Run a tool', 'data-cp-tools') && $has($html, 'More actions', '>Rename</a>'), 'With tools off a technician has no tools menu');
$html = head(['isAdmin' => true, 'rdRepairAgentOk' => false]);
head_check($none($html, 'Repair remote access'), 'The repair link shows only where a repair button exists');

// ── the Mac and Linux page: the same head, with that page's own actions ──
/** The head as native_device.php prints it. The page's read-only checks are its own forms; a stand-in here. */
function native_head(array $over = []): string
{
    $c = array_replace([
        'page' => 'native', 'platform' => 'macos', 'online' => true, 'isAdmin' => true,
        'remoteDecision' => ['state' => 'blocked', 'launch_allowed' => false], 'liveUser' => 'apatel', 'liveUptime' => 90000,
        'curVer' => '0.6.0', 'system' => 'macOS Sequoia 15.7.1',
        'agent' => ['id' => 12, 'client_id' => 3, 'client_name' => 'Cedar Ridge Dental', 'display_name' => "Dr. Patel's laptop", 'hostname' => 'CRD-DR-LAPTOP',
                    'os_name' => 'macOS', 'os_version' => '15.7.1', 'local_ip' => '192.168.10.31', 'last_seen_at' => '2026-11-11 10:00:00'],
        'native' => ['url' => 'native_device.php?id=12', 'softwareCheck' => 'Check for updates',
                     'check' => static function (string $op, string $label): void { echo '<form data-check="' . $op . '"><button>' . e($label) . '</button></form>'; }],
    ], $over);
    ob_start();
    mp_computer_head($c);
    return (string)ob_get_clean();
}
$html = native_head();
foreach (['macos', 'linux'] as $platform) {
    head_check($none(native_head(['platform' => $platform, 'canFiles' => true]), 'file_transfer.php'), 'No Files link on Mac or Linux');
}
head_check(str_starts_with($html, '<nav class="mp-crumbs" aria-label="Breadcrumb">') && $has($html, '<a href="client.php?id=3">Cedar Ridge Dental</a>', 'Dr. Patel&#039;s laptop', '<span class="ep-presence is-online"><i></i>Online</span>'),
    'The Mac page has the same trail, name and presence');
head_check($has($html, '<dt>Signed in</dt><dd><span data-metric="user">apatel</span>', '<dt>System</dt><dd>macOS Sequoia 15.7.1</dd>', '<dt>Address</dt><dd>192.168.10.31</dd>',
    '<dt>Up for</dt><dd><span data-metric="uptime">1d 1h</span>', '<dt>Last report</dt>', '<dt>Agent</dt><dd>0.6.0</dd>'), 'And the same facts, from what that page knows');
head_check($has($html, '<details class="ep-actions-menu cp-menu" data-ep-menu>', 'Run a tool', '<form data-check="diagnostics"><button>Run health check</button></form>',
    '<form data-check="package_scan"><button>Check for updates</button></form>', '<form data-check="services"><button>Refresh service list</button></form>',
    'data-ep-open="logs">Collect recent logs</button>', 'data-ep-open="processes">View running processes</button>', 'data-ep-open="command">Run a script</button>',
    'data-ep-open="service_control">Manage a service</button>', 'data-ep-open="agent_update">Update Milepost agent</button>'), 'Run a tool: the read-only checks, then the review drawers');
head_check(strpos($html, 'Run health check') < strpos($html, 'Check for updates') && strpos($html, 'Refresh service list') < strpos($html, 'Collect recent logs'), 'Checks first, drawers after');
head_check($has($html, '<button type="button" class="ep-button" data-ep-open="reboot">Restart</button>', 'More actions',
    '<a href="native_device.php?id=12&amp;tab=details#rename">Rename</a>', '<a href="native_device.php?id=12&amp;tab=details#remove-computer">Remove this computer</a>',
    'data-ep-open="westy">Ask Westy</button>'), 'Restart opens its drawer; More actions holds the record and Westy');
head_check($none($html, 'data-cp-go', 'data-cp-menu', 'agent.php', 'Manage this Mac', 'wol_send', 'cp-callout', 'Run a command', 'terminal.php', '<form method="post"', 'Revoke access'),
    'Nothing from the Windows page, no form of its own in the head, and no Revoke on a Mac');
head_check($has($html, '<a class="ep-button" href="remote.php?id=12">Remote access</a>') && $none($html, 'btn-primary', 'ep-button-primary', '>Connect'), 'A Mac not ready: a quiet link to its remote page, nothing filled');
head_check($has(native_head(['remoteDecision' => ['state' => 'ready', 'launch_allowed' => true]]), 'class="btn-primary ep-button ep-button-primary" href="remote.php?id=12" title="Connect to this computer\'s screen.">Connect</a>'), 'Connect from the central decision');
head_check($has(native_head(['remoteDecision' => ['state' => 'attended', 'launch_allowed' => false, 'attended_launch_allowed' => true]]), '>Connect (attended)</a>'), 'Connect (attended) when only an attended session is allowed');
head_check($has(native_head(['remoteDecision' => ['state' => 'verification_required', 'launch_allowed' => false]]), 'title="Finish remote-access verification for this Mac.">Remote setup</a>'), 'Remote setup while verification is due');
// Linux: no remote access, and Revoke access for an administrator
$html = native_head(['platform' => 'linux', 'system' => 'Ubuntu 24.04.3 LTS', 'remoteDecision' => ['state' => 'blocked', 'launch_allowed' => false, 'reason_codes' => ['unsupported_platform']]]);
head_check($none($html, 'remote.php', 'Connect') && $has($html, '<a href="native_device.php?id=12&amp;tab=details#revoke-access">Revoke access</a>', '<dt>System</dt><dd>Ubuntu 24.04.3 LTS</dd>'), 'Linux: no remote access, Revoke access in More actions');
head_check($has(native_head(['platform'=>'linux', 'canTerminal'=>true]), 'href="terminal.php#computer-12">Open terminal</a>'), 'a ready Linux admin has a link to the selected terminal card');
$terminalNote = ['platform' => 'linux', 'terminalWhy' => 'Terminal: needs an update. This computer has <version>.'];
$html = native_head($terminalNote);
head_check($has($html, e($terminalNote['terminalWhy'])) && $none($html, '<version>', 'Open terminal'), 'the terminal explanation is escaped in place of the link');
foreach ([['isAdmin' => false], ['platform' => 'macos'], ['canTerminal' => true]] as $over) {
    head_check($none(native_head($over + $terminalNote), 'Terminal:'), 'only a Linux administrator without the link sees a reason');
}
foreach ([['isAdmin'=>false], ['online'=>false], ['platform'=>'macos'], ['canTerminal'=>false]] as $over) {
    head_check($none(native_head($over + ['platform'=>'linux', 'canTerminal'=>true]), 'terminal.php'), 'only an online capable Linux computer offers its administrator the terminal');
}
// a technician: the checks, the read-only drawers, Rename and Westy; nothing an administrator alone may do
$html = native_head(['platform' => 'linux', 'isAdmin' => false]);
head_check($has($html, 'Run health check', 'Collect recent logs', 'View running processes', '#rename">Rename</a>', 'Ask Westy')
    && $none($html, 'Run a script', 'Manage a service', 'Update Milepost agent', '>Restart</button>', 'Remove this computer', 'Revoke access'), 'A technician has no administrator entries');
// offline: no Restart and no uptime; never seen: says so
$html = native_head(['online' => false]);
head_check($none($html, '>Restart</button>', '<dt>Up for</dt>') && $has($html, '<dt>Last seen</dt>', '<span class="ep-presence"><i></i>Offline</span>'), 'Offline: no Restart, no uptime');
$html = native_head(['online' => false, 'liveUptime' => null, 'agent' => ['id' => 12, 'client_id' => 3, 'client_name' => 'Cedar Ridge Dental', 'display_name' => '', 'hostname' => 'NEW-MAC', 'os_name' => '', 'os_version' => '', 'local_ip' => '', 'last_seen_at' => null]]);
head_check($has($html, 'NEW-MAC', 'This computer has not reported yet.', '<dt>Address</dt><dd>Not reported</dd>'), 'A Mac that has not reported: its host name, and says so');
// the page wires it: the head first in the workspace, the decision read with the tenant boundary
$nativeLib = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../lib/native_workspace.php'));
$nativePage = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../lib/native_page.php'));   // the page's reads (P16 slice 5)
head_check(str_contains($nativeLib, "mp_computer_head(['page' => 'native', 'agent' => \$agent,") && !str_contains($nativeLib, 'ep-breadcrumb') && !str_contains($nativeLib, '<header class="ep-heading">'), 'The Mac and Linux page prints the shared head and no head of its own');
head_check(str_contains($nativePage, 'mp_remote_access_decision($agent, mp_remote_latest_receipt(db(), tenant_require(), $id), agent_is_online($agent))') && str_contains($nativePage, "if (\$platform === 'macos') {"), 'Connect on a Mac comes from the central decision, read within the tenant');

echo "Computer page head: $checks checks passed\n";
