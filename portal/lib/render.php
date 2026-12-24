<?php
/** Shared HTML layout + small view helpers for the dashboard. */
declare(strict_types=1);
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/alerts.php';
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/remote_readiness.php';
require_once __DIR__ . '/suite_managed_provider.php';
require_once __DIR__ . '/tenant_branding.php';
require_once __DIR__ . '/settings_access.php';
require_once __DIR__ . '/screens.php';   // the one list of screens: the rail, its groups, its lit item, search's pages

/** Cache-busting version for static assets: defined in asset_version.php, hand-bumped on css/js changes. */
require_once __DIR__ . '/asset_version.php';

/**
 * Technician Workspace (Phase 5.1) UI switch — DEFAULT ON since the Phase 5.1 completion sprint.
 *
 * The Workspace is a PRESENTATION shell (tabs over the same closures, same data, same server-side
 * permission gates); enabling it activates no automation, schedule, AI, or unattended execution.
 * The config key remains an operator KILL-SWITCH: 'workspace' => ['enabled' => false] forces the
 * classic stacked layout, and turning it OFF is always honored. A missing block/key — or a malformed
 * non-array value, which cannot express intent — renders the Workspace (the product default).
 * $w is injectable for tests; null reads cfg('workspace') (cfg() reads only TOP-LEVEL keys).
 */
function workspace_enabled(?array $w = null): bool
{
    if ($w === null) {
        $cfg = cfg('workspace', []);
        $w = is_array($cfg) ? $cfg : [];
    }
    if (array_key_exists('enabled', $w)) return !empty($w['enabled']);
    return true;   // Phase 5.1: DEFAULT ON — only an explicit enabled=false opts out
}

/** Online if seen within 2.5x its heartbeat interval. */
function agent_is_online(array $a): bool
{
    if (empty($a['last_seen_at'])) return false;
    $hb = max(30, (int)($a['heartbeat_secs'] ?: 60));
    return (time() - strtotime($a['last_seen_at'] . ' UTC')) <= $hb * 2.5;
}

/** Polling status plus additive real-time presence, shared by fleet and client dashboards. */
function agent_is_online_with_presence(array $agent, array $presence): bool
{
    $live = $presence[(int)($agent['id'] ?? 0)] ?? null;
    return ($live !== null && !empty($live['online'])) || agent_is_online($agent);
}

/** Render the shared patch-state language without exposing the stored patch payload. */
function render_agent_patch_state(
    ?array $patch,
    bool $patchActive,
    bool $compact = false,
    bool $showUnavailable = true
): void
{
    if ($patch !== null) {
        $pending = (int)($patch['pending_count'] ?? 0);
        $critical = (int)($patch['critical_count'] ?? 0);
        if ($critical > 0) {
            echo '<span class="tag tag-sev-critical" title="' . $critical
                . ' critical/security updates pending">' . $critical
                . ($compact ? '' : ' critical') . '</span>';
        } elseif ($pending > 0) {
            echo '<span class="tag tag-sev-warning" title="' . $pending
                . ' updates pending">' . $pending . ($compact ? '' : ' pending') . '</span>';
        } elseif ((int)($patch['reboot_pending'] ?? 0) === 1) {
            echo '<span class="tag tag-sev-warning" title="Restart needed to finish updates">reboot</span>';
        } else {
            echo '<span class="tag tag-st-resolved" title="' . ($compact ? 'up to date' : 'Up to date') . '">&#10003;'
                . ($compact ? '' : ' up to date') . '</span>';
        }
    } elseif ($patchActive) {
        echo '<span class="tag" title="No update scan reported yet — update status unknown">no scan</span>';
    } elseif ($showUnavailable) {
        echo '<span class="muted small">Not available</span>';
    }
}

/**
 * Render only the already-authorized existing agent-detail or Remote In destinations.
 *
 * The shared readiness helper is authoritative for every surface. A caller may pass the
 * latest tenant-scoped verification receipt explicitly; list surfaces attach the same
 * receipt to `_remote_receipt` so this renderer remains convenient without ever querying.
 */
function render_agent_operator_action(array $agent, bool $online, ?array $receipt = null): void
{
    $agentId = (int)($agent['id'] ?? 0);
    if ($receipt === null && isset($agent['_remote_receipt']) && is_array($agent['_remote_receipt'])) {
        $receipt = $agent['_remote_receipt'];
    }
    $remote = mp_remote_access_decision($agent, $receipt, $online);
    if (!empty($remote['launch_allowed'])) {
        ?><a class="btn-sm btn-primary" href="remote.php?id=<?= $agentId ?>" title="Connect to this computer's screen.">Connect</a><?php
    } elseif (mp_agent_platform($agent) === 'macos' && !empty($remote['attended_launch_allowed'])) {
        // Attended only: the remote page withholds every credential and the person at the Mac accepts.
        ?><a class="btn-sm btn-primary" href="remote.php?id=<?= $agentId ?>" title="Connect with the person at this Mac. They click Accept in RustDesk.">Connect</a><?php
    } elseif (mp_agent_platform($agent) === 'macos'
        && (($remote['state'] ?? 'blocked') === 'verification_required'
            || !empty($remote['credential_entry_allowed']))) {
        ?><a class="btn-sm btn-ghost" href="remote.php?id=<?= $agentId ?>" title="Finish remote-access verification for this Mac.">Set&nbsp;up</a><?php
    } else {
        ?><a class="btn-sm btn-ghost" href="agent.php?id=<?= $agentId ?>">View&nbsp;details</a><?php
    }
}

/**
 * Plain-language display label for a job type (display only — data values stay raw).
 * Mirrors JOB_LABELS in assets/js/app.js: change both together.
 */
function mp_job_type_label(string $type): string
{
    static $map = [
        'patch_scan' => 'Windows Update scan', 'patch_install' => 'Install updates',
        'winget_upgrade' => 'App upgrades', 'winget_install' => 'Install app', 'winget_scan' => 'App inventory scan',
        'rustdesk_refresh' => 'Remote-access repair', 'agent_update' => 'Milepost agent update',
        'powershell' => 'PowerShell command', 'cmd' => 'Command Prompt command', 'restart' => 'Restart computer',
        'message' => 'Message to user', 'script' => 'Saved script',
        'file_push' => 'Send a file', 'file_pull' => 'Get a file',
        'computer_rename' => 'Rename this PC',
    ];
    return $map[$type] ?? str_replace('_', ' ', $type);
}

/** Title-case display label for a job status (CSS classes keep the raw value: tag-done, tag-error, …). */
function mp_job_status_label(string $status): string
{
    static $map = ['queued' => 'Queued', 'running' => 'Running', 'done' => 'Done', 'error' => 'Failed', 'expired' => 'Expired'];
    return $map[$status] ?? $status;
}

function time_ago(?string $utc): string
{
    if (!$utc) return 'never';
    $diff = time() - strtotime($utc . ' UTC');
    if ($diff < 0) $diff = 0;
    if ($diff < 60)    return $diff . 's ago';
    if ($diff < 3600)  return floor($diff / 60) . 'm ago';
    if ($diff < 86400) return floor($diff / 3600) . 'h ago';
    return floor($diff / 86400) . 'd ago';
}

/**
 * Small inline SVG icon set for the navigation (stroke-based, currentColor, no external assets).
 * Icons are decorative only (aria-hidden); the link text remains the accessible name.
 */
function mp_nav_icon(string $name): string
{
    $paths = [
        'home'     => '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/>',
        'reports'  => '<path d="M4 20V12h3v8M10.5 20V4h3v16M17 20V8h3v12"/>',
        'settings' => '<path d="m9 3-.6 3-2.8 1-2.3-1.1L1.8 8.5l2.2 2v3l-2.2 2 1.5 2.6 2.8-.9L8.5 19l.5 2h6l.5-2 2.4-1.8 2.8.9 1.5-2.6-2.2-2v-3l2.2-2-1.5-2.6L18 7l-2.8-1L15 3z"/><circle cx="12" cy="12" r="3"/>',
        'dashboard' => '<rect x="3" y="3" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="2"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="2"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2"/>',
        'queue'     => '<path d="M4 6h12M4 12h16M4 18h9"/><path d="M19.5 16.5l1.5 1.5 3-3" transform="translate(-4 0)"/>',
        'alerts'    => '<path d="M12 4a5.5 5.5 0 0 0-5.5 5.5c0 4.2-1.6 5.6-2.3 6.5h15.6c-.7-.9-2.3-2.3-2.3-6.5A5.5 5.5 0 0 0 12 4z"/><path d="M10 19a2 2 0 0 0 4 0"/>',
        'updates'   => '<path d="M12 3v10"/><path d="M8 9.5 12 13.5 16 9.5"/><path d="M4 15v3a3 3 0 0 0 3 3h10a3 3 0 0 0 3-3v-3"/>',
        'network'   => '<circle cx="12" cy="5" r="2.4"/><circle cx="5" cy="19" r="2.4"/><circle cx="19" cy="19" r="2.4"/><path d="M10.9 7.1 6.2 16.8M13.1 7.1l4.7 9.7M7.4 19h9.2"/>',
        'software'  => '<rect x="3.5" y="3.5" width="17" height="17" rx="3.5"/><path d="M3.5 9h17M9 20.5V9"/>',
        'clients'   => '<path d="M4 20.5V6a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v14.5"/><path d="M14 10h4a2 2 0 0 1 2 2v8.5"/><path d="M2.5 20.5h19"/><path d="M7.5 8h2M7.5 12h2M7.5 16h2"/>',
        'deploy'    => '<rect x="3" y="4" width="18" height="12" rx="2.5"/><path d="M12 8v4M10 10h4"/><path d="M8.5 20h7M12 16v4"/>',
        'mobile'    => '<rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M10.5 18h3"/>',
        'fixes'     => '<path d="M14.5 6.5a4.2 4.2 0 0 0-5.8 5L4 16.2a2 2 0 1 0 2.8 2.8l4.7-4.7a4.2 4.2 0 0 0 5-5.8L13.7 11l-2.7-2.7 3.5-1.8z"/>',
        'assistant' => '<path d="M12 3l1.7 4.6L18 9.3l-4.3 1.7L12 15.6l-1.7-4.6L6 9.3l4.3-1.7z"/><path d="M18.5 15l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
        'users'     => '<circle cx="9" cy="8" r="3.2"/><path d="M3.5 20c.6-3.4 2.8-5 5.5-5s4.9 1.6 5.5 5"/><circle cx="17" cy="9" r="2.4"/><path d="M15.8 15.2c2.3.2 4.1 1.6 4.7 4.3"/>',
        'policies'  => '<path d="M12 3l7.5 3v5.2c0 4.6-3 8.1-7.5 9.8-4.5-1.7-7.5-5.2-7.5-9.8V6z"/><path d="M8.8 12l2.2 2.2 4.2-4.4"/>',
        'security'  => '<path d="M12 3l7.5 3v5.2c0 4.6-3 8.1-7.5 9.8-4.5-1.7-7.5-5.2-7.5-9.8V6z"/><path d="M9 12h6M12 9v6"/>',
        'noc'       => '<path d="M3 12h4l2.5-6 4 12 2.5-6h5"/>',
        'baseline'  => '<path d="M3 17c3-6 6-6 9 0s6 6 9 0"/><path d="M3 8h18" stroke-dasharray="2.5 2.5"/>',
        'audit'     => '<path d="M7 3.5h8.5a2 2 0 0 1 2 2V20.5H7a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z"/><path d="M8.5 8h6M8.5 11.5h6M8.5 15h3.5"/>',
        'tenants'   => '<path d="M3.5 20.5V6a1.5 1.5 0 0 1 1.5-1.5h5A1.5 1.5 0 0 1 11.5 6v14.5"/><path d="M11.5 20.5V11a1.5 1.5 0 0 1 1.5-1.5h6A1.5 1.5 0 0 1 20.5 11v9.5"/><path d="M6 8h2.5M6 11.5h2.5M6 15h2.5M14.5 13h3.5M14.5 16.5h3.5"/>',
        // One icon per rail item: no two destinations a person can see at once share a picture.
        'computers' => '<rect x="4.5" y="5" width="15" height="10.5" rx="2"/><path d="M2.5 19h19"/>',
        'alert'     => '<path d="M12 4.5 3.5 19h17z"/><path d="M12 10v4.2M12 16.7v.3"/>',
        'script'    => '<path d="M8.5 8 4.5 12l4 4M15.5 8l4 4-4 4M13.2 6l-2.4 12"/>',
        'brand'     => '<rect x="3.5" y="4.5" width="17" height="15" rx="3"/><circle cx="9" cy="10" r="1.8"/><path d="m5 17.5 4.5-4.5 3 3 2.5-2.5 4 4"/>',
        'tune'      => '<path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="17" r="2"/>',
        'person'    => '<circle cx="12" cy="8.5" r="3.5"/><path d="M5 20c.8-3.8 3.5-5.5 7-5.5s6.2 1.7 7 5.5"/>',
        'help'      => '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 0 1 5 .3c0 1.9-2.5 2.1-2.5 4.2M12 16.5h.01"/>',
        'search'    => '<circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/>',
        'keys'      => '<rect x="2.5" y="6" width="19" height="12" rx="2"/><path d="M6 10h.01M9.5 10h.01M13 10h.01M16.5 10h.01M8 14.5h8"/>',
    ];
    $d = $paths[$name] ?? '';
    return '<svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $d . '</svg>';
}

/** The open/closed mark on a rail group. Decorative: the <summary> itself is the control. */
function mp_nav_chevron(): string
{
    return '<svg class="nav-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m7 10 5 5 5-5"/></svg>';
}

/**
 * Which nav item the current request belongs to (deep pages highlight their parent section),
 * so the navigation always answers "where am I?". Returns a public/*.php basename.
 *
 * A rail item lights itself; any other screen lights the nearest rail item up its chain of parents in
 * the one list of screens (mp_screens(), lib/screens.php). tests/repo/navigation_map.test.js fails when
 * a screen has no place. This decides only which link is highlighted; it is never an access check.
 */
function mp_nav_active(): string
{
    return mp_screen_rail_item(basename((string)($_SERVER['SCRIPT_NAME'] ?? '')));
}

/**
 * The account menu beside the app drawer (the shared w365 placement contract): who you are,
 * Settings, eligible workspaces, and Sign out. It replaces the
 * identity block and the Sign out button that used to sit at the bottom of the sidebar, so identity
 * lives in the same place in every 8 West IT 365 app: top right, after the squares.
 *
 * WHO. With a suite session the menu shows the 8 West ID identity — the token's `name`, `email` and
 * the `8west:avatar` picture — so a person sees the same name and picture in every suite app (the
 * w365 identity rule). A local Milepost login shows the Milepost account name and a letter mark.
 *
 * THE PICTURE. 8 West ID serves avatars from https://id.8westit.com, which Milepost's CSP allows in
 * img-src (the same allowance Logbook, Cloudline and Control Panel carry). Only that origin or a
 * same-origin path is ever rendered; anything else falls back to the initials. Pages that answer
 * with the stricter self-only policy ($allowRemoteAvatar = false) render the initials too, so a
 * secret-bearing response never references another host.
 */
function mp_account_menu(array $u, bool $allowRemoteAvatar = true): void
{
    $hasSuite = array_key_exists('suite_products', $_SESSION ?? []);
    $suiteName = $hasSuite ? trim((string)($_SESSION['suite_name'] ?? '')) : '';
    $suiteEmail = $hasSuite ? trim((string)($_SESSION['suite_email'] ?? '')) : '';
    $localName = trim((string)(($u['full_name'] ?? '') ?: ($u['username'] ?? '')));
    $name = $suiteName !== '' ? $suiteName : $localName;
    $initials = mp_name_initials($name);
    $role = (string)($u['role'] ?? '');
    $roleLabel = mp_settings_role_label($role);
    $currentPage = basename($_SERVER['SCRIPT_NAME'] ?? '');
    $secondary = $suiteEmail !== '' ? $suiteEmail : (string)($u['username'] ?? '');
    $avatar = $hasSuite ? (string)($_SESSION['suite_avatar'] ?? '') : '';
    $avatarUsable = $allowRemoteAvatar && $avatar !== ''
        && (str_starts_with($avatar, 'https://id.8westit.com/') || preg_match('~^(?![a-z][a-z0-9+.-]*:)(?!//)~i', $avatar) === 1);
    ?>
    <div class="w365-anchor" data-w365-account>
      <button type="button" class="w365-account-btn" data-w365-account-button aria-haspopup="menu" aria-expanded="false"
              aria-controls="w365-account-menu" aria-label="Account menu for <?= e($name) ?>">
        <?php if ($avatarUsable): ?><img class="w365-avatar" src="<?= e($avatar) ?>" alt="" width="32" height="32" referrerpolicy="no-referrer"><?php else: ?><span class="w365-avatar" aria-hidden="true"><?= e($initials) ?></span><?php endif; ?>
        <span class="w365-account-name"><?= e($name) ?></span>
        <svg viewBox="0 0 10 10" aria-hidden="true" focusable="false"><path d="M1 3l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
      </button>
      <div class="w365-menu" id="w365-account-menu" data-w365-account-menu role="menu" hidden>
        <div class="w365-menu-who"><strong><?= e($name) ?></strong><span><?= e($secondary) ?><?= $roleLabel !== '' ? ' · ' . e($roleLabel) : '' ?></span></div>
        <div class="w365-menu-group" role="group" aria-label="Personal">
          <div class="w365-menu-label">Personal</div>
          <a class="w365-menu-item" role="menuitem" href="<?= $hasSuite ? 'https://id.8westit.com/settings.php' : 'account.php' ?>"<?= !$hasSuite && $currentPage === 'account.php' ? ' aria-current="page"' : '' ?>><?= $hasSuite ? 'Settings' : 'My preferences' ?><?php if ($hasSuite): ?><span class="w365-menu-hint">In 8 West ID</span><?php endif; ?></a>
        </div>
        <?php if (in_array($role, ['admin','tech'], true)): ?>
        <div class="w365-menu-group" role="group" aria-label="Workspaces">
          <div class="w365-menu-label">Workspaces</div>
          <a class="w365-menu-item" role="menuitem" href="work_queue.php"<?= $currentPage === 'work_queue.php' ? ' aria-current="page"' : '' ?>>Needs attention<span class="w365-menu-hint">Today's work</span></a>
          <?php if ($role === 'admin'): ?><a class="w365-menu-item" role="menuitem" href="msp_settings.php"<?= $currentPage === 'msp_settings.php' ? ' aria-current="page"' : '' ?>>MSP settings<span class="w365-menu-hint">Current MSP</span></a><?php endif; ?>
        </div>
        <?php endif; ?>
        <?php if ($role === 'admin' && (int)($u['tenant_id'] ?? 0) === 1): ?><div class="w365-menu-group" role="group" aria-label="Platform"><div class="w365-menu-label">Platform</div><a class="w365-menu-item" role="menuitem" href="tenants.php"<?= $currentPage === 'tenants.php' ? ' aria-current="page"' : '' ?>>Platform operations<span class="w365-menu-hint">House platform administrators</span></a></div><?php endif; ?>
        <hr class="w365-menu-sep">
        <a class="w365-menu-item" role="menuitem" href="logout.php">Sign out</a>
      </div>
    </div>
    <?php
}

/** Initials for the letter mark: first letters of the first and last word, one letter for one word. */
function mp_name_initials(string $name): string
{
    $parts = preg_split('/\s+/', trim($name)) ?: [];
    $parts = array_values(array_filter($parts, static fn (string $p): bool => $p !== ''));
    if ($parts === []) {
        return '?';
    }
    $first = mb_substr($parts[0], 0, 1);
    $last = count($parts) > 1 ? mb_substr($parts[count($parts) - 1], 0, 1) : '';
    return mb_strtoupper($first . $last);
}

/**
 * The way back up to the page this one is part of: one link per level, from the rail item down to the
 * parent ("Clients & computers / Harbor Dental"). The current page is not a link here; it is the title
 * under the trail. Labels and addresses are given as plain text and escaped here. An empty list prints
 * nothing.
 *
 * A level links up to a page on this site, so its address must be a relative path ("client.php?id=5").
 * A level whose address has a scheme ("javascript:", "https:"), names another host ("//"), starts at the
 * root or with a backslash, or holds a space or control character (which a browser strips before reading
 * it) is left out.
 *
 * @param list<array{0:string,1:string}> $crumbs [label, href] pairs
 */
function mp_crumbs(array $crumbs): string
{
    $items = '';
    foreach ($crumbs as $crumb) {
        if (!is_array($crumb) || !isset($crumb[0], $crumb[1]) || (string)$crumb[0] === '' || (string)$crumb[1] === '') continue;
        $href = (string)$crumb[1];
        // a colon before the first / ? or # is a scheme
        if (preg_match('/[\x00-\x20\x7F\\\\]/', $href) === 1 || $href[0] === '/'
            || str_contains((string)preg_split('~[/?#]~', $href, 2)[0], ':')) continue;
        $items .= '<li>' . ($items !== '' ? '<span class="mp-crumb-sep" aria-hidden="true">/</span>' : '')
            . '<a href="' . e($href) . '">' . e((string)$crumb[0]) . '</a></li>';
    }
    return $items === '' ? '' : '<nav class="mp-crumbs" aria-label="Breadcrumb"><ol>' . $items . '</ol></nav>';
}

/**
 * The one page head (DESIGN.md, "Page head"): the way back up, the page's name as its one h1, one line
 * under it, and the page's own controls. app.js decides whether the controls fit beside the title or go
 * under it; this prints the markup that script expects, so the page reads right before it runs.
 *
 * $o keys, all optional:
 *  - crumbs:  [label, href] pairs for mp_crumbs()
 *  - summary: the one plain-text line under the title (escaped here)
 *  - note:    callable that prints anything else that belongs under the title (a tag, a richer line)
 *  - actions: callable that prints the page's own buttons and links
 *  - id:      an id for the h1, for a section that is labelled by the page title
 *  - class:   more classes for the head, for a page stylesheet's own rules (letters, digits, - and _)
 *
 * The title, the summary and the crumbs are plain text: nothing given to this function is printed as
 * markup except what the two callables print themselves.
 */
function mp_page_head(string $title, array $o = []): void
{
    $id = (string)($o['id'] ?? '');
    $summary = (string)($o['summary'] ?? '');
    $class = trim((string)preg_replace('/[^A-Za-z0-9_ -]/', '', (string)($o['class'] ?? '')));
    echo '<div class="page-head', $class !== '' ? ' ' . $class : '', '"><div class="page-head-copy">',
        mp_crumbs(is_array($o['crumbs'] ?? null) ? $o['crumbs'] : []),
        '<h1', $id !== '' ? ' id="' . e($id) . '"' : '', '>', e($title), '</h1>';
    if ($summary !== '') echo '<p class="page-sub">', e($summary), '</p>';
    if (is_callable($o['note'] ?? null)) ($o['note'])();
    echo '</div>';
    if (is_callable($o['actions'] ?? null)) {
        echo '<div class="page-head-actions">';
        ($o['actions'])();
        echo '</div>';
    }
    echo '</div>';
}

/**
 * One row of tabs for screens that belong together: each screen in the group shows the same row, with
 * its own tab marked, so the screens read as one place and each is one click from the others. Every tab
 * is a link, so Back, a new browser tab and a bookmark all work. A tab that is a part of this same page
 * (Scripts and fixes' own four) carries its key as data-tab, for the page's script; a tab that is another
 * page has no key and is marked by its address.
 *
 * Each tab is [label, href, count, key]; the count and the key may be left out or null. Labels are plain
 * text, escaped here; a count is a whole number shown quietly after the label. An address must be a
 * relative path, as for mp_crumbs(), or the tab is left out. $current is this page's key or address. A
 * row of fewer than two tabs is no row and prints nothing.
 *
 * Which tabs a reader is offered is the caller's (mp_tab_family()), under the same conditions as the
 * rail, so the row never offers a page that refuses its reader. It decides no access: every page keeps
 * its own sign-in and role check.
 *
 * @param list<array{0:string,1:string,2?:?int,3?:?string}> $tabs
 * @param string $label what the row is, for assistive technology ("Scripts and fixes")
 * @param string $class more classes for the row (letters, digits, - and _), for a page stylesheet's rules
 */
function mp_tabs(string $label, array $tabs, string $current, string $class = ''): string
{
    $links = [];
    foreach ($tabs as $tab) {
        if (!is_array($tab) || !isset($tab[0], $tab[1]) || (string)$tab[0] === '' || (string)$tab[1] === '') continue;
        $href = (string)$tab[1];
        if (preg_match('/[\x00-\x20\x7F\\\\]/', $href) === 1 || $href[0] === '/'
            || str_contains((string)preg_split('~[/?#]~', $href, 2)[0], ':')) continue;   // as mp_crumbs()
        $key = (string)($tab[3] ?? '');
        $on = $key !== '' ? $key === $current : $href === $current;
        $count = isset($tab[2]) && is_int($tab[2]) ? ' <small>' . $tab[2] . '</small>' : '';
        $links[] = '<a class="seg-btn' . ($on ? ' is-on' : '') . '" href="' . e($href) . '"'
            . ($key !== '' ? ' data-tab="' . e($key) . '"' : '') . ($on ? ' aria-current="page"' : '') . '>'
            . e((string)$tab[0]) . $count . '</a>';
    }
    if (count($links) < 2) return '';
    $class = trim((string)preg_replace('/[^A-Za-z0-9_ -]/', '', $class));
    return '<nav class="seg mp-tabs' . ($class !== '' ? ' ' . $class : '') . '" aria-label="' . e($label) . '">'
        . implode('', $links) . '</nav>';
}

/**
 * The groups of screens that share a row of tabs, for mp_tabs(), with what each reader is offered.
 * A tab is listed only for a reader the rail would show that page to, or that the page itself lets in:
 * Approvals, Compliance packs and every Policies tab to administrators; Protection, Westy and Script
 * assistant to administrators and technicians; Platform operations to the house's administrators. An
 * unknown group is no tabs.
 *
 * - scripts:    Scripts and fixes' own four parts (in automation.php, by key), Script assistant, Approvals
 * - health:     Health board now (noc.php) and its unusual behaviour (baselines.php)
 * - policies:   Policies' three parts and the rules one computer gets (policy_preview.php)
 * - platform:   the MSPs this Milepost serves and its email delivery
 * - westy:      Westy's overview, troubleshooting, and the alert queue while one is open to this reader
 * - reports:    the clients' reports, and their compliance packs while that feature is on
 * - protection: Protection's own parts (in bitdefender.php, by key, for one client or all) and its
 *               detailed reports (security.php), named for whose Bitdefender account they cover
 * - updates:    Updates' own three parts (in patches.php, by key): every client's status, the update
 *               plans and the update rules
 * - client:     one client's own pages (audit D, D7): its computers (client.php), its alerts and its
 *               updates (the cross-client lists, opened on this client by the client filter), its network
 *               monitoring and its monitoring settings to administrators, its Protection to administrators
 *               and technicians, its report, and its compliance pack to administrators while that feature
 *               is on. Each is offered exactly where the page's link was before, and every page keeps its
 *               own check. No client, no tabs.
 *
 * $context holds what only the page knows, never who may see a tab: 'queue', the id of the alert queue
 * this reader may open now (westy_queue_open_for()); 'compliance', true while compliance packs are
 * turned on; 'client', the client Protection is showing (0 or absent for all clients), or the client
 * whose pages the client group is; 'provider', the signed-in MSP's own name; 'threats', true while threats
 * are read from Bitdefender (mp_bd_incidents_config()); 'detections', true while its events are
 * (mp_bd_events_config()).
 *
 * @param array<string,int> $counts a quiet number for a tab, by its key or address
 * @param array{queue?:?string,compliance?:bool,client?:int,provider?:string,threats?:bool,detections?:bool} $context
 */
function mp_tab_family(string $group, array $u, array $counts = [], array $context = []): array
{
    $admin = ($u['role'] ?? '') === 'admin';
    $staff = in_array($u['role'] ?? '', ['admin', 'tech'], true);
    $queue = is_string($context['queue'] ?? null) ? $context['queue'] : '';
    $client = is_int($context['client'] ?? null) && $context['client'] > 0 ? $context['client'] : 0;
    $protection = static fn(string $key): string => 'bitdefender.php?' . http_build_query(['tab' => $key, 'client_id' => $client]);
    $tabs = match ($group) {
        'scripts' => array_merge([
            ['Runs by itself', 'automation.php', null, 'runs'],
            ['Fix library', 'automation.php?tab=library', null, 'library'],
            ['Activity', 'automation.php?tab=activity', null, 'activity'],
            ['Safety checks', 'automation.php?tab=safety', null, 'safety'],
        ], $staff ? [['Script assistant', 'automation_assistant.php']] : [],   // automation_assistant.php lets in staff only
            $admin ? [['Script runs', 'script_runs.php'], ['Approvals', 'automation_approvals.php']] : []),
        'health' => [['Now', 'noc.php'], ['Unusual behaviour', 'baselines.php']],
        'policies' => $admin ? [
            ['Groups', 'policies.php?tab=groups'],
            ['Rule sets', 'policies.php?tab=policies'],
            ['Assignments', 'policies.php?tab=assignments'],
            ['Rules for a computer', 'policy_preview.php'],
        ] : [],
        'platform' => $admin && mp_settings_platform($u) ? [['MSPs', 'tenants.php'], ['Email delivery', 'email_test.php']] : [],
        'westy' => $staff ? array_merge([['Overview', 'westy.php'], ['Troubleshooting', 'westy_diag.php']],
            $queue !== '' ? [['Alert queue', 'westy_queue.php?id=' . rawurlencode($queue)]] : []) : [],
        'reports' => array_merge([['Client reports', 'reports.php']],
            $admin && ($context['compliance'] ?? false) === true ? [['Compliance packs', 'reports.php?view=compliance']] : []),
        'protection' => $staff ? [   // the keys and labels are MP_BD_WORKSPACE_TABS (lib/bitdefender_workspace.php)
            ['Computers', $protection('computers'), null, 'computers'],
            ...(($context['threats'] ?? false) === true ? [['Threats', $protection('threats'), null, 'threats']] : []),
            ...(($context['detections'] ?? false) === true ? [['Detections', $protection('detections'), null, 'detections']] : []),
            ['Packages', $protection('products'), null, 'products'],
            ['Install history', $protection('deployments'), null, 'deployments'],
            ['Licenses', $protection('billing'), null, 'billing'],
            ['Client setup', $protection('setup'), null, 'setup'],
            [is_string($context['provider'] ?? null) && $context['provider'] !== '' ? $context['provider'] . "'s own account" : 'Detailed reports', 'security.php'],
        ] : [],
        'updates' => [
            ['Status', 'patches.php', null, 'status'],
            ['Update plans', 'patches.php?tab=plans', null, 'plans'],
            ['Update rules', 'patches.php?tab=rules', null, 'rules'],
        ],
        'client' => $client > 0 ? array_merge([
            ['Computers', 'client.php?id=' . $client],
            ['Alerts', 'alerts.php?client=' . $client],
            ['Updates', 'patches.php?client=' . $client],
        ], $admin ? [['Network', 'network_integrations.php?id=' . $client]] : [],   // network_integrations.php: administrators
            $staff ? [['Protection', $protection('computers')]] : [],              // bitdefender.php: administrators and technicians
            $staff ? [['Autonomy', 'client_autonomy.php?id=' . $client]] : [],
            $admin ? [['Monitoring settings', 'customer_monitoring.php?id=' . $client]] : [],   // customer_monitoring.php: administrators
            [['Report', 'client_report.php?id=' . $client]],
            $admin && ($context['compliance'] ?? false) === true ? [['Compliance pack', 'compliance_pack.php?id=' . $client]] : []) : [],
        default => [],
    };
    foreach ($tabs as $i => $tab) {
        $by = (string)($tab[3] ?? $tab[1]);
        if (isset($counts[$by]) && is_int($counts[$by])) $tabs[$i] = [$tab[0], $tab[1], $counts[$by], $tab[3] ?? null];
    }
    return $tabs;
}

/**
 * The 8 West IT 365 app drawer — the Office-style waffle, in the shared w365 markup that every suite
 * app renders in the same place (top right, before the account menu).
 *
 * Always rendered for a signed-in user (founder requirement: "always available"), but its CONTENTS
 * are only ever what we honestly know. The three states come from suite_apps_drawer(); there is no
 * fourth state that guesses. Tiles carry the product's SAME-ORIGIN mark from the vendored package
 * (the CSP is img-src 'self'; a cross-origin logo would be blocked and would leak a request on every
 * page load); the shared launcher script swaps in the product's initial if a mark ever fails to load.
 *
 * Presentation only — read-only links, no new permission, no switch, nothing executable.
 */
function mp_app_drawer(): void
{
    require_once __DIR__ . '/suite_apps.php';

    $hasSuite = array_key_exists('suite_products', $_SESSION ?? []);
    $drawer = suite_apps_drawer($hasSuite, $_SESSION['suite_products'] ?? null, suite_app_registry(), 'milepost');
    ?>
    <div class="w365-anchor" data-w365-drawer>
      <button type="button" class="w365-waffle" data-w365-drawer-button
              aria-label="Open 8 West IT 365 apps" aria-haspopup="true" aria-expanded="false"
              aria-controls="w365-app-drawer" title="8 West IT 365 apps">
        <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" focusable="false"><g fill="currentColor">
          <rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9.5" y="2" width="5" height="5" rx="1"/><rect x="17" y="2" width="5" height="5" rx="1"/>
          <rect x="2" y="9.5" width="5" height="5" rx="1"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><rect x="17" y="9.5" width="5" height="5" rx="1"/>
          <rect x="2" y="17" width="5" height="5" rx="1"/><rect x="9.5" y="17" width="5" height="5" rx="1"/><rect x="17" y="17" width="5" height="5" rx="1"/>
        </g></svg>
      </button>
      <div class="w365-drawer" id="w365-app-drawer" data-w365-drawer-panel hidden>
        <div class="w365-drawer-head"><strong>8 West IT 365</strong><span>Your apps</span></div>
        <?php if ($drawer['state'] === 'apps'): ?>
          <nav class="w365-drawer-grid" aria-label="8 West IT 365 apps">
            <?php foreach ($drawer['apps'] as $app): ?>
              <a class="w365-tile" href="<?= e($app['url']) ?>" target="_blank" rel="noopener noreferrer"
                 title="<?= e($app['desc']) ?>">
                <span class="w365-tile-mark"><?php if (($app['mark'] ?? '') !== ''): ?><img src="assets/w365/marks/<?= e($app['mark']) ?>?v=<?= MP_ASSET_VER ?>" alt="" width="48" height="48" loading="lazy" data-initial="<?= e(suite_app_initial($app['name'])) ?>"><?php else: ?><?= e(suite_app_initial($app['name'])) ?><?php endif; ?></span>
                <span class="w365-tile-name"><?= e($app['name']) ?></span>
              </a>
            <?php endforeach; ?>
          </nav>
        <?php elseif ($drawer['state'] === 'none'): ?>
          <p class="w365-drawer-note">No other 8 West IT 365 apps are licensed for your account.</p>
        <?php else: ?>
          <p class="w365-drawer-note">Sign in with 8 West ID to see the apps licensed for your account.</p>
          <a class="w365-drawer-link" href="https://id.8westit.com/" target="_blank" rel="noopener noreferrer">Go to 8 West ID</a>
        <?php endif; ?>
        <?php if ($drawer['state'] !== 'no_suite'): ?>
          <div class="w365-drawer-foot"><a href="https://id.8westit.com/?apps=1" target="_blank" rel="noopener noreferrer">8 West IT 365 home</a></div>
        <?php endif; ?>
      </div>
    </div>
    <?php
}

/**
 * One sidebar/topbar nav link with icon, label, optional badge, and active state.
 * $badgeLabel says in words what the number counts ("3 open alerts"): it becomes the pill's tooltip
 * and what a screen reader hears, so the count is never a bare number beside a link name.
 * $dotOnly draws a plain dot instead of the number, for a link whose page shows a different, fuller
 * number that the shell cannot afford to compute: the rail then never contradicts the page.
 */
function mp_nav_link(string $href, string $icon, string $label, string $active, string $extraClass = '', int $badge = 0, string $badgeLabel = '', bool $dotOnly = false): void
{
    $cls = trim(($extraClass !== '' ? $extraClass . ' ' : '') . ($active === $href ? 'active' : ''));
    echo '<a href="' . e($href) . '"' . ($cls !== '' ? ' class="' . e($cls) . '"' : '')
        . ($active === $href ? ' aria-current="page"' : '') . '>'
        . mp_nav_icon($icon) . '<span class="nav-txt">' . $label . '</span>';
    if ($badge > 0 && $dotOnly) {
        echo '<span class="nav-dot" title="' . e($badgeLabel) . '"><span class="mp-visually-hidden">, ' . e($badgeLabel) . '</span></span>';
    } elseif ($badge > 0) {
        $shown = $badge > 99 ? '99+' : (string)$badge;
        echo $badgeLabel === ''
            ? '<span class="nav-badge">' . $shown . '</span>'
            : '<span class="nav-badge" title="' . e($badgeLabel) . '"><span aria-hidden="true">' . $shown
                . '</span><span class="mp-visually-hidden">, ' . e($badgeLabel) . '</span></span>';
    }
    echo '</a>';
}

/**
 * The rail's destinations as data, for the search palette (palette_data.php): the same pages, in the
 * same order, under the same conditions and with exactly the same names as the links layout_header()
 * prints, because both read the one list of screens (mp_screens_rail()). portal/tests/navigation_shell_test.php
 * proves the two are the same for every role.
 *
 * A row decides only whether a link is offered. Every page keeps its own sign-in and role check.
 */
function mp_nav_pages(array $u): array
{
    return array_map('mp_screen_search_page', mp_screens_rail($u));
}

/**
 * PURE. The relative way up from the folder a page runs in to the web root: '' for a page in the web
 * root (every screen but two), '../../' for public/api/admin/android_enrollment.php. It is '' whenever
 * the script is not inside the web root at all (a test, a command-line run), so nothing changes there.
 * Works from the files on disk, so it holds whatever address the portal is served under.
 *
 * @param string $scriptFile the running script's real path
 * @param string $webRoot    the real path of portal/public
 */
function mp_shell_root_for(string $scriptFile, string $webRoot): string
{
    $script = str_replace('\\', '/', $scriptFile);
    $root = rtrim(str_replace('\\', '/', $webRoot), '/');
    if ($script === '' || $root === '' || !str_starts_with($script, $root . '/')) return '';
    $inside = substr($script, strlen($root) + 1);
    if ($inside === '' || preg_match('#(?:^|/)\.{0,2}(?:/|$)#D', $inside) === 1) return '';   // no empty, . or .. step
    return str_repeat('../', substr_count($inside, '/'));
}

/** This request's way up to the web root (mp_shell_root_for() for the running script). */
function mp_shell_root(): string
{
    $scriptFile = (string)($_SERVER['SCRIPT_FILENAME'] ?? '');
    if ($scriptFile === '') return '';   // realpath('') would answer the working folder
    $script = realpath($scriptFile);
    $web = realpath(dirname(__DIR__) . '/public');
    return ($script === false || $web === false) ? '' : mp_shell_root_for($script, $web);
}

/**
 * PURE. The shell's own markup with each relative link pointed back up to the web root: every href and
 * src value that is not absolute (a scheme), root-relative, protocol-relative, a fragment or a query
 * gets $root in front. It is only used on the shell that layout_header() and layout_footer() print, never
 * on a page's own content, and only for a page below the web root; with $root '' the markup is returned
 * as it is.
 */
function mp_shell_rebase(string $html, string $root): string
{
    if ($root === '' || preg_match('#^(?:\.\./)+$#D', $root) !== 1) return $html;
    return (string)preg_replace('#(?<=\s)(href|src)="(?![a-z][a-z0-9+.-]*:|/|\#|\?)([^"]+)"#i', '$1="' . $root . '$2"', $html);
}

/** The read-only status addresses, the run API, the live review of one computer and the details of one threat a sensitive page may ask, by path. Nothing else can be named. */
const MP_SENSITIVE_POLL_ENDPOINTS = ['setup_status.php', 'api/script_runs.php', 'bitdefender_review.php', 'bitdefender_threat.php'];

/**
 * PURE. The one address a secret-bearing page may connect to, as a Content-Security-Policy source:
 * this portal's own origin and that one file, for example https://support.8westit.com/setup_status.php.
 * A source with a path lets the page ask that file and nothing else on this origin (the query string
 * is not part of the match).
 *
 * 'self' cannot carry a path, so the origin is written out, and it is taken from configuration
 * (base_url), never from the request. The request's Host is only compared with it: when this page is
 * being served from another address than the configured one, or the configured one is not a plain
 * origin, the answer is '' and the caller keeps the wider 'self', so checking never silently breaks.
 *
 * @param string $file      a name from MP_SENSITIVE_POLL_ENDPOINTS
 * @param string $baseUrl   cfg('base_url')
 * @param string $host      the request's Host header
 * @param bool   $https     whether the request arrived over HTTPS
 */
function mp_sensitive_poll_source(string $file, string $baseUrl, string $host, bool $https): string
{
    if (!in_array($file, MP_SENSITIVE_POLL_ENDPOINTS, true)) return '';
    if (preg_match('#^(https?)://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?((?:/[A-Za-z0-9._~-]+)*)/?$#D', $baseUrl, $m) !== 1) return '';
    [, $scheme, $name, $port, $prefix] = $m;
    if (preg_match('#/\.{1,2}(?:/|$)#D', $prefix) === 1) return '';   // a folder, never a step up or sideways
    $scheme = strtolower($scheme);
    $name = strtolower($name);
    if (($scheme === 'https') !== $https) return '';
    $default = $scheme === 'https' ? '443' : '80';
    $origin = $name . ($port !== '' && $port !== $default ? ':' . $port : '');
    $asked = strtolower($host);
    if (str_ends_with($asked, ':' . $default)) $asked = substr($asked, 0, -strlen(':' . $default));
    if ($asked !== $origin) return '';
    return $scheme . '://' . $origin . $prefix . '/' . $file;
}

function layout_header(
    string $title,
    ?array $user,
    bool $showGlobalAlertCount = true,
    bool $sensitiveResponse = false,
    string $extraConnectSrc = '',
    bool|string $allowSensitiveLocalPolling = false
): void
{
    security_headers();   // bootstrap.php — CSP/XFO/nosniff/referrer (+HSTS when on HTTPS)
    // Opt-in connect-src widening for pages with a legitimate cross-origin connection (Phase 6.4:
    // terminal.php's WSS to the RT backend). header() REPLACES the baseline CSP, so this re-emits it
    // verbatim with the extra source appended to connect-src only — every other directive stays
    // byte-identical. The source is validated to a bare wss origin so a page can never widen script/
    // style/img through this seam. Ignored for sensitive responses (their stricter CSP wins below).
    if (!$sensitiveResponse && $extraConnectSrc !== '' && !headers_sent()
        && preg_match('#^wss://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$#D', $extraConnectSrc) === 1) {
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://westy.8westit.com; "
            . "style-src 'self' 'unsafe-inline' https://westy.8westit.com; img-src 'self' data: https://id.8westit.com; "
            . "connect-src 'self' " . $extraConnectSrc . "; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    }
    if ($sensitiveResponse && !headers_sent()) {
        header('Cache-Control: no-store, private, max-age=0');
        header('Pragma: no-cache');
        header('Referrer-Policy: no-referrer');
        // Secret-bearing handoffs never authorize Westy or any other cross-origin script. Replacing
        // the normal CSP here is deliberate: multiple policy headers can be hard to reason about,
        // while this response has a small, explicit self-only dependency surface.
        $sensitivePolicy = "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "
            . "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; "
            . "frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
        // Only explicitly opted-in views can call their local API: native job views, script runs, and
        // step 3 of Add a computer (setup_status.php answers one boolean).
        // Every other credential handoff retains connect-src none, and no sensitive page permits an
        // external connection.
        // A page that names its status file (step 3) may connect to that one file and nothing else on
        // this origin. A page that passes true (the native job views) may connect to this origin.
        if (is_string($allowSensitiveLocalPolling)) {
            // how enforce_https() tells: the request's own scheme, or the proxy's word for it
            $pollHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
            $pollSource = mp_sensitive_poll_source($allowSensitiveLocalPolling, (string)cfg('base_url', ''),
                (string)($_SERVER['HTTP_HOST'] ?? ''), $pollHttps);
            if ($pollSource !== '') $sensitivePolicy = str_replace("connect-src 'none'", 'connect-src ' . $pollSource, $sensitivePolicy);
            elseif (in_array($allowSensitiveLocalPolling, MP_SENSITIVE_POLL_ENDPOINTS, true)) $sensitivePolicy = str_replace("connect-src 'none'", "connect-src 'self'", $sensitivePolicy);
        } elseif ($allowSensitiveLocalPolling) {
            $sensitivePolicy = str_replace("connect-src 'none'", "connect-src 'self'", $sensitivePolicy);
        }
        header($sensitivePolicy);
    }
    $u = $user;
    $suitePreferences = is_array($_SESSION['suite_preferences'] ?? null)
        ? $_SESSION['suite_preferences'] : suite_preferences_defaults();
    // A page below the web root (the two Android results under api/admin/) gets the same shell with its
    // links pointed back up to the web root. Every other page prints exactly what it always did.
    $mpShellRoot = mp_shell_root();
    if ($mpShellRoot !== '') ob_start();
    ?><!doctype html>
<html lang="<?= e((string)$suitePreferences['locale']) ?>"
      data-preferences-source="8west-id"
      data-density="<?= e((string)$suitePreferences['density']) ?>"
      data-contrast="<?= e((string)$suitePreferences['contrast']) ?>"
      data-motion="<?= e((string)$suitePreferences['motion']) ?>"
      data-time-zone="<?= e((string)$suitePreferences['time_zone']) ?>"
      data-date-format="<?= e((string)$suitePreferences['date_format']) ?>"
      data-time-format="<?= e((string)$suitePreferences['time_format']) ?>"
      data-default-product="<?= e((string)($suitePreferences['default_product'] ?? '')) ?>"
      data-westy-detail="<?= e((string)$suitePreferences['westy_detail']) ?>"
      data-notifications-enabled="<?= $suitePreferences['notifications_enabled'] ? 'true' : 'false' ?>"
      data-quiet-hours-start="<?= e((string)($suitePreferences['quiet_hours_start'] ?? '')) ?>"
      data-quiet-hours-end="<?= e((string)($suitePreferences['quiet_hours_end'] ?? '')) ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title) ?> · Milepost</title>
<link rel="icon" href="assets/img/favicon.ico" sizes="any">
<link rel="apple-touch-icon" href="assets/img/apple-touch-icon.png">
<script>(function(){try{var t=localStorage.getItem('mp-theme')||'system';document.documentElement.setAttribute('data-theme',t);}catch(e){document.documentElement.setAttribute('data-theme','system');}})();</script>
<?php if (!empty($_SESSION['suite_theme'])): ?>
<script>(function(){try{var t=<?= json_encode($_SESSION['suite_theme']) ?>;localStorage.setItem('mp-theme',t);document.documentElement.setAttribute('data-theme',t);}catch(e){}})();</script>
<?php endif; ?>
<link rel="stylesheet" href="assets/w365/w365.css?v=<?= MP_ASSET_VER ?>">
<link rel="stylesheet" href="assets/css/app.css?v=<?= MP_ASSET_VER ?>-lan2">
<link rel="stylesheet" href="assets/css/experience.css?v=<?= MP_ASSET_VER ?>">
<link rel="stylesheet" href="assets/css/endpoint.css?v=<?= MP_ASSET_VER ?>">
<link rel="stylesheet" href="assets/vendor/driver/driver.css?v=1.8.0">
<link rel="stylesheet" href="assets/css/onboarding-tour.css?v=<?= MP_ASSET_VER ?>">
<script src="assets/js/confirm.js?v=<?= MP_ASSET_VER ?>"></script>
</head>
<body class="experience-shell">
<a class="skip-link" href="#main-content">Skip to main content</a>
<header class="topbar">
  <a class="brand" href="index.php">
    <?php $mpBrand = mp_brand_descriptor($u); ?>
    <img src="<?= e($mpBrand['src']) ?>" alt="<?= e($mpBrand['alt']) ?>" class="brand-logo suite-brand-logo" width="1802" height="487"<?= $mpBrand['src']==='/tenant-brand-logo.php' ? ' style="aspect-ratio:1802/487;object-fit:contain"' : '' ?>
         onerror="this.style.display='none';this.nextElementSibling.style.display='flex';">
    <span class="brand-fallback">
      <span class="badge">8</span>
      <span class="brand-name">Milepost <small>by 8 West IT</small></span>
    </span>
  </a>
  <span class="rail-horizon" aria-hidden="true"></span>
  <button type="button" class="nav-toggle" id="nav-toggle" aria-expanded="false" aria-controls="topnav" aria-label="Open menu">
    <span class="nav-toggle-bars" aria-hidden="true"><span></span><span></span><span></span></span>
  </button>
  <nav class="topnav" id="topnav" aria-label="Main navigation">
    <?php $mpActive = mp_nav_active(); ?>
    <?php /* Needs attention shows a dot, never a number. The number people see on Home and on that page
             counts every item (alerts, computers that stopped checking in, waiting updates, failed
             commands) and takes the whole work snapshot to compute: about five reads and a real-time
             call, too much for every page. A second, different number here would contradict it. The
             dot is lit by one tenant-scoped count of the alerts that page lists (not ignored, not on an
             archived computer). Alerts keeps its own open-alert count, as before, as the quiet pill.
             Pages that opt out show neither. */ ?>
    <?php $attentionAlerts = ($u && $showGlobalAlertCount) ? alerts_attention_count() : 0; ?>
    <?php $openAlerts = ($u && $showGlobalAlertCount) ? alerts_open_count() : 0; ?>
    <?php $openAlertsLabel = $openAlerts === 1 ? '1 open alert' : $openAlerts . ' open alerts'; ?>
    <?php /* The rail is the one list of screens (mp_screens_rail(), lib/screens.php): its items, in its order,
             as they are offered to this person; each group's items sit inside it. A group is closed until a
             person opens it; it then stays open for them (remembered in this browser by the script below)
             and is always open while the current page is inside it. */ ?>
    <?php $mpCounts = ['attention' => [$attentionAlerts, 'Alerts need attention', true], 'alerts' => [$openAlerts, $openAlertsLabel, false]]; ?>
    <?php $mpRail = mp_screens_rail($u); ?>
    <?php foreach ($mpRail as $mpAt => $mpScreen): $mpGroup = MP_SCREEN_GROUPS[$mpScreen['place']] ?? ''; ?>
    <?php if ($mpGroup !== '' && ($mpRail[$mpAt - 1]['place'] ?? '') !== $mpScreen['place']): ?>
    <?php $mpGroupPages = array_column(array_filter($mpRail, static fn(array $s): bool => $s['place'] === $mpScreen['place']), 'file'); ?>
    <details class="nav-advanced" data-nav-group="<?= e($mpScreen['place']) ?>"<?= in_array($mpActive, $mpGroupPages, true) ? ' open data-nav-current' : '' ?>>
    <summary><span class="nav-group-label"><?= e($mpGroup) ?></span><?= mp_nav_chevron() ?></summary>
    <div class="nav-advanced-links">
    <?php endif; ?>
    <?php [$mpCount, $mpCountLabel, $mpCountDot] = $mpCounts[$mpScreen['badge']] ?? [0, '', false]; ?>
    <?php mp_nav_link($mpScreen['file'], $mpScreen['icon'], e($mpScreen['label']), $mpActive, $mpScreen['class'], $mpCount, $mpCountLabel, $mpCountDot); ?>
    <?php if ($mpGroup !== '' && ($mpRail[$mpAt + 1]['place'] ?? '') !== $mpScreen['place']): ?>
    </div>
    </details>
    <?php endif; ?>
    <?php endforeach; ?>
    <?php /* The keys search answers to, listed (app.js); only where search itself is offered, below. */ ?>
    <?php if ($u && (!$sensitiveResponse || $allowSensitiveLocalPolling === true)): ?>
    <button type="button" class="nav-keys" data-mp-shortcuts-open aria-haspopup="dialog"><?= mp_nav_icon('keys') ?><span class="nav-txt">Keyboard shortcuts</span></button>
    <?php endif; ?>
  </nav>
  <script>(function(){try{var g=document.querySelectorAll('#topnav details[data-nav-group]');for(var i=0;i<g.length;i++){if(localStorage.getItem('mp-nav-'+g[i].getAttribute('data-nav-group'))==='open')g[i].open=true;}}catch(e){}})();</script>
</header>
<div class="workspace-bar">
  <?php /* Search sits where people look for it, on every screen. It is a button that opens the Ctrl/Cmd-K
           palette (app.js), which reads palette_data.php. A secret-bearing response may not connect
           anywhere (connect-src 'none'), so it has no search to offer and shows none. */ ?>
  <?php /* A page that may ask only its one status file has no search either: search reads palette_data.php. */ ?>
  <?php if ($u && (!$sensitiveResponse || $allowSensitiveLocalPolling === true)): ?>
    <button type="button" class="mp-search" data-mp-palette-open aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K">
      <?= mp_nav_icon('search') ?><span class="mp-search-text">Find a computer, person or client</span><kbd data-mp-palette-key>Ctrl K</kbd>
    </button>
  <?php else: ?>
    <span class="mp-search-gap"></span>
  <?php endif; ?>
  <div class="workspace-actions">
    <?php if ($u && in_array((string)($u['role'] ?? ''), ['admin', 'tech'], true)): ?>
      <a class="btn-ghost workspace-add" href="deploy.php"><span aria-hidden="true">＋</span> Add computer</a>
    <?php endif; ?>
    <?php /* The shared suite cluster (w365): the app drawer, then the account menu, at the right end of
             the page header — the same place in every 8 West IT 365 app. */ ?>
    <?php if ($u): ?>
      <div class="w365-cluster">
      <?php mp_app_drawer(); ?>
      <?php mp_account_menu($u, !$sensitiveResponse); ?>
      </div>
    <?php endif; ?>
  </div>
</div>
<main class="container" id="main-content" tabindex="-1">
<?php
    if ($mpShellRoot !== '') echo mp_shell_rebase((string)ob_get_clean(), $mpShellRoot);
}

function layout_footer(bool $sensitiveResponse = false): void
{
    $mpShellRoot = mp_shell_root();   // as in layout_header(): only a page below the web root is changed
    if ($mpShellRoot !== '') ob_start();
    ?>
</main>
<footer class="foot">Milepost · an 8 West IT product · <?= date('Y') ?></footer>
<?php
    // Phase 6 build 6.0c — Westy chat bubble on every authed page. The renderer fails closed (emits
    // nothing) when signed out, for a non-internal role, or when the assistant is not configured.
    if (!$sensitiveResponse) {
        $__mpWesty = __DIR__ . '/westy.php';
        if (is_file($__mpWesty)) { require_once $__mpWesty; westy_bubble_render(); }
        unset($__mpWesty);
    }
?>
<script src="assets/w365/w365-launcher.js?v=<?= MP_ASSET_VER ?>" defer></script>
<script src="assets/js/app.js?v=<?= MP_ASSET_VER ?>"></script>
<?php if (!$sensitiveResponse): ?>
<script src="assets/vendor/driver/driver.js.iife.js?v=1.8.0"></script>
<script src="assets/js/onboarding-tour.js?v=<?= MP_ASSET_VER ?>"></script>
<?php endif; ?>
</body>
</html>
<?php
    if ($mpShellRoot !== '') echo mp_shell_rebase((string)ob_get_clean(), $mpShellRoot);
}
