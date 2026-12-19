<?php
declare(strict_types=1);

require_once __DIR__ . '/endpoint_view.php';   // mp_endpoint_icon()

/**
 * The computer page's head, one for every computer (P16): the Windows page (agent.php) and the Mac and
 * Linux page (native_device.php) print the same way back up, the same name with its presence, an action
 * bar by state and the facts a technician asks for first. A platform difference shows as an action that
 * is not there, not as a different head.
 *
 * The head uses the device facts the page already has. The pages' POST handlers and operation
 * endpoints remain the only authority on who may act.
 *
 * $c keys:
 *  - page:     'agent' (agent.php, any platform; the default) or 'native' (native_device.php)
 *  - agent:    the computer's row: id, client_id, client_name, display_name, hostname, os_name, os_version,
 *              local_ip, last_seen_at; optional frontera with state and target for the staff connection menu
 *  - platform, online, isAdmin, remoteDecision (mp_remote_access_decision()), liveUser, liveUptime (seconds),
 *    curVer (the agent's version)
 *  - agent.php: csrf, isoBadge, canWake, wolMac, wolSender, wolVerdict, toolsOn, rdRepairAgentOk, canTerminal, canFiles
 *  - native_device.php: system (the operating system as that page names it) and native, holding url (the
 *    page's own address), check (a callable that prints one read-only check as a menu entry:
 *    function (string $operation, string $label): void) and softwareCheck (the software check's label)
 */
function mp_computer_head(array $c): void
{
    $agent           = $c['agent'];
    $id              = (int)$agent['id'];
    $online          = (bool)$c['online'];
    $isAdmin         = (bool)$c['isAdmin'];
    $agentPlatform   = (string)$c['platform'];
    $isWindows       = $agentPlatform === 'windows';
    $remoteDecision  = (array)($c['remoteDecision'] ?? []);
    $liveUser        = isset($c['liveUser']) && (string)$c['liveUser'] !== '' ? (string)$c['liveUser'] : null;
    $liveUptime      = is_numeric($c['liveUptime'] ?? null) ? (int)$c['liveUptime'] : null;
    $curVer          = (string)($c['curVer'] ?? '');
    $native          = ($c['page'] ?? 'agent') === 'native';
    $csrf            = (string)($c['csrf'] ?? '');
    $isoBadge        = $c['isoBadge'] ?? null;
    $canWake         = !empty($c['canWake']);
    $wolMac          = (string)($c['wolMac'] ?? '');
    $wolSender       = $c['wolSender'] ?? null;
    $wolVerdict      = $c['wolVerdict'] ?? ['state' => 'none'];
    $toolsOn         = !empty($c['toolsOn']);
    $rdRepairAgentOk = !empty($c['rdRepairAgentOk']);
    $canTerminal     = !empty($c['canTerminal']) && (!$native || ($agentPlatform === 'linux' && $isAdmin && $online));
    $canFiles        = !$native && $isAdmin && $isWindows && !empty($c['canFiles']);
    $neverSeen   = empty($agent['last_seen_at']);
    $canConnect  = !empty($remoteDecision['launch_allowed']);
    $frontera = !$native && $isWindows && is_array($agent['frontera'] ?? null) ? $agent['frontera'] : null;
    $fronteraV2 = ($frontera['version'] ?? null) === 2;
    $fronteraTarget = $frontera['target'] ?? null;
    $canConnectFrontera = ($frontera['state'] ?? null) === 'ready' && is_string($fronteraTarget)
        && preg_match('/\A[0-9a-f]{64}\z/', $fronteraTarget) === 1;
    $canSignInToWindows = $fronteraV2 && $online && $canConnect
        && ($remoteDecision['credential_allowed'] ?? false) === true
        && ($frontera['windows_handoff'] ?? false) === true && empty($frontera['requires_id'])
        && ($canConnectFrontera || in_array($frontera['state'] ?? null, ['waiting', 'locked'], true));
    $windowsGuide = $canSignInToWindows && ($_SERVER['REQUEST_METHOD'] ?? null) === 'GET'
        && count($_GET) === 2 && ($_GET['id'] ?? null) === (string)$id
        && in_array($_GET['frontera_windows'] ?? null, ['1', 'check'], true);
    // Use the same session admission check as open. Only Windows can confirm sign-in.
    $previousRequest = $windowsGuide && !empty($frontera['request_open']);
    $resumeFrontera = $windowsGuide && !$previousRequest && $_GET['frontera_windows'] === 'check' && $canConnectFrontera;
    $checkFronteraViewer = !$fronteraV2 && $canConnectFrontera && function_exists('mp_frontera_bridge_config')
        && (mp_frontera_bridge_config()['managed_preview'] ?? false) === true;
    // Remote access is not ready: say why under the head, online or offline. Offline, the reasons still
    // apply (and "not currently online" is one of them), so they are not left for another page.
    $remoteCallout = $isWindows && !$canConnect && !$neverSeen;
    $remoteReasons = $remoteCallout ? array_values(array_map('strval', (array)($remoteDecision['reason_codes'] ?? []))) : [];
    // The tabbed page (the workspace) is where the head's menus and Restart lead: its script opens the
    // tab and the section. The classic layout has every section on one page and no such script, so
    // there the head offers only what works as a plain link or form.
    $tabbed      = workspace_enabled();
    // Where this computer's own record (rename, remove) is: Details on a Windows computer; the Overview
    // on a computer of another kind, which has no Details tab.
    $recordTab   = $isWindows ? 'details' : 'overview';
    $canRun      = $tabbed && $isWindows && $online && ($toolsOn || $isAdmin);
    // "Run a saved script" is offered only when there is one to run.
    $hasSavedScripts = $canRun && $isAdmin && (bool)scripts_list();
    $canWakeNow  = $canWake && !$online && $wolMac !== '' && $wolSender;
    $seenIso     = $neverSeen ? '' : gmdate('Y-m-d\TH:i:s\Z', (int)strtotime($agent['last_seen_at'] . ' UTC'));
    // The Mac and Linux page names the operating system from the computer's inventory; agent.php from the
    // computer's own row, with the version in the tooltip.
    $osName      = $native ? trim((string)($c['system'] ?? '')) : trim((string)$agent['os_name']);
    $osFull      = $native ? $osName : trim($agent['os_name'] . ' ' . $agent['os_version']);
    echo mp_crumbs([['Clients & computers', 'clients.php'], [(string)($agent['client_name'] ?? 'Client'), 'client.php?id=' . (int)$agent['client_id']]]);
?>
<div class="page-head ep-heading cp-head">
  <div class="cp-head-name"><div class="ep-title-line"><h1>
    <?= e($agent['display_name'] ?: $agent['hostname']) ?>
    <?php if ($isoBadge): ?>
      <span class="tag tag-sev-critical" title="<?= e($isoBadge['title']) ?>"><?= e($isoBadge['label']) ?></span>
    <?php endif; ?>
  </h1><span class="ep-presence<?= $online ? ' is-online' : '' ?>"><i></i><?= $online ? 'Online' : 'Offline' ?></span></div></div>
  <div class="ep-heading-actions cp-actions">
    <?php /* No "Manage this Mac" link (P16 slice 5): staff open a Mac or Linux computer's own page at this
       address, so this page shows one only to a viewer, who may not manage it. */ ?>
    <?php if ($frontera !== null): ?>
      <?php
      $primaryConnect = $canConnect || $canConnectFrontera;
      $summaryClass = $primaryConnect ? 'btn-primary ep-button ep-button-primary' : ($tabbed ? 'ep-button' : 'btn-ghost ep-button');
      $showFronteraStatus = ($_SERVER['REQUEST_METHOD'] ?? null) === 'GET'
          && count($_GET) === 2 && ($_GET['id'] ?? null) === (string)$id && ($_GET['frontera_check'] ?? null) === '1';
      ?>
      <details class="ep-actions-menu cp-menu"<?= $tabbed ? ' data-cp-menu' : '' ?><?= $showFronteraStatus ? ' open' : '' ?>>
        <summary class="<?= $summaryClass ?>"><?= $primaryConnect ? 'Connect' : 'Remote access' ?> <?= mp_endpoint_icon('chevron') ?></summary>
        <div>
          <a href="remote.php?id=<?= $id ?>"><?= $canConnect ? 'RustDesk' : 'RustDesk setup' ?></a>
          <?php if ($previousRequest): ?>
            <button type="button" disabled aria-describedby="cp-frontera-state">Frontera</button>
            <span class="cp-menu-why" id="cp-frontera-state">An earlier request is still open.</span>
          <?php elseif ($canConnectFrontera): ?>
            <form id="cp-frontera-open" method="post" action="<?= $fronteraV2 ? '/frontera-v2.php' : 'frontera.php' ?>">
              <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
              <input type="hidden" name="id" value="<?= $id ?>">
              <input type="hidden" name="target" value="<?= e($fronteraTarget) ?>">
              <input type="hidden" name="action" value="<?= $fronteraV2 ? 'open' : 'connect' ?>">
              <button type="submit" aria-describedby="cp-frontera-state">Frontera</button>
            </form>
            <span class="cp-menu-why" id="cp-frontera-state"<?= $checkFronteraViewer ? ' role="status"' : '' ?>><?= $fronteraV2 && !empty($frontera['requires_id']) ? 'Sign in with 8 West ID to connect' : 'Managed access' ?></span>
            <?php if ($checkFronteraViewer): ?>
            <script>
            (() => {
              if (typeof fetch !== 'function' || typeof AbortController !== 'function') return;
              const status = document.getElementById('cp-frontera-state');
              const menu = status.closest('details');
              const form = menu.querySelector('form[action="frontera.php"]');
              const initial = status.textContent;
              let pending = null;
              let submitted = false;

              function clearProbe(probe) {
                if (!probe || pending !== probe) return false;
                pending = null;
                clearTimeout(probe.timer);
                probe.controller.abort();
                return true;
              }

              function abandon() {
                if (clearProbe(pending)) status.textContent = initial;
              }

              function finish(probe, unreachable = false) {
                if (!clearProbe(probe)) return;
                status.textContent = initial;
                if (!menu.open || !form.isConnected) return;
                if (unreachable) {
                  status.textContent = 'This browser can\u2019t reach the Frontera viewer. Open Milepost in a browser connected to your private network, then try again.';
                  return;
                }
                submitted = true;
                HTMLFormElement.prototype.submit.call(form);
              }

              form.addEventListener('submit', async event => {
                if (event.defaultPrevented) return;
                event.preventDefault();
                if (pending || submitted || !menu.open) return;

                const probe = {controller: new AbortController(), expiresAt: performance.now() + 2000};
                pending = probe;
                status.textContent = 'Checking the Frontera viewer.';
                probe.timer = setTimeout(() => finish(probe), 2000);
                let unreachable = false;
                try {
                  const reply = await fetch('/frontera/managed.js', {
                    method: 'HEAD', mode: 'same-origin', credentials: 'omit', cache: 'no-store',
                    referrerPolicy: 'no-referrer', redirect: 'error', signal: probe.controller.signal,
                  });
                  const type = (reply.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
                  unreachable = performance.now() < probe.expiresAt && ([403, 404, 410].includes(reply.status)
                    || (reply.ok && reply.status !== 204 && reply.status !== 205
                      && ['text/html', 'application/xhtml+xml'].includes(type)));
                } catch {
                  // An inconclusive probe leaves the ordinary protected form available.
                }
                finish(probe, unreachable);
              });

              menu.addEventListener('toggle', () => { if (!menu.open) abandon(); });
              menu.addEventListener('click', event => {
                if (event.target instanceof Element && event.target.closest('a[href], summary')) abandon();
              });
              menu.addEventListener('keydown', event => { if (event.key === 'Escape') abandon(); });
              document.addEventListener('visibilitychange', () => { if (document.hidden) abandon(); });
              document.addEventListener('freeze', abandon);
              window.addEventListener('pagehide', abandon);
              window.addEventListener('pageshow', event => { if (event.persisted) submitted = false; });
            })();
            </script>
            <?php endif; ?>
          <?php else: ?>
            <button type="button" disabled aria-describedby="cp-frontera-state">Frontera</button>
            <span class="cp-menu-why" id="cp-frontera-state"><?= match ($frontera['state'] ?? null) {
                'offline' => 'Computer offline',
                'locked' => $canSignInToWindows ? 'Windows is locked.' : 'Windows is locked. Unlock the computer, then refresh its status.',
                'waiting' => 'Waiting for Frontera to check in',
                default => 'Service unavailable',
            } ?></span>
            <?php if (in_array($frontera['state'] ?? null, ['waiting', 'locked'], true)): ?>
              <a href="agent.php?id=<?= $id ?>&amp;frontera_check=1" aria-describedby="cp-frontera-state">Refresh status</a>
            <?php endif; ?>
          <?php endif; ?>
          <?php if ($canSignInToWindows): ?>
            <a href="agent.php?id=<?= $id ?>&amp;frontera_windows=1#frontera-windows">Windows sign-in via RustDesk</a>
          <?php endif; ?>
        </div>
      </details>
    <?php elseif (!empty($remoteDecision['launch_allowed'])): ?>
      <a class="btn-primary ep-button ep-button-primary" href="remote.php?id=<?= $id ?>" title="Connect to this computer's screen.">Connect</a>
    <?php elseif ($agentPlatform === 'macos' && !empty($remoteDecision['attended_launch_allowed'])): ?>
      <a class="btn-primary ep-button ep-button-primary" href="remote.php?id=<?= $id ?>" title="Connect with the person at this Mac. They click Accept in RustDesk.">Connect (attended)</a>
    <?php elseif ($agentPlatform === 'macos'
        && (($remoteDecision['state'] ?? 'blocked') === 'verification_required'
            || !empty($remoteDecision['credential_entry_allowed']))): ?>
      <a class="btn-ghost" href="remote.php?id=<?= $id ?>" title="Finish remote-access verification for this Mac.">Remote setup</a>
    <?php elseif ($isWindows && !$neverSeen): ?>
      <?php // Not ready: a quiet button, never the filled one. The callout under the head carries the next step. ?>
      <a class="ep-button" href="remote.php?id=<?= $id ?>"><?= $remoteCallout ? 'Set up remote access' : 'Remote access' ?></a>
    <?php elseif ($native && $agentPlatform === 'macos'): ?>
      <?php // A Mac whose remote access is not ready: the remote page says why and what to do. ?>
      <a class="ep-button" href="remote.php?id=<?= $id ?>">Remote access</a>
    <?php endif; ?>
    <?php if ($native): mp_computer_head_native_actions((array)$c['native'], $online, $isAdmin, $agentPlatform); else: ?>
    <?php if ($canRun): ?>
      <details class="ep-actions-menu cp-menu" data-cp-menu>
        <summary class="ep-button">Run a tool <?= mp_endpoint_icon('chevron') ?></summary>
        <div>
          <?php // The tools this person may run are added here from tools_data.php, the list the Run tab shows. ?>
          <span class="cp-menu-tools" data-cp-tools hidden></span>
          <?php if ($toolsOn): ?><a href="agent.php?id=<?= $id ?>&amp;tab=actions" data-cp-go="actions">All tools</a><?php endif; ?>
          <?php if ($isAdmin): ?>
            <a href="agent.php?id=<?= $id ?>&amp;tab=console" data-cp-go="console">Run a command</a>
            <?php if ($hasSavedScripts): ?><a href="agent.php?id=<?= $id ?>&amp;tab=scripts" data-cp-go="scripts">Run a saved script</a><?php endif; ?>
          <?php endif; ?>
        </div>
      </details>
    <?php endif; ?>
    <?php if ($tabbed && $isWindows && $online && $isAdmin): ?>
      <?php // Opens the Run a command form with Restart chosen. Nothing restarts until that form is sent. ?>
      <a class="ep-button" href="agent.php?id=<?= $id ?>&amp;tab=console" data-cp-go="console" data-cp-restart>Restart</a>
    <?php endif; ?>
    <?php if ($canWakeNow): ?>
      <form method="post" class="inline-form cp-wake">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="wol_send">
        <button class="<?= ($canConnect || $canConnectFrontera) ? 'ep-button' : 'btn-primary ep-button ep-button-primary' ?>" title="Broadcast a Wake-on-LAN packet to this computer's NIC via <?= e($wolSender['hostname'] ?: ('agent #' . $wolSender['id'])) ?> (online on the same /24). The machine must have WoL enabled in BIOS/NIC settings.">Wake</button>
      </form>
    <?php endif; ?>
    <?php if ($tabbed): ?>
    <details class="ep-actions-menu cp-menu" data-cp-menu>
      <summary class="ep-button">More actions <?= mp_endpoint_icon('chevron') ?></summary>
      <div>
        <?php if ($isWindows && $neverSeen && $frontera === null): ?><a href="remote.php?id=<?= $id ?>">Remote access</a><?php endif; ?>
        <?php if ($canTerminal): ?><a href="terminal.php#computer-<?= $id ?>">Open terminal</a><?php endif; ?>
        <?php if ($canFiles): ?><a href="file_transfer.php?id=<?= $id ?>">Files</a><?php endif; ?>
        <a href="agent.php?id=<?= $id ?>&amp;tab=<?= $recordTab ?>#rename" data-cp-go="<?= $recordTab ?>" data-cp-target="rename"><?= $isAdmin ? 'Rename or move' : 'Rename' ?></a>
        <?php if ($isAdmin): ?><a href="agent.php?id=<?= $id ?>&amp;tab=<?= $recordTab ?>#remove-computer" data-cp-go="<?= $recordTab ?>" data-cp-target="remove-computer">Remove this computer</a><?php endif; ?>
      </div>
    </details>
    <?php else: ?>
      <?php // Classic layout: rename and remove are on this one page already. What is left are the links out. ?>
      <?php if ($isWindows && $neverSeen && $frontera === null): ?><a class="ep-button" href="remote.php?id=<?= $id ?>">Remote access</a><?php endif; ?>
    <?php endif; ?>
    <?php endif; ?>
    <?php if ($native || !$tabbed): ?>
      <?php if ($canTerminal): ?><a class="ep-button" href="terminal.php#computer-<?= $id ?>">Open terminal</a><?php endif; ?>
      <?php if ($canFiles): ?><a class="ep-button" href="file_transfer.php?id=<?= $id ?>">Files</a><?php endif; ?>
    <?php endif; ?>
  </div>
  <?php if ($native && $agentPlatform === 'linux' && $isAdmin && !$neverSeen && !$canTerminal && !empty($c['terminalWhy'])): ?>
    <p class="cp-head-note"><?= e($c['terminalWhy']) ?></p>
  <?php endif; ?>
  <?php // The facts a technician asks for first, on every tab. Uptime and the signed-in person keep the hooks
        // the live readings update on the Windows page (app.js looks for them page-wide). ?>
  <dl class="cp-facts">
    <div><dt>Signed in</dt><dd><span data-metric="user"><?= $liveUser !== null ? e($liveUser) : 'Not reported' ?></span></dd></div>
    <div><dt>Client</dt><dd><?php if ($agent['client_id'] !== null): ?><a href="client.php?id=<?= (int)$agent['client_id'] ?>"><?= e($agent['client_name'] ?? 'Client') ?></a><?php else: ?>No client<?php endif; ?></dd></div>
    <div><dt>System</dt><dd<?= $osFull !== $osName && $osFull !== '' ? ' title="' . e($osFull) . '"' : '' ?>><?= $osName !== '' ? e($osName) : 'Not reported' ?></dd></div>
    <div><dt>Address</dt><dd><?= trim((string)$agent['local_ip']) !== '' ? e($agent['local_ip']) : 'Not reported' ?></dd></div>
    <?php if ($online): ?><div><dt>Up for</dt><dd><span data-metric="uptime"><?= e(mp_computer_uptime($liveUptime)) ?></span></dd></div><?php endif; ?>
    <div><dt><?= $online ? 'Last report' : 'Last seen' ?></dt><dd><?php if ($neverSeen): ?>Never<?php else: ?><time datetime="<?= e($seenIso) ?>"<?= $online ? '' : ' data-cp-when' ?>><?= e(time_ago($agent['last_seen_at'])) ?></time><?php endif; ?></dd></div>
    <div><dt>Agent</dt><dd><?= $curVer !== '' ? e($curVer) : 'Not reported' ?></dd></div>
  </dl>
  <?php if ($neverSeen): ?>
    <p class="cp-head-note">This computer has not reported yet.</p>
  <?php endif; ?>
  <?php if ($canWake && !$online && !$canWakeNow && lan_enabled()): ?>
    <p class="cp-head-note"><?= $wolMac === ''
        ? 'No wake: no MAC on record yet (needs one inventory report).'
        : 'No wake: no online agent on this computer\'s /24 to send the packet.' ?></p>
  <?php endif; ?>
  <?php if ($canWake && $wolVerdict['state'] !== 'none'): ?>
    <p class="cp-head-note"><?= e(lan_wake_verdict_text($wolVerdict)) ?></p>
  <?php endif; ?>
</div>
<?php if ($windowsGuide): ?>
<section class="cp-callout" id="frontera-windows" aria-labelledby="frontera-windows-title">
  <div>
    <p class="cp-callout-title" id="frontera-windows-title">Sign in to Windows on <?= e($agent['display_name'] ?: $agent['hostname']) ?></p>
    <?php if (!$previousRequest): ?>
    <p>Open RustDesk and sign in on the Windows screen. Leave RustDesk connected and return to this tab. Closing it can lock the computer again.</p>
    <?php endif; ?>
    <p role="status"><?= match (true) {
        $previousRequest => 'Use Stop in the earlier Frontera tab, then check again. If that tab closed, wait for the request to expire.',
        $resumeFrontera => 'Continue only when you see the Windows desktop in RustDesk. Stop Frontera before closing RustDesk.',
        $frontera['state'] === 'locked' => 'Windows last reported a lock. After signing in, allow about 30 seconds for an update and check again.',
        $frontera['state'] === 'waiting' => 'Waiting for Frontera to check in. Once you see the desktop, check again.',
        default => 'When you see the desktop, check Frontera here.',
    } ?></p>
  </div>
  <div class="cp-callout-actions">
    <?php if (!$previousRequest): ?>
    <a class="<?= $resumeFrontera ? 'btn-ghost' : 'btn-primary' ?> btn-sm" href="remote.php?id=<?= $id ?>" target="_blank" rel="noopener noreferrer">Open RustDesk</a>
    <?php endif; ?>
    <?php if ($resumeFrontera): ?>
      <button type="submit" form="cp-frontera-open" class="btn-primary btn-sm">Continue in Frontera</button>
    <?php else: ?>
      <a class="btn-ghost btn-sm" href="agent.php?id=<?= $id ?>&amp;frontera_windows=check">Check Frontera</a>
    <?php endif; ?>
    <a class="btn-ghost btn-sm" href="agent.php?id=<?= $id ?>">Back to computer</a>
  </div>
</section>
<?php endif; ?>
<?php if ($remoteCallout): ?>
<?php // Why Connect is not offered, said once under the head instead of inside Computer details. ?>
<div class="cp-callout" role="note">
  <div><?php if ($frontera !== null): ?><p class="cp-callout-title">RustDesk isn't ready on this computer</p><?php else: ?><p class="cp-callout-title">Remote access isn't ready on this computer</p><?php endif; ?>
    <?php if ($remoteReasons): ?>
      <?php // The first three reasons are in view; a longer list waits behind one line, so the callout
            // stays short above every tab. ?>
      <ul><?php foreach (array_slice($remoteReasons, 0, 3) as $reasonCode): ?>
        <li><?= e(mp_remote_reason_text($reasonCode)) ?></li>
      <?php endforeach; ?></ul>
      <?php if (count($remoteReasons) > 3): $moreReasons = count($remoteReasons) - 3; ?>
      <details class="cp-callout-more"><summary><?= $moreReasons ?> more <?= $moreReasons === 1 ? 'reason' : 'reasons' ?></summary>
        <ul><?php foreach (array_slice($remoteReasons, 3) as $reasonCode): ?>
          <li><?= e(mp_remote_reason_text($reasonCode)) ?></li>
        <?php endforeach; ?></ul>
      </details>
      <?php endif; ?>
    <?php else: ?>
      <p><?= $frontera !== null
          ? 'Milepost needs a current RustDesk ID, a running RustDesk service and a verified setup to connect with RustDesk.'
          : 'Milepost connects only after this computer reports a current remote-access ID, a running remote-access service and a verified setup.' ?></p>
    <?php endif; ?>
  </div>
  <div class="cp-callout-actions">
    <a class="btn-sm" href="remote.php?id=<?= $id ?>">See how to fix it</a>
    <?php if ($isAdmin && $rdRepairAgentOk): ?><a class="btn-sm btn-ghost" href="<?= $tabbed ? 'agent.php?id=' . $id . '&amp;tab=details' : '' ?>#remote-repair"<?= $tabbed ? ' data-cp-go="details" data-cp-target="remote-repair"' : '' ?>><?= $frontera !== null ? 'Repair RustDesk' : 'Repair remote access' ?></a><?php endif; ?>
  </div>
</div>
<?php endif; ?>
<?php
}

/**
 * The Mac and Linux page's own actions, in the same places as on the Windows page: "Run a tool" (the
 * read-only checks, which the page prints as its own forms, and the review drawers), Restart for an
 * administrator, and More actions (the computer's record and Westy). A drawer asks for the typed
 * confirmation before anything changes; the operation endpoint decides again who may do what.
 */
function mp_computer_head_native_actions(array $n, bool $online, bool $isAdmin, string $platform): void
{
    $check = $n['check'];
    $record = (string)$n['url'] . '&tab=details';
    ?>
      <details class="ep-actions-menu cp-menu" data-ep-menu>
        <summary class="ep-button">Run a tool <?= mp_endpoint_icon('chevron') ?></summary>
        <div>
          <?php $check('diagnostics', 'Run health check'); ?>
          <?php $check('package_scan', (string)$n['softwareCheck']); ?>
          <?php $check('services', 'Refresh service list'); ?>
          <button type="button" data-ep-open="logs">Collect recent logs</button>
          <button type="button" data-ep-open="processes">View running processes</button>
          <?php if ($isAdmin): ?>
            <button type="button" data-ep-open="command">Run a script</button>
            <button type="button" data-ep-open="service_control">Manage a service</button>
            <button type="button" data-ep-open="agent_update">Update Milepost agent</button>
          <?php endif; ?>
        </div>
      </details>
      <?php if ($online && $isAdmin): ?>
        <?php // Opens the restart drawer. Nothing restarts until its typed confirmation is sent. ?>
        <button type="button" class="ep-button" data-ep-open="reboot">Restart</button>
      <?php endif; ?>
      <details class="ep-actions-menu cp-menu" data-ep-menu>
        <summary class="ep-button">More actions <?= mp_endpoint_icon('chevron') ?></summary>
        <div>
          <a href="<?= e($record) ?>#rename">Rename</a>
          <?php if ($isAdmin): ?>
            <a href="<?= e($record) ?>#remove-computer">Remove this computer</a>
            <?php if ($platform === 'linux'): ?><a href="<?= e($record) ?>#revoke-access">Revoke access</a><?php endif; ?>
          <?php endif; ?>
          <button type="button" data-ep-open="westy">Ask Westy</button>
        </div>
      </details>
    <?php
}

/** How long a computer has been up, in the head's short form: "3d 4h", "2h 15m", "9m", "<1m". */
function mp_computer_uptime(?int $s): string
{
    if ($s === null) return 'Not reported';
    $s = max(0, $s);
    $d = intdiv($s, 86400);
    $h = intdiv($s % 86400, 3600);
    $m = intdiv($s % 3600, 60);
    if ($d > 0) return $d . 'd ' . $h . 'h';
    if ($h > 0) return $h . 'h ' . $m . 'm';
    if ($m > 0) return $m . 'm';
    return '<1m';
}
