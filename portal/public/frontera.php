<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/frontera_access.php';
require_once __DIR__ . '/../lib/frontera_bridge.php';

security_headers();
header('Cache-Control: no-store, private, max-age=0');
header('Referrer-Policy: no-referrer');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    exit('POST required.');
}
if (!mp_frontera_is_https()) {
    http_response_code(400);
    exit('Frontera requires HTTPS.');
}
enforce_https();
$user = require_login('clients.php');
if (!in_array($user['role'] ?? null, ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Frontera is available to support staff.');
}
csrf_check();

const MP_FRONTERA_VERIFIED_TITLE = 'Computer verified';
const MP_FRONTERA_VERIFIED_MESSAGE = 'Frontera verified the enrolled computer. Live screen viewing is still in development.';

function mp_frontera_status_json(array $body, int $status): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($body);
    exit;
}

function mp_frontera_status_page(
    array $user,
    int $status,
    string $title,
    string $message,
    ?int $agentId = null,
    ?string $target = null,
    ?string $attempt = null,
    ?string $computerName = null,
    bool $managedPreview = false
): never {
    if (($_POST['action'] ?? null) === 'viewer' && ($_SERVER['HTTP_ACCEPT'] ?? '') === 'application/json') {
        mp_frontera_status_json(['state' => 'unavailable'], $status);
    }
    $canCheck = $target !== null && $attempt !== null && $agentId !== null;
    $checkAutomatically = $status === 202 && $canCheck;
    $startManaged = $managedPreview && $canCheck && ($status === 202 || $status === 200);
    http_response_code($status);
    layout_header($title, $user, false, true, '', $checkAutomatically || $startManaged);
    ?>
    <section class="card" aria-labelledby="frontera-title">
      <?php if ($startManaged): ?><div id="frontera-request-status"><?php endif; ?>
      <h1 id="frontera-title"><?= e($title) ?></h1>
      <?php if ($computerName !== null): ?><p class="page-sub"><?= e($computerName) ?></p><?php endif; ?>
      <p id="frontera-message" role="status"><?= e($message) ?></p>
      <?php if ($checkAutomatically): ?>
        <noscript><p>Select Refresh status to check again.</p></noscript>
      <?php endif; ?>
      <?php if ($canCheck): ?>
        <form id="frontera-status" class="inline-form" method="post" action="frontera.php">
          <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
          <input type="hidden" name="id" value="<?= $agentId ?>">
          <input type="hidden" name="target" value="<?= e($target) ?>">
          <input type="hidden" name="attempt" value="<?= e($attempt) ?>">
          <button class="btn-primary" type="submit" name="action" value="progress">Refresh status</button>
          <button class="btn-ghost" type="submit" name="action" value="stop">Stop</button>
        </form>
      <?php endif; ?>
      <?php if ($startManaged): ?></div><?php endif; ?>
      <p><?php if ($agentId !== null): ?><a href="agent.php?id=<?= $agentId ?>">Back to computer</a>
         <?php else: ?><a href="clients.php">Back to clients and computers</a><?php endif; ?></p>
    </section>
    <?php if ($startManaged): ?>
      <script>
      (() => {
        const status = document.getElementById('frontera-request-status');
        const form = document.getElementById('frontera-status');
        const title = document.getElementById('frontera-title');
        const message = document.getElementById('frontera-message');
        const computerName = status.querySelector('.page-sub')?.textContent || 'Computer';
        const endpoint = form.getAttribute('action');
        const fields = new URLSearchParams(new FormData(form));

        let viewer;
        let request;
        let timer;
        let busy = false;
        let ended = false;
        let viewerRequested = false;
        let remaining = 8;

        function payload(action) {
          const body = new URLSearchParams(fields);
          body.set('action', action);
          return body;
        }

        function cancelChecks() {
          ended = true;
          clearTimeout(timer);
          request?.abort();
        }

        function finish(reason, viewerStopping = false) {
          if (ended) return;
          cancelChecks();

          const activeViewer = viewer;
          viewer = null;
          try {
            if (!viewerStopping) activeViewer?.stop();
          } finally {
            if (!status.hidden) {
              title.textContent = 'Frontera viewer closed';
              message.textContent = reason;
              form.hidden = true;
            }
            void fetch(endpoint, {
              method: 'POST', body: payload('stop'), cache: 'no-store',
              keepalive: true, redirect: 'error',
            }).catch(() => {});
          }
        }

        async function post(action) {
          const controller = new AbortController();
          request = controller;
          const expiresAt = performance.now() + 3500;
          const deadline = setTimeout(() => controller.abort(), 3500);
          try {
            const response = await fetch(endpoint, {
              method: 'POST', body: payload(action), headers: {'Accept': 'application/json'},
              cache: 'no-store', redirect: 'error', signal: controller.signal,
            });
            if (!response.ok) throw new Error('Frontera unavailable');
            const result = await response.json();
            if (controller.signal.aborted || performance.now() >= expiresAt) throw new Error('Frontera request expired');
            return result;
          } finally {
            clearTimeout(deadline);
            request = null;
          }
        }

        async function openViewer() {
          message.textContent = 'Opening the Frontera viewer.';
          let startManagedViewer;
          const browserHint = 'Check that this browser can access Frontera on your private network.';
          const loadFailed = 'The Frontera viewer could not load. ' + browserHint;
          const loadTimedOut = 'The Frontera viewer took too long to load. ' + browserHint;
          const expiresAt = performance.now() + 4000;
          const deadline = setTimeout(() => finish(loadTimedOut), 4000);
          try {
            ({startManagedViewer} = await import('/frontera/managed.js'));
            if (ended) return;
            if (performance.now() >= expiresAt) {
              finish(loadTimedOut);
              return;
            }
            if (typeof startManagedViewer !== 'function') throw new Error('Viewer module unavailable');
          } catch {
            finish(performance.now() >= expiresAt ? loadTimedOut : loadFailed);
            return;
          } finally {
            clearTimeout(deadline);
          }

          viewerRequested = true;
          const started = performance.now();
          const ticket = await post('viewer');
          if (ended) return;
          if (ticket.state !== 'authorized') throw new Error('Viewer unavailable');
          const activeViewer = startManagedViewer(
            {session: ticket.session, viewer_key: ticket.viewer_key},
            computerName,
            () => finish('Frontera live view closed.', true),
          );
          if (ended) {
            activeViewer.stop();
          } else {
            viewer = activeViewer;
            status.hidden = true;
            scheduleProgressSince(started);
          }
        }

        function schedule(delay) {
          if (!ended) timer = setTimeout(checkProgress, delay);
        }

        function scheduleProgressSince(started) {
          schedule(Math.max(0, 2000 - (performance.now() - started)));
        }

        async function checkProgress() {
          if (ended || busy) return;
          busy = true;
          try {
            const started = performance.now();
            const progress = await post('progress');
            if (ended) return;
            if (progress.state === 'pending' && !viewerRequested) {
              if (--remaining > 0) {
                schedule(3000);
              } else {
                message.textContent = 'Still waiting for the computer. Check that its desktop is unlocked and the Frontera window is visible. '
                  + 'Select Refresh status to check again, or Stop to cancel the request.';
              }
              return;
            }
            if (progress.state !== 'authorized') throw new Error('Authorization ended');
            if (viewerRequested) scheduleProgressSince(started);
            else await openViewer();
          } catch {
            finish(viewer ? 'The connection could not be verified.' : 'The live view is unavailable. Return to the computer to try again.');
          } finally {
            busy = false;
          }
        }

        form.addEventListener('submit', event => {
          if (event.submitter?.value === 'stop' && !ended && !viewer) {
            // Submit the existing Stop form while waiting for the computer.
            cancelChecks();
            return;
          }
          event.preventDefault();
          if (event.submitter?.value === 'stop') {
            finish('Frontera live view closed.');
          } else if (!ended && !busy) {
            clearTimeout(timer);
            remaining = 8;
            void checkProgress();
          }
        });
        const leaving = () => finish('The viewer page was closed.');
        window.addEventListener('pagehide', leaving);
        document.addEventListener('freeze', leaving);
        schedule(0);
      })();
      </script>
    <?php elseif ($checkAutomatically): ?>
      <script>
      (() => {
        const form = document.getElementById('frontera-status');
        const title = document.getElementById('frontera-title');
        const message = document.getElementById('frontera-message');
        let remaining = 8;
        let timer;
        let leaving = false;
        form.addEventListener('submit', () => {
          leaving = true;
          clearTimeout(timer);
        });
        function schedule() {
          if (leaving) return;
          if (remaining > 0) {
            timer = setTimeout(checkProgress, 3000);
          } else {
            message.textContent = 'Still waiting for the computer. Select Refresh status to check again.';
          }
        }
        async function checkProgress() {
          remaining--;
          const data = new URLSearchParams(new FormData(form));
          data.set('action', 'progress');
          try {
            const response = await fetch(form.getAttribute('action'), {
              method: 'POST', body: data, headers: {'Accept': 'application/json'},
              cache: 'no-store', redirect: 'error',
            });
            if (leaving) return;
            if (!response.ok) throw new Error('Progress unavailable');
            const result = await response.json();
            if (result.state === 'pending') {
              schedule();
            } else if (result.state === 'authorized') {
              title.textContent = result.title;
              message.textContent = result.message;
              document.title = result.title + ' | Milepost';
            }
          } catch {
            if (!leaving) message.textContent = 'Milepost could not confirm the current request. Use Refresh status to check again.';
          }
        }
        message.textContent += ' This page checks automatically.';
        schedule();
      })();
      </script>
    <?php endif;
    layout_footer(true);
    exit;
}

$rawId = $_POST['id'] ?? null;
$id = is_string($rawId) && preg_match('/\A[1-9][0-9]{0,9}\z/', $rawId) === 1 ? (int)$rawId : 0;
$target = $_POST['target'] ?? null;
$attempt = $_POST['attempt'] ?? null;
$action = $_POST['action'] ?? null;
if ($id < 1 || $id > 4294967295 || (string)$id !== $rawId || !mp_frontera_hex($target, 64)
    || !in_array($action, ['connect', 'progress', 'stop', 'viewer'], true)
    || ($action === 'connect' ? array_key_exists('attempt', $_POST) : !mp_frontera_attempt($attempt))) {
    mp_frontera_status_page($user, 400, 'Invalid Frontera request', 'Open Frontera again from the computer page.');
}

$uid = (int)$user['id'];
$wantsJson = ($_SERVER['HTTP_ACCEPT'] ?? '') === 'application/json';
$isStop = $action === 'stop';
$settings = $isStop ? null : cfg('frontera', []);
$nomination = mp_frontera_staff_nomination($settings);
$revision = $isStop ? null : mp_frontera_wfh_config_revision();
$config = mp_frontera_bridge_config();
$managedPreview = ($config['managed_preview'] ?? false) === true;
if ($action === 'viewer') {
    if (!$wantsJson) {
        mp_frontera_status_json(['state' => 'unavailable'], 406);
    }
    if (!$managedPreview) {
        mp_frontera_status_json(['state' => 'unavailable'], 503);
    }
}
if ($config === null || (!$isStop && $revision === null)) {
    mp_frontera_status_page($user, 503, 'Frontera unavailable', 'The Frontera service is unavailable.');
}
$requiresOnline = !$isStop && ($action !== 'progress' || $managedPreview || $nomination !== null);
try {
    $pdo = db();
    $tenantId = tenant_require();
    $row = mp_frontera_staff_enrollment($pdo, $uid, $tenantId, $id, liveFields: true);
    $staff = $row === null ? null : mp_frontera_staff_identity($row, $uid);
    if ($staff === null || (!$isStop && ($staff['role'] !== $user['role']
        || !mp_frontera_staff_nomination_matches($nomination, $staff)))) {
        mp_frontera_status_page($user, 404, 'Computer unavailable', 'Select a computer from Clients & computers.');
    }
    $online = !$isStop && mp_frontera_agent_online($row);
    if ($requiresOnline && !$online) {
        mp_frontera_status_page($user, 409, 'Computer offline', 'Try again when this computer is online.', $id);
    }

    if (!$isStop && !mp_frontera_staff_config_current($settings, $revision)) {
        mp_frontera_status_page($user, 503, 'Frontera unavailable', 'Milepost could not confirm the Frontera request.');
    }
    $binding = mp_frontera_bridge_call($config, 'status', $staff);
    if ($binding['state'] !== 'ready') {
        $message = $binding['state'] === 'waiting'
            ? 'Frontera is waiting for this computer to register again.'
            : 'The Frontera service could not confirm this computer.';
        mp_frontera_status_page($user, 503, 'Frontera unavailable', $message, $id, $target, $attempt);
    }
    if (!hash_equals(mp_frontera_staff_target($staff, $config['origin'], $binding['binding']), $target)) {
        mp_frontera_status_page($user, 409, 'Computer setup changed', 'Return to the computer page to select Frontera again.', $id);
    }

    // Status is a network read. Recheck current staff and enrollment after it, before sending an action.
    $current = mp_frontera_staff_enrollment($pdo, $uid, $tenantId, $id, $staff['client_id'], liveFields: true);
    if ($current === null || mp_frontera_staff_identity($current, $uid) !== $staff) {
        mp_frontera_status_page($user, 409, 'Frontera request expired', 'Return to the computer page to check its current setup.');
    }
    if ($online && !mp_frontera_agent_online($current)) {
        mp_frontera_status_page($user, 409, 'Computer offline', 'Try again when this computer is online.', $id);
    }
    if (!$isStop && !mp_frontera_staff_config_current($settings, $revision)) {
        mp_frontera_status_page($user, 503, 'Frontera unavailable', 'Milepost could not confirm the Frontera request.');
    }
    if ($action === 'connect') {
        mp_audit_write($pdo, $tenantId, $uid, $id, 'frontera_connect_requested', '', null, true);
    } elseif ($action === 'stop') {
        mp_frontera_audit_outcome($pdo, $tenantId, $uid, $id, 'frontera_stop_requested');
    }

    $fields = $staff + ['binding' => $binding['binding']];
    if ($attempt !== null) {
        $fields['attempt'] = $attempt;
    }
    if ($action === 'stop') {
        try {
            $reply = mp_frontera_bridge_call($config, $action, $fields);
        } catch (RuntimeException) {
            $reply = ['state' => 'unavailable'];
        }
        [$status, $title, $message, $audit] = match ($reply['state']) {
            'stopped' => [200, 'Frontera stopped', 'The connection request was cancelled.', 'frontera_request_cancelled'],
            'stop_confirmed' => [200, 'Frontera stop confirmed',
                'The remote computer confirmed that the session ended.', 'frontera_stop_confirmed'],
            default => [503, 'Frontera stop unconfirmed',
                'Milepost could not confirm that the session ended on the remote computer.', 'frontera_stop_unconfirmed'],
        };
        mp_frontera_audit_outcome($pdo, $tenantId, $uid, $id, $audit);
        mp_frontera_status_page($user, $status, $title, $message, $id);
    }

    $reply = mp_frontera_bridge_call($config, $action, $fields);
    if ($reply['state'] !== 'unavailable') {
        $fresh = mp_frontera_staff_enrollment($pdo, $uid, $tenantId, $id, $staff['client_id'], liveFields: true);
        if ($fresh === null || mp_frontera_staff_identity($fresh, $uid) !== $staff
            || ($online && !mp_frontera_agent_online($fresh)) || !mp_frontera_staff_config_current($settings, $revision)) {
            $reply = ['state' => 'unavailable'];
        }
    }
    if ($action === 'viewer' && $reply['state'] === 'authorized') {
        mp_frontera_audit_outcome($pdo, $tenantId, $uid, $id, 'frontera_viewer_issued');
    }
} catch (RuntimeException) {
    mp_frontera_status_page($user, 503, 'Frontera unavailable', 'Milepost could not confirm the Frontera request.');
}

if ($action === 'viewer') {
    mp_frontera_status_json($reply, $reply['state'] === 'authorized' ? 200 : 503);
}
if ($action === 'progress' && $wantsJson) {
    $result = ['state' => $reply['state']];
    if ($reply['state'] === 'authorized') {
        $result += ['title' => MP_FRONTERA_VERIFIED_TITLE, 'message' => MP_FRONTERA_VERIFIED_MESSAGE];
    }
    mp_frontera_status_json($result, match ($reply['state']) {
        'pending' => 202,
        'authorized' => 200,
        default => 503,
    });
}

$computerName = trim($current['display_name'] ?? '') ?: $current['hostname'];
switch ($reply['state']) {
    case 'pending':
        mp_frontera_status_page($user, 202, 'Connecting with Frontera',
            'Waiting for the computer to respond.',
            $id, $target, $reply['attempt'] ?? $attempt, $computerName, $managedPreview);
    case 'authorized':
        mp_frontera_status_page($user, 200, MP_FRONTERA_VERIFIED_TITLE, MP_FRONTERA_VERIFIED_MESSAGE,
            $id, $target, $attempt, $computerName, $managedPreview);
    default:
        mp_frontera_status_page($user, 503, 'Frontera request unavailable',
            'Milepost could not confirm the request with Frontera.', $id, $target, $attempt);
}
