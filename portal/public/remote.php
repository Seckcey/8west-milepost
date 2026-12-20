<?php
/**
 * Remote-access handoff.
 *
 * A macOS GET is always a secret-free readiness page: it never contains the RustDesk
 * ID, password, or custom launch URI. Windows gets a direct handoff only after the same
 * central verdict confirms a current ID, running service, and verified provisioning.
 * A fresh, tenant-owned row and its latest verification receipt are re-evaluated under a
 * row lock for every Mac POST before any credential is recorded or disclosed.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';

enforce_https();
$user = require_login();
$role = (string)($user['role'] ?? '');
if (!in_array($role, ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Remote access is available only to authorized support staff.');
}

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if (!in_array($method, ['GET', 'POST'], true)) {
    http_response_code(405);
    header('Allow: GET, POST');
    exit('Method not allowed.');
}

$id = (int)($_GET['id'] ?? 0);
$tenantId = tenant_require();
$pdo = db();

/** Resolve ownership, archive state, and current generation through the tenant seam. */
function mp_remote_page_find_agent(PDO $pdo, int $tenantId, int $agentId, bool $forUpdate = false): ?array
{
    $statement = tenant_prepare(
        $pdo,
        'SELECT a.*, c.name AS client_name FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
          WHERE a.id = ? AND a.is_archived = 0 AND a.tenant_id = ?' . ($forUpdate ? ' FOR UPDATE' : '')
    );
    $statement->execute([$tenantId, $agentId, $tenantId]);
    return $statement->fetch() ?: null;
}

/** A failed controlled test may expose one deliberate admin-only password replacement path. */
function mp_remote_page_can_replace_credential(array $agent, array $decision): bool
{
    return ($decision['state'] ?? '') === 'verification_required'
        && in_array('last_session_failed', (array)($decision['reason_codes'] ?? []), true)
        && !empty($decision['credential_entry_allowed'])
        && empty($decision['credential_managed'])
        && !empty($decision['endpoint_launchable'])
        && !empty($decision['credential_allowed'])
        && (string)($agent['rustdesk_pass'] ?? '') !== '';
}

/**
 * Attended handoff: the device ID and launch link only, never a stored credential. RustDesk shows the
 * person at the Mac an Accept/Dismiss window; nothing connects until they accept.
 */
function mp_remote_page_render_attended_handoff(array $user, array $agent, array $decision): never
{
    if (empty($decision['attended_launch_allowed'])) {
        http_response_code(409);
        exit('Attended remote access is no longer ready.');
    }
    $agentId = (int)$agent['id'];
    $rustDeskId = (string)($agent['rustdesk_id'] ?? '');
    $launchUri = 'rustdesk://' . rawurlencode($rustDeskId);

    // The device ID steers a technician's viewer, so this response is private and non-cacheable too.
    layout_header(
        'Connect (attended) · ' . (string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? 'Computer')),
        $user,
        true,
        true
    );
    ?>
    <div class="page-head">
      <h2>Connect with the person at <?= e(mp_remote_page_name($agent)) ?></h2>
      <a class="btn-ghost" href="remote.php?id=<?= $agentId ?>">&larr; Remote access</a>
    </div>
    <p class="page-sub rc-who"><?= e(mp_remote_page_who($agent)) ?></p>
    <p class="page-sub">No password is used. The person signed in at the Mac must click <b>Accept</b> in the RustDesk window that appears.</p>

    <link rel="stylesheet" href="assets/css/computer.css?v=<?= e(MP_ASSET_VER) ?>-c13">
    <section class="card remote-card rc-connect">
      <p class="rc-open"><a class="btn-primary btn-lg" href="<?= e($launchUri) ?>">Open RustDesk</a></p>
      <div class="creds">
        <div class="cred">
          <label>Remote ID</label>
          <div class="copy-row"><code id="rd-id"><?= e($rustDeskId) ?></code>
            <button type="button" class="btn-sm btn-ghost" data-copy="rd-id">Copy</button></div>
        </div>
      </div>
      <ol class="small rc-steps">
        <li>Call or message the person at the Mac and tell them to expect a RustDesk request from 8 West IT.</li>
        <li>Select <b>Open RustDesk</b>. If your viewer asks for a password, leave it waiting; it continues when they click Accept.</li>
        <li>If RustDesk on the Mac shows a permissions warning, ask them to open <b>Westy Companion → Remote support setup</b> and turn on Screen Recording and Accessibility for RustDesk.</li>
      </ol>
      <?php mp_remote_page_render_viewer_guidance('First time connecting from this PC? Set up the viewer'); ?>
    </section>
    <?php
    layout_footer(true);
    exit;
}

/** Redirect through a secret-free GET after a mutation or refusal. */
function mp_remote_page_redirect(int $agentId, string $kind, string $message): never
{
    $_SESSION['mp_remote_flash'] = [$kind === 'ok' ? 'ok' : 'err', $message];
    header('Location: remote.php?id=' . $agentId, true, 303);
    exit;
}

/** What to call the computer on this page. */
function mp_remote_page_name(array $agent): string
{
    return (string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? 'Computer'));
}

/**
 * One line that says which computer this is: its client, who is signed in, and whether it is online.
 * A person reads it before opening a session, to be sure it is the right computer. Plain text; the
 * caller escapes it.
 */
function mp_remote_page_who(array $agent): string
{
    $parts = [];
    $client = trim((string)($agent['client_name'] ?? ''));
    if ($client !== '') $parts[] = $client;
    $person = trim((string)($agent['last_user'] ?? ''));
    $parts[] = $person !== '' ? 'Signed in: ' . $person : 'Nobody is signed in';
    $parts[] = agent_is_online($agent) ? 'Online' : 'Offline';
    return implode('. ', $parts) . '.';
}

/**
 * How to set up the RustDesk viewer on a support computer that has never connected: the guidance itself is
 * unchanged, folded behind one line so that someone whose viewer is already set up does not scroll past it
 * every time. It stays on the page: it is the only place that explains a false "Offline" in the viewer.
 * No relay setting is rendered here: operators obtain the protected profile out of band.
 */
function mp_remote_page_render_viewer_guidance(string $summary, bool $canOpenHere = true): void
{
    ?>
    <details class="mp-adv rc-viewer">
      <summary><?= e($summary) ?></summary>
      <div class="mp-panel is-info">
        <div class="mp-panel-title">Use the protected 8 West RustDesk viewer configuration</div>
        <div class="mp-panel-sub">
          A manually installed RustDesk viewer uses RustDesk’s public network by default. Computers in Milepost
          use the private 8 West ID and relay service, so an unconfigured viewer can incorrectly report
          a healthy computer as “Offline.” A stock viewer will not connect until its server profile is changed.
          <ol class="small rc-steps">
            <li>In RustDesk, open <b>Settings → Network</b> and unlock the network settings.</li>
            <li>Import the protected 8 West viewer profile (ID server, relay server, and public key) from approved operator storage, then select <b>Apply</b>.</li>
            <?php // The last step is only true where this page has the button. A computer that is not ready has none. ?>
            <li><?php if ($canOpenHere): ?>Return here and select <b>Open RustDesk</b>.<?php else: ?>When this computer is ready, open Connect for it again and select <b>Open RustDesk</b>.<?php endif; ?></li>
          </ol>
          Milepost intentionally does not display or embed the protected server profile here. Ask an 8 West
          administrator for that profile if it is not already installed on this support computer.
        </div>
      </div>
    </details>
    <?php
}

/** Render the only response that may contain the endpoint credential and launch URI. */
function mp_remote_page_render_handoff(
    array $user,
    array $agent,
    array $decision,
    bool $verificationTest,
    bool $windowsDirect = false
): never {
    $authorized = $verificationTest
        ? (!empty($decision['test_launch_allowed']) && !empty($decision['credential_allowed']))
        : (!empty($decision['launch_allowed']) && !empty($decision['credential_allowed']));
    if (!$authorized) {
        http_response_code(409);
        exit('Remote access is no longer ready.');
    }
    $agentId = (int)$agent['id'];
    $rustDeskId = (string)($agent['rustdesk_id'] ?? '');
    $password = (string)($agent['rustdesk_pass'] ?? '');
    $launchUri = 'rustdesk://' . rawurlencode($rustDeskId);
    $csrf = csrf_token();

    // The fourth layout flag replaces the baseline cache/referrer headers for this response.
    layout_header(
        ($verificationTest ? 'Test remote access' : 'Connect') . ' · '
            . (string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? 'Computer')),
        $user,
        true,
        true
    );
    ?>
    <div class="page-head">
      <h2><?= $verificationTest ? 'Controlled remote-access test' : 'Connect to ' . e(mp_remote_page_name($agent)) ?></h2>
      <?php // A Windows computer comes here straight from its own page; a Mac comes through its remote access page. ?>
      <?php if ($windowsDirect): ?>
        <a class="btn-ghost" href="agent.php?id=<?= $agentId ?>">&larr; <?= e(mp_remote_page_name($agent)) ?></a>
      <?php else: ?>
        <a class="btn-ghost" href="remote.php?id=<?= $agentId ?>">&larr; Remote access</a>
      <?php endif; ?>
    </div>
    <p class="page-sub rc-who"><?= e(mp_remote_page_who($agent)) ?></p>
    <?php if ($verificationTest): ?>
      <p class="page-sub">Use this one controlled attempt on <?= e(mp_remote_page_name($agent)) ?>, then record whether unattended control worked.</p>
    <?php elseif (!$windowsDirect): ?>
      <p class="page-sub">This credential is shown only after this computer passed verification as it is set up now.</p>
    <?php endif; ?>

    <link rel="stylesheet" href="assets/css/computer.css?v=<?= e(MP_ASSET_VER) ?>-c13">
    <section class="card remote-card rc-connect">
      <p class="rc-open"><a class="btn-primary btn-lg" href="<?= e($launchUri) ?>">Open RustDesk</a></p>
      <div class="creds">
        <div class="cred">
          <label>Remote ID</label>
          <div class="copy-row"><code id="rd-id"><?= e($rustDeskId) ?></code>
            <button type="button" class="btn-sm btn-ghost" data-copy="rd-id">Copy</button></div>
        </div>
        <div class="cred">
          <label>Password (unattended)</label>
          <?php if ($password !== ''): ?>
          <div class="copy-row">
            <span class="mp-secret" data-hidden="1"><code id="rd-pass" data-secret="<?= e($password) ?>">••••••••</code>
              <button type="button" class="btn-sm btn-ghost" data-reveal="rd-pass">Reveal</button></span>
            <span id="rd-pass-copy" hidden><?= e($password) ?></span>
            <button type="button" class="btn-sm btn-ghost" data-copy="rd-pass-copy">Copy</button>
          </div>
          <?php else: ?>
          <div class="copy-row"><span class="muted">Not set yet — configure it on the computer first.</span></div>
          <?php endif; ?>
        </div>
      </div>

      <?php mp_remote_page_render_viewer_guidance('First time connecting from this PC? Set up the viewer'); ?>

      <?php if ($verificationTest): ?>
      <div class="mp-panel is-info rc-record">
        <div class="mp-panel-title">Record the result for this computer as it is set up now</div>
        <div class="mp-panel-sub">If it works, Connect is turned on. If it fails, the password stays hidden until a later test works.</div>
        <form method="post" class="inline-form rc-record-form">
          <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
          <input type="hidden" name="action" value="record_verification">
          <input type="hidden" name="generation" value="<?= e((string)$decision['generation']) ?>">
          <button class="btn-primary" name="outcome" value="success">Unattended control worked</button>
          <button class="btn-ghost" name="outcome" value="failed">Test failed</button>
        </form>
      </div>
      <?php endif; ?>
    </section>
    <?php
    layout_footer(true);
    exit;
}

if ($method === 'POST') {
    csrf_check();
    $action = is_string($_POST['action'] ?? null) ? (string)$_POST['action'] : '';
    $pdo->beginTransaction();
    try {
        // Load both facts under the same transaction used by credential/receipt writes.
        $agent = mp_remote_page_find_agent($pdo, $tenantId, $id, true);
        if ($agent === null) {
            $pdo->rollBack();
            http_response_code(404);
            exit('Agent not found.');
        }
        $receipt = mp_remote_latest_receipt($pdo, $tenantId, $id);
        $decision = mp_remote_access_decision($agent, $receipt, agent_is_online($agent));
        if (mp_agent_platform($agent) !== 'macos') {
            $pdo->rollBack();
            http_response_code(405);
            exit('The verification workflow is available only for supported macOS devices.');
        }

        if ($action === 'record_credential') {
            if ($role !== 'admin') {
                $pdo->rollBack();
                http_response_code(403);
                exit('Only an administrator can record the unattended credential.');
            }
            $currentPassword = (string)($agent['rustdesk_pass'] ?? '');
            $isReplacement = mp_remote_page_can_replace_credential($agent, $decision);
            $isInitialCapture = !empty($decision['credential_entry_allowed']) && $currentPassword === '';
            if (!empty($decision['credential_managed'])) {
                // The agent owns this credential; a typed copy could only diverge from RustDesk's.
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'This Mac sets its unattended password automatically. Nothing was stored.');
            }
            if (!$isInitialCapture && !$isReplacement) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'The computer changed or is not ready for credential entry. Review its readiness and try again.');
            }
            $password = is_string($_POST['password'] ?? null) ? (string)$_POST['password'] : '';
            if (!preg_match('/\A[\x21-\x7E]{8,128}\z/D', $password)) {
                $pdo->rollBack();
                unset($_POST['password']);
                mp_remote_page_redirect($id, 'err', 'Use 8–128 printable characters with no spaces. The password was not stored.');
            }
            if ($isReplacement && hash_equals($currentPassword, $password)) {
                $pdo->rollBack();
                unset($_POST['password']);
                mp_remote_page_redirect($id, 'err', 'Enter the corrected unattended password before running a new controlled test.');
            }
            $passwordDigest = hash('sha256', $password);
            if ($isReplacement) {
                $update = $pdo->prepare(
                    "UPDATE agents SET rustdesk_pass = ?
                      WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND rustdesk_pass = ?"
                );
                $update->execute([$password, $id, $tenantId, $currentPassword]);
            } else {
                $update = $pdo->prepare(
                    "UPDATE agents SET rustdesk_pass = ?
                      WHERE id = ? AND tenant_id = ? AND is_archived = 0
                        AND (rustdesk_pass IS NULL OR rustdesk_pass = '')"
                );
                $update->execute([$password, $id, $tenantId]);
            }
            unset($_POST['password']);
            $password = '';
            $currentPassword = '';
            if ($update->rowCount() !== 1) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'The credential or the computer changed. Nothing was overwritten.');
            }
            // Re-read the locked row so the recorded audit follows a proven current write.
            $agent = mp_remote_page_find_agent($pdo, $tenantId, $id, true);
            if ($agent === null
                || !hash_equals($passwordDigest, hash('sha256', (string)($agent['rustdesk_pass'] ?? '')))) {
                throw new RuntimeException('credential write could not be verified');
            }
            $credentialAction = $isReplacement ? 'remote_credential_replaced' : 'remote_credential_recorded';
            audit((int)$user['id'], $id, $credentialAction,
                'provider=rustdesk mode=unattended_user source=operator');
            $pdo->commit();
            mp_remote_page_redirect(
                $id,
                'ok',
                $isReplacement
                    ? 'The unattended credential was replaced. Run a new controlled connection test before Connect is turned on.'
                    : 'The unattended credential was recorded. Run the controlled connection test next.'
            );
        }

        if ($action === 'test_launch') {
            if ($role !== 'admin') {
                $pdo->rollBack();
                http_response_code(403);
                exit('Only an administrator can run the verification test.');
            }
            if ((empty($decision['test_launch_allowed']) && empty($decision['launch_allowed']))
                || empty($decision['credential_allowed'])) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'The computer changed or is no longer eligible for a controlled test.');
            }
            $testDetail = 'provider=rustdesk mode=unattended_user generation=' . (string)$decision['generation']
                . ' source=operator';
            audit((int)$user['id'], $id, 'remote_test_launch', $testDetail);
            $pdo->commit();
            mp_remote_page_render_handoff($user, $agent, $decision, true);
        }

        if ($action === 'record_verification') {
            if ($role !== 'admin') {
                $pdo->rollBack();
                http_response_code(403);
                exit('Only an administrator can record verification.');
            }
            $generation = is_string($_POST['generation'] ?? null) ? (string)$_POST['generation'] : '';
            $outcome = is_string($_POST['outcome'] ?? null) ? (string)$_POST['outcome'] : '';
            if (!preg_match('/\A[a-f0-9]{32}\z/D', $generation)
                || !in_array($outcome, ['success', 'failed'], true)
                || !hash_equals((string)($decision['generation'] ?? ''), $generation)
                || empty($decision['endpoint_launchable'])
                || empty($decision['credential_allowed'])) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'The setup of this computer changed. Run a new controlled test before recording a result.');
            }

            // A receipt cannot be minted by posting the form fields directly: require this admin's
            // preceding controlled launch for the exact tenant, agent, and generation.
            $testDetail = 'provider=rustdesk mode=unattended_user generation=' . $generation . ' source=operator';
            $test = $pdo->prepare(
                "SELECT test.id FROM audit_log test
                  WHERE test.tenant_id = ? AND test.agent_id = ? AND test.user_id = ?
                    AND test.action = 'remote_test_launch' AND test.detail = ?
                    AND test.created_at >= UTC_TIMESTAMP() - INTERVAL 15 MINUTE
                    AND test.id > COALESCE((
                        SELECT MAX(prior.id) FROM audit_log prior
                         WHERE prior.tenant_id = ? AND prior.agent_id = ?
                           AND prior.action IN ('remote_credential_recorded', 'remote_credential_replaced',
                                                'remote_credential_rotated', 'remote_credential_reset',
                                                'remote_verification_receipt')
                    ), 0)
                  ORDER BY test.created_at DESC, test.id DESC LIMIT 1"
            );
            $test->execute([$tenantId, $id, (int)$user['id'], $testDetail, $tenantId, $id]);
            if ($test->fetchColumn() === false) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'Start a new controlled test before recording its result.');
            }
            $receiptDetail = mp_remote_receipt_detail($generation, $outcome);
            if ($receiptDetail === null) {
                throw new RuntimeException('verification receipt formatter refused validated input');
            }
            audit((int)$user['id'], $id, mp_remote_receipt_action(), $receiptDetail);
            $pdo->commit();
            $verifiedDays = intdiv(mp_remote_receipt_ttl_seconds(), 86400);
            mp_remote_page_redirect(
                $id,
                $outcome === 'success' ? 'ok' : 'err',
                $outcome === 'success'
                    ? 'Remote access was verified. It stays enabled until this Mac’s remote setup changes, for up to '
                        . ($verifiedDays >= 1 ? $verifiedDays . ' day' . ($verifiedDays === 1 ? '' : 's') : 'a few hours') . '.'
                    : 'The failed test was recorded. Remote credentials remain withheld.'
            );
        }

        if ($action === 'attended_launch') {
            // Admins and techs may start an attended session: no credential leaves Milepost, and the
            // person at the Mac decides in RustDesk whether the session starts.
            if (empty($decision['attended_launch_allowed'])) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'Attended remote access is not ready. Review the current checklist.');
            }
            audit((int)$user['id'], $id, 'remote_open',
                'provider=rustdesk mode=attended_user source=operator');
            $pdo->commit();
            mp_remote_page_render_attended_handoff($user, $agent, $decision);
        }

        if ($action === 'reset_managed_credential') {
            if ($role !== 'admin') {
                $pdo->rollBack();
                http_response_code(403);
                exit('Only an administrator can reset the unattended password.');
            }
            if (empty($decision['credential_managed']) || (string)($agent['rustdesk_pass'] ?? '') === '') {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'There is no automatically managed password to reset.');
            }
            // Clearing the stored copy makes the agent's next acknowledgement mismatch, so it sets a
            // fresh RustDesk password and reports it. The new storage also changes the generation.
            $reset = $pdo->prepare(
                "UPDATE agents SET rustdesk_pass = ''
                  WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND rustdesk_pass = ?"
            );
            $reset->execute([$id, $tenantId, (string)$agent['rustdesk_pass']]);
            if ($reset->rowCount() !== 1) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'The credential changed while resetting. Nothing was overwritten.');
            }
            audit((int)$user['id'], $id, 'remote_credential_reset',
                'provider=rustdesk mode=unattended_user source=operator');
            $pdo->commit();
            mp_remote_page_redirect($id, 'ok',
                'The stored password was cleared. This Mac will set and report a new one within a few minutes; run a new controlled test afterwards.');
        }

        if ($action === 'launch') {
            if (empty($decision['launch_allowed']) || empty($decision['credential_allowed'])) {
                $pdo->rollBack();
                mp_remote_page_redirect($id, 'err', 'Remote access is no longer ready. Review the current checklist.');
            }
            audit((int)$user['id'], $id, 'remote_open',
                'provider=rustdesk mode=unattended_user source=operator');
            $pdo->commit();
            mp_remote_page_render_handoff($user, $agent, $decision, false);
        }

        $pdo->rollBack();
        http_response_code(400);
        exit('Unsupported remote-access action.');
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $error;
    }
}

// Resolve GET from a fresh tenant-owned row. The platform branch below preserves Windows behavior.
$agent = mp_remote_page_find_agent($pdo, $tenantId, $id);
if ($agent === null) {
    http_response_code(404);
    exit('Agent not found.');
}
$receipt = mp_remote_latest_receipt($pdo, $tenantId, $id);
$decision = mp_remote_access_decision($agent, $receipt, agent_is_online($agent));
$remotePlatform = mp_agent_platform($agent);
if (!in_array($remotePlatform, ['windows', 'macos'], true)) {
    http_response_code(404);
    exit('Remote access is not available for this computer.');
}

// Windows keeps a direct GET handoff, but only after a fresh tenant-scoped row lock and central
// current-state verdict. The locked row/decision are the exact snapshot audited and handed off;
// a concurrent heartbeat cannot mix an older authorization with a newer ID or credential.
// A blocked response is deliberately secret-free: no stored ID, password, or launch URI.
if ($remotePlatform === 'windows') {
    $pdo->beginTransaction();
    try {
        $lockedAgent = mp_remote_page_find_agent($pdo, $tenantId, $id, true);
        if ($lockedAgent === null) {
            $pdo->rollBack();
            http_response_code(404);
            exit('Agent not found.');
        }
        if (mp_agent_platform($lockedAgent) !== 'windows') {
            $pdo->rollBack();
            http_response_code(409);
            exit('Remote access platform changed. Reload the computer page.');
        }
        $lockedReceipt = mp_remote_latest_receipt($pdo, $tenantId, $id);
        $lockedDecision = mp_remote_access_decision(
            $lockedAgent,
            $lockedReceipt,
            agent_is_online($lockedAgent)
        );

        if (empty($lockedDecision['launch_allowed']) || empty($lockedDecision['credential_allowed'])) {
            $pdo->commit();
            $agent = $lockedAgent;
            $decision = $lockedDecision;
        } else {
            if (str_starts_with((string)$lockedAgent['rustdesk_pass'], '!rd-v1:')) {
                require_once __DIR__ . '/../lib/rustdesk_storage.php';
                $lockedAgent['rustdesk_pass'] = mp_rd_read($pdo, $tenantId, $id, (string)$lockedAgent['rustdesk_pass'],
                    cfg('rustdesk_storage_key'));
            }
            audit((int)$user['id'], $id, 'remote_open',
                'provider=rustdesk mode=unattended_user source=operator');
            $pdo->commit();
            mp_remote_page_render_handoff($user, $lockedAgent, $lockedDecision, false, true);
        }
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $error;
    }

    if (empty($decision['launch_allowed']) || empty($decision['credential_allowed'])) {
        layout_header('Remote access not ready', $user);
        ?>
        <link rel="stylesheet" href="assets/css/computer.css?v=<?= e(MP_ASSET_VER) ?>-c13">
        <div class="page-head">
          <h2>Remote access is not ready</h2>
          <a class="btn-ghost" href="agent.php?id=<?= $id ?>">&larr; <?= e(mp_remote_page_name($agent)) ?></a>
        </div>
        <p class="page-sub rc-who"><?= e(mp_remote_page_who($agent)) ?></p>
        <div class="mp-panel is-warn" role="status">
          <div class="mp-panel-title">This computer can't be connected to yet</div>
          <div class="mp-panel-sub">Each item below has to pass first. Until then Milepost keeps the remote ID, the password and the launch link off this page.</div>
          <ul>
          <?php foreach ((array)($decision['reason_codes'] ?? []) as $reasonCode): ?>
            <li><?= e(mp_remote_reason_text((string)$reasonCode)) ?></li>
          <?php endforeach; ?>
          </ul>
        </div>
        <?php mp_remote_page_render_viewer_guidance('Does the RustDesk viewer say this computer is offline? Set up the viewer', false); ?>
        <p class="rc-back"><a class="btn-ghost" href="agent.php?id=<?= $id ?>">Back to <?= e(mp_remote_page_name($agent)) ?></a></p>
        <?php
        layout_footer();
        exit;
    }

    // Defensive fail-closed guard: the ready branch above always exits through the renderer.
    http_response_code(409);
    exit('Remote access is no longer ready.');
}

// macOS GET emits no endpoint secret. Even a ready Mac yields only a CSRF form; sensitive-page
// isolation below also protects credentials an administrator may type into the setup form.
$flash = $_SESSION['mp_remote_flash'] ?? null;
unset($_SESSION['mp_remote_flash']);
$csrf = csrf_token();
$isMac = true;
$credentialReplacementAllowed = mp_remote_page_can_replace_credential($agent, $decision);

// The page may contain an unattended-password input even though its initial HTML is secret-free.
// Treat the whole Mac setup/readiness surface as sensitive so cross-origin scripts cannot observe
// typed credentials or its CSRF token, and browser/proxy caches never retain the form response.
layout_header(
    'Remote access · ' . (string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? 'Computer')),
    $user,
    true,
    true
);
?>
<?php if (is_array($flash) && count($flash) === 2): ?>
  <div class="alert<?= $flash[0] === 'ok' ? ' alert-ok' : '' ?>"><?= e((string)$flash[1]) ?></div>
<?php endif; ?>
<div class="page-head">
  <h2>Remote access · <?= e((string)(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? 'Computer'))) ?></h2>
  <a class="btn-ghost" href="agent.php?id=<?= $id ?>">&larr; Computer details</a>
</div>

<section class="card remote-card">
  <h3>Attended: connect with the person at this Mac</h3>
  <?php if (!empty($decision['attended_launch_allowed'])): ?>
    <p>Use this when someone is at the Mac. No password is used: they click <b>Accept</b> in RustDesk before anything connects.</p>
    <form method="post" class="inline-form">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="attended_launch">
      <button class="btn-primary">Start attended connection</button>
    </form>
  <?php else: ?>
    <p class="muted">Not available yet:</p>
    <ul>
      <?php foreach ((array)($decision['attended_reason_codes'] ?? []) as $reasonCode): ?>
        <li><?= e(mp_remote_reason_text((string)$reasonCode)) ?></li>
      <?php endforeach; ?>
    </ul>
  <?php endif; ?>
</section>

<h3 style="margin-top:22px">Unattended: connect when no one is at the Mac</h3>
<?php if (!empty($decision['reason_codes'])): ?>
<div class="mp-panel <?= ($decision['state'] ?? 'blocked') === 'blocked' ? 'is-warn' : 'is-info' ?>" role="status">
  <div class="mp-panel-title"><?= ($decision['state'] ?? 'blocked') === 'verification_required'
      ? 'One controlled verification is required'
      : 'Unattended access is not ready' ?></div>
  <div class="mp-panel-sub">Milepost is withholding the unattended launch and stored credential until every required check passes.
    <?php if (($decision['state'] ?? 'blocked') === 'verification_required'): ?>
      After a successful test, unattended access stays enabled until this Mac’s remote setup changes, for up to
      <?= e((string)max(1, intdiv(mp_remote_receipt_ttl_seconds(), 86400))) ?> day(s).
    <?php endif; ?></div>
  <ul>
    <?php foreach ((array)$decision['reason_codes'] as $reasonCode): ?>
      <li><?= e(mp_remote_reason_text((string)$reasonCode)) ?></li>
    <?php endforeach; ?>
  </ul>
</div>
<?php endif; ?>

<?php if (!empty($decision['credential_managed'])): ?>
<section class="card remote-card">
  <h3>Unattended password</h3>
  <p>Milepost sets this Mac’s RustDesk password automatically and stores its copy only after the Mac confirms RustDesk accepted it. No one types or reads it during setup.</p>
  <?php if ($role === 'admin' && !empty($decision['credential_allowed'])): ?>
  <form method="post" class="inline-form" data-confirm="Clear the stored password?" data-confirm-body="The Mac will set and report a new one, and a new controlled test is required." data-confirm-ok="Reset password" data-confirm-danger>
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="reset_managed_credential">
    <button class="btn-ghost">Reset unattended password</button>
  </form>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php if (!empty($decision['credential_entry_allowed']) && !$credentialReplacementAllowed): ?>
  <?php if ($role === 'admin'): ?>
  <section class="card remote-card">
    <h3>Record the permanent unattended password</h3>
    <p>Enter the same password configured locally in RustDesk. Milepost never places it in a URL, command, audit detail, or setup output.</p>
    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="record_credential">
      <label for="remote-password">Unattended password</label>
      <input id="remote-password" type="password" name="password" minlength="8" maxlength="128"
             autocomplete="new-password" required>
      <button class="btn-primary" style="margin-top:12px">Record credential</button>
    </form>
  </section>
  <?php else: ?>
  <div class="mp-panel is-info"><div class="mp-panel-title">Administrator setup required</div>
    <div class="mp-panel-sub">An administrator must record the locally configured unattended password before verification.</div></div>
  <?php endif; ?>
<?php elseif (($decision['state'] ?? 'blocked') === 'verification_required'): ?>
  <?php if ($role === 'admin' && !empty($decision['test_launch_allowed'])): ?>
  <section class="card remote-card">
    <h3>Run a controlled connection test</h3>
    <p>This one-time test reveals the credential in a private, non-cacheable response. Record success only after unattended screen control actually works.</p>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="test_launch">
      <button class="btn-primary">Start controlled test</button>
    </form>
  </section>
  <?php else: ?>
  <div class="mp-panel is-info"><div class="mp-panel-title">Administrator verification required</div>
    <div class="mp-panel-sub">An administrator must complete the controlled test before technicians can connect.</div></div>
  <?php endif; ?>
  <?php if ($role === 'admin' && $credentialReplacementAllowed): ?>
  <section class="card remote-card">
    <h3>Replace the unattended password</h3>
    <p>If the failed test was caused by a mistyped portal password, enter the corrected value. A new controlled test is required after replacement.</p>
    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="record_credential">
      <label for="replacement-remote-password">Corrected unattended password</label>
      <input id="replacement-remote-password" type="password" name="password" minlength="8" maxlength="128"
             autocomplete="new-password" required>
      <button class="btn-ghost" style="margin-top:12px">Replace credential</button>
    </form>
  </section>
  <?php endif; ?>
<?php elseif (!empty($decision['launch_allowed'])): ?>
  <section class="card remote-card">
    <h3>Verified and ready</h3>
    <p>This computer and its latest verification match how it is set up now. Continue to the private credential handoff.</p>
    <form method="post" class="inline-form">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="launch">
      <button class="btn-primary">Continue to connect</button>
    </form>
    <?php if ($role === 'admin' && !empty($decision['credential_allowed'])): ?>
    <form method="post" class="inline-form" style="margin-top:10px">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="test_launch">
      <button class="btn-ghost">Retest current generation</button>
    </form>
    <?php endif; ?>
  </section>
<?php elseif ($isMac): ?>
  <p><a class="btn-ghost" href="agent.php?id=<?= $id ?>">Review Mac setup and readiness details</a></p>
<?php endif; ?>
<?php layout_footer(true);
