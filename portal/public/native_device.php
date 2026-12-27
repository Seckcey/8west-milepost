<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/native_page.php';
// Mac and Linux computers open at agent.php (P16 slice 5). This file takes the page's POSTs, and prints the page
// after one that failed or with Westy's answer, with the same strict headers as ever. A GET goes on to agent.php.
enforce_https();
$user = require_login();
$agent = mp_native_page_agent($user, (int)($_GET['id'] ?? 0));   // staff, this MSP, a Mac or Linux computer
$id = (int)$agent['id'];
$platform = mp_agent_platform($agent);
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    header('Location: ' . mp_native_page_moved($id, $_GET));
    exit;
}
$flash = null;
$advice = null;
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    csrf_check();
    try {
        if (($_POST['action'] ?? '') === 'westy_advice') {
            $selectedEvidence = [];
            if (($_POST['share_health'] ?? '') === '1') {
                $preview = $_SESSION['native_westy_previews'][(string)($_POST['preview_key'] ?? '')] ?? null;
                if (!is_array($preview) || $preview['expires_at'] < time() || $preview['tenant_id'] !== tenant_require() || $preview['client_id'] !== (int)$agent['client_id'] || $preview['agent_id'] !== $id || $preview['user_id'] !== (int)$user['id']) throw new RuntimeException('The health preview expired or the device ownership changed. Review the current preview and try again.');
                $selectedEvidence = $preview['evidence'];
            }
            $advice = mp_native_westy_recommend(db(), $agent, $user, (string)($_POST['problem'] ?? ''), $selectedEvidence);
        } else {
        $op = (string)($_POST['operation'] ?? '');
        $args = [];
        if ($op === 'command') $args['script'] = (string)($_POST['script'] ?? '');
        if ($op === 'service_control') $args = ['name' => (string)($_POST['service_name'] ?? ''), 'action' => (string)($_POST['service_action'] ?? '')];
        if ($op === 'reboot') $args = ['delay_seconds' => 60];
        if ($op === 'logs') {
            $args = ['lines' => 100];
            if ($platform === 'linux' && trim((string)($_POST['unit'] ?? '')) !== '') $args['unit'] = trim((string)$_POST['unit']);
        }
        if ($op === 'package_install') {
            $selection = trim((string)($_POST['packages'] ?? ''));
            $args = $platform === 'linux' ? ['packages' => preg_split('/\s+/', $selection, -1, PREG_SPLIT_NO_EMPTY)] : ['kind' => 'softwareupdate', 'label' => $selection, 'restart' => 'never'];
        }
        $payload = ['schema' => 'milepost.native_job.v1', 'operation' => $op, 'args' => $args];
        if ($op === 'command') $payload['timeout_seconds'] = filter_var($_POST['timeout'] ?? 60, FILTER_VALIDATE_INT) ?: 60;
        $jobId = mp_native_request(db(), $id, (int)$user['id'], (string)($_POST['request_key'] ?? ''), $payload, (string)($_POST['confirmation'] ?? ''));
        $_SESSION['mp_flash'] = ['ok', 'Request sent. This computer will report its progress in Activity.'];
        header('Location: agent.php?id=' . $id . '&tab=activity&job=' . $jobId . '#result-' . $jobId); exit;
        }
    } catch (InvalidArgumentException|RuntimeException $e) { $flash = ['err', $e instanceof PDOException ? 'Operation could not be queued.' : $e->getMessage()]; }
    catch (Throwable $e) { $flash = ['err', 'Operation could not be queued.']; }
}
if (!$flash && isset($_SESSION['mp_flash'])) { $flash = $_SESSION['mp_flash']; unset($_SESSION['mp_flash']); }
$view = mp_native_page_data($agent, $user) + compact('agent', 'user', 'flash', 'advice');
$tab = (string)($_GET['tab'] ?? 'overview');
$selectedJob = mp_native_page_job($_GET);
// A POST's answer: the page's own strict headers. Job results poll our tenant-scoped endpoint; nothing external.
layout_header($agent['display_name'] ?: $agent['hostname'], $user, true, true, '', true);
echo '<link rel="stylesheet" href="assets/css/computer.css?v=' . e(MP_ASSET_VER) . '-c14">';
mp_native_workspace($view + compact('tab', 'selectedJob'));
layout_footer(true);
