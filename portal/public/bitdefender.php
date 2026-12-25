<?php
declare(strict_types=1);
/**
 * Protection. Every tab opens from saved status and Milepost's own data and asks Bitdefender nothing. Only a
 * submitted change or installation waits for Bitdefender, and one computer's live review has an address of its
 * own (bitdefender_review.php).
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
require_once __DIR__ . '/../lib/bitdefender_saved_computers.php';
require_once __DIR__ . '/../lib/bitdefender_threats.php';
require_once __DIR__ . '/../lib/bitdefender_detections.php';
require_once __DIR__ . '/../lib/bitdefender_group_view.php';   // what came of an installation
require_once __DIR__ . '/../lib/bitdefender_setup_actions.php';
require_once __DIR__ . '/../lib/bitdefender_actions.php';
require_once __DIR__ . '/../lib/bitdefender_agent_view.php';   // mp_bd_agent_parts()
require_once __DIR__ . '/../lib/client_dashboard.php';   // client_dashboard_lead(), for one client's Protection

enforce_https();
$user = require_login();
if (!in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Unavailable');
}
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$query = mp_bd_workspace_query($_GET);
$view = match ($query['tab'] ?? '') {
    'threats' => mp_bd_threats_query($_GET),
    'detections' => mp_bd_detections_query($_GET),
    default => mp_bd_saved_list_query($_GET),
};
if ($query === null || $view === null) {
    http_response_code(404);
    exit('Unavailable');
}
$tenantId = tenant_require();
$clientId = $query['client_id'];
$clients = mp_bd_workspace_clients(db());
$client = null;
foreach ($clients as $candidate) {
    if ((int)$candidate['id'] === $clientId) $client = $candidate;
}
if ($clientId > 0 && $client === null) {
    http_response_code(404);
    exit('Unavailable');
}
$computer = null;
if (isset($query['agent_id'])) {
    $st = db()->prepare('SELECT id, tenant_id, client_id, hostname, display_name, os_name, agent_version, capabilities_json, last_seen_at, is_archived
        FROM agents WHERE id = :agent AND client_id = :client AND tenant_id = :tenant AND is_archived = 0');
    $st->execute(['agent' => $query['agent_id'], 'client' => $clientId, 'tenant' => $tenantId]);
    $computer = $st->fetch() ?: null;
}
$rawConfig = cfg('security_gateway', []);
$rawConfig = is_array($rawConfig) ? $rawConfig : [];
$slug = bd_deploy_tenant_slug(db(), $tenantId);
$threats = mp_bd_incidents_config((string)$slug, $rawConfig) !== null;
$detections = mp_bd_events_config((string)$slug, $rawConfig) !== null;
if (($query['tab'] === 'threats' && !$threats) || ($query['tab'] === 'detections' && !$detections)) {
    http_response_code(404);
    exit('Unavailable');
}
$chosen = $query['tab'] === 'computers' ? $query['agent_id'] ?? 0 : 0;   // the computer to install on; on Threats and Detections it only narrows the list
$st = db()->prepare('SELECT name FROM tenants WHERE id = ?');
$st->execute([$tenantId]);
$provider = trim((string)$st->fetchColumn());   // whose own account the detailed reports cover

// Validate role, owned client, form and CSRF before anything is asked or changed.
if ($method === 'POST') {
    session_start_secure();
    $action = $_POST['action'] ?? '';
    $replacementPost = in_array($action, MP_CPRP_ACTIONS, true);
    $installationPost = $action === 'install_computer' || $replacementPost;
    $retryProvision = in_array($action, ['retry_provision', 'setup_provision'], true);
    $setEdrChoice = $action === 'set_edr_choice';
    if (!in_array($user['role'] ?? '', $installationPost ? ['admin', 'tech'] : ['admin'], true)
        || $client === null || isset($query['fragment']) || $query['tab'] !== ($installationPost ? 'computers' : 'setup')) {
        http_response_code(403); exit('Unavailable');
    }
    $installationRedirect = static function (int $agentId, array $flash) use ($user, $tenantId, $clientId): never {
        bd_session_reopen(db(), $user);
        $_SESSION['bd_install_notice'] = ['tenant' => $tenantId, 'client' => $clientId, 'agent' => $agentId, 'flash' => $flash];
        header('Location: ' . bd_customer_install_url($clientId, $agentId), true, 303);
        exit(e($flash[1]));
    };
    if ((!$installationPost && !$retryProvision && !$setEdrChoice && !mp_bd_customer_form_valid($_POST, $_SESSION))
        || ($setEdrChoice && !mp_bd_edr_form_valid($_POST, $_SESSION))
        || ($retryProvision && !mp_bd_auto_retry_form_valid($_POST, $_SESSION))
        || ($installationPost && (!isset($query['agent_id'])
            || !($replacementPost ? mp_cprp_form_valid($_POST, $_SESSION) : bd_customer_install_form_valid($_POST, $_SESSION))))) {
        if ($installationPost && $computer !== null) {
            bd_deploy_refuse($user, $computer, 'form_invalid', 'Unavailable');
        }
        http_response_code(403);
        if ($installationPost && $computer !== null) {
            $installationRedirect((int)$computer['id'], ['err', bd_deploy_outcome_text('form_invalid')]);
        }
        exit('The form could not be verified.');
    }
    csrf_check();
    if ($installationPost && $computer === null) {
        $installationRedirect((int)$query['agent_id'], ['err', 'This computer is unavailable. Choose a computer from this client and review the installation again.']);
    }
    // Bitdefender can take a while to answer. The session is only read from here to the notice, so another
    // tab never waits. The bound tenant keeps it from reopening.
    tenant_bind($tenantId);
    session_write_close();
    if ($installationPost) {
        $answer = $replacementPost ? mp_cprp_handle_post(db(), $computer, $user, $_POST, $rawConfig)
            : bd_deploy_handle_request(db(), $computer, $user, $_POST, $rawConfig);
        // An accepted installation goes on in the client's list. Everything else is said where the person can act on it.
        if (!$replacementPost && $answer[0] === 'ok') {
            bd_group_return(db(), $user, $tenantId, $clientId, ['error' => null, 'computers' => [bd_group_line((int)$computer['id'], $computer, $answer)]]);
        }
        $installationRedirect((int)$computer['id'], $answer);
    }
    $done = mp_bd_setup_submit(db(), $slug, $rawConfig, $user, $client, $_POST);
    if (isset($done['refused'])) { http_response_code(403); exit($done['refused']); }
    bd_session_reopen(db(), $user, ['admin']);
    $_SESSION['bd_provision_notice'] = ['tenant_id' => $tenantId, 'client_id' => $clientId] + $done;
    header('Location: ' . mp_bd_workspace_url('setup', $clientId), true, 303);
    exit;
}

$waiting = $_SESSION['bd_install_notice'] ?? [];
$installNotice = $chosen > 0 && ($waiting['tenant'] ?? null) === $tenantId && ($waiting['client'] ?? null) === $clientId
    && ($waiting['agent'] ?? null) === $chosen ? $waiting['flash'] : null;
// A computer that is gone by now still gets the reason why nothing was installed.
if (isset($query['agent_id']) && $computer === null && ($installNotice[0] ?? null) !== 'err') {
    http_response_code(404);
    exit('Computer not found.');
}

$tab = $query['tab'];
$now = time();
$allowed = static fn(?array $config): bool => $config !== null && $slug !== null && mp_security_gateway_tenant_allowed($slug, $config);
$connected = $allowed(mp_security_gateway_config($rawConfig));
$access = mp_bd_setup_access($rawConfig, $slug, $user, $client);
// While reports are switched off, nothing that was saved earlier counts.
$source = $connected ? mp_bd_saved_source($slug, $rawConfig) : '';
$saved = static fn(string ...$kinds): array => mp_bd_saved_read(db(), $source, $clientId > 0 ? [$clientId] : [], $kinds, $now);
if ($tab === 'computers') {
    $data = ['view' => $view, 'computer' => $computer, 'installNotice' => $installNotice,
        'list' => mp_bd_saved_computers(db(), $source, $clients, $clientId, $access['customerVisible'], $view + ['agent' => $chosen], $now, $threats, $detections)];
} elseif ($tab === 'threats') {
    $data = ['view' => $view, 'computer' => $computer, 'list' => mp_bd_threats(db(), $source, $clients, $clientId, $view, $computer, $now)];
} elseif ($tab === 'detections') {
    $data = ['view' => $view, 'computer' => $computer, 'list' => mp_bd_detections(db(), $source, $clients, $clientId, $view, $computer, $now)];
} elseif ($tab === 'products') {
    $data = ['deployEnabled' => $allowed(mp_security_gateway_deploy_config($rawConfig)),
        'packages' => $clientId > 0 ? $saved('packages')[$clientId]['packages'] ?? null : $saved('account_packages')[0]['account_packages'] ?? null];
} elseif ($tab === 'billing') {
    $data = ['summary' => $saved('summary')[0]['summary'] ?? null];
} elseif ($tab === 'setup') {
    $answers = $saved('companies', 'plan', 'creations');
    $data = ['companies' => $answers[0]['companies'] ?? null, 'plan' => $answers[$clientId]['plan'] ?? null,
        'creations' => $answers[$clientId]['creations'] ?? null, 'autoRequests' => [], 'edrChoice' => null];
    if ($access['autoVisible']) {
        try {
            $data['autoRequests'] = mp_bd_auto_client_requests(db(), $clientId);
            $data['edrChoice'] = mp_bd_edr_settings(db(), $clientId);
        } catch (PDOException) {
            $data['autoRequests'] = null;
        }
    }
} else {
    $data = ['deployments' => null, 'waitingRequests' => null];
    try {
        $data['deployments'] = mp_bd_workspace_deployments(db(), $clientId);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable) { /* The page says that the history is unavailable. */ }
    // Customer protection requests still waiting for staff; absent storage shows nothing.
    try {
        if (mp_cbp_storage_ready(db())) $data['waitingRequests'] = mp_cbrn_open_requests(db(), $clientId);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable) {
        $data['waitingRequests'] = false;
    }
}
$clientNames = array_column($clients, 'name', 'id');
$csrf = csrf_token();
// One client's Protection is a tab of that client: its crumb and row of tabs lead the page, with
// Protection marked, above Protection's own head and row. All clients' Protection has no client row.
$clientLead = $clientId > 0 && $client !== null ? client_dashboard_lead($user, $client, mp_bd_workspace_url('computers', $clientId)) : '';
$model = compact('user', 'clientLead', 'provider', 'query', 'clientId', 'client', 'clients', 'clientNames', 'now', 'csrf', 'connected', 'threats', 'detections') + $access + $data
    + ['isolation' => mp_bd_actions_config((string)$slug, $rawConfig, 'isolation') !== null, 'exclusions' => mp_bd_actions_config((string)$slug, $rawConfig, 'exclusions') !== null,
        'parts' => mp_bd_agent_parts(db(), (string)$slug, $rawConfig)];

// The page's script asks for the results alone after a check. A notice waits for the page itself.
if (isset($query['fragment'])) {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-' . $tab);
    mp_bd_workspace_results($model);
    exit;
}
$flash = $_SESSION['bd_provision_notice'] ?? null;
$model['notice'] = null;
if (is_array($flash) && ($flash['tenant_id'] ?? null) === $tenantId && ($flash['client_id'] ?? null) === $clientId) {
    $model['notice'] = ['ok' => ($flash['ok'] ?? true) === true, 'message' => (string)$flash['message']];
    unset($_SESSION['bd_provision_notice']);
}
if ($installNotice !== null) unset($_SESSION['bd_install_notice']);
$model['groupResults'] = $tab === 'computers' && $clientId > 0 ? bd_group_take_results($_SESSION, $tenantId, $clientId) : [];
// The live review of one computer puts its one-time review_token on this page, so that page is drawn as a
// secret page from the start: no Westy script beside the token, no search, nothing cached, and its scripts
// may ask for that review and nothing else.
$secretPage = $chosen > 0;
layout_header('Protection', $user, false, $secretPage, '', $secretPage ? 'bitdefender_review.php' : false);
mp_bd_workspace_render($model);
layout_footer($secretPage);
