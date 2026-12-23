<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_protection_store.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
require_once __DIR__ . '/../lib/bitdefender_customers.php';
require_once __DIR__ . '/../lib/bitdefender_provisioning.php';
require_once __DIR__ . '/../lib/bitdefender_auto_provision.php';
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
if ($query === null) {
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
$customerError = null;
$installationRedirect = static function (int $agentId, array $flash) use ($tenantId, $clientId): never {
    session_start_secure();
    header('Cache-Control: no-store, private');
    $_SESSION['bd_install_notice'] = ['tenant' => $tenantId, 'client' => $clientId, 'agent' => $agentId, 'flash' => $flash];
    header('Location: ' . bd_customer_install_url($clientId, $agentId), true, 303);
    exit(e($flash[1]));
};
$replacementPost = $method === 'POST' && in_array($_POST['action'] ?? '', MP_CPRP_ACTIONS, true);
$installationPost = $method === 'POST' && (($_POST['action'] ?? '') === 'install_computer' || $replacementPost);
$installationAgent = null;
if (isset($query['agent_id'])) {
    $st = db()->prepare('SELECT id, tenant_id, client_id, hostname, display_name, os_name, agent_version, capabilities_json, last_seen_at, is_archived
        FROM agents WHERE id = :agent AND client_id = :client AND tenant_id = :tenant AND is_archived = 0');
    $st->execute(['agent' => $query['agent_id'], 'client' => $clientId, 'tenant' => $tenantId]);
    $installationAgent = $st->fetch() ?: null;
    if ($installationAgent === null && !$installationPost) {
        $missingNotice = $_SESSION['bd_install_notice'] ?? [];
        if ($method !== 'GET' || ($missingNotice['tenant'] ?? null) !== $tenantId
            || ($missingNotice['client'] ?? null) !== $clientId || ($missingNotice['agent'] ?? null) !== (int)$query['agent_id']
            || ($missingNotice['flash'][0] ?? null) !== 'err') {
            http_response_code(404); exit('Computer not found.');
        }
    }
}
$retryProvision = $method === 'POST' && in_array($_POST['action'] ?? '', ['retry_provision', 'setup_provision'], true);
$setEdrChoice = $method === 'POST' && ($_POST['action'] ?? '') === 'set_edr_choice';
// Validate role, owned client and CSRF before any provider read or mapping request.
if ($method === 'POST') {
    session_start_secure();
    if (!in_array($user['role'] ?? '', $installationPost ? ['admin', 'tech'] : ['admin'], true)
        || $client === null || $query['tab'] !== 'computers') {
        http_response_code(403); exit('Unavailable');
    }
    if ((!$installationPost && !$retryProvision && !$setEdrChoice && !mp_bd_customer_form_valid($_POST, $_SESSION))
        || ($setEdrChoice && !mp_bd_edr_form_valid($_POST, $_SESSION))
        || ($retryProvision && !mp_bd_auto_retry_form_valid($_POST, $_SESSION))
        || ($installationPost && (!isset($query['agent_id'])
            || !($replacementPost ? mp_cprp_form_valid($_POST, $_SESSION) : bd_customer_install_form_valid($_POST, $_SESSION))))) {
        if ($installationPost && $installationAgent !== null) {
            bd_deploy_refuse($user, $installationAgent, 'form_invalid', 'Unavailable');
        }
        http_response_code(403);
        if ($installationPost && $installationAgent !== null) {
            $installationRedirect((int)$installationAgent['id'], ['err', bd_deploy_outcome_text('form_invalid')]);
        }
        exit('The form could not be verified.');
    }
    csrf_check();
    if ($installationPost && $installationAgent === null) {
        $installationRedirect((int)$query['agent_id'], ['err', 'This computer is unavailable. Choose a computer from this client and review the installation again.']);
    }
}
$rawConfig = cfg('security_gateway', []);
$rawConfig = is_array($rawConfig) ? $rawConfig : [];
if ($installationPost) {
    // A confirmed installation needs none of the page's reads. The session is only read from here to the
    // notice, so another tab never waits for Bitdefender. The bound tenant keeps it from reopening.
    tenant_bind($tenantId);
    session_write_close();
    $installationRedirect((int)$installationAgent['id'], $replacementPost
        ? mp_cprp_handle_post(db(), $installationAgent, $user, $_POST, $rawConfig)
        : bd_deploy_handle_request(db(), $installationAgent, $user, $_POST, $rawConfig));
}
$agents = mp_bd_workspace_agents(db(), $clientId);
$agentLimitReached = count($agents) > 1000;
$agents = array_slice($agents, 0, 1000);
$clientNames = [];
foreach ($clients as $item) $clientNames[(int)$item['id']] = (string)$item['name'];
$config = mp_security_gateway_config($rawConfig);
$slug = bd_deploy_tenant_slug(db(), $tenantId);
$autoConfig = mp_bd_auto_config($rawConfig);
$autoVisible = $client !== null && $autoConfig !== null && $slug !== null && mp_security_gateway_tenant_allowed($slug, $autoConfig);
$autoRequests = [];
$edrChoice = null;
$clientSubscription = null;
if ($setEdrChoice && !$autoVisible) { http_response_code(403); exit('Unavailable'); }
if ($retryProvision) {
    $setup = ($_POST['action'] ?? '') === 'setup_provision';
    $outcome = null;
    $ok = $autoVisible && ($setup
        ? mp_bd_auto_setup(db(), $slug, $rawConfig, $clientId, $_POST['kind'], (int)$user['id'])
        : mp_bd_auto_retry(db(), $slug, $rawConfig, $clientId, $_POST['kind'], (int)$user['id'], true, null, $outcome));
    if (!$ok && $outcome !== 'outcome_unknown') {
        http_response_code(403); exit('This setup request is unavailable for retry.');
    }
    $_SESSION['bd_provision_notice'] = ['tenant_id' => $tenantId, 'client_id' => $clientId,
        'message' => match ($outcome) {
            'package_available' => 'The client catalogue contains one package with the requested name. Package setup is complete.',
            'outcome_unknown' => 'The package could not be confirmed. The creation request still needs review.',
            default => $setup ? 'Bitdefender setup is queued.' : 'Bitdefender setup is queued for another check.',
        }];
    header('Location: ' . mp_bd_workspace_url('computers', $clientId), true, 303); exit;
}
if ($autoVisible && $method === 'GET') {
    try {
        $autoRequests = mp_bd_auto_client_requests(db(), $clientId);
        $edrChoice = mp_bd_edr_settings(db(), $clientId);
    } catch (PDOException) {
        $autoRequests = null;
    }
}
$customerConfig = mp_bd_customer_config($rawConfig);
$customerVisible = $customerConfig !== null && $slug !== null && mp_security_gateway_tenant_allowed($slug, $customerConfig);
$customerWriteConfig = mp_bd_customer_config($rawConfig, true);
$customerCanMap = ($user['role'] ?? '') === 'admin' && $customerWriteConfig !== null && $slug !== null
    && mp_security_gateway_tenant_allowed($slug, $customerWriteConfig);
$provisionConfig=mp_bd_provision_config($rawConfig);
$canProvision=($user['role'] ?? '')==='admin' && $provisionConfig!==null && $slug!==null
    && mp_security_gateway_tenant_allowed($slug,$provisionConfig) && $client!==null && mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null);
$provisionNotice=null; $provisionOperations=null;
$provisionFlash=$_SESSION['bd_provision_notice'] ?? null;
if (is_array($provisionFlash) && ($provisionFlash['tenant_id'] ?? null)===$tenantId && ($provisionFlash['client_id'] ?? null)===$clientId) {
    $provisionNotice=$provisionFlash['message'];unset($_SESSION['bd_provision_notice']);
}
$customerNotice = false;
if (($_SESSION['bd_customer_notice']['tenant_id'] ?? null) === $tenantId
    && ($_SESSION['bd_customer_notice']['client_id'] ?? null) === $clientId) {
    $customerNotice = true; unset($_SESSION['bd_customer_notice']);
}
// Bitdefender can take many seconds to answer. Release the session lock until the page has its answers.
tenant_bind($tenantId);
session_write_close();
// The review of one computer shows neither the creation history nor the plan, so it does not wait for them.
// Every submitted change still needs both.
$installPage = $method === 'GET' && isset($query['agent_id']);
if ($canProvision && !$setEdrChoice && !$installPage) {
    $result = mp_bd_provision_operations($slug, $client['suite_customer_id'], $provisionConfig);
    $provisionOperations = $result['data']['operations'] ?? null;
}
if ($method === 'POST' && !$setEdrChoice) {
    if (!$customerCanMap) { http_response_code(403); exit('Client connections are not enabled.'); }
    // The creation history may have taken a while. The person must still be a signed-in admin.
    if (!bd_request_still_allowed(db(), $user, ['admin'])) { http_response_code(403); exit('Unavailable'); }
    $result = mp_bd_customer_connect($slug, $client, $user,
        ['company_ref' => $_POST['company_ref'], 'confirmation' => $_POST['confirmation']], $rawConfig);
    if ($result['ok']) {
        if ($autoVisible) {
            try {
                mp_bd_auto_close_bound_company(db(), $clientId, (int)$user['id']);
            } catch (Throwable) {
                // Best effort: the company connection is already saved in the Gateway.
            }
        }
        session_start_secure();
        $_SESSION['bd_customer_notice'] = ['tenant_id' => $tenantId, 'client_id' => $clientId];
        header('Location: ' . mp_bd_workspace_url('computers', $clientId), true, 303); exit;
    }
    $customerError = match ($result['error'] ?? '') {
        'conflict' => 'This company or client already has an assignment, or its verification changed. Refresh and review the connection.',
        'invalid_request' => 'Select a company and enter the exact confirmation shown below.',
        default => 'The connection could not be confirmed. Refresh to check its status before trying the same selection again.',
    };
}
$customerCatalogue = null;
if ($customerVisible && ($clientId > 0 || in_array($query['tab'],['computers','products'],true))) {
    $result = mp_bd_customer_read($slug, $rawConfig);
    $customerCatalogue = $result['ok'] ? $result['data'] : null;
}
$clientBound = $client === null ? null : ($customerVisible
    ? mp_bd_customer_bound_from($customerCatalogue, $client['suite_customer_id'] ?? null) : false);
$mapping = $customerCatalogue['bindings'][$client['suite_customer_id'] ?? ''] ?? null;
if ($autoVisible && $canProvision && !$installPage && $mapping !== null && ($method === 'GET' || $setEdrChoice)) {
    $binding = ['tenant' => $slug, 'customer_id' => $mapping['customer_id'], 'company_ref' => $mapping['company_ref'],
        'mapping_revision' => $mapping['mapping_revision']];
    $clientSubscription = mp_bd_edr_bound_subscription($binding, $provisionConfig);
}
if ($setEdrChoice) {
    // The plan check may have taken a while. The person must still be a signed-in admin.
    if (!bd_request_still_allowed(db(), $user, ['admin'])) { http_response_code(403); exit('Unavailable'); }
    // A failed catalogue cannot establish that the company is unbound. A failed G1 read still retains its catalogue binding.
    $saved = $customerCatalogue === null && mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)
        ? ['code' => 'catalogue_unavailable']
        : mp_bd_edr_choice_save(db(), $slug, $rawConfig, $clientId, $_POST['edr'], (int)$user['id'], $clientSubscription);
    session_start_secure();
    $_SESSION['bd_provision_notice'] = ['tenant_id' => $tenantId, 'client_id' => $clientId, 'message' => match ($saved['code']) {
        'saved' => 'EDR choice saved.',
        'saved_new_package' => 'EDR choice saved. A new Windows package is being made for this client.',
        'setup_in_progress' => 'Setup is still running for this client. Try again when it finishes.',
        'edr_needs_plan' => MP_BD_EDR_PLAN_BLOCKED,
        'catalogue_unavailable' => 'The client connection could not be verified. Refresh and try again.',
        default => 'The EDR choice could not be saved. Refresh and check your access.',
    }];
    header('Location: ' . mp_bd_workspace_url('computers', $clientId), true, 303); exit;
}
$autoOfferCompanySetup = $autoVisible && is_array($autoRequests) && is_array($customerCatalogue)
    && !isset($customerCatalogue['bindings'][(string)($client['suite_customer_id'] ?? '')]);
$connected = $config !== null && $slug !== null && mp_security_gateway_tenant_allowed($slug, $config);
$summaryResult = $connected ? mp_security_gateway_read_summary($slug, $rawConfig) : ['ok' => false];
$summary = $summaryResult['ok'] ? $summaryResult['data'] : null;
$customerInventory = $client !== null && $customerVisible;
$clientRead = $customerInventory ? bd_customer_read($slug, (string)$client['suite_customer_id'], 'endpoints', $rawConfig) : null;
$endpoints = $clientRead['data'] ?? null;
$ledgerAvailable = true;
$links = [];
try {
    $links = bd_deploy_ledger_links(db());
} catch (TenantScopeMissing|TenantNotScoped $e) {
    throw $e;
} catch (Throwable $e) {
    $ledgerAvailable = false;
}
$protection = [];
$reportState = null;
if ($query['tab'] === 'computers' && $client !== null) {
    // Reuse the company inventory. The account report can fill in only with proof of no link.
    $report = mp_bd_protection_from_read($client, $clientRead ?? ['error' => 'customer_connection_unavailable'], bound: $clientBound);
    [$report, $accountEndpoints] = mp_bd_protection_sources($report, (string)$slug, $rawConfig, summaryResult: $summaryResult);
    $local = mp_bd_protection_local(db(), $clientId);
    $protection = mp_bd_protection_client($local, $report, $accountEndpoints, $tenantId)['computers'];
    $reportState = $report['state'];
    $endpoints = $reportState === 'ok' ? $report['endpoints'] : null;
}
if ($endpoints !== null) {
    $refs = array_column($endpoints, null, 'endpoint_ref');
    $links = array_filter($links, static fn(array $link): bool => isset($refs[$link['endpoint_ref']]));
    $endpoints = mp_bd_workspace_links($endpoints, $links, $agents, $tenantId);
}
$visibleAgents = array_values(array_filter($agents, static fn(array $agent): bool =>
    $clientId === 0 || (int)$agent['client_id'] === $clientId));
$visibleEndpoints = $endpoints === null ? null : mp_bd_workspace_client_endpoints($endpoints, $clientId);
// The gateway has already proved this entire inventory belongs to the selected company.
// Keep unlinked provider computers visible without guessing a Milepost association.
if ($customerInventory && $endpoints !== null) $visibleEndpoints = $endpoints;
$packages = null;
$deploymentConfig = mp_security_gateway_deploy_config($rawConfig);
$deployEnabled = $deploymentConfig !== null && $slug !== null
    && mp_security_gateway_tenant_allowed($slug, $deploymentConfig);
// The legacy account catalogue has no client-company binding. Never present it as a selected
// client's catalogue. This limitation stays explicit until the customer contract is available.
if ($query['tab'] === 'products' && $deployEnabled) {
    $result = $clientId === 0 ? mp_security_gateway_read_packages($slug, $rawConfig)
        : bd_customer_read($slug, (string)$client['suite_customer_id'], 'packages', $rawConfig);
    $packages = $result['ok'] ? $result['data'] : null;
    // The Gateway's own answer decides whether this client is connected. Every other failure is only "try again".
    if ($clientId > 0 && !$result['ok']) $clientBound = mp_bd_customer_failure($result, $clientBound) === 'not_mapped' ? false : null;
}
$deployments = null;
$waitingRequests = null;
if ($query['tab'] === 'deployments') {
    try {
        $deployments = mp_bd_workspace_deployments(db(), $clientId);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        $ledgerAvailable = false;
    }
    // Customer protection requests still waiting for staff; absent storage shows nothing.
    try {
        if (mp_cbp_storage_ready(db())) $waitingRequests = mp_cbrn_open_requests(db(), $clientId);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        $waitingRequests = false;
    }
}
$installationContext = null; $installationReview = null; $installationFlash = null; $installationReplacement = null;
$basis = null;
if ($installationAgent !== null) {
    $installationContext = bd_deploy_page_context(db(), $installationAgent, $user, $rawConfig,
        clientRead: $clientRead, protection: $protection[(int)$installationAgent['id']] ?? null, clientBound: $clientBound);
}
// Every Bitdefender answer is in. Reviews, notices and form tokens need the session again, before any output.
session_start_secure();
header('Cache-Control: no-store, private');
if (!bd_request_still_allowed(db(), $user)) { http_response_code(403); exit('Unavailable'); }
if ($installationAgent !== null) {
    if (($installationContext['may_request'] ?? false) && ($installationContext['customer'] ?? null) !== null) {
        try {
            $basis = mp_cbp_install_basis(db(), $installationAgent, $installationContext['customer']);
            $installationReview = bd_customer_review($_SESSION, $installationContext['customer']['owner'],
                $installationContext['customer']['binding'], $installationContext['packages'], basis: $basis,
                evidence: $installationContext['customer']['evidence']);
        } catch (MpCbpRefused $e) {
            $installationFlash = ['err', mp_cbp_reason_text($e->reason)];
        }
    }
    // Store reads only: no Gateway or provider call happens while rendering the replacement section.
    if (($installationContext['customer'] ?? null) !== null) $installationReplacement = mp_cprp_view(db(), $installationAgent);
}
if (isset($query['agent_id'])) {
    $notice = $_SESSION['bd_install_notice'] ?? [];
    if (($notice['tenant'] ?? null) === $tenantId && ($notice['client'] ?? null) === $clientId
        && ($notice['agent'] ?? null) === (int)$query['agent_id']) { $installationFlash = $notice['flash']; unset($_SESSION['bd_install_notice']); }
}
// One client's Protection is a tab of that client: its crumb and row of tabs lead the page, with
// Protection marked, above Protection's own head and row. All clients' Protection has no client row.
$clientLead = $clientId > 0 && $client !== null ? client_dashboard_lead($user, $client, mp_bd_workspace_url('computers', $clientId)) : '';
$model = compact('user', 'clientLead', 'query', 'clientId', 'client', 'clients', 'clientNames', 'visibleAgents',
    'visibleEndpoints', 'summary', 'connected', 'packages', 'deployEnabled', 'deployments',
    'ledgerAvailable', 'agentLimitReached', 'customerVisible', 'customerCanMap', 'customerCatalogue', 'clientBound',
    'customerError', 'customerNotice', 'customerInventory', 'installationAgent', 'installationContext', 'installationReview', 'installationFlash',
    'installationReplacement', 'basis', 'canProvision','provisionNotice','provisionOperations','autoRequests','autoOfferCompanySetup',
    'autoVisible', 'edrChoice', 'clientSubscription', 'waitingRequests', 'protection', 'reportState');
// While an install review is open, its one-time review_token is in the page's forms
// (lib/bitdefender_customer_install_view.php prints them exactly when it is set), so the page draws the
// secret-page shell: a self-only policy (no Westy script beside the token), no search, nothing cached.
// The selected client is rendered inline. Every form posts back here. Without a review, the normal shell.
$secretPage = !empty($installationReview);
layout_header('Protection', $user, false, $secretPage);
mp_bd_workspace_render($model);
if ($installationAgent !== null) {
    echo '<script src="assets/js/bitdefender-panel.js?v=' . e(MP_ASSET_VER) . '" defer></script>';
}
layout_footer($secretPage);
