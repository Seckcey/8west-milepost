'use strict';
/**
 * Phase 1.5 slice — control-plane API contract guard.
 *
 * docs/contracts/CONTROL_PLANE_API_V1.md is the authoritative endpoint inventory. This guard makes
 * it two-way honest:
 *
 *   1. COVERAGE: every tracked portal/public/**\/*.php endpoint appears in the doc exactly once,
 *      and every doc row points at a file that exists. A new endpoint that isn't documented — or a
 *      doc row for a deleted endpoint — fails CI.
 *   2. CLASS TRUTH: each documented class implies auth markers the endpoint's code must actually
 *      contain (session/json/csrf/admin/agent/service). A doc that flatters an endpoint fails.
 *   3. CONTAINMENT: require_service() only under api/svc/, require_agent() only under api/ (non-svc),
 *      each dedicated authenticator confined to its one endpoint, enforce_https() everywhere
 *      (logout.php exempted), and any endpoint with NO recognized auth marker must be on the closed
 *      public-special list.
 *
 * Adding an auth mechanism is deliberately a change to THIS file as well as to the doc. That is the
 * design: a new endpoint cannot become authenticated in the guard's eyes by inventing a function
 * name, so "no recognized auth marker" keeps meaning "nobody has reviewed how this one is
 * protected". `export-service` (A03-F08) was added that way, alongside `provisioning-service`.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const DOC = readN('docs/contracts/CONTROL_PLANE_API_V1.md');

const CLASSES = new Set([
  'suite-customer-metadata', 'suite-client-company',
  'tenant-brand-media', 'tenant-branding-service',
  'session-page', 'session-page-admin', 'session-json-read', 'session-json-action',
  'file-transfer-admin',
  'script-run-admin',
  'agent', 'service', 'provisioning-service', 'export-service', 'billing-export-service', 'central-read-service', 'customer-portal-service', 'customer-mobile-service', 'desktop-native-capability', 'desktop-session-service', 'suite-feedback-scope', 'public-special',
  'customer-protection-bridge-service', 'hardware-contact-service', 'employee-invitation-authority-service',
]);

const SCRIPT_RUN_ROUTES = new Set(['script_run_new.php', 'script_run.php', 'script_runs.php',
  'script_run_output.php', 'script_run_export.php', 'api/script_runs.php']);
function scriptRunAuthClass(endpoint, src) {
  if (!SCRIPT_RUN_ROUTES.has(endpoint)) return null;
  if (!/^<\?php\s+declare\(strict_types=1\);\s+require_once __DIR__ \. '\/(?:\.\.\/){1,2}lib\/script_run_web\.php';\s+\$user\s*=\s*script_run_web_user\(\);/.test(src)) return null;
  if (['script_run_new.php', 'api/script_runs.php'].includes(endpoint) && !/csrf_check\(\)/.test(src)) return null;
  return 'script-run-admin';
}

test('script run routes share the reviewed current administrator boundary', () => {
  const src = readN('portal/lib/script_run_web.php');
  const boundary = src.slice(src.indexOf('function script_run_web_user'), src.indexOf('function script_run_presence'));
  assert.match(boundary, /enforce_https\(\);\s+\$user = require_login\(\);\s+if \(!script_run_can_execute\(\$user, tenant_require\(\)\)\)/);
  assert.match(boundary, /http_response_code\(403\); exit\(/);
  assert.match(boundary, /Cache-Control: private, no-store/);
  for (const endpoint of SCRIPT_RUN_ROUTES) {
    const route = readN(`portal/public/${endpoint}`);
    assert.equal(scriptRunAuthClass(endpoint, route), 'script-run-admin');
    assert.equal(scriptRunAuthClass(endpoint, route.replace('script_run_web_user();', '[];')), null);
  }
  assert.equal(scriptRunAuthClass('other.php', readN('portal/public/script_run.php')), null);
});

const HW_CONTACT_PATH = 'api/svc/westy_hardware_contact.php';
const HW_CONTACT_BOUNDARY = ['enforce_https();', "header('Cache-Control: no-store, private');",
  'mp_hw_contact_auth($body,$_SERVER,$secret,time());', '$request=mp_hw_contact_request(mp_hw_json($body,8192));',
  "$pdo->exec('SET TRANSACTION READ ONLY');$pdo->beginTransaction();", 'mp_hw_resolve_contact($pdo,$request,time())',
  '$pdo->rollBack();', "header('X-8W-Signature: '.mp_hw_contact_signature($response,$ts,$secret,true));"];
function hardwareContactAuthClass(endpoint, src) {
  if (endpoint !== HW_CONTACT_PATH || /require_login\(|require_admin\(|require_service\(|require_agent\(|\$_(?:GET|POST|COOKIE|REQUEST|FILES)\b/.test(src)
      || /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i.test(src) || !orderedBoundary(src, HW_CONTACT_BOUNDARY)) return null;
  return 'hardware-contact-service';
}
test('hardware contact service requires its exact signed read-only response boundary', () => {
  const src=readN(`portal/public/${HW_CONTACT_PATH}`);
  assert.equal(hardwareContactAuthClass(HW_CONTACT_PATH,src),'hardware-contact-service');
  assert.equal(hardwareContactAuthClass('api/svc/unreviewed.php',src),null);
  for(const marker of HW_CONTACT_BOUNDARY) assert.equal(hardwareContactAuthClass(HW_CONTACT_PATH,src.replace(marker,'unchecked')),null);
});

const COMPANY_BOUNDARY = [
  'enforce_https();', "header('Cache-Control: no-store, private');",
  "($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'", "!== 'application/json'",
  "$_SERVER['HTTP_AUTHORIZATION']", 'strlen($authorization)>16400',
  "preg_match('/\\ABearer ([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)\\z/D',$authorization,$matches)!==1",
  "file_get_contents('php://input',false,null,0,8193)",
  '$request=mp_client_company_decode($body);',
  'json_out(mp_client_company_dispatch(db(),$matches[1],$request));',
];
const COMPANY_AUTH = [
  'suite_jwt_verify_configured($token,$sso)', "!$version['present'] || !$version['valid']",
  "!in_array('safeharbor',$claims['8west:products'],true)",
  "($feed['snapshot']['mode'] ?? null) !== 'versioned'", "$feed['snapshot']['generated_at'] < $now-300",
  "$feed['snapshot']['generated_at'] > $now+60", "suite_revocation_decision($feed,$claims['sub'],$version['version'])",
  "'home'=>$claims['8west:tenant'],'raw_role'=>$claims['8west:role']",
];
function clientCompanyAuthClass(endpoint, src, lib = readN('portal/lib/suite_client_company.php')) {
  if (endpoint !== 'suite_client_company.php' || /\$_(?:COOKIE|POST|GET|REQUEST|FILES)\b/.test(src)
      || /\b(?:require_login|require_admin|current_user|require_service|require_agent|mp_cp_auth|suite_sso_attempt)\s*\(/.test(src)
      || /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i.test(src)
      || (src.match(/mp_client_company_dispatch\s*\(/g) || []).length !== 1
      || !orderedBoundary(src, COMPANY_BOUNDARY) || !COMPANY_AUTH.every(m => lib.includes(m))) return null;
  return 'suite-client-company';
}
test('client company boundary is exact-route original-principal only', () => {
  const src = readN('portal/public/suite_client_company.php');
  const lib = readN('portal/lib/suite_client_company.php');
  assert.equal(clientCompanyAuthClass('suite_client_company.php', src), 'suite-client-company');
  assert.equal(clientCompanyAuthClass('api/unreviewed.php', src), null);
  for (const marker of COMPANY_BOUNDARY) assert.equal(clientCompanyAuthClass('suite_client_company.php', src.replace(marker, 'unchecked')), null);
  for (const marker of COMPANY_AUTH) assert.equal(clientCompanyAuthClass('suite_client_company.php', src, lib.replace(marker, 'unchecked')), null);
  for (const extra of ["$_COOKIE['ewid_token']", 'require_login();', 'require_service();', 'current_user();',
    'mp_client_company_dispatch(db(),$token,$request);']) assert.equal(clientCompanyAuthClass('suite_client_company.php', src+'\n'+extra), null);
});

// These credentials are reviewed only for these exact routes. Merely naming a
// desktop helper cannot make another endpoint authenticated.
function desktopAuthClass(endpoint, src) {
  if (/require_agent\(|require_service\(|mp_cp_auth\(|mp_mobile_auth\(/.test(src)) return null;
  const parsed = src.indexOf('$request=desktop_http_request($body);');
  const gate = src.indexOf('desktop_http_cleanup_gate(');
  if (parsed < 0 || gate <= parsed) return null;
  if (endpoint === 'api/desktop_native.php' && /HTTP_AUTHORIZATION/.test(src)
      && /desktop_http_body\(4000000\)/.test(src)
      && src.indexOf('desktop_native_dispatch(db(),$matches[1],$request)') > gate) {
    return 'desktop-native-capability';
  }
  if (endpoint === 'api/svc/desktop_sessions.php'
      && /desktop_http_body\(131072\)/.test(src)
      && /desktop_service_auth\(db\(\),\$body,\$_SERVER,time\(\)\)/.test(src)
      && src.indexOf('desktop_service_dispatch(db(),$request)') > gate) {
    return 'desktop-session-service';
  }
  return null;
}

test('desktop auth recognition is closed to its reviewed routes and complete boundary', () => {
  for (const endpoint of ['api/desktop_native.php', 'api/svc/desktop_sessions.php']) {
    const src = readN(`portal/public/${endpoint}`);
    assert.ok(desktopAuthClass(endpoint, src));
    assert.equal(desktopAuthClass('api/unreviewed.php', src), null);
    assert.equal(desktopAuthClass(endpoint, src + '\nrequire_service();'), null);
    assert.equal(desktopAuthClass(endpoint, src.replace(/desktop_http_body/g, 'unchecked_body')), null);
    assert.equal(desktopAuthClass(endpoint, src.replace(/desktop_http_request/g, 'unchecked_request')), null);
    assert.equal(desktopAuthClass(endpoint, src.replace(/desktop_http_cleanup_gate/g, 'unchecked_readiness')), null);
    assert.equal(desktopAuthClass(endpoint, src.replace(/HTTP_AUTHORIZATION|desktop_service_auth/g, 'unchecked_auth')), null);
    assert.equal(desktopAuthClass(endpoint, src.replace(/desktop_(native|service)_dispatch/g, 'unchecked_dispatch')), null);
  }
});

// This is the reviewed existing suite-bearer flow, never a new generic auth marker.
const FEEDBACK_SCOPE_BOUNDARY = [
  'enforce_https();', "($_SERVER['REQUEST_METHOD']??'')!=='POST'", 'application/json',
  "$_SERVER['HTTP_AUTHORIZATION']", 'strlen($authorization)>16400',
  "preg_match('/\\ABearer ([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)\\z/D',$authorization,$matches)!==1",
  "file_get_contents('php://input',false,null,0,129)", 'strlen($body)>128',
  'mp_feedback_scope_request($body);', 'json_out(mp_feedback_scope_reply(db(),$matches[1]));',
];
function feedbackScopeAuthClass(endpoint, src) {
  if (endpoint !== 'westy_feedback_scope.php'
      || /require_login\(|current_user\(|require_agent\(|require_service\(|mp_cp_auth\(|mp_mobile_auth\(/.test(src)
      || /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i.test(src)
      || !FEEDBACK_SCOPE_BOUNDARY.every(marker => src.includes(marker))) return null;
  const bearer = src.indexOf(FEEDBACK_SCOPE_BOUNDARY[5]);
  const body = src.indexOf(FEEDBACK_SCOPE_BOUNDARY[6]);
  const contract = src.indexOf(FEEDBACK_SCOPE_BOUNDARY[8]);
  const reply = src.indexOf(FEEDBACK_SCOPE_BOUNDARY[9]);
  return bearer < body && body < contract && contract < reply ? 'suite-feedback-scope' : null;
}

test('feedback suite-bearer recognition is closed to its reviewed route and complete boundary', () => {
  const src = readN('portal/public/westy_feedback_scope.php');
  assert.equal(feedbackScopeAuthClass('westy_feedback_scope.php', src), 'suite-feedback-scope');
  assert.equal(feedbackScopeAuthClass('api/unreviewed.php', src), null);
  assert.equal(feedbackScopeAuthClass('westy_feedback_scope.php', src + '\nrequire_service();'), null);
  for (const marker of FEEDBACK_SCOPE_BOUNDARY) {
    assert.equal(feedbackScopeAuthClass('westy_feedback_scope.php', src.replace(marker, 'unchecked_boundary')), null,
      `removing ${marker} cannot retain reviewed authority`);
  }
});

// Branding credentials and binary session media are reviewed only at these paths.
const BRAND_SERVICE_PATH = 'api/svc/tenant-branding.php';
const BRAND_SERVICE_BOUNDARY = [
  'enforce_https();', "fopen('php://input', 'rb')",
  "stream_get_contents($stream, 513)", "cfg('tenant_branding', [])",
  "is_array($config['read_keys'] ?? null) ? $config['read_keys'] : []",
  'mp_brand_service(static fn(): PDO => db(), $_SERVER, $raw, $keys, time());',
  "http_response_code($result['status']);",
  "header('X-8W-Brand-Signature: ' . $result['signature'])", "echo $result['body'];",
];
const BRAND_MEDIA_BOUNDARY = [
  'enforce_https();', "header('Cache-Control: no-store, private')",
  "header('X-Content-Type-Options: nosniff')",
  "($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET'", '$_GET !== []',
  'current_user() === null', 'mp_brand_current_provider(db()) === null',
  "mp_brand_read(db(), tenant_require())['logo']",
  "header('Content-Type: ' . $logo['mime'])", "header('Content-Length: ' . $logo['bytes'])",
  "echo base64_decode($logo['data_base64'], true);",
  "header('Location: ' . MP_BRAND_DEFAULT, true, 302)",
];
function orderedBoundary(src, markers) {
  let previous = -1;
  for (const marker of markers) {
    const position = src.indexOf(marker);
    if (position <= previous) return false;
    previous = position;
  }
  return true;
}
function brandServiceOutsideBoundary(endpoint, src) {
  return /mp_brand_service\s*\(/.test(src) && endpoint !== BRAND_SERVICE_PATH;
}
function tenantBrandAuthClass(endpoint, src) {
  if (/require_agent\(|require_service\(|mp_cp_auth\(|mp_mobile_auth\(|central_devices_auth\(|mp_logbook_export_authenticate\(|mp_tenant_provision_authenticate\(/.test(src)
      || /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i.test(src)) return null;
  if (endpoint === BRAND_SERVICE_PATH && !/require_login\(|require_admin\(|current_user\(/.test(src)
      && orderedBoundary(src, BRAND_SERVICE_BOUNDARY)) return 'tenant-branding-service';
  if (endpoint === 'tenant-brand-logo.php' && !/mp_brand_service\s*\(|require_admin\(|csrf_check\(|json_out\(/.test(src)
      && orderedBoundary(src, BRAND_MEDIA_BOUNDARY)) return 'tenant-brand-media';
  return null;
}
test('branding recognition requires its exact route and complete ordered boundary', () => {
  for (const [endpoint, cls, markers] of [
    [BRAND_SERVICE_PATH, 'tenant-branding-service', BRAND_SERVICE_BOUNDARY],
    ['tenant-brand-logo.php', 'tenant-brand-media', BRAND_MEDIA_BOUNDARY],
  ]) {
    const src = readN(`portal/public/${endpoint}`);
    assert.equal(tenantBrandAuthClass(endpoint, src), cls);
    assert.equal(tenantBrandAuthClass('api/unreviewed.php', src), null);
    assert.equal(tenantBrandAuthClass(endpoint, src + '\nrequire_service();'), null);
    for (const marker of markers) {
      assert.equal(tenantBrandAuthClass(endpoint, src.replace(marker, 'unchecked_boundary')), null,
        `removing ${marker} cannot retain reviewed authority`);
    }
    assert.equal(tenantBrandAuthClass(endpoint, src.replace(markers[0], '') + '\nenforce_https();'), null);
  }
  const service = readN(`portal/public/${BRAND_SERVICE_PATH}`);
  assert.equal(brandServiceOutsideBoundary(BRAND_SERVICE_PATH, service), false);
  assert.equal(brandServiceOutsideBoundary('api/unreviewed.php', service), true);
  assert.equal(brandServiceOutsideBoundary('api/unreviewed.php', service + '\ncurrent_user();'), true,
    'generic session auth cannot admit the branding service at another endpoint');
  assert.equal(tenantBrandAuthClass(BRAND_SERVICE_PATH, service + '\ncurrent_user();'), null);
});

// This dual original-JWT boundary is reviewed only for this exact editor route.
// A helper name alone cannot authenticate another endpoint or a reordered branch.
const CUSTOMER_METADATA_PATH = 'suite_customer_metadata.php';
const CUSTOMER_METADATA_BOUNDARY = [
  "enforce_https();",
  "header('Cache-Control: no-store, private');",
  "$method = $_SERVER['REQUEST_METHOD'] ?? '';",
  "$json = strtolower(trim(explode(';', (string)($_SERVER['CONTENT_TYPE'] ?? ''))[0])) === 'application/json';",
  "if ($method === 'POST' && $json) {",
  "$authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';",
  "if (!is_string($authorization) || strlen($authorization) > 16400",
  "preg_match('/\\ABearer ([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)\\z/D', $authorization, $matches) !== 1",
  "if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 8192) throw new MpCustomerMetadataException('invalid_request', 413);",
  "$body = file_get_contents('php://input', false, null, 0, 8193);",
  "if (!is_string($body)) throw new MpCustomerMetadataException('invalid_request', 400);",
  "$request = mp_customer_metadata_decode($body);",
  "if (!in_array($request['action'] ?? null, ['read', 'receipt'], true)) throw new MpCustomerMetadataException('invalid_request', 400);",
  "json_out(mp_customer_metadata_read(db(), $matches[1], $request));",
  "if (!in_array($method, ['GET', 'POST'], true)) {",
  "header('Allow: GET, POST'); http_response_code(405); exit;",
  "$token = $_COOKIE[(cfg('suite_sso', [])['cookie_name'] ?? 'ewid_token')] ?? '';",
  "if (!is_string($token) || strlen($token) > 16400) throw new MpCustomerMetadataException('sign_in', 401);",
  "$actor = mp_customer_metadata_actor(db(), $token);",
  "$userQuery = tenant_prepare(db(), 'SELECT * FROM users WHERE tenant_id = ? AND id = ?', $actor['tenant_id']);",
  "$userQuery->execute([$actor['tenant_id'], $actor['user_id']]);",
  "$user = $userQuery->fetch(PDO::FETCH_ASSOC);",
  "if (!is_array($user)) throw new MpCustomerMetadataException('sign_in', 401);",
  "session_start_secure();",
  "if ($method === 'POST') {",
  "csrf_token();",
  "csrf_check();",
  "$action = (string)($_POST['action'] ?? '');",
  "if ($action === 'receipt') {",
  "$pending['action'] = 'receipt';",
  "$receipt = mp_customer_metadata_read(db(), $token, $pending);",
  "} elseif ($action === 'mutate') {",
  "$request = mp_customer_metadata_request([",
  "], 'mutate');",
  "if ($actor['role'] !== 'admin') throw new MpCustomerMetadataException('not_permitted', 403);",
  "session_write_close();",
  "$result = mp_customer_metadata_mutate(db(), $token, $request);",
  "$projection = mp_customer_metadata_read(db(), $token, ["
];
function customerMetadataOutsideBoundary(endpoint, src) {
  return /\bmp_customer_metadata_[a-z0-9_]+\s*\(/.test(src) && endpoint !== CUSTOMER_METADATA_PATH;
}
function customerMetadataAuthClass(endpoint, src) {
  if (endpoint !== CUSTOMER_METADATA_PATH
      || /\b(?:require_login|require_admin|current_user|suite_sso_attempt|require_agent|require_service|mp_cp_auth|mp_mobile_auth|mp_tenant_provision_authenticate|mp_logbook_export_authenticate|mp_coastmark_billing_authenticate|central_devices_auth|desktop_native_dispatch|desktop_service_auth|desktop_service_dispatch|mp_feedback_scope_reply|mp_brand_service)\s*\(/.test(src)
      || (src.match(/\bmp_customer_metadata_actor\s*\(/g) || []).length !== 1
      || (src.match(/\bmp_customer_metadata_mutate\s*\(/g) || []).length !== 1
      || !orderedBoundary(src, CUSTOMER_METADATA_BOUNDARY)) return null;
  return 'suite-customer-metadata';
}

test('customer metadata recognition is closed to its original JWT route and ordered read/write boundaries', () => {
  const src = readN(`portal/public/${CUSTOMER_METADATA_PATH}`);
  assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH, src), 'suite-customer-metadata');
  assert.equal(customerMetadataAuthClass('api/unreviewed.php', src), null);
  assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH,
    'enforce_https(); mp_customer_metadata_actor(db(), $token);'), null,
    'a helper name alone is not a reviewed authentication mechanism');
  for (const marker of CUSTOMER_METADATA_BOUNDARY) {
    assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH, src.replace(marker, 'unchecked_boundary')), null,
      `removing ${marker} cannot retain reviewed authority`);
  }
  for (const marker of [CUSTOMER_METADATA_BOUNDARY[0], CUSTOMER_METADATA_BOUNDARY[7],
    CUSTOMER_METADATA_BOUNDARY[13], CUSTOMER_METADATA_BOUNDARY[18], CUSTOMER_METADATA_BOUNDARY[25],
    CUSTOMER_METADATA_BOUNDARY[26], CUSTOMER_METADATA_BOUNDARY[34], CUSTOMER_METADATA_BOUNDARY[36]]) {
    assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH, src.replace(marker, '') + '\n' + marker), null,
      `moving ${marker} outside its ordered boundary cannot retain authority`);
  }
  assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH,
    src.replace("['read', 'receipt']", "['read', 'receipt', 'mutate']")), null,
    'JSON may not expand to mutations');
  assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH,
    src.replace(CUSTOMER_METADATA_BOUNDARY[13],
      'mp_customer_metadata_mutate(db(), $matches[1], $request);\n' + CUSTOMER_METADATA_BOUNDARY[13])), null,
    'an extra mutation in the JSON branch cannot be hidden by the later admin boundary');
  for (const foreign of ['require_login', 'require_admin', 'current_user', 'suite_sso_attempt', 'require_agent',
    'require_service', 'mp_cp_auth', 'mp_mobile_auth', 'mp_tenant_provision_authenticate',
    'mp_logbook_export_authenticate', 'mp_coastmark_billing_authenticate', 'central_devices_auth',
    'desktop_native_dispatch', 'desktop_service_auth', 'desktop_service_dispatch', 'mp_feedback_scope_reply', 'mp_brand_service']) {
    assert.equal(customerMetadataAuthClass(CUSTOMER_METADATA_PATH, src + `\n${foreign}();`), null,
      'a foreign mechanism cannot be mixed into the reviewed original-user route');
  }
  assert.equal(customerMetadataOutsideBoundary(CUSTOMER_METADATA_PATH, src), false);
  assert.equal(customerMetadataOutsideBoundary('api/unreviewed.php', src), true);
  assert.equal(customerMetadataOutsideBoundary('api/unreviewed.php', src + '\ncurrent_user();'), true,
    'generic session authentication cannot admit metadata helpers at another endpoint');
});

// The existing Gateway bridge HMAC, reviewed only for this exact route. The endpoint's ordered
// boundary and the authenticator's own checks in the library must both be intact.
const CUSTOMER_PROTECTION_BRIDGE_PATH = 'api/svc/customer-protection-v1.php';
const CUSTOMER_PROTECTION_LIB = readN('portal/lib/customer_benefit_protection.php');
const CUSTOMER_PROTECTION_BRIDGE_BOUNDARY = [
  'enforce_https();',
  '$config = mp_cbp_config();',
  "if ($config['bridge_key'] === null || !mp_cbp_storage_ready(db())) throw new MpCbpRefused('protection_unavailable', 503);",
  "$body = file_get_contents('php://input', false, null, 0, 4097);",
  '$request = mp_cbp_bridge_auth(db(), $config, $body, $_SERVER, time());',
  `$tenant = db()->prepare("SELECT id FROM tenants WHERE slug = '8west' AND status = 'active'");`,
  "$result = tenant_scope($tenantId, static fn(): array => mp_cbp_bridge_dispatch(db(), $request, time(), $config['admission']));",
];
const CUSTOMER_PROTECTION_BRIDGE_AUTH = [
  'function mp_cbp_bridge_auth(PDO $pdo, array $config, string $body, array $server, int $now): array',
  "if (($server['REQUEST_METHOD'] ?? '') !== 'POST' || ($server['REQUEST_URI'] ?? '') !== MP_CBP_PATH",
  "|| ($server['HTTP_X_8W_SERVICE'] ?? null) !== MP_CBP_SERVICE || strlen($body) > 4096",
  "|| !is_string($ts) || preg_match('/^[1-9][0-9]{9}$/D', $ts) !== 1 || abs($now - (int)$ts) > 60",
  "|| !is_string($nonce) || preg_match('/^[a-f0-9]{32}$/D', $nonce) !== 1",
  "|| !hash_equals(hash_hmac('sha256', mp_cbp_preimage($ts, $nonce, $body), $config['bridge_key']), $signature)) {",
  "throw new MpCbpRefused('service_authentication', 401);",
  "$pdo->prepare('INSERT INTO service_nonces (nonce) VALUES (?)')->execute([$nonce]);",
  'return mp_cbp_bridge_request($body);',
];
const CUSTOMER_PROTECTION_BRIDGE_RULES = [
  "const MP_CBP_PATH = '/api/svc/customer-protection-v1.php';",
  "const MP_CBP_SERVICE = 'security-gateway-protection-bridge';",
  "[MP_CBP_CONTEXT, 'POST', MP_CBP_PATH, MP_CBP_SERVICE, $timestamp, $nonce, hash('sha256', $body)]",
  "$r['version'] !== 1 || $r['tenant_key'] !== '8west'",
  "'start' => $admission ? mp_cbp_bridge_start($pdo, $row, $r, $now) : throw new MpCbpRefused('new_admission_off'),",
];
const CUSTOMER_PROTECTION_BRIDGE_FOREIGN = ['require_login', 'require_admin', 'current_user', 'suite_sso_attempt',
  'require_agent', 'require_service', 'mp_cp_auth', 'mp_mobile_auth', 'mp_tenant_provision_authenticate',
  'mp_logbook_export_authenticate', 'mp_coastmark_billing_authenticate', 'central_devices_auth',
  'desktop_native_dispatch', 'desktop_service_auth', 'desktop_service_dispatch', 'mp_feedback_scope_reply',
  'mp_brand_service', 'mp_customer_metadata_actor'];
function customerProtectionBridgeOutsideBoundary(endpoint, src) {
  return /\bmp_cbp_bridge_(?:auth|dispatch)\s*\(/.test(src) && endpoint !== CUSTOMER_PROTECTION_BRIDGE_PATH;
}
function customerProtectionBridgeMechanism(lib) {
  const start = lib.indexOf(CUSTOMER_PROTECTION_BRIDGE_AUTH[0]);
  const end = lib.indexOf('\nfunction ', start + 1);
  return start >= 0 && end > start && orderedBoundary(lib.slice(start, end), CUSTOMER_PROTECTION_BRIDGE_AUTH)
    && CUSTOMER_PROTECTION_BRIDGE_RULES.every((marker) => lib.includes(marker));
}
function customerProtectionBridgeAuthClass(endpoint, src, lib = CUSTOMER_PROTECTION_LIB) {
  if (endpoint !== CUSTOMER_PROTECTION_BRIDGE_PATH
      || new RegExp('\\b(?:' + CUSTOMER_PROTECTION_BRIDGE_FOREIGN.join('|') + ')\\s*\\(').test(src)
      || /\$_(?:GET|POST|COOKIE|REQUEST|FILES)\b/.test(src)
      || /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i.test(src)
      || (src.match(/\bmp_cbp_bridge_auth\s*\(/g) || []).length !== 1
      || (src.match(/\bmp_cbp_bridge_dispatch\s*\(/g) || []).length !== 1
      || !orderedBoundary(src, CUSTOMER_PROTECTION_BRIDGE_BOUNDARY)
      || !customerProtectionBridgeMechanism(lib)) return null;
  return 'customer-protection-bridge-service';
}

test('customer protection bridge recognition is closed to its exact route, boundary and signed mechanism', () => {
  const src = readN(`portal/public/${CUSTOMER_PROTECTION_BRIDGE_PATH}`);
  const lib = CUSTOMER_PROTECTION_LIB;
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src), 'customer-protection-bridge-service');
  for (const other of ['api/unreviewed.php', 'api/svc/customer_portal.php', 'api/svc/customer-protection-v2.php']) {
    assert.equal(customerProtectionBridgeAuthClass(other, src), null, `${other} cannot borrow the bridge class`);
  }
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH,
    'enforce_https(); $request = mp_cbp_bridge_auth(db(), $config, $body, $_SERVER, time());'), null,
    'a helper name alone is not a reviewed authentication mechanism');
  for (const marker of CUSTOMER_PROTECTION_BRIDGE_BOUNDARY) {
    assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src.replace(marker, 'unchecked_boundary')), null,
      `removing ${marker} cannot retain reviewed authority`);
  }
  for (const marker of [CUSTOMER_PROTECTION_BRIDGE_BOUNDARY[0], CUSTOMER_PROTECTION_BRIDGE_BOUNDARY[4],
    CUSTOMER_PROTECTION_BRIDGE_BOUNDARY[5]]) {
    assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src.replace(marker, '') + '\n' + marker), null,
      `moving ${marker} outside its ordered boundary cannot retain authority`);
  }
  for (const marker of [...CUSTOMER_PROTECTION_BRIDGE_AUTH, ...CUSTOMER_PROTECTION_BRIDGE_RULES]) {
    assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src, lib.replace(marker, 'unchecked_mechanism')), null,
      `removing ${marker} from the authenticator cannot retain reviewed authority`);
  }
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src,
    lib.replace(CUSTOMER_PROTECTION_BRIDGE_AUTH[7], '') + '\n' + CUSTOMER_PROTECTION_BRIDGE_AUTH[7]), null,
    'a replay nonce outside the authenticator does not count');
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH,
    src + '\n$extra = mp_cbp_bridge_dispatch(db(), $request, time(), true);'), null, 'a second dispatch is refused');
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src + "\n$tenantKey = $_GET['tenant'];"), null,
    'the request cannot select a tenant or action outside the signed body');
  assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src + "\ndb()->exec('DELETE FROM tenants');"), null,
    'the endpoint itself writes nothing');
  for (const foreign of CUSTOMER_PROTECTION_BRIDGE_FOREIGN) {
    assert.equal(customerProtectionBridgeAuthClass(CUSTOMER_PROTECTION_BRIDGE_PATH, src + `\n${foreign}();`), null,
      'a foreign mechanism cannot be mixed into the bridge route');
  }
  assert.equal(customerProtectionBridgeOutsideBoundary(CUSTOMER_PROTECTION_BRIDGE_PATH, src), false);
  assert.equal(customerProtectionBridgeOutsideBoundary('api/unreviewed.php', src), true);
  assert.equal(customerProtectionBridgeOutsideBoundary('api/unreviewed.php', src + '\nrequire_service();'), true,
    'another credential cannot admit the bridge helpers at another endpoint');
});

const EMPLOYEE_AUTHORITY_PATH = 'api/svc/employee_invitation_authority.php';
const EMPLOYEE_AUTHORITY_BOUNDARY = ["header('Cache-Control: no-store, private');",
  "$key = mp_eia_key(cfg('employee_invitation_authority'));",
  "file_get_contents('php://input', false, null, 0, MP_EIA_MAX_BODY + 1)",
  'mp_eia_request($key, $body, $_SERVER, time())', 'json_out(mp_eia_verify(db(), $key, $request, $nonce, $digest));'];
const EMPLOYEE_AUTHORITY_LIB = readN('portal/lib/employee_invitation_authority.php');
const EMPLOYEE_AUTHORITY_NONCE = 'INSERT INTO service_nonces (nonce) VALUES (?)';
const EMPLOYEE_AUTHORITY_MECHANISM = [
  "const MP_EIA_PATH = '/api/svc/employee_invitation_authority.php';",
  "($server['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https'",
  "if (!$https || ($server['REQUEST_URI'] ?? '') !== MP_EIA_PATH)",
  "[MP_EIA_CONTRACT, 'POST', MP_EIA_PATH, $timestamp, $nonce, $digest]",
  'mp_customer_metadata_decode($body)',
  `prepare('${EMPLOYEE_AUTHORITY_NONCE}')->execute(['eia:' . $nonce])`,
  'mp_active_tenant_write($pdo, $tenantId,',
  "[MP_EIA_CONTRACT, 'ALLOW', $nonce, $digest, $checkedAt, $epoch]",
];
function employeeAuthorityAuthClass(endpoint, src, lib = EMPLOYEE_AUTHORITY_LIB) {
  const foreign = /HTTP_AUTHORIZATION|\$_(?:GET|POST|COOKIE|REQUEST|FILES)\b|\b(?:require_login|require_admin|current_user|suite_sso_attempt|require_agent|require_service|mp_cp_auth)\s*\(/;
  const domainWrite = /\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i;
  if (endpoint !== EMPLOYEE_AUTHORITY_PATH || foreign.test(src) || foreign.test(lib)
      || domainWrite.test(src) || domainWrite.test(lib.replace(EMPLOYEE_AUTHORITY_NONCE, ''))
      || !orderedBoundary(src, EMPLOYEE_AUTHORITY_BOUNDARY) || !orderedBoundary(lib, EMPLOYEE_AUTHORITY_MECHANISM)) return null;
  return 'employee-invitation-authority-service';
}
test('employee invitation verifier has an exact HTTPS-only signed boundary and nonce-only write', () => {
  const src = readN(`portal/public/${EMPLOYEE_AUTHORITY_PATH}`);
  assert.equal(employeeAuthorityAuthClass(EMPLOYEE_AUTHORITY_PATH, src), 'employee-invitation-authority-service');
  assert.equal(employeeAuthorityAuthClass('api/svc/customer_portal.php', src), null);
  for (const marker of EMPLOYEE_AUTHORITY_BOUNDARY) {
    assert.equal(employeeAuthorityAuthClass(EMPLOYEE_AUTHORITY_PATH, src.replace(marker, 'unchecked')), null);
  }
  for (const marker of EMPLOYEE_AUTHORITY_MECHANISM) {
    assert.equal(employeeAuthorityAuthClass(EMPLOYEE_AUTHORITY_PATH, src, EMPLOYEE_AUTHORITY_LIB.replace(marker, 'unchecked')), null);
  }
  assert.equal(employeeAuthorityAuthClass(EMPLOYEE_AUTHORITY_PATH, src + '\nrequire_service();'), null);
  assert.equal(employeeAuthorityAuthClass(EMPLOYEE_AUTHORITY_PATH, src, EMPLOYEE_AUTHORITY_LIB + "\n$pdo->exec('DELETE FROM clients');"), null);
});

/** Parse the doc's inventory rows: | `endpoint.php` | class | ... */
function docInventory() {
  const map = new Map();
  const dupes = [];
  for (const m of DOC.matchAll(/^\| `([a-z0-9_\-./]+\.php)` \| ([a-z-]+) \|/gim)) {
    const [, endpoint, cls] = m;
    if (map.has(endpoint)) dupes.push(endpoint);
    map.set(endpoint, cls);
  }
  return { map, dupes };
}

/** Every tracked endpoint file under portal/public. */
function trackedEndpoints() {
  const out = execFileSync('git', ['ls-files', 'portal/public/**/*.php', 'portal/public/*.php'],
    { cwd: REPO_ROOT, encoding: 'utf8' });
  return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    .map((p) => p.replace(/^portal\/public\//, ''));
}

test('the inventory covers every endpoint exactly once, and every row exists on disk', () => {
  const { map, dupes } = docInventory();
  assert.deepEqual(dupes, [], 'inventory rows must be unique per endpoint');
  assert.ok(map.size >= 50, `parsed only ${map.size} inventory rows — the table regex may have broken`);
  for (const [endpoint, cls] of map) {
    assert.ok(CLASSES.has(cls), `${endpoint}: unknown class '${cls}'`);
    assert.ok(fs.existsSync(path.join(REPO_ROOT, 'portal/public', endpoint)),
      `${endpoint} is documented but does not exist — remove the stale row`);
  }
  const undocumented = trackedEndpoints().filter((e) => !map.has(e));
  assert.deepEqual(undocumented, [],
    'Every new endpoint must be added to docs/contracts/CONTROL_PLANE_API_V1.md with its auth class:\n  '
    + undocumented.join('\n  '));
});

test('each documented class matches the auth markers actually present in the code', () => {
  const { map } = docInventory();
  const bad = [];
  for (const [endpoint, cls] of map) {
    const src = readN(`portal/public/${endpoint}`);
    const has = (re) => re.test(src);
    switch (cls) {
      case 'script-run-admin':
        if (scriptRunAuthClass(endpoint, src) !== cls) bad.push(`${endpoint}: exact current administrator boundary required`);
        break;
      case 'session-page':
        if (!has(/require_login\(/)) bad.push(`${endpoint}: session-page without require_login()`);
        if (has(/REQUEST_METHOD[^\n]*POST/) && !has(/csrf_check\(/)) {
          bad.push(`${endpoint}: handles POST without csrf_check()`);
        }
        break;
      case 'session-page-admin':
        if (!has(/require_admin\(/)) bad.push(`${endpoint}: session-page-admin without require_admin()`);
        break;
      case 'file-transfer-admin':
        if (endpoint !== 'file_transfer.php'
            || !has(/current_user\(\).*?!\$user \|\| \$user\['role'\] !== 'admin'.*?REQUEST_METHOD.*?!== 'GET'.*?http_response_code\(404\);\s*exit;/s)
            || !has(/tenant_query\(.*?mp_agent_platform\(\$agent\)!=='windows' \|\| !ft_enabled\(\).*?http_response_code\(404\);\s*exit;/s)
            || has(/\$_POST|\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i)) {
          bad.push(`${endpoint}: Files requires a read-only administrator session, Windows and the enabled switch`);
        }
        break;
      case 'session-json-read':
        if (!has(/current_user\(/) || !has(/json_err\('Unauthorized', 401\)/)) {
          bad.push(`${endpoint}: session-json-read must use the current_user()/401 pattern`);
        }
        if (has(/csrf_check\(/)) bad.push(`${endpoint}: a read endpoint must not need CSRF — is it changing state?`);
        break;
      case 'session-json-action':
        if (!has(/csrf_check\(/)) bad.push(`${endpoint}: session-json-action without csrf_check()`);
        if (!has(/current_user\(|require_login\(/)) bad.push(`${endpoint}: session-json-action without session auth`);
        break;
      case 'agent':
        if (!has(/require_agent\(/)) bad.push(`${endpoint}: agent class without require_agent()`);
        if (!endpoint.startsWith('api/')) bad.push(`${endpoint}: agent endpoints live under api/`);
        break;
      case 'service':
        if (!has(/require_service\(/)) bad.push(`${endpoint}: service class without require_service()`);
        if (!endpoint.startsWith('api/svc/')) bad.push(`${endpoint}: service endpoints live under api/svc/`);
        break;
      case 'provisioning-service':
        if (!has(/mp_tenant_provision_authenticate\(/)) {
          bad.push(`${endpoint}: provisioning-service without its dedicated authenticator`);
        }
        if (!endpoint.startsWith('api/svc/')) bad.push(`${endpoint}: provisioning service lives under api/svc/`);
        if (has(/require_service\(/)) bad.push(`${endpoint}: provisioning must not reuse RT service auth`);
        break;
      // A03-F08. Same shape as provisioning-service and for the same reason: a second consumer of
      // the service channel with a different blast radius gets its own credential, so one stolen
      // secret compromises one channel. Read-only, so it is also asserted to have no write markers —
      // the projection lives in lib/, and an endpoint that started issuing INSERTs would be a
      // different thing wearing this class's name.
      case 'central-read-service':
        if (endpoint !== 'api/svc/central_devices.php' || !has(/central_devices_auth\(/)
            || !has(/central_devices_config\(cfg\('central_devices'\)\)/)) {
          bad.push(`${endpoint}: Central read requires its dedicated closed authenticator/config`);
        }
        if (has(/require_service\(|mp_logbook_export_authenticate\(|mp_tenant_provision_authenticate\(/)
            || has(/\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i)) {
          bad.push(`${endpoint}: Central read cannot inherit another caller or domain writes`);
        }
        break;
      case 'customer-portal-service':
        if (endpoint !== 'api/svc/customer_portal.php' || !has(/mp_cp_auth\(/)
            || !has(/mp_cp_config\(cfg\('customer_portal'/)
            || !has(/mp_cp_authorized\(/) || !has(/mp_cp_binding\(/)) {
          bad.push(`${endpoint}: customer portal requires dedicated auth, current identity and immutable binding`);
        }
        if (has(/require_service\(|mp_logbook_export_authenticate\(|mp_tenant_provision_authenticate\(|central_devices_auth\(/)) {
          bad.push(`${endpoint}: customer portal must not reuse another consumer's authentication`);
        }
        break;
      case 'customer-mobile-service':
        if (endpoint !== 'api/svc/customer_mobile.php' || !has(/mp_mobile_auth\(/)
            || !has(/mp_mobile_handle\(/) || !has(/mp_cp_config\(cfg\('customer_portal'/)) {
          bad.push(`${endpoint}: mobile requires its dedicated signature and current customer handler`);
        }
        if (has(/require_service\(|mp_cp_auth\(|central_devices_auth\(/)
            || has(/\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i)) {
          bad.push(`${endpoint}: mobile cannot inherit another authenticator or write domain state`);
        }
        break;
      case 'desktop-native-capability':
      case 'desktop-session-service':
        if (desktopAuthClass(endpoint, src) !== cls) {
          bad.push(`${endpoint}: desktop requires its exact closed credential and dispatch boundary`);
        }
        break;
      case 'suite-client-company':
        if (clientCompanyAuthClass(endpoint, src) !== cls) bad.push(`${endpoint}: client company requires reviewed original-principal boundary`);
        break;
      case 'suite-customer-metadata':
        if (customerMetadataAuthClass(endpoint, src) !== cls) {
          bad.push(`${endpoint}: metadata requires its exact original-JWT route and ordered JSON-read/HTML-admin boundary`);
        }
        break;
      case 'suite-feedback-scope':
        if (feedbackScopeAuthClass(endpoint, src) !== cls) {
          bad.push(`${endpoint}: feedback scope requires its exact existing bearer and closed read boundary`);
        }
        break;
      case 'tenant-brand-media':
      case 'tenant-branding-service':
        if (tenantBrandAuthClass(endpoint, src) !== cls) {
          bad.push(`${endpoint}: branding requires its exact closed path and complete ordered boundary`);
        }
        break;
      case 'customer-protection-bridge-service':
        if (customerProtectionBridgeAuthClass(endpoint, src) !== cls) {
          bad.push(`${endpoint}: the protection bridge requires its exact signed route, ordered boundary and authenticator`);
        }
        break;
      case 'employee-invitation-authority-service':
        if (employeeAuthorityAuthClass(endpoint, src) !== cls) bad.push(`${endpoint}: exact signed invitation verifier required`);
        break;
      case 'export-service':
        if (!has(/mp_logbook_export_authenticate\(/)) {
          bad.push(`${endpoint}: export-service without its dedicated authenticator`);
        }
        if (!endpoint.startsWith('api/svc/')) bad.push(`${endpoint}: export service lives under api/svc/`);
        if (has(/require_service\(/)) bad.push(`${endpoint}: export must not reuse RT service auth`);
        if (has(/mp_tenant_provision_authenticate\(/)) bad.push(`${endpoint}: export must not reuse provisioning auth`);
        if (has(/\b(INSERT|UPDATE|DELETE)\s+(INTO|FROM)?/i)) {
          bad.push(`${endpoint}: export-service is read-only and this endpoint writes`);
        }
        break;
      case 'hardware-contact-service':
        if (hardwareContactAuthClass(endpoint,src)!==cls) bad.push(`${endpoint}: exact signed current-contact read boundary required`);
        break;
      case 'billing-export-service':
        if (!has(/mp_coastmark_billing_authenticate\(/)) {
          bad.push(`${endpoint}: billing export without its dedicated authenticator`);
        }
        if (endpoint !== 'api/svc/coastmark_billing_snapshot.php') bad.push(`${endpoint}: billing export outside its closed endpoint`);
        if (has(/require_service\(|mp_logbook_export_authenticate\(|mp_tenant_provision_authenticate\(/)) {
          bad.push(`${endpoint}: billing export must not reuse another consumer's authentication`);
        }
        if (has(/\b(INSERT|UPDATE|DELETE)\s+(INTO|FROM)?/i)) bad.push(`${endpoint}: billing export endpoint writes`);
        break;
      case 'public-special':
        break; // membership itself is the assertion; containment below limits the list
    }
  }
  assert.deepEqual(bad, [], 'Documented auth class does not match the code:\n  ' + bad.join('\n  '));
});

test('the guided experience directories remain authenticated tenant-scoped read-only pages', () => {
  const { map } = docInventory();
  for (const endpoint of ['computers.php', 'reports.php']) {
    const src = readN(`portal/public/${endpoint}`);
    assert.equal(map.get(endpoint), 'session-page', `${endpoint} must retain staff-session classification`);
    const httpsAt = src.indexOf('enforce_https();');
    const loginAt = src.indexOf('require_login();');
    const readAt = src.indexOf('tenant_query(');
    assert.ok(httpsAt >= 0 && loginAt > httpsAt && readAt > loginAt,
      `${endpoint} must authenticate before reading tenant-owned data`);
    assert.match(src, /tenant_id = \?/, `${endpoint} must constrain its SQL to the current tenant`);
    assert.match(src, /tenant_require\(\)/, `${endpoint} must obtain the existing resolved tenant`);
    assert.doesNotMatch(src, /\$_POST|\b(?:INSERT INTO|DELETE FROM|UPDATE \w+ SET)\b/i,
      `${endpoint} is a read-only directory, not a new action endpoint`);
    if (endpoint === 'computers.php') {
      const forms = [...src.matchAll(/<form\b[^>]*>/g)].map(m => m[0]);
      assert.equal(forms.length, 1);
      assert.match(forms[0], /method="post" action="script_run_new.php"/);
      assert.match(src, /name="csrf" value="<\?= e\(csrf_token\(\)\) \?>"/);
      assert.match(src, /\$user\['role'\] \?\? ''\) === 'admin'/);
    } else assert.doesNotMatch(src, /<form\b/i);
  }
});

test('auth mechanisms stay contained to their trees, and nothing new is silently public', () => {
  const { map } = docInventory();
  const bad = [];
  for (const endpoint of trackedEndpoints()) {
    const src = readN(`portal/public/${endpoint}`);
    if (/require_service\(/.test(src) && !endpoint.startsWith('api/svc/')) {
      bad.push(`${endpoint}: require_service() outside api/svc/`);
    }
    if (/require_agent\(/.test(src) && (!endpoint.startsWith('api/') || endpoint.startsWith('api/svc/'))) {
      bad.push(`${endpoint}: require_agent() outside the agent api/ tree`);
    }
    if (/mp_tenant_provision_authenticate\(/.test(src) && endpoint !== 'api/svc/tenant_provision.php') {
      bad.push(`${endpoint}: provisioning authenticator outside its one closed endpoint`);
    }
    if (/mp_logbook_export_authenticate\(/.test(src) && endpoint !== 'api/svc/logbook_export.php') {
      bad.push(`${endpoint}: Logbook export authenticator outside its one closed endpoint`);
    }
    if (/mp_coastmark_billing_authenticate\(/.test(src) && endpoint !== 'api/svc/coastmark_billing_snapshot.php') {
      bad.push(`${endpoint}: Coastmark billing authenticator outside its one closed endpoint`);
    }
    const employeeAuthority = employeeAuthorityAuthClass(endpoint, src);
    const scriptRunAuth = scriptRunAuthClass(endpoint, src);
    if (!/enforce_https\(/.test(src) && endpoint !== 'logout.php' && employeeAuthority === null && scriptRunAuth === null) {
      bad.push(`${endpoint}: missing enforce_https()`);
    }
    if (/central_devices_auth\(/.test(src) && endpoint !== 'api/svc/central_devices.php') {
      bad.push(`${endpoint}: Central authenticator outside its one closed endpoint`);
    }
    if (/mp_cp_auth\(/.test(src) && endpoint !== 'api/svc/customer_portal.php') {
      bad.push(`${endpoint}: customer portal authenticator outside its one closed endpoint`);
    }
    if (/mp_mobile_auth\(/.test(src) && endpoint !== 'api/svc/customer_mobile.php') {
      bad.push(`${endpoint}: mobile authenticator outside its one closed endpoint`);
    }
    if (/desktop_native_dispatch\(/.test(src) && endpoint !== 'api/desktop_native.php') {
      bad.push(`${endpoint}: native desktop capability outside its one closed endpoint`);
    }
    if (/desktop_service_auth\(|desktop_service_dispatch\(/.test(src) && endpoint !== 'api/svc/desktop_sessions.php') {
      bad.push(`${endpoint}: desktop service authenticator outside its one closed endpoint`);
    }
    if (/mp_feedback_scope_reply\(/.test(src) && endpoint !== 'westy_feedback_scope.php') {
      bad.push(`${endpoint}: feedback scope authorizer outside its one reviewed endpoint`);
    }
    if (/mp_client_company_(?:dispatch|actor|target)\s*\(/.test(src) && endpoint !== 'suite_client_company.php') bad.push(`${endpoint}: client company helper outside its reviewed route`);
    if (customerMetadataOutsideBoundary(endpoint, src)) {
      bad.push(`${endpoint}: customer metadata helpers outside their one reviewed endpoint`);
    }
    if (customerProtectionBridgeOutsideBoundary(endpoint, src)) {
      bad.push(`${endpoint}: customer protection bridge outside its one reviewed endpoint`);
    }
    if (/\bmp_eia_(?:key|request|verify|grant_epoch|lifecycle_epoch)\s*\(/.test(src) && endpoint !== EMPLOYEE_AUTHORITY_PATH) {
      bad.push(`${endpoint}: invitation authority outside its one reviewed endpoint`);
    }
    // Fail-closed: no recognized auth marker => must be a documented public-special endpoint.
    if (brandServiceOutsideBoundary(endpoint, src)) {
      bad.push(`${endpoint}: branding service outside its one reviewed endpoint`);
    }
    const authed = /require_login\(|require_admin\(|current_user\(|require_agent\(|require_service\(|mp_tenant_provision_authenticate\(|mp_logbook_export_authenticate\(|mp_coastmark_billing_authenticate\(|central_devices_auth\(|mp_cp_auth\(|mp_mobile_auth\(/.test(src);
    if (/mp_hw_contact_auth\(/.test(src) && endpoint !== HW_CONTACT_PATH) bad.push(`${endpoint}: contact authenticator outside its one route`);
    if (!authed && scriptRunAuth === null && employeeAuthority === null && hardwareContactAuthClass(endpoint, src) === null && clientCompanyAuthClass(endpoint, src) === null && desktopAuthClass(endpoint, src) === null && feedbackScopeAuthClass(endpoint, src) === null && tenantBrandAuthClass(endpoint, src) === null && customerMetadataAuthClass(endpoint, src) === null && customerProtectionBridgeAuthClass(endpoint, src) === null && map.get(endpoint) !== 'public-special') {
      bad.push(`${endpoint}: no auth marker and not on the closed public-special list`);
    }
    // And the closed list is CLOSED: a public-special row must be one of the known mechanisms below.
    if (map.get(endpoint) === 'public-special') {
      const KNOWN = ['login.php', 'logout.php', 'setup.php', 'download.php',
        'installer_manifest.php', 'installer_artifact.php', 'api/enroll.php', 'api/enroll_exchange.php',
        // Customer-only read-only ownership/evidence POST, scoped by install ticket and live grant.
        'installer_enrollment.php',
        'installer_stage.php',
        // Slice 7.1b (reviewed): macOS one-liner — share token + install ticket, behind the
        // DEFAULT-OFF mac_agent.enabled switch; pinned by tests/repo/mac_install.test.js.
        'mac-install.php',
        // Linux L1 (reviewed): default-off, signed-share-token entry; package/key downloads use a
        // short-lived install ticket and the package is architecture/hash/metadata pinned.
        'linux-install.php',
        // Backlog #6 (reviewed 2026-07-22): self-service password reset — necessarily
        // unauthenticated; stateless single-use HMAC tokens, no enumeration, rate-capped.
        'password_reset.php'];
      if (!KNOWN.includes(endpoint)) {
        bad.push(`${endpoint}: new public-special endpoints need a reviewed mechanism + guard update`);
      }
    }
  }
  assert.deepEqual(bad, [], 'Containment violations:\n  ' + bad.join('\n  '));
});

