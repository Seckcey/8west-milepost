'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const PORTAL = path.join(REPO_ROOT, 'portal');
const read = file => fs.readFileSync(path.join(PORTAL, file), 'utf8').replace(/\r\n/g, '\n');
const code = source => source.replace(/^\s*(?:\/\*\*?[\s\S]*?\*\/|\/\/.*)$/gm, '');

// Every function in lib/ with its body. A piece of code can reach the functions it names, called or passed on by name, and all that those name.
const functions = new Map();
for (const file of fs.readdirSync(path.join(PORTAL, 'lib')).filter(file => file.endsWith('.php'))) {
  for (const [source, , name] of code(read(`lib/${file}`)).matchAll(/^([ \t]*)function &?(\w+)\((?:.*\}$|[\s\S]*?^\1\})/gm)) {
    functions.set(name, source.slice(source.indexOf('(')));
  }
}
const named = source => new Set([...source.matchAll(/(?<![\w>$:\\])(\w+)(?=\(|')/g)].map(([, name]) => name).filter(name => functions.has(name)));
/** The first way from this source to a function that fits, as readable text; '' when there is none. */
function way(source, fits) {
  const seen = new Set();
  const next = [...named(source)].map(name => [name]);
  while (next.length) {
    const steps = next.shift();
    const name = steps.at(-1);
    if (seen.has(name)) continue;
    seen.add(name);
    if (fits(name)) return steps.join(' > ');
    for (const inner of named(functions.get(name))) next.push([...steps, inner]);
  }
  return '';
}
const online = name => /\b(?:curl_exec|curl_multi_exec|fsockopen|stream_socket_client)\s*\(/.test(functions.get(name));
// What starts, repeats, links or recovers an installation, or changes a client's Bitdefender setup.
const CHANGES = ['bd_deploy_handle_request', 'bd_deploy_create', 'bd_deploy_transition', 'bd_deploy_record_match', 'bd_deploy_recover_from_job',
  'bd_deploy_reconcile', 'bd_worker_run_tenant', 'mp_cprp_handle_post', 'mp_bd_customer_connect', 'mp_bd_provision_create', 'mp_bd_auto_enqueue',
  'mp_bd_auto_setup', 'mp_bd_auto_retry', 'mp_bd_auto_run_tenant', 'mp_bd_edr_choice_save', 'mp_bd_action_ask', 'mp_bd_action_send'];
const changes = name => CHANGES.includes(name);
const gateway = name => name === 'mp_security_gateway_transport';

const page = code(read('public/bitdefender.php'));
const post = page.slice(page.indexOf("\nif ($method === 'POST') {"), page.indexOf('\n}\n', page.indexOf("\nif ($method === 'POST') {")));

test('opening a Protection page asks nobody: only a submitted change or installation can reach Bitdefender', () => {
  assert.ok(functions.size > 1000 && online('mp_security_gateway_transport'), 'the functions and the way out were found');
  assert.ok(post.length > 1000 && post.includes('session_write_close();'), 'the submitted part was found');
  assert.equal(way(page.replace(post, ''), online), '');
  assert.deepEqual([...named(post)].filter(name => online(name) || way(functions.get(name), online)).sort(),
    ['bd_deploy_handle_request', 'mp_bd_setup_submit', 'mp_cprp_handle_post']);
});

test('saved status is only for showing: installation, claim, link and recovery code never sees it', () => {
  const saved = /mp_bd_saved_|mp_bd_software_|MP_BD_SAVED_|bitdefender_saved_/;
  const files = ['lib', 'public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true })
    .map(file => `${folder}/${String(file).replace(/\\/g, '/')}`)).filter(file => file.endsWith('.php') && saved.test(code(read(file))));
  // The two about changes only find a computer's record and the connected clients in it. The page reads again live, and the Gateway checks both.
  assert.deepEqual(files.sort(), ['cron/bitdefender_events.php', 'cron/bitdefender_status_refresh.php', 'lib/bitdefender_detections.php', 'lib/bitdefender_events.php', 'lib/bitdefender_exclusions.php', 'lib/bitdefender_isolation.php', 'lib/bitdefender_saved_computers.php', 'lib/bitdefender_saved_refresh.php',
    'lib/bitdefender_saved_software.php', 'lib/bitdefender_saved_status.php', 'lib/bitdefender_saved_view.php', 'lib/bitdefender_setup_actions.php',
    'lib/bitdefender_threat_alerts.php', 'lib/bitdefender_threats.php', 'lib/bitdefender_workspace_view.php', 'lib/tenancy.php', 'lib/westy_threat.php', 'public/bitdefender.php', 'public/bitdefender_provision.php',
    'public/bitdefender_refresh.php', 'public/bitdefender_threat.php', 'public/westy_threat.php']);
  assert.doesNotMatch(post, saved, 'nothing submitted is decided from it');
  // Asking Westy takes one thing from it: the number of the incident, to name it. Its job reads the threat itself.
  assert.deepEqual(code(read('public/westy_threat.php')).match(/\$(?:saved|incident)\b(?!\s*=(?!=))[^;?:]*/g), ["$saved) && $saved['state'] === 'ok' ", "$saved['payload']['items'], null, 'incident_ref')[$ref] ", "$incident['number']) ", "$incident['number'] "]);
  for (const file of ['lib/bitdefender_exclusions.php', 'lib/bitdefender_isolation.php']) {
    const used = new Set(read(file).match(/\bmp_bd_(?:saved|software)_\w+(?=\()/g));
    // mp_bd_saved_since() only says whether the list is current, for the words on the page.
    assert.deepEqual([...used].filter(name => !['mp_bd_saved_source', 'mp_bd_saved_read', 'mp_bd_saved_usable', 'mp_bd_saved_since'].includes(name)), [], file);
  }
  // After a change these two only ask again, or forget the answers about a client that has a new company.
  for (const file of ['lib/bitdefender_setup_actions.php', 'public/bitdefender_provision.php']) {
    const used = new Set(read(file).match(/\bmp_bd_(?:saved|software)_\w+(?=\()/g));
    assert.deepEqual([...used].filter(name => !['mp_bd_saved_ask_again', 'mp_bd_saved_forget'].includes(name)), [], file);
  }
});

test('only the status check asks the Gateway the cheaper question, whose answer may decide nothing', () => {
  const files = ['lib', 'public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true })
    .map(file => `${folder}/${String(file).replace(/\\/g, '/')}`)).filter(file => file.endsWith('.php') && /status[_-]computers/.test(code(read(file))));
  assert.deepEqual(files.sort(), ['lib/bitdefender_customer_deployment.php', 'lib/bitdefender_saved_refresh.php', 'lib/security_gateway.php']);
  const reads = file => [...code(read(file)).matchAll(/bd_customer_read\([^;]*?, '(\w+)', \$\w+/g)].map(([, kind]) => kind);
  assert.deepEqual(reads('lib/bitdefender_saved_refresh.php'), ['status_computers', 'packages', 'endpoints']);
  assert.equal((code(read('lib/bitdefender_customer_deployment.php')).match(/status_computers/g) ?? []).length, 1, 'there it is only a name bd_customer_read() accepts');
});

test('checking status and drawing it changes nothing at Bitdefender and starts nothing on a computer', () => {
  for (const name of CHANGES) assert.ok(functions.has(name), `${name} is still the name to look for`);
  // The background check does one thing more, which has a test of its own below.
  for (const file of ['public/bitdefender_refresh.php', 'lib/bitdefender_saved_refresh.php',
    'lib/bitdefender_saved_computers.php', 'lib/bitdefender_saved_status.php', 'lib/bitdefender_saved_software.php', 'lib/bitdefender_workspace_view.php',
    'lib/bitdefender_threats.php', 'lib/bitdefender_incidents.php', 'lib/bitdefender_events.php', 'lib/bitdefender_detections.php', 'cron/bitdefender_events.php']) {
    const source = code(read(file));
    assert.equal(way(source, changes), '', file);
    assert.doesNotMatch(source, /\bjobs\b|\bmp_job_\w+\s*\(|\b(?:audit|mp_audit_write)\s*\(/, file);
  }
  assert.equal(way(page.replace(post, ''), changes), '');
  assert.doesNotMatch(read('cron/bitdefender_reconcile.php'), /bitdefender_protection_|mp_bd_protection_/);
});

test('confirming included protection starts, repeats and changes no installation', () => {
  assert.ok(functions.has('bd_worker_confirm_included'));
  assert.equal(way(functions.get('bd_worker_confirm_included') ?? '', changes), '');
});

test('protection evidence only reads, and only this tenant', () => {
  for (const file of ['lib/bitdefender_protection_status.php', 'lib/bitdefender_protection_store.php']) {
    const source = read(file);
    assert.doesNotMatch(source, /\b(?:INSERT|UPDATE|DELETE|REPLACE|ALTER|DROP|TRUNCATE)\b/, file);
    assert.doesNotMatch(source, /\b(?:(?:insert|replace)\s+into|delete\s+from|update\s+\w+\s+set|(?:alter|drop|truncate)\s+table)\b/i, file);
    assert.doesNotMatch(source, /\bjobs\b|\bmp_job_\w+\s*\(|\b(?:audit|mp_audit_write)\s*\(|->(?:exec|query)\s*\(/i, file);
    assert.equal(way(source, changes), '', file);
  }
  const store = read('lib/bitdefender_protection_store.php');
  assert.match(store, /\$tenant = tenant_require\(\)/);
  assert.match(store, /a\.tenant_id = :tenant AND a\.is_archived = 0/);
  assert.match(store, /a\.client_id IS NULL[\s\S]*a\.client_id = :client/);
  assert.match(store, /a\.tenant_id = :agent_tenant[\s\S]*d\.tenant_id = :tenant/);
  assert.match(store, /'tenant' => \$tenant, 'agent_tenant' => \$tenant/);
  // An unfinished installation comes before a newer one that is over.
  assert.match(store, /d\.tenant_id = :tenant AND d\.agent_id = :selected\s+ORDER BY d\.state IN \([^)]*\), d\.id DESC LIMIT 1/);
  assert.doesNotMatch(store, /&\$report\b/);
  assert.match(store, /\$report\['state'\] === 'not_connected' && mp_bd_workspace_report_fresh\(\$summary\)\s*\? \(mp_security_gateway_read_endpoints\(/);
  assert.match(read('lib/bitdefender_deploy_store.php'), /mp_bd_protection_sources\(/);
});

test('the live review needs a signed-in operator, a plain GET and an owned computer before it unlocks the session and asks', () => {
  const source = code(read('public/bitdefender_review.php'));
  const steps = ['enforce_https();', '$user = require_login();', "['admin', 'tech'], true)", "!== 'GET'", "header('Allow: GET');", 'http_response_code(405);',
    "header('Cache-Control: no-store, private');", "array_diff(array_keys($_GET), ['client_id', 'agent_id', 'fragment']) === []",
    'WHERE a.id = :agent AND a.client_id = :client AND a.tenant_id = :tenant AND a.is_archived = 0', 'http_response_code(404);',
    'tenant_bind($tenantId);', 'session_write_close();', 'bd_deploy_page_context(', 'bd_session_reopen(db(), $user);', 'bd_customer_review('];
  const places = steps.map(step => source.indexOf(step));
  assert.ok(places.every(place => place >= 0), `missing: ${steps.filter((step, i) => places[i] < 0).join(', ')}`);
  assert.deepEqual(places, [...places].sort((a, b) => a - b), 'in this order');
  assert.match(source, /JOIN clients c ON c\.id = a\.client_id AND c\.tenant_id = :client_tenant/);
  assert.doesNotMatch(source, /\$_POST|\$_REQUEST|\$_COOKIE/);
  assert.equal(way(source, name => ['bd_deploy_handle_request', 'bd_deploy_create', 'mp_cprp_handle_post'].includes(name)), '', 'it installs nothing');
});

test('the page of one threat asks once, writes one line without content, and keeps nothing; Westy\'s card asks nobody', () => {
  const source = code(read('public/bitdefender_threat.php'));
  const steps = ['enforce_https();', '$user = require_login();', "['admin', 'tech'], true)", "!== 'GET'", 'http_response_code(405);', "header('Cache-Control: no-store, private');",
    "array_diff(array_keys($_GET), ['client_id', 'incident', 'fragment', 'live']) === []", 'FROM clients WHERE id = :client AND tenant_id = :tenant', 'mp_bd_incidents_config($slug, $raw) === null',
    'http_response_code(404);', 'tenant_bind($tenantId);', 'session_write_close();', 'mp_bd_incident_read(', 'bd_session_reopen(db(), $user);', 'audit('];
  const places = steps.map(step => source.indexOf(step));
  assert.ok(places.every(place => place >= 0), `missing: ${steps.filter((step, i) => places[i] < 0).join(', ')}`);
  assert.deepEqual(places, [...places].sort((a, b) => a - b), 'in this order');
  assert.deepEqual(source.match(/\b(?:audit|error_log)\([^;]*;/g), [`audit((int)$user['id'], null, 'bitdefender_threat_viewed', "client=$clientId incident=" . $details['incident']['number']);`]);
  assert.match(source, /layout_header\('Threat', \$user, false, true, '', 'bitdefender_threat\.php'\);[\s\S]*layout_footer\(true\);/);
  assert.doesNotMatch(source, /\$_POST|\$_REQUEST|\$_COOKIE|\$_SESSION|setcookie|file_put_contents/);
  assert.equal(way(source, changes), '', 'it changes nothing');
  assert.deepEqual([...named(source)].filter(name => way(functions.get(name), gateway)), ['mp_bd_incident_read'], 'one way to Bitdefender');
  assert.deepEqual([...named(source)].filter(name => online(name) || way(functions.get(name), online)).sort(), ['mp_bd_incident_read', 'westy_threat_model'], 'Westy\'s card asks which computers are online, nobody else anything');
  // Westy's card is drawn from Milepost's tables: alone it never leads to the question, and drawing it starts and changes nothing.
  assert.match(source, /\$live = \$fragment === '1' \|\| \(\$fragment === null && isset\(\$_GET\['live'\]\)\);/);
  assert.equal((source.match(/\$live\b\s*=/g) ?? []).length, 1);
  assert.match(source, /\} elseif \(\$live\) \{(?:(?!\n\})[\s\S])*mp_bd_incident_read\(/);
  assert.deepEqual([...named(source)].filter(name => name.startsWith('westy_')).sort(), ['westy_threat_live', 'westy_threat_live_save', 'westy_threat_model', 'westy_threat_notice_take', 'westy_threat_render']);
  const card = code(read('lib/westy_threat_view.php'));
  assert.equal(way(card, gateway), '');
  assert.equal(way(card, name => online(name) && name !== 'rt_call'), '', 'it asks the real-time server who is online, and nobody else');
  // Of the real-time server it may ask one thing only. The same call can start a command.
  const beyondPresence = source => /\brt_call\(/.test(source) || way(source, name => name !== 'rt_presence' && name !== 'rt_call' && /\brt_call\(/.test(functions.get(name)));
  assert.ok(!beyondPresence(card) && beyondPresence('rt_dispatch_command(1);') && beyondPresence("rt_call('POST', '/internal/dispatch');"), 'who is online, never a command');
  assert.equal(way(card, changes), '');
  assert.equal(way(card, name => ['westy_threat_start', 'westy_threat_stop', 'westy_threat_tick', 'westy_threat_mail_tick'].includes(name)), '');
  assert.doesNotMatch(card, /\b(?:INSERT|UPDATE|DELETE|REPLACE)\b|\b(?:audit|error_log)\s*\(|\bjobs\b/);
  // Only the page itself asks for the details, the one that excludes an alert of it, and the job of an investigation a person asked for.
  const readers = ['lib', 'public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true })
    .map(file => `${folder}/${String(file).replace(/\\/g, '/')}`)).filter(file => file.endsWith('.php') && /\bmp_bd_incident_read\(/.test(code(read(file))));
  assert.deepEqual(readers.sort(), ['lib/bitdefender_incidents.php', 'lib/westy_threat.php', 'public/bitdefender_exclude.php', 'public/bitdefender_threat.php']);
  assert.deepEqual([...functions].filter(([name, body]) => name.startsWith('westy_threat_') && /\bmp_bd_incident_read\(/.test(body)).map(([name]) => name), ['westy_threat_tick']);
  assert.doesNotMatch(code(read('lib/bitdefender_threats.php')), /\b(?:INSERT|UPDATE|DELETE|REPLACE)\b|error_log|\$_SESSION/);
});

const asks = name => ['mp_bd_action_ask', 'mp_bd_action_send'].includes(name);
/** The one function in lib/ that asks for a change by itself: the logs of a collection an administrator began. */
const COLLECT = 'mp_bd_agent_logs_collect';
/** The same search, for a piece of code without that function. */
const wayElse = (source, fits) => way(source.replaceAll(COLLECT, 'nothing'), fits);

test('the background check moves on what an administrator began, and can ask Bitdefender for nothing but logs', () => {
  const cron = code(read('cron/bitdefender_status_refresh.php'));
  const pass = /foreach \(mp_bd_uninstall_follow\(\$pdo, min\(\$deadline, [^\n]*\) as [^\n]*\n[\s\S]*?foreach \(mp_bd_agent_work_pass\(\$pdo, mp_bd_agent_logs_collect\(\$pdo, [^\n]*\n[^\n]*\n[^\n]*\n\s*\}\n/;
  assert.match(cron, pass, 'the two steps were found');
  assert.equal((cron.match(/mp_bd_agent_work_pass\(|mp_bd_uninstall_follow\(|mp_bd_agent_logs_collect\(/g) ?? []).length, 3, 'each once');
  // Everything else it does changes nothing at Bitdefender and starts nothing on a computer, as before.
  const job = name => ['mp_job_insert', 'ft_request_pull', 'ft_create'].includes(name);
  const rest = cron.replace(pass, '');
  assert.ok(functions.has('mp_job_insert') && functions.has('ft_create'));
  for (const fits of [changes, job]) assert.equal(way(rest, fits), '');
  assert.doesNotMatch(rest, /\bjobs\b|\bmp_job_\w+\s*\(|\b(?:audit|mp_audit_write)\s*\(/);
  // Of all changes these two steps reach one, by one way: the collector. No library asks for a change but that one.
  assert.equal(wayElse(cron, changes), '', 'no other way to any change');
  assert.deepEqual([...functions].filter(([name, body]) => name !== 'mp_bd_action_ask' && [...named(body)].some(asks)).map(([name]) => name), [COLLECT]);
  const collect = functions.get(COLLECT);
  assert.equal(wayElse(collect.replace('mp_bd_action_ask(', ''), changes), '');
  assert.equal((collect.match(/mp_bd_action_ask\(/g) ?? []).length, 1);
  assert.deepEqual(collect.match(/'kind' => [^,]+/g), ["'kind' => 'collect_logs'"], 'a fixed kind, and nothing it was given');
  // It asks only for a row that exists. Those begin where an administrator submits a form, or as the check that only looks.
  const begins = ['lib', 'public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true }).map(file => `${folder}/${String(file).replace(/\\/g, '/')}`))
    .filter(file => file.endsWith('.php')).flatMap(file => [...code(read(file)).matchAll(/(?<!function )mp_bd_agent_work_start\([^;]*?, '(\w+)'/g)].map(([, kind]) => file + ' ' + kind));
  assert.deepEqual(begins.sort(), ['lib/bitdefender_agent_follow.php removal', 'lib/bitdefender_agent_view.php logs']);
  assert.equal(way(cron, name => name === 'mp_bd_agent_logs_begin'), '', 'the background check begins no collection');
  const pages = ['public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true }).map(file => `${folder}/${String(file).replace(/\\/g, '/')}`))
    .filter(file => file.endsWith('.php') && way(code(read(file)), name => name === 'mp_bd_agent_logs_begin'));
  assert.deepEqual(pages, ['public/bitdefender_agent.php'], 'one page begins one');
  assert.match(functions.get('mp_bd_agent_work_script'), /\$script = mp_bd_agent_script\(\$name,/, 'what runs on the computer is one of the fixed scripts');
});

test('a computer is changed at Bitdefender, and an alert excluded, only when an administrator submits it', () => {
  const files = ['public', 'cron'].flatMap(folder => fs.readdirSync(path.join(PORTAL, folder), { recursive: true })
    .map(file => `${folder}/${String(file).replace(/\\/g, '/')}`)).filter(file => file.endsWith('.php') && way(code(read(file)), asks));
  // The background check is among them only for the logs, as the test above proves.
  assert.deepEqual(files.sort(), ['cron/bitdefender_status_refresh.php', 'public/bitdefender_agent.php', 'public/bitdefender_exclude.php', 'public/bitdefender_exclusions.php', 'public/bitdefender_isolate.php']);
  for (const file of files.filter(file => file.startsWith('public/'))) {
    const source = code(read(file));
    const steps = ['enforce_https();', '$user = require_login();', "if ($method === 'POST') {", 'csrf_check();', 'tenant_bind($tenantId);', 'session_write_close();',
      file.endsWith('exclude.php') ? 'mp_bd_incident_read(' : /(?:isolate|agent)\.php$/.test(file) ? 'mp_bd_control_read(' : 'mp_bd_exclusions_read(', 'mp_bd_action_ask(', "bd_session_reopen(db(), $user, ['admin']);"];
    const places = steps.map(step => source.indexOf(step));
    assert.ok(places.every(place => place >= 0), `${file} is missing: ${steps.filter((step, i) => places[i] < 0).join(', ')}`);
    assert.deepEqual(places, [...places].sort((a, b) => a - b), `${file}: read live again before it is sent`);
    assert.equal((source.match(/mp_bd_action_ask\(/g) ?? []).length, 1, file);
    if (file.endsWith('agent.php')) {
      // Nobody but an administrator gets past the first check, so there is no second one to look for.
      assert.match(source.slice(0, places[2]), /\$parts = \$admin \? mp_bd_agent_parts\(db\(\), \$slug, \$raw\) : \[\];[\s\S]*&& \$parts !== \[\] \? mp_bd_isolation_computer\([\s\S]*if \(\$agent === null\) \{\s*http_response_code\(404\);/);
      // Which record it is, is looked up again after the last wait too, whatever is asked for.
      assert.match(source, /mp_bd_agent_refusal\([\s\S]*?if \(\$notice === null && !mp_bd_agent_record_same\(db\(\), \$slug, \$raw, \$agent, \$record\['ref'\]\)\) \$notice = MP_BD_AGENT_MOVED;\s*if \(\$notice === null && \$action === 'uninstall'\)/);
      // Whether it may be uninstalled is asked again after the last wait, and nothing comes between that and sending it but the answer.
      assert.match(source, /\$check = mp_bd_uninstall_check\(db\(\), \$agent, \$raw, \$record\['ref'\]\);\s*\$why = mp_bd_agent_uninstall_refusal\(\$read\['data'\], \$agent, \$check, \$sent\);\s*if \(\$why === '' && \$_POST\['successor'\] !== mp_bd_agent_successor\(\$check\)\) [^;]*;\s*\$notice = [^;]*;\s*\}\s*if \(\$notice === null\) \{\s*\$answer = mp_bd_action_ask\(/);
      // Looking at the page moves on only what the same person began, and of all changes that reaches only the logs.
      const form = source.slice(source.indexOf("\nif ($method === 'POST') {"), source.indexOf('\n}\n', source.indexOf("\nif ($method === 'POST') {")));
      const looking = source.replace(form, '');
      assert.equal(wayElse(looking, changes), '');
      assert.match(looking, /\['requested_by'\] === \$userId\) \{\s*mp_bd_agent_work_step\(db\(\), \$known\[\$part\], mp_bd_agent_logs_collect\(/);
      assert.equal((looking.match(/mp_bd_agent_work_step\(/g) ?? []).length, 1);
      // A collection begins only in the form, after the client and the record were compared.
      const starts = name => ['mp_bd_agent_logs_begin', 'mp_bd_agent_work_start', 'mp_bd_uninstall_follow'].includes(name);
      assert.equal(way(looking, starts), '', 'looking at the page begins nothing');
      assert.match(form, /\$_POST\['client'\] !== [\s\S]*\$_POST\['record'\] !== [\s\S]*if \(\$notice === null && \$action === 'logs'\) \{\s*\$notice = mp_bd_agent_logs_begin\(db\(\), \$user, \$agent, \$_POST\['last'\]\);\s*\}/);
      continue;
    }
    assert.match(source.slice(0, places[7]), file.endsWith('exclude.php') ? /\['role'\] \?\? ''\) !== 'admin'\) \{\s*http_response_code\(403\);/ : /if \(!\$admin\) \{\s*http_response_code\(403\);/, file);
  }
  // Whoever is allowed is read from the database again, in the same write as the request.
  assert.match(functions.get('mp_bd_action_ask'), /mp_active_tenant_write\([\s\S]*bd_deploy_current_actor\([\s\S]*!== 'admin'\) return 0;[\s\S]*INSERT INTO bitdefender_actions/);
  // What follows it, and the background check, only ask.
  for (const name of ['mp_bd_action_check', 'mp_bd_actions_pass']) assert.equal(way(functions.get(name), asks), '', name);
});

test('after Bitdefender answered, a page takes its session back only for the person who asked', () => {
  const store = code(read('lib/bitdefender_deploy_store.php'));
  assert.match(store, /function bd_session_reopen\([^)]*\): void\s*\{\s*session_start_secure\(\);[^}]*if \(bd_request_still_allowed\(\$pdo, \$user, \$roles\)\) return;\s*http_response_code\(403\);\s*exit\('Unavailable'\);\s*\}/);
  for (const page of ['bitdefender', 'bitdefender_group', 'bitdefender_review', 'bitdefender_provision', 'bitdefender_provision_review', 'bitdefender_threat', 'bitdefender_isolate', 'bitdefender_agent', 'bitdefender_exclude', 'bitdefender_exclusions']) {
    const [, closed] = code(read(`public/${page}.php`)).split(/session_write_close\(\);([\s\S]*)/);
    assert.match(closed ?? '', /bd_session_reopen\(db\(\),|bd_group_return\(db\(\),/, page);
    assert.doesNotMatch(closed, /session_start/, page);
  }
  // The two ways an answer goes back are written before the wait, so the search above does not see them.
  assert.match(code(read('public/bitdefender.php')), /\$installationRedirect = static function \([^{]*\{\s*bd_session_reopen\(db\(\), \$user\);\s*\$_SESSION\['bd_install_notice'\] =/);
  assert.match(code(read('lib/bitdefender_group_view.php')), /function bd_group_return\(PDO \$pdo, array \$user,[^{]*\{\s*bd_session_reopen\(\$pdo, \$user\);\s*bd_group_keep_result\(\$_SESSION,/);
  // The computer page asks Bitdefender in two places.
  const waits = code(read('public/agent.php')).split('session_write_close();').slice(1);
  assert.equal(waits.length, 2);
  for (const after of waits) assert.match(after, /^(?:(?!\$_SESSION|session_start)[\s\S])*?bd_session_reopen\(db\(\), \$user\);/);
});

test('asking Westy about a threat is a checked POST that leads back to that threat and waits for nobody', () => {
  const source = code(read('public/westy_threat.php'));
  const steps = ['enforce_https();', '$user = require_login();', "!== 'POST'", 'http_response_code(405);', 'csrf_check();', "['admin', 'tech'], true)", 'http_response_code(403);', '$tenantId = tenant_require();', '$given !== $wanted',
    "mp_security_gateway_reference_valid($ref, 'incident')", 'http_response_code(400);', 'FROM clients WHERE id = :client AND tenant_id = :tenant', 'westy_threat_enabled($slug, $raw)', 'westy_threat_installed(db())', 'http_response_code(404);',
    'westy_threat_stop(', 'westy_threat_start(', 'westy_threat_notice_save(', 'header('];
  let at = -1;
  for (const step of steps) assert.ok((at = source.indexOf(step, at + 1)) >= 0, `in this order: ${step}`);
  assert.deepEqual(source.match(/header\('Location[^;]*;/g), ["header('Location: ' . westy_threat_url($clientId, $ref) . '#westy-threat', true, 303);"]);
  assert.doesNotMatch(source, /\$_GET|\$_REQUEST|\$_COOKIE|HTTP_REFERER/);
  assert.equal(way(source, gateway), '', 'it asks Bitdefender nothing');
  assert.equal(way(source, changes), '');
});

test('the scripts show what the server drew, ask only this site, and never build markup from text', () => {
  for (const [file, addresses] of [['bitdefender.js', []], ['bitdefender-saved.js', ["'bitdefender_refresh.php'", 'root.dataset.bdSrc']], ['bitdefender-action.js', []]]) {
    const script = read(`public/assets/js/${file}`);
    assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|protection_state|signatures_outdated/, file);
    assert.deepEqual([...script.matchAll(/\brequest\(([^,()]+),/g)].map(([, address]) => address).filter(address => address !== 'address'), addresses, file);
    assert.equal((script.match(/\bfetch\(/g) ?? []).length, addresses.length || file === 'bitdefender-action.js' ? 1 : 0, file);
  }
  const westy = read('public/assets/js/westy-threat.js');
  assert.doesNotMatch(westy, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(/);
  assert.equal((westy.match(/\bfetch\(/g) ?? []).length, 1);
  assert.match(westy, /fetch\(card\.dataset\.westySrc, \{\s*mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store'/);
  assert.ok(westy.indexOf("headers.get('X-Milepost-Fragment') !== 'westy-threat'") > 0 && westy.indexOf("headers.get('X-Milepost-Fragment')") < westy.indexOf('new DOMParser()'));
  assert.match(read('public/assets/js/bitdefender-action.js'), /source = card\.dataset\.bdActionSrc \|\| source;[\s\S]*fetch\(source, \{\s*mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store'/);
  const saved = read('public/assets/js/bitdefender-saved.js');
  assert.match(saved, /fetch\(address, \{ credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store'/);
  const marker = saved.indexOf("headers.get('X-Milepost-Fragment') !== 'bitdefender-' + tab");
  assert.ok(marker > 0 && marker < saved.indexOf('new DOMParser()'), 'the answer names the tab before it is read');
});
