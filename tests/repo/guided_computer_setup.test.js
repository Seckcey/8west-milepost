const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT: ROOT } = require('./_helpers.js');
const read = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');

const deploy = read('portal/public/deploy.php');
const clients = read('portal/public/clients.php');
const setup = read('portal/lib/computer_setup.php');

test('setup resumes only under authentication and the active tenant boundary', () => {
  assert.ok(deploy.indexOf('require_login()') < deploy.indexOf('mp_computer_setup_find(db()'));
  assert.match(setup, /c\.tenant_id = \? AND t\.status = \\'active\\'/);
  assert.match(setup, /k\.is_active = 1 AND \(k\.expires_at IS NULL OR k\.expires_at > UTC_TIMESTAMP\(\)\)/);
  // step 3 is still served as a sensitive page (the fourth argument); the two after it are the status check's
  // opt-in to this same origin while waiting, and are checked in "step 3 keeps checking" below
  assert.match(deploy, /layout_header\('Add a computer', \$user, true, \$newReady, '', \$statusChecking \? 'setup_status\.php' : false\)/);
  assert.match(deploy, /layout_footer\(\$newReady\)/);
  const overview = deploy.slice(deploy.indexOf('$keys = tenant_query'), deploy.indexOf('$csrf ='));
  assert.doesNotMatch(overview, /key_value|k\.\*/);
});

test('guided setup retains reviewed identity and explicit installation boundaries', () => {
  assert.match(clients, /mp_managed_customer_web_onboarding_plan\(/);
  assert.match(clients, /mp_managed_customer_web_onboarding_apply\(/);
  assert.match(clients, /Edit details/);
  assert.match(clients, /It does not create another Milepost tenant/);
  assert.match(deploy, /'Choose client', 2 => 'Choose system', 3 => 'Connect computer'/);
  assert.match(deploy, /Creating a link does not connect a computer/);
  assert.match(deploy, /automatically asks for administrator approval/);
  assert.match(deploy, /administrator's credentials if the client uses a standard account/);
  assert.match(deploy, /error stays visible and gives the location of a local result log/);
  assert.match(deploy, /mp_enrollment_receipts\(db\(\), tenant_require\(\), \$selectedClientId, \$newKeyId\)/);
  assert.match(deploy, /Older computers are still available in the client’s computer list/);
  assert.match(deploy, /<details class="setup-details">\s*<summary>Technical details<\/summary>/);
  assert.doesNotMatch(read('portal/public/assets/js/setup.js'), /fetch\(|XMLHttpRequest|innerHTML/);
});

test('technician setup explains admin-only client creation instead of offering a dead end', () => {
  assert.match(deploy, /\$canAddClient = \(\$user\['role'\] \?\? ''\) === 'admin'/);
  assert.match(deploy, /if \(\$canAddClient\):[\s\S]*?<p class="setup-add-client"><a href="clients\.php\?add=1/);
  assert.match(deploy, /else:.*?Client missing\? Ask an administrator to add the business/);
});

test('scoped resume and honest progress work against a real isolated database', (t) => {
  try {
    const output = execFileSync('php', ['portal/tests/computer_setup_test.php'], { cwd: ROOT, encoding: 'utf8' });
    assert.match(output, /PASS=\d+ FAIL=0/);
  } catch (error) {
    if (error.code === 'ENOENT' && !process.env.CI) return t.skip('PHP unavailable locally');
    assert.fail(`Setup scope tests failed: ${error.stdout || ''}${error.stderr || error.message}`);
  }
});

test('step 3 keeps checking only when asked, for a bounded time, without reloading the page', () => {
  // The page never asks the browser to open it again: no Refresh header, no meta tag, no counter in the address.
  assert.doesNotMatch(deploy, /header\('Refresh:/);
  assert.doesNotMatch(deploy, /http-equiv/i);
  assert.doesNotMatch(deploy, /\$_GET\['watch'\]|\$watch\b|MP_SETUP_WATCH_MAX/);
  assert.match(deploy, /const MP_SETUP_CHECK_MAX = 30;/);
  // the address the person's own links use carries the link's row number and nothing else about the link
  const stepUrl = deploy.slice(deploy.indexOf('$stepUrl = static function'), deploy.indexOf('/** "2 minutes ago" in plain words'));
  assert.match(stepUrl, /http_build_query\(\['resume' => \$newKeyId, 'system' => \$system\]/);
  assert.doesNotMatch(stepUrl, /\$newKey\b|\$newUrl|\$url\b|key_value|token|\$deployLink|OneLiner/);
  // what the script is given: the status address (a row number), how often, how many times, and where "show" goes
  assert.match(deploy, /data-setup-check data-setup-check-url="setup_status\.php\?link=<\?= \(int\)\$newKeyId \?>"\s+data-setup-check-every="10" data-setup-check-times="<\?= MP_SETUP_CHECK_MAX \?>" data-setup-check-show="<\?= e\(\$stepUrl\(\)\) \?>#setup-status"/);
  // one status line, announced politely; the button is the person's, and is hidden until the script is there to drive it
  assert.match(deploy, /<p class="setup-checking-line" role="status" aria-live="polite" data-setup-check-line>Checked when this page opened\.<\/p>/);
  assert.match(deploy, /<button type="button" class="btn-sm btn-ghost" data-setup-check-toggle hidden>Keep checking for me<\/button>/);
  assert.strictEqual(deploy.split('aria-live=').length - 1, 1, 'one live region on the page');
  // checking is offered only while no computer of this link has checked in
  assert.match(deploy, /\$firstCheckedIn = \$newReady && \(bool\)array_filter\(\$enrollmentReceipts,\s*static fn\(array \$receipt\): bool => mp_enrollment_connection_state\(\$receipt, time\(\)\)\['state'\] !== 'waiting'\);/);
  assert.match(deploy, /\$statusChecking = \$newReady && !\$firstCheckedIn;/);
  assert.match(deploy, /<div class="setup-checking"<\?php if \(\$statusChecking\): \?> data-setup-check /);
  // Step 3 shows a setup link, so it is a sensitive page whose scripts may connect nowhere. It opts in to
  // this same origin only while it is waiting, and never to another origin (the fifth argument stays empty).
  assert.match(deploy, /layout_header\('Add a computer', \$user, true, \$newReady, '', \$statusChecking \? 'setup_status\.php' : false\);/);
  assert.strictEqual(deploy.split('layout_header(').length - 1, 1);
  const render = read('portal/lib/render.php');
  // A page that names its status file may connect to that one file. Only a page that passes true (the
  // native job views) opens this whole origin, and so does step 3 only where this portal's own address
  // cannot be named (it is being served from another address than the configured one).
  assert.ok(render.includes("const MP_SENSITIVE_POLL_ENDPOINTS = ['setup_status.php', 'api/script_runs.php', 'bitdefender_review.php', 'bitdefender_threat.php'];"), 'only these addresses may be named');
  assert.ok(render.includes("if ($pollSource !== '') $sensitivePolicy = str_replace(\"connect-src 'none'\", 'connect-src ' . $pollSource, $sensitivePolicy);"));
  assert.match(render, /\} elseif \(\$allowSensitiveLocalPolling\) \{\s+\$sensitivePolicy = str_replace\("connect-src 'none'", "connect-src 'self'", \$sensitivePolicy\);/);
  assert.strictEqual(render.split("\"connect-src 'self'\", $sensitivePolicy)").length - 1, 2, 'two places keep the whole origin, and no third');
  // the address is the configured one; the request's Host is only compared with it and never written out
  assert.ok(render.includes("$pollSource = mp_sensitive_poll_source($allowSensitiveLocalPolling, (string)cfg('base_url', ''),"));
  const rule = render.slice(render.indexOf('function mp_sensitive_poll_source'), render.indexOf('function layout_header('));
  assert.doesNotMatch(rule, /\$_SERVER|\$_GET|\$_POST|\$_COOKIE|cfg\(/, 'pure: it is given what it compares');
  assert.ok(rule.includes("if (!in_array($file, MP_SENSITIVE_POLL_ENDPOINTS, true)) return '';"));
  assert.ok(rule.includes("if ($asked !== $origin) return '';") && rule.includes("return $scheme . '://' . $origin . $prefix . '/' . $file;"));
  assert.doesNotMatch(rule, /\$host\s*\./, 'the Host header is never part of what is returned');
  // every page that asks the shell for a connection: one names its file, one opens its origin
  const fs = require('node:fs'), path = require('node:path');
  const pagesDir = path.join(__dirname, '..', '..', 'portal', 'public');
  const asking = fs.readdirSync(pagesDir).filter((f) => f.endsWith('.php'))
    .filter((f) => /layout_header\([^;]*,\s*(true|\$statusChecking[^)]*)\);/.test(fs.readFileSync(path.join(pagesDir, f), 'utf8')
      .split('\n').filter((l) => /layout_header\(.*,.*,.*,.*,.*,/.test(l)).join('\n')));
  assert.deepStrictEqual(asking.sort(), ['agent.php', 'deploy.php', 'native_device.php']);
  // P16 slice 5: agent.php asks only for its Mac and Linux page. That call is reached only by a request that is not a POST, from staff
  // on a computer whose stored platform is macos or linux, after the page's own gate, and it is the page's only
  // way out; the Windows page keeps its plain call with the metrics socket.
  const agentSrc = read('portal/public/agent.php').replace(/\r\n/g, '\n');
  const nativeGate = "if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST'\n    && in_array($user['role'] ?? '', ['admin', 'tech'], true)\n    && in_array($agentPlatform, ['linux', 'macos'], true)) {";
  const strictCall = "layout_header($agent['display_name'] ?: $agent['hostname'], $user, true, true, '', true);";
  assert.strictEqual(agentSrc.split(strictCall).length - 1, 1, 'one strict call on agent.php');
  const branch = agentSrc.slice(agentSrc.indexOf(nativeGate), agentSrc.indexOf('\n}\n', agentSrc.indexOf(nativeGate)));
  assert.ok(agentSrc.indexOf(nativeGate) > agentSrc.indexOf('$agentPlatform = mp_agent_platform($agent);'), 'from the stored platform');
  assert.ok(branch.includes(strictCall) && branch.indexOf('$agent = mp_native_page_agent($user, $id);') < branch.indexOf(strictCall), 'inside that branch, after the shared gate');
  assert.ok(branch.trimEnd().endsWith('layout_footer(true);\n    exit;'), 'and the branch ends there');
  assert.ok(!/\$_(GET|POST|REQUEST|COOKIE)\[['"](platform|os|role)/.test(agentSrc), 'no request value names the platform or the role');
  assert.strictEqual(agentSrc.split('layout_header(').length - 1, 2, 'the strict call and the Windows one, no third');
  assert.match(agentSrc, /layout_header\(\$agent\['display_name'\] \?: \$agent\['hostname'\], \$user, true, false,\n    is_string\(\$metricsOrigin\)/, 'the Windows page: plain headers and the metrics socket, unchanged');
  // native_device.php prints its page only for a POST: any other request is sent on to agent.php first.
  const nativeSrc = read('portal/public/native_device.php').replace(/\r\n/g, '\n');
  const moved = nativeSrc.indexOf("if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {\n    header('Location: ' . mp_native_page_moved($id, $_GET));\n    exit;\n}");
  assert.ok(moved > nativeSrc.indexOf('$agent = mp_native_page_agent($user, (int)($_GET[\'id\'] ?? 0));') && moved < nativeSrc.indexOf('layout_header('), 'after the gate, before any page');
  assert.match(render, /\$sensitivePolicy = "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "\s*\. "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; "/);
  // the success state is in the page from the start, hidden, and replaces what was there before a computer arrived
  assert.match(deploy, /<div class="setup-arrived" data-setup-arrived hidden>[\s\S]*?<strong>The first computer has checked in\.<\/strong>/);
  assert.match(deploy, /<div class="setup-waiting" data-setup-before-arrival>/);
  // without the script the person still has their own reload
  assert.match(deploy, /<a class="btn-sm btn-ghost" href="<\?= e\(\$stepUrl\(\)\) \?>#setup-status">Refresh status<\/a>/);

  // The script: asks only the status address, reads only the yes-or-no, writes text only.
  // It is a file of its own: setup.js, which draws the link's QR code, still makes no request at all.
  assert.doesNotMatch(read('portal/public/assets/js/setup.js'), /fetch\(|XMLHttpRequest|innerHTML|setInterval|setTimeout|location\.reload|location\.href/);
  assert.match(deploy, /<\?php if \(\$statusChecking\): \?><script src="assets\/js\/setup_status\.js\?v=<\?= e\(MP_ASSET_VER\) \?>"><\/script><\?php endif; \?>/);
  const js = read('portal/public/assets/js/setup_status.js');
  const checking = js.slice(js.indexOf("var check = document.querySelector('[data-setup-check]');"));
  assert.ok(checking.length > 200);
  assert.strictEqual(js.split('fetch(').length - 1, 1, 'one request in the whole file');
  // it reads nothing of the link: not the QR text, the copy boxes, the download button or any link in the page
  assert.doesNotMatch(js, /data-qr-text|data-copy|dl-url|mac-cmd|linux-cmd|data-setup-download|querySelectorAll\('a|getElementById/);
  assert.match(checking, /window\.fetch\(url, \{ credentials: 'same-origin', cache: 'no-store', headers: \{ Accept: 'application\/json' \} \}\)/);
  assert.match(checking, /var url = check\.getAttribute\('data-setup-check-url'\);/);
  assert.match(checking, /if \(answer && answer\.checked_in === true\) \{ onArrived\(\); return; \}/);
  assert.doesNotMatch(js, /XMLHttpRequest|innerHTML|insertAdjacentHTML|outerHTML|document\.write|eval\(/);
  assert.doesNotMatch(checking, /scrollIntoView|scrollTo|\.open = /, 'a check never scrolls, or opens or closes anything');
  // Focus is moved in one case only: the computer has arrived and the person's focus is inside the block
  // that gives way. A hidden element cannot keep focus, so it goes to the one button instead of being lost.
  assert.strictEqual((checking.match(/\.focus\(/g) || []).length, 1, 'one place moves focus, and no other');
  assert.match(checking, /var held = document\.activeElement, losing = false;/);
  assert.match(checking, /if \(held && old\.contains\(held\)\) losing = true;\s+old\.hidden = true;/);
  assert.match(checking, /if \(losing\) toggle\.focus\(\);/);
  const arrival = checking.slice(checking.indexOf('var onArrived = function () {'), checking.indexOf('var look = function () {'));
  assert.ok(arrival.includes('if (losing) toggle.focus();'), 'only when the computer arrives');
  // started and stopped by the person; bounded; stops on an error instead of going on in silence
  assert.match(checking, /toggle\.addEventListener\('click', function \(\) \{/);
  assert.match(checking, /if \(timer !== null\) \{ stop\('Stopped checking\.'\); return; \}/);
  assert.match(checking, /left = most;/);
  assert.match(checking, /left -= 1;\s*if \(left <= 0\) stop\('Stopped checking after ' \+ forAbout \+ '\. No computer has checked in yet\.'\);/);
  assert.match(checking, /\.catch\(function \(\) \{\s*asking = false;\s*if \(timer !== null\) stop\(/);
  assert.strictEqual(checking.split('setInterval(').length - 1, 1);
  assert.doesNotMatch(checking, /setTimeout\(/);
  // nothing starts by itself: the only call that starts the timer is inside the click handler
  assert.ok(checking.indexOf('window.setInterval(look') > checking.indexOf("toggle.addEventListener('click'"));
  // the one reload on this screen is the person pressing the button after a computer arrived
  assert.strictEqual(js.split('location.reload()').length - 1, 1);
  assert.ok(js.indexOf('location.reload()') > js.indexOf('if (arrived) {'));
  // the line is rewritten only when its words change, so a look that finds nothing is not announced
  assert.match(checking, /var say = function \(words\) \{ if \(line\.textContent !== words\) line\.textContent = words; \};/);
});

test('the status check answers one yes-or-no question, to the same people as resume=, and nothing else', () => {
  const page = read('portal/public/setup_status.php');
  // a session-authed JSON page: signed in or 401, GET only
  assert.match(page, /require_once __DIR__ \. '\/\.\.\/lib\/render\.php';/);
  assert.match(page, /enforce_https\(\);\s*\$user = current_user\(\);\s*if \(!\$user\) json_err\('Unauthorized', 401\);/);
  assert.match(page, /if \(\(\$_SERVER\['REQUEST_METHOD'\] \?\? 'GET'\) !== 'GET'\) json_err\('Method not allowed', 405\);/);
  // who may ask is decided before the link is looked up; every refusal is the same 404
  const decide = page.indexOf("if (!mp_computer_setup_may_open(($user['role'] ?? '') === 'admin', $keyId, $ownLinkId)) json_err('Not found', 404);");
  const find = page.indexOf('$link = mp_computer_setup_find(db(), $tenantId, $keyId);');
  assert.ok(decide > 0 && find > decide);
  assert.match(page, /if \(\$link === null\) json_err\('Not found', 404\);/);
  assert.match(page, /\$tenantId = tenant_require\(\);/);
  assert.match(page, /\$ownLinkId = mp_computer_setup_own_link\(\$_SESSION\['mp_deploy_own'\] \?\? null, \(int\)\(\$user\['id'\] \?\? 0\), \$tenantId, time\(\)\);/);
  // the link is looked up without its key (the fourth argument, which reads the key, is never passed)
  assert.doesNotMatch(page, /mp_computer_setup_find\([^)]*,\s*(true|!\$)/);
  // the whole answer is one boolean
  assert.match(page, /json_out\(\['checked_in' => mp_enrollment_first_check_in\(db\(\), \$tenantId, \(int\)\$link\['client_id'\], \$keyId, time\(\)\)\]\);/);
  assert.strictEqual(page.split('json_out(').length - 1, 1);
  const code = page.slice(page.indexOf('declare(strict_types=1);'));
  assert.doesNotMatch(code, /key_value|id_make_share_token|deployLink|download\.php|base_url|client_name|\$link\['(?!client_id)/);
  // read-only: no write, no audit row, nothing saved in the session
  assert.doesNotMatch(code, /INSERT|UPDATE|DELETE|audit\(|\$_SESSION\[[^\]]+\]\s*=|csrf_/);
  assert.match(code, /session_write_close\(\);/);
  assert.match(code, /header\('Cache-Control: no-store'\);/);

  // the rule for a technician's own link is the same one deploy.php applies to resume=
  const lib = read('portal/lib/computer_setup.php');
  assert.match(lib, /const MP_COMPUTER_SETUP_OWN_LINK_SECS = 14400;/);
  // deploy.php has no copy of the rule: it calls the same function, so the two cannot disagree
  assert.ok(deploy.includes("$ownLinkId = mp_computer_setup_own_link($_SESSION['mp_deploy_own'] ?? null, (int)($user['id'] ?? 0), tenant_require(), time());"), 'the same function as the status check');
  assert.doesNotMatch(deploy, /MP_SETUP_OWN_LINK_SECS|\$ownLink\b|14400/, 'no second copy of the rule or of its four hours');
  const rule = lib.slice(lib.indexOf('function mp_computer_setup_own_link'), lib.indexOf('function mp_computer_setup_may_open'));
  for (const part of ["is_array($note)", "(int)($note['uid'] ?? 0) === $userId", "(int)($note['tenant'] ?? 0) === $tenantId",
    "is_int($note['at'] ?? null) && $note['at'] <= $now && $now - $note['at'] <= MP_COMPUTER_SETUP_OWN_LINK_SECS", "? (int)($note['id'] ?? 0) : 0;"]) {
    assert.ok(rule.includes(part), part);
  }
  assert.match(lib, /return \$keyId > 0 && \(\$isAdmin \|\| \$keyId === \$ownLinkId\);/);
  // "checked in" means heard from after enrolling, by a computer that came through this exact link
  const evidence = read('portal/lib/enrollment_evidence.php');
  assert.match(evidence, /foreach \(mp_enrollment_receipts\(\$pdo, \$tenantId, \$clientId, \$keyId\) as \$receipt\) \{\s*if \(mp_enrollment_connection_state\(\$receipt, \$now\)\['state'\] !== 'waiting'\) return true;/);
});

test('many computers: a third tab on the one link, a count above the list, and a Setup links list with one menu a row', () => {
  const step3 = deploy.slice(deploy.indexOf('<?php if ($newReady): $url = $newUrl;'), deploy.indexOf('<?php elseif ($step === 1): ?>'));
  // three ways to install, in this order, and only the first is selected when the page opens
  const tabs = [...step3.matchAll(/<button type="button"( class="is-selected")? data-setup-target="(\w+)" aria-pressed="(true|false)">([^<]+)<\/button>/g)].map((m) => [m[2], m[3], m[4]]);
  assert.deepStrictEqual(tabs, [['this', 'true', 'This computer'], ['another', 'false', 'Another computer'], ['many', 'false', 'Many computers']]);
  const many = step3.slice(step3.indexOf('<div class="setup-install-body" data-setup-panel="many" hidden>'), step3.indexOf('<div class="setup-actions" data-mp-tour="deploy-windows">'));
  assert.ok(many.length > 300, 'the Many computers panel is there, and starts hidden');
  assert.ok(many.includes('<li><span>Copy the setup link and send it to everyone who needs Milepost</span></li>'));
  assert.ok(many.includes('every computer added with it goes under <?= e($selectedClient[\'name\']) ?>.'));
  assert.ok(many.includes("'The link keeps working until an administrator turns it off.'") && many.includes("'The link stops working on ' . e(gmdate('j M Y', $linkEndsAt)) . ' (UTC).'"));
  assert.ok(many.includes('Each downloaded installer must be run within four hours.'));
  // the link is written on this step exactly where it was: the download button, the one code, the one copy box
  assert.doesNotMatch(many, /\$url|\$newUrl|\$newKey\b|data-qr-text|data-copy|href=/, 'the panel does not write the link, or anything to press, a second time');
  assert.strictEqual(step3.split('<?= e($url) ?>').length - 1, 3);
  assert.strictEqual(step3.split('data-qr-text=').length - 1, 1);
  assert.strictEqual(step3.split('data-copy="dl-url"').length - 1, 2);
  // the script moves the one code to the panel that shares the link, and Download is for this computer only
  const js = read('portal/public/assets/js/setup.js');
  assert.ok(js.includes("if (shown && qr && target !== 'this' && qr.parentNode !== panel) panel.appendChild(qr);"));
  assert.ok(js.includes("if (download) download.hidden = target !== 'this';"));
  assert.strictEqual(js.split("querySelector('[data-qr-text]')").length - 1, 1);
  assert.strictEqual(js.split('new QRCode(').length - 1, 1, 'the code is drawn once');

  // the count sits above the list, and says when the list is not all of them
  const count = step3.indexOf('<p class="setup-count">');
  assert.ok(count > step3.indexOf('<h4>Computers connected with this link</h4>') && count < step3.indexOf('<ul class="setup-computers"'));
  assert.ok(step3.includes("<?php else: $connectedCount = count($enrollmentReceipts);"));
  assert.ok(step3.includes("<strong><?= $connectedCount >= 50 ? '50+' : $connectedCount ?></strong>"));
  assert.ok(step3.includes("<?= $connectedCount === 1 ? 'computer' : 'computers' ?> so far<?= $connectedCount >= 50 ? '. The latest 50 are listed.' : '' ?>"));
  assert.match(read('portal/lib/enrollment_evidence.php'), /ORDER BY r\.id DESC LIMIT 50/, 'fifty is the most the list holds');

  // step 2 says when a system is not offered here, and says nothing when both are
  assert.ok(deploy.includes("<?php if (!$macEnabled || !$linuxEnabled): ?><p class=\"muted small setup-systems-note\"><?= !$macEnabled && !$linuxEnabled"));
  for (const line of ['macOS and Linux setup are not switched on for this Milepost.', 'macOS setup is not switched on for this Milepost.', 'Linux setup is not switched on for this Milepost.']) {
    assert.ok(deploy.includes(`'${line}'`), line);
  }

  // Setup links: a column each, status as a tag, one button to carry on and the switch behind Manage
  const list = deploy.slice(deploy.indexOf('<details class="card setup-existing" data-mp-tour="deploy-existing"'));
  assert.ok(list.includes('<summary>Setup links <span class="muted small"><?= count($keys) ?></span></summary>'));
  assert.ok(list.includes('<thead><tr><th>Client</th><th>Site</th><th>Status</th><th>Computers added</th><th>Next step</th></tr></thead>'));
  for (const tag of ['<span class="tag tag-error">No client. This link can’t be used.</span>', '<span class="tag">Turned off</span>', '<span class="tag tag-queued">Expired</span>', '<span class="tag tag-done">Ready to use</span>']) {
    assert.ok(list.includes(tag), tag);
  }
  assert.doesNotMatch(deploy.slice(deploy.indexOf('layout_header(')), /enrollment refused|Your existing setup links|>Enrollments<|Manage link|'Disable' : 'Enable'|Disabling a link/);
  assert.strictEqual(list.split('<details class="setup-link-manage">').length - 1, 1);
  const menu = list.slice(list.indexOf('<details class="setup-link-manage">'), list.indexOf('</details>', list.indexOf('<details class="setup-link-manage">')));
  // the form is the form it was: the same four fields, the same absolute on/off value
  assert.ok(menu.includes('<form method="post"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="toggle"><input type="hidden" name="id" value="<?= (int)$k[\'id\'] ?>"><input type="hidden" name="is_active" value="<?= $k[\'is_active\'] ? 0 : 1 ?>"><button class="btn-sm btn-ghost"><?= $k[\'is_active\'] ? \'Turn off\' : \'Turn on\' ?></button></form>'));
  assert.ok(menu.includes('<summary class="btn-sm btn-ghost" aria-label="Manage the setup link for <?= e($linkFor) ?>">Manage</summary>'));
  assert.strictEqual(list.split('name="action" value="toggle"').length - 1, 1, 'one switch a row, and no other');
  assert.ok(list.includes('<?php if ($usable): ?><a class="btn-sm btn-ghost" href="deploy.php?resume=<?= (int)$k[\'id\'] ?>">Continue setup →</a><?php endif; ?>'));
  // the list reads no link and no key: the columns it selects are the ones it had
  assert.match(deploy, /if \(\$canAddClient\) \$keys = tenant_query\(db\(\), 'SELECT k\.id, k\.client_id, k\.site, k\.name_prefix, k\.bundle_rustdesk,\r?\n\s+k\.expires_at, k\.use_count, k\.is_active, k\.created_at, c\.name AS client_name FROM enrollment_keys k\r?\n/);
  // the menu opens in place, so it cannot cover the row under it or widen a phone
  const sheet = read('portal/public/assets/css/setup.css');
  const rules = sheet.slice(sheet.indexOf('.setup-link-actions'), sheet.indexOf('.setup-link-manage form'));
  assert.ok(rules.length > 100);
  assert.doesNotMatch(rules, /position:\s*(absolute|fixed)/);
  // nothing above the page head changed: the handlers are where they were
  const head = deploy.slice(0, deploy.indexOf("layout_header('Add a computer'"));
  assert.doesNotMatch(head, /Many computers|setup-link-manage|setup-count|Turn off|Turn on/);
});

test('step 3 lists each computer on one row and says plainly what is known', () => {
  const step3 = deploy.slice(deploy.indexOf('<?php if ($newReady): $url = $newUrl;'), deploy.indexOf('<?php elseif ($step === 1): ?>'));
  assert.match(step3, /<h4>Computers connected with this link<\/h4>/);
  assert.match(step3, /<strong>Waiting for the first computer\.<\/strong>\s*<p>If the installer shows an error, it stays on that computer’s screen\.<\/p>/);
  assert.match(step3, /\['reporting' => 'tag-done', 'inventory' => 'tag-queued', 'waiting' => 'tag-queued', 'stale' => 'tag-error'\]/);
  assert.match(step3, /<a class="setup-computer-name" href="agent\.php\?id=<\?= \(int\)\$receipt\['agent_id'\] \?>">/);
  assert.match(step3, /'checked in ' \. \$agoWords\(\$receipt\['last_seen_at'\] \?\? null\)/);
  assert.doesNotMatch(step3, /mp-panel is-info|Last check-in \(UTC\): <\?=/, 'no left-bar panels, no raw UTC line in the row');
  // the system switch is a filter of links to the same link, shown when more than one system is on
  assert.match(step3, /<div class="seg setup-system-seg" role="group" aria-label="Which system does the computer use\?">/);
  assert.match(step3, /href="<\?= e\(\$stepUrl\(\['system' => \$key\]\)\) \?>"/);
  assert.doesNotMatch(deploy, /setup-system-picker|selected<\/span>|>Change<\/summary>/);
  // the pinned sentences: once each, the link note as a quiet line, the release notes in Technical details
  for (const once of ['A link is ready. Creating a link does not connect a computer.', 'Older computers are still available in the client’s computer list.',
    'Milepost for Mac 0.5 adds health reports', 'Milepost for Linux 0.2 supports', 'A computer administrator must run the first upgrade from an older agent locally.',
    'Run a downloaded Windows installer within four hours.']) {
    assert.strictEqual(step3.split(once).length - 1, 1, once);
  }
  const technical = step3.slice(step3.indexOf('<summary>Technical details</summary>'));
  for (const inside of ['Milepost for Mac 0.5 adds health reports', 'Milepost for Linux 0.2 supports', 'A computer administrator must run the first upgrade',
    'automatically asks for administrator approval', 'error stays visible and gives the location of a local result log', 'within four hours']) {
    assert.ok(technical.includes(inside), `${inside} is inside Technical details`);
  }
  assert.match(step3, /<p class="setup-quiet">A link is ready\. Creating a link does not connect a computer\.<\/p>/);
  // the setup link is printed where it always was and nowhere new: the download button, the QR
  // code's data, and the copy box inside Technical details
  assert.strictEqual(step3.split('e($url)').length - 1, 3);
  assert.ok(technical.includes('<code id="dl-url"><?= e($url) ?></code>'));
  assert.ok(step3.indexOf('<details class="setup-details setup-not-showing">') < step3.indexOf('<summary>Technical details</summary>'));
});

test('"It didn\'t show up?" says what to check, in order, without blame or a secret', () => {
  const help = read('portal/resources/views/setup_not_showing.php');
  const order = ['Look at that computer first.', 'Was the installer downloaded more than four hours ago?', 'Is the computer online?', 'Was it already in Milepost under another client?', 'Still stuck?'];
  let at = -1;
  for (const line of order) { const next = help.indexOf(line); assert.ok(next > at, line); at = next; }
  assert.match(help, /It has to reach <strong><\?= e\(\$notShowingHost\) \?><\/strong>/);
  // the help names the page its links go to: "this page" only on Add a computer itself
  assert.match(help, /Download a fresh one from <\?= e\(\$notShowingWhere\) \?>\.<\/a>/);
  assert.match(help, /Copy it again from <\?= e\(\$notShowingWhere\) \?><\/a> and run it once more\./);
  assert.ok(!help.includes('from this page'), 'the view itself never says "this page"');
  assert.match(help, /\$notShowingWhere = isset\(\$notShowingWhere\) && is_string\(\$notShowingWhere\) && \$notShowingWhere !== '' \? \$notShowingWhere : 'Add a computer';/);
  assert.match(deploy, /\$notShowingWhere = 'this page';/);
  assert.match(read('portal/public/client.php'), /\$notShowingWhere = 'Add a computer';/);
  assert.match(help, /<a href="westy\.php">Ask Westy<\/a>/, 'a plain link: step 3 never loads Westy');
  assert.doesNotMatch(help, /\$url|download\.php|key_value|token|<script|data-mp-ask-westy/);
  assert.doesNotMatch(help, /you forgot|your fault|you failed|wrong|should have/i);
  for (const page of [deploy, read('portal/public/client.php')]) {
    assert.match(page, /<summary>It didn’t show up\?<\/summary>/);
    assert.match(page, /require __DIR__ \. '\/\.\.\/resources\/views\/setup_not_showing\.php';/);
  }
  // the helper beside step 3 no longer sends the person to "an experienced teammate"
  assert.doesNotMatch(deploy, /ask an experienced teammate/);
  assert.match(deploy, /If the computer does not appear: look at that computer first\./);
  // the client page shows it only for a client with a waiting link and no computer, and reads no link secret
  const client = read('portal/public/client.php');
  assert.match(client, /if \(\$total === 0\) \{/);
  // only an administrator is sent back to the link; a technician gets Add a computer for this client (deploy.php refuses resume= for them)
  assert.match(client, /\$waitingAction = client_dashboard_waiting_setup_action\(\$clientId, \$waitingLink, \(\$user\['role'\] \?\? ''\) === 'admin'\);\s*\$notShowingFresh = \$waitingAction\['href'\];/);
  assert.ok(!client.includes('resume='), 'the page builds no reopen link of its own');
  assert.match(read('portal/lib/client_dashboard.php'), /return \$mayReopen && \$waitingLink > 0\s*\? \['href' => 'deploy\.php\?resume=' \. \$waitingLink, 'label' => 'Continue setup'\]\s*: \['href' => 'deploy\.php\?client_id=' \. \$clientId, 'label' => 'Add a computer'\];/);
  assert.doesNotMatch(client, /key_value|id_make_share_token/);
  // the lookup is in the library the page already loads (a page that needs a new file breaks every
  // cut-down copy of the app), selects the row number only, and goes through the tenant seam
  assert.doesNotMatch(client, /lib\/home\.php/);
  assert.match(client, /\$waitingLink = client_dashboard_waiting_setup_link\(db\(\), \$clientId\);/);
  const lookup = read('portal/lib/client_dashboard.php');
  const body = lookup.slice(lookup.indexOf('function client_dashboard_waiting_setup_link'), lookup.indexOf('function client_dashboard_find_agents'));
  assert.match(body, /tenant_prepare\(\$pdo,\s*'SELECT k\.id FROM enrollment_keys k JOIN clients c ON c\.id = k\.client_id AND c\.tenant_id = \?/);
  assert.match(body, /WHERE c\.tenant_id = \? AND k\.client_id = \? AND k\.is_active = 1/);
  assert.doesNotMatch(body, /key_value|k\.\*/);
});
