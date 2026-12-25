<?php
/**
 * Screens gallery — a made-up MSP on a working day. TEST TOOLING ONLY.
 *
 *   php screens_gallery_seed.php <schema.sqlite> <out.sqlite> <full|empty|first_run>
 *
 * Copies the empty schema built by screens_gallery_db.php and fills it. Every person, company,
 * address and number is invented: names are fictional, mail is @example.test, public addresses are
 * from the documentation ranges (203.0.113.0/24, 198.51.100.0/24), and no value is a real secret
 * (token columns hold hashes of random bytes made at seed time). Times are relative to "now", so a
 * screenshot always reads like the same morning.
 *
 *  full       the house workspace: 4 clients, ~40 computers in mixed states, alerts, updates,
 *             script runs, automations, policies, network gear, phones, Westy, an audit trail.
 *  empty      the house workspace with its two people and nothing else (no clients, no computers).
 *  first_run  like empty, with nobody having finished or skipped the setup guide.
 *  fresh_install  the house tenant and no people at all (what setup.php shows).
 *  connected  full, plus the integrations whose data lives in Milepost's own tables (UniFi account and
 *             site inventory). Used with the gallery's "connected" stand-ins (screens_gallery_stubs.php).
 *  progress   a separate connected workspace with three installation histories for the progress window.
 */
declare(strict_types=1);

[$self, $schemaFile, $outFile, $dataset] = $argv + [null, null, null, null];
// Two more copies of the full workspace, for the Automation Approvals inbox. After signing in, the gallery
// records real decisions in them (screens_gallery.mjs, __gallery_approvals.php), so "full" stays untouched:
//   approvals_three  a script, a scheduled task and an alert-triggered fix are waiting; one fix is rejected;
//   approvals_done   everything is approved, so nothing is waiting.
$approvalsSet = in_array($dataset, ['approvals_three', 'approvals_done'], true) ? $dataset : '';
$reviewSet = $dataset === 'review';
$progressSet = $dataset === 'progress';
if ($progressSet) $dataset = 'connected';
if ($reviewSet) $dataset = 'full';
if ($approvalsSet !== '') $dataset = 'full';
if (!$schemaFile || !$outFile || !in_array($dataset, ['full', 'connected', 'empty', 'first_run', 'fresh_install'], true)) {
    fwrite(STDERR, "usage: php screens_gallery_seed.php <schema.sqlite> <out.sqlite> <full|connected|empty|first_run|fresh_install>\n");
    exit(2);
}
@unlink($outFile);
copy($schemaFile, $outFile);
$pdo = new PDO('sqlite:' . $outFile, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->exec('PRAGMA journal_mode = DELETE');
mt_srand(20261109);

$NOW = time();
function at(int $secondsAgo): string { global $NOW; return gmdate('Y-m-d H:i:s', $NOW - $secondsAgo); }
function ahead(int $seconds): string { global $NOW; return gmdate('Y-m-d H:i:s', $NOW + $seconds); }
function token(): string { return hash('sha256', random_bytes(32)); }
function uuid(int $n): string { return sprintf('6a1b%04x-0d1e-4a5b-9c2d-%012x', $n & 0xffff, 0x5ca1ab1e0000 + $n); }

/** Insert a row with only the columns that exist (the schema is the migrations' latest shape). */
function put(PDO $pdo, string $table, array $row): int
{
    static $cols = [];
    if (!isset($cols[$table])) {
        $cols[$table] = array_column($pdo->query('PRAGMA table_info("' . $table . '")')->fetchAll(), 'name');
        if ($cols[$table] === []) throw new RuntimeException("seed: unknown table $table");
    }
    $row = array_intersect_key($row, array_flip($cols[$table]));
    foreach ($row as $k => $v) if (is_array($v)) $row[$k] = json_encode($v, JSON_UNESCAPED_SLASHES);
    // A NULL leaves the column to its default, as MySQL's NOT NULL columns require.
    $row = array_filter($row, static fn ($v) => $v !== null);
    $names = array_keys($row);
    $pdo->prepare('INSERT INTO "' . $table . '" ("' . implode('","', $names) . '") VALUES (' . implode(',', array_fill(0, count($names), '?')) . ')')
        ->execute(array_values($row));
    return (int)$pdo->lastInsertId();
}

// ───────────────────────── tenants and people ─────────────────────────
put($pdo, 'tenants', ['id' => 1, 'slug' => '8west', 'name' => '8 West IT', 'status' => 'active', 'created_at' => at(86400 * 400), 'updated_at' => at(86400 * 3)]);
put($pdo, 'tenant_settings', ['tenant_id' => 1, 'alert_email_to' => 'alerts@msp.example.test', 'created_at' => at(86400 * 400), 'updated_at' => at(86400 * 20), 'brand_revision' => 0]);
$hash = password_hash('gallery-only-' . bin2hex(random_bytes(6)), PASSWORD_DEFAULT);
if ($dataset === 'fresh_install') {
    // A portal that has just been installed: the house tenant exists, nobody has signed up yet.
    echo json_encode(['dataset' => $dataset, 'agents' => 0]), "\n";
    exit(0);
}
put($pdo, 'users', ['id' => 1, 'tenant_id' => 1, 'username' => 'avery.quinn@example.test', 'email' => 'avery.quinn@example.test', 'password_hash' => $hash, 'full_name' => 'Avery Quinn', 'role' => 'admin', 'is_active' => 1, 'created_at' => at(86400 * 400), 'last_login_at' => at(3600), 'westy_permission' => 'ask', 'suite_subject' => 't1u1']);
put($pdo, 'users', ['id' => 2, 'tenant_id' => 1, 'username' => 'jordan.reyes@example.test', 'email' => 'jordan.reyes@example.test', 'password_hash' => $hash, 'full_name' => 'Jordan Reyes', 'role' => 'tech', 'is_active' => 1, 'created_at' => at(86400 * 200), 'last_login_at' => at(7200), 'westy_permission' => 'ask']);

$tutorialDone = $dataset !== 'first_run';
if ($tutorialDone) {
    foreach ([1, 2] as $uid) {
        put($pdo, 'onboarding_tutorial_state', ['tenant_id' => 1, 'user_id' => $uid, 'tutorial_key' => 'first_endpoint', 'tutorial_version' => 1, 'status' => 'completed', 'last_scene' => 'agent_seen', 'created_at' => at(86400 * 90), 'updated_at' => at(86400 * 90)]);
    }
}
if (!in_array($dataset, ['full', 'connected'], true)) {
    put($pdo, 'audit_log', ['tenant_id' => 1, 'user_id' => 1, 'action' => 'login', 'detail' => 'success', 'ip' => '198.51.100.24', 'created_at' => at(3600)]);
    echo json_encode(['dataset' => $dataset, 'agents' => 0]), "\n";
    exit(0);
}

// A second, independent MSP so Platform Operations has more than one row. It owns nothing here.
put($pdo, 'tenants', ['id' => 2, 'slug' => 'tidewater-tech', 'name' => 'Tidewater Tech Partners', 'status' => 'active', 'created_at' => at(86400 * 60), 'updated_at' => at(86400 * 60)]);
put($pdo, 'users', ['id' => 3, 'tenant_id' => 2, 'username' => 'morgan.ellis@tidewater.example.test', 'email' => 'morgan.ellis@tidewater.example.test', 'password_hash' => $hash, 'full_name' => 'Morgan Ellis', 'role' => 'admin', 'is_active' => 1, 'created_at' => at(86400 * 2), 'suite_subject' => 't2u3']);
// Tidewater signed up through 8 West IT 365 two days ago and is part-way through onboarding:
// its first client exists, no installer link yet, no computer yet.
put($pdo, 'tenant_provision_requests', ['correlation_id' => uuid(2002), 'request_hash' => hash('sha256', 'tidewater-signup'), 'tenant_id' => 2, 'slug' => 'tidewater-tech', 'name' => 'Tidewater Tech Partners', 'created_at' => at(86400 * 2)]);
put($pdo, 'clients', ['id' => 50, 'tenant_id' => 2, 'name' => 'Seabright Bakery', 'notes' => '', 'created_at' => at(86400), 'suite_customer_id' => uuid(50), 'suite_customer_version' => 1]);
put($pdo, 'onboarding_tutorial_state', ['tenant_id' => 2, 'user_id' => 3, 'tutorial_key' => 'first_endpoint', 'tutorial_version' => 1, 'status' => 'paused', 'last_scene' => 'create_deployment', 'created_at' => at(86400 * 2), 'updated_at' => at(86400)]);

// Three more new MSPs, each stopped at one point of the first-run path, so Get set up, Add client and
// Add a computer can be photographed at every step: nothing set up, a setup link waiting for its first
// computer, and the first computer reporting. (Tidewater above is the point in between: a client and no
// link.) Everyone and everything here is made up, and none of it belongs to the house workspace.
// A setup link's key is a secret in a real workspace; these are plain made-up words on purpose.
foreach ([
    // tenant, slug, name, user, person, sign-in subject, client [id, name], computer
    [3, 'northgate-it', 'Northgate IT Services', 5, 'Riley Tanaka', 't3u5', null, false],
    [4, 'copperline-it', 'Copperline Managed IT', 6, 'Dana Whitfield', 't4u6', [60, 'Juniper Family Dental'], false],
    [5, 'saltmarsh-it', 'Saltmarsh IT Group', 7, 'Priya Raman', 't5u7', [70, 'Alder Street Books'], true],
    // Nothing set up, and the guided tour was started and ran to its end (see the tour row below the loop).
    [6, 'harborview-it', 'Harborview IT', 9, 'Noor Haddad', 't6u9', null, false],
] as [$tid, $slug, $mspName, $uid, $person, $subject, $firstClient, $reported]) {
    $mail = strtolower(str_replace(' ', '.', $person)) . '@' . $slug . '.example.test';
    put($pdo, 'tenants', ['id' => $tid, 'slug' => $slug, 'name' => $mspName, 'status' => 'active', 'created_at' => at(86400), 'updated_at' => at(86400)]);
    put($pdo, 'users', ['id' => $uid, 'tenant_id' => $tid, 'username' => $mail, 'email' => $mail, 'password_hash' => $hash, 'full_name' => $person, 'role' => 'admin', 'is_active' => 1, 'created_at' => at(86400), 'suite_subject' => $subject]);
    put($pdo, 'tenant_provision_requests', ['correlation_id' => uuid(2000 + $tid), 'request_hash' => hash('sha256', $slug . '-signup'), 'tenant_id' => $tid, 'slug' => $slug, 'name' => $mspName, 'created_at' => at(86400)]);
    // Admitted to add clients, as 8 West ID does for a new MSP (the lease is the registry's own field).
    put($pdo, 'suite_managed_providers', ['tenant_id' => $tid, 'issuer_tenant_id' => $tid, 'provider_slug' => $slug, 'owner_user_id' => $uid, 'owner_subject' => $subject, 'lease_until' => ahead(86400 * 30)]);
    if ($firstClient === null) continue;
    [$cid, $clientName] = $firstClient;
    put($pdo, 'clients', ['id' => $cid, 'tenant_id' => $tid, 'name' => $clientName, 'notes' => '', 'created_at' => at(7200), 'suite_customer_id' => uuid($cid), 'suite_customer_version' => 1]);
    put($pdo, 'enrollment_keys', ['id' => $cid, 'client_id' => $cid, 'label' => 'Deployment', 'site' => '', 'name_prefix' => '', 'tags' => '', 'bundle_rustdesk' => 1, 'expires_at' => null, 'use_count' => $reported ? 1 : 0, 'key_value' => 'made-up-gallery-setup-key-' . $cid . '-not-a-real-secret', 'is_active' => 1, 'created_at' => at(3600)]);
    if (!$reported) continue;
    put($pdo, 'agents', ['id' => 1200 + $tid, 'tenant_id' => $tid, 'client_id' => $cid, 'site' => '', 'agent_uid' => uuid(9000 + $tid), 'auth_token_hash' => token(), 'hostname' => 'ASB-FRONTDESK', 'display_name' => 'Front desk', 'os_name' => 'Microsoft Windows 11 Pro', 'os_version' => '10.0.26100', 'agent_version' => '1.25.2', 'enrolled_at' => at(600), 'last_seen_at' => at(40), 'heartbeat_secs' => 60, 'is_archived' => 0]);
    // The receipt that ties this computer to that setup link, and a fresh inventory: step 3 of Add a
    // computer then lists it as "Connected and reporting".
    put($pdo, 'audit_log', ['tenant_id' => $tid, 'user_id' => null, 'agent_id' => 1200 + $tid, 'action' => 'enrollment_receipt', 'detail' => 'v1 key=' . $cid . ' client=' . $cid, 'ip' => '', 'created_at' => at(600)]);
    put($pdo, 'inventory', ['agent_id' => 1200 + $tid, 'data_json' => '{}', 'updated_at' => at(300)]);
}
// Harborview's administrator finished the intro before any computer checked in: the tour saves that as
// "active". Home must still open for them, with a reminder that offers to continue the tour.
put($pdo, 'onboarding_tutorial_state', ['tenant_id' => 6, 'user_id' => 9, 'tutorial_key' => 'first_endpoint', 'tutorial_version' => 1, 'status' => 'active', 'last_scene' => 'welcome', 'created_at' => at(7200), 'updated_at' => at(3600)]);
put($pdo, 'users', ['id' => 4, 'tenant_id' => 1, 'username' => 'sam.okafor@example.test', 'email' => 'sam.okafor@example.test', 'password_hash' => $hash, 'full_name' => 'Sam Okafor', 'role' => 'tech', 'is_active' => 0, 'created_at' => at(86400 * 300), 'last_login_at' => at(86400 * 120)]);
// Someone an administrator removed from the team: kept, switched off and stamped, so Team lists them under "Removed people".
put($pdo, 'users', ['id' => 8, 'tenant_id' => 1, 'username' => 'casey.lindqvist@example.test', 'email' => 'casey.lindqvist@example.test', 'password_hash' => $hash, 'full_name' => 'Casey Lindqvist', 'role' => 'tech', 'is_active' => 0, 'created_at' => at(86400 * 250), 'last_login_at' => at(86400 * 20), 'removed_at' => at(86400 * 6)]);

// ───────────────────────── clients and sites ─────────────────────────
$clients = [
    10 => ['Cedar Ridge Dental', 'Two-chair practice plus front office. Imaging PC must never auto-restart during hours.', ['Main Street Office', 'Imaging Suite']],
    20 => ['Bayside Accounting Group', 'Tax season Jan–Apr: schedule updates for Sunday nights only.', ['Harbor Office']],
    30 => ['Larkspur Architects', 'CAD workstations; large project shares on the NAS.', ['Studio', 'Remote staff']],
    40 => ['Pinecrest Animal Clinic', 'Front desk kiosk + exam-room tablets.', ['Clinic']],
];
$siteIds = [];
$sid = 100;
foreach ($clients as $cid => [$name, $notes, $sites]) {
    put($pdo, 'clients', ['id' => $cid, 'tenant_id' => 1, 'name' => $name, 'notes' => $notes, 'created_at' => at(86400 * (200 - $cid)), 'suite_customer_id' => uuid($cid), 'suite_customer_version' => 1]);
    // The client's 8 West IT 365 customer record: version 1 of its frozen lifecycle event, already
    // delivered to the suite (schema v1, exactly the shape mp_managed_customer_payload() builds).
    $event = ['schema_version' => 1, 'tenant_slug' => '8west', 'customer_id' => uuid($cid), 'source_version' => 1,
        'display_name' => $name, 'status' => 'active', 'event_id' => uuid(700 + $cid), 'occurred_at' => gmdate('Y-m-d\TH:i:s\Z', $NOW - 86400 * 30)];
    put($pdo, 'managed_customer_outbox', ['tenant_id' => 1, 'suite_customer_id' => uuid($cid), 'event_id' => uuid(700 + $cid), 'source_version' => 1, 'status' => 'active', 'payload_json' => json_encode($event, JSON_UNESCAPED_SLASHES), 'attempts' => 1, 'max_attempts' => 10, 'delivered_at' => at(86400 * 30), 'created_at' => at(86400 * 30)]);
    put($pdo, 'managed_customer_identity_bindings', ['tenant_id' => 1, 'suite_customer_id' => uuid($cid), 'identity_tenant_slug' => 'c' . $cid . '-' . strtolower(preg_replace('/[^a-z]+/i', '-', explode(' ', $name)[0])), 'weekly_report_email' => 'office@' . strtolower(explode(' ', $name)[0]) . '.example.test', 'owner_invite_email' => null, 'owner_role' => null, 'created_at' => at(86400 * 30)]);
    foreach ($sites as $s) {
        $siteIds[$cid][$s] = ++$sid;
        put($pdo, 'sites', ['id' => $sid, 'client_id' => $cid, 'name' => $s, 'created_at' => at(86400 * 150)]);
    }
}
put($pdo, 'device_groups', ['id' => 1, 'client_id' => 30, 'site_id' => $siteIds[30]['Studio'], 'parent_id' => null, 'name' => 'CAD workstations', 'created_at' => at(86400 * 100)]);

foreach ([[1, 10, 'Main Street Office', 9], [2, 20, 'Harbor Office', 4], [3, 30, 'Studio', 12], [4, 40, 'Clinic', 3]] as [$kid, $cid, $site, $uses]) {
    put($pdo, 'enrollment_keys', ['id' => $kid, 'client_id' => $cid, 'label' => $site . ' installer', 'site' => $site, 'name_prefix' => '', 'tags' => '', 'bundle_rustdesk' => 1, 'expires_at' => null, 'use_count' => $uses, 'key_value' => token(), 'is_active' => 1, 'created_at' => at(86400 * 120)]);
}
put($pdo, 'enrollment_keys', ['id' => 5, 'client_id' => 30, 'label' => 'Remote staff (expired)', 'site' => 'Remote staff', 'name_prefix' => 'LRK-', 'tags' => '', 'bundle_rustdesk' => 0, 'expires_at' => at(86400 * 10), 'use_count' => 2, 'key_value' => token(), 'is_active' => 0, 'created_at' => at(86400 * 40)]);

// ───────────────────────── computers ─────────────────────────
// Tools a technician can run on a computer (the governed catalogue). Made up for the gallery; the pages only
// list them, and nothing here is ever sent to a computer. Two tiers a technician may run, one only an
// administrator may.
$noParams = '{"type":"object","additionalProperties":false,"properties":{},"required":[]}';
foreach ([
    ['gallery-disk-space', 'Disk space', 'List fixed drives with used and free space.', 'powershell', 'Get-PSDrive -PSProvider FileSystem', 'read', 0],
    ['gallery-last-boot', 'Last boot time', 'Show when the computer last started.', 'powershell', '(Get-CimInstance Win32_OperatingSystem).LastBootUpTime', 'read', 0],
    ['gallery-flush-dns', 'Clear the DNS cache', 'Clears the name lookups this computer has remembered.', 'cmd', 'ipconfig /flushdns', 'standard', 0],
    ['gallery-restart-spooler', 'Restart the print spooler', 'Restarts printing when jobs are stuck in the queue.', 'powershell', 'Restart-Service -Name Spooler', 'standard', 1],
    ['gallery-sign-out', 'Sign out the current person', 'Signs out whoever is using the computer. Unsaved work is lost.', 'powershell', 'Write-Output "gallery placeholder"', 'elevated', 1],
] as [$toolId, $toolName, $toolDesc, $toolType, $toolBody, $toolTier, $toolApproval]) {
    put($pdo, 'tool_actions', ['id' => $toolId, 'display_name' => $toolName, 'description' => $toolDesc, 'job_type' => $toolType, 'payload_tmpl' => $toolBody,
        'params_schema' => $noParams, 'tier' => $toolTier, 'max_blast_radius' => 1, 'requires_approval' => $toolApproval, 'is_enabled' => 1]);
}

// [client, site, hostname, display, os, state, last user, cpu, mem, disk]
// state: online | offline_days | never | restart | disk_full | patches | av_off | mac | linux
$fleet = [
    [10, 'Main Street Office', 'CRD-FRONT-01', 'Front desk 1', 'win11', 'online', 'maria.lopez', 12, 48, 61],
    [10, 'Main Street Office', 'CRD-FRONT-02', 'Front desk 2', 'win11', 'patches', 'kevin.ng', 8, 52, 58],
    [10, 'Main Street Office', 'CRD-OFFICE-MGR', 'Office manager', 'win11', 'online', 'dana.whitfield', 21, 63, 44],
    [10, 'Imaging Suite', 'CRD-XRAY-01', 'X-ray imaging', 'win10', 'restart', 'imaging', 35, 71, 79],
    [10, 'Imaging Suite', 'CRD-OP1', 'Operatory 1', 'win11', 'online', 'hygiene1', 5, 41, 37],
    [10, 'Imaging Suite', 'CRD-OP2', 'Operatory 2', 'win11', 'offline_days', 'hygiene2', 0, 0, 52],
    [10, 'Main Street Office', 'CRD-SERVER', 'Practice server', 'win2022', 'disk_full', 'svc_backup', 44, 82, 96],
    [10, 'Main Street Office', 'CRD-DR-LAPTOP', "Dr. Patel's laptop", 'mac', 'online', 'apatel', 18, 57, 49],
    [10, 'Main Street Office', 'CRD-SPARE', 'Spare front-desk PC', 'win11', 'never', '', 0, 0, 0],
    [20, 'Harbor Office', 'BAG-PARTNER-01', 'Partner — R. Okonkwo', 'win11', 'online', 'rokonkwo', 27, 66, 55],
    [20, 'Harbor Office', 'BAG-PARTNER-02', 'Partner — L. Brandt', 'win11', 'av_off', 'lbrandt', 14, 59, 47],
    [20, 'Harbor Office', 'BAG-TAX-01', 'Tax prep 1', 'win11', 'patches', 'seasonal1', 63, 77, 68],
    [20, 'Harbor Office', 'BAG-TAX-02', 'Tax prep 2', 'win11', 'online', 'seasonal2', 9, 45, 51],
    [20, 'Harbor Office', 'BAG-TAX-03', 'Tax prep 3', 'win10', 'offline_days', 'seasonal3', 0, 0, 72],
    [20, 'Harbor Office', 'BAG-RECEPTION', 'Reception', 'win11', 'online', 'frontdesk', 4, 38, 33],
    [20, 'Harbor Office', 'BAG-FS01', 'File server', 'win2019', 'restart', 'administrator', 31, 74, 81],
    [20, 'Harbor Office', 'BAG-SCAN', 'Scanner station', 'win10', 'disk_full', 'scan', 11, 49, 94],
    [20, 'Harbor Office', 'BAG-BACKUP', 'Backup appliance', 'linux', 'online', 'root', 6, 33, 64],
    [30, 'Studio', 'LRK-CAD-01', 'CAD 1 — Priya', 'win11', 'online', 'priya.shah', 72, 81, 63],
    [30, 'Studio', 'LRK-CAD-02', 'CAD 2 — Tomás', 'win11', 'online', 'tomas.rivera', 55, 69, 71],
    [30, 'Studio', 'LRK-CAD-03', 'CAD 3 — Hana', 'win11', 'patches', 'hana.kim', 48, 74, 59],
    [30, 'Studio', 'LRK-CAD-04', 'CAD 4 — Eli', 'win11', 'av_off', 'eli.morgan', 39, 66, 66],
    [30, 'Studio', 'LRK-RENDER', 'Render node', 'win2022', 'online', 'render', 91, 88, 77],
    [30, 'Studio', 'LRK-PLOTTER', 'Plotter PC', 'win10', 'offline_days', 'plot', 0, 0, 41],
    [30, 'Studio', 'LRK-NAS-GW', 'NAS gateway', 'linux', 'online', 'admin', 3, 27, 58],
    [30, 'Remote staff', 'LRK-MBP-JUNE', "June's MacBook", 'mac', 'online', 'june.park', 22, 61, 52],
    [30, 'Remote staff', 'LRK-MBP-OWEN', "Owen's MacBook", 'mac', 'offline_days', 'owen.li', 0, 0, 67],
    [30, 'Remote staff', 'LRK-LT-REMOTE1', 'Remote laptop 1', 'win11', 'restart', 'contract1', 17, 58, 46],
    [30, 'Studio', 'LRK-CONF', 'Conference room', 'win11', 'online', 'conference', 2, 29, 28],
    [30, 'Studio', 'LRK-NEW-01', 'New hire PC', 'win11', 'never', '', 0, 0, 0],
    [40, 'Clinic', 'PAC-FRONT', 'Front desk kiosk', 'win11', 'online', 'frontdesk', 7, 43, 39],
    [40, 'Clinic', 'PAC-EXAM-1', 'Exam room 1', 'win11', 'online', 'exam1', 3, 35, 31],
    [40, 'Clinic', 'PAC-EXAM-2', 'Exam room 2', 'win11', 'patches', 'exam2', 6, 37, 34],
    [40, 'Clinic', 'PAC-LAB', 'Lab analyzer PC', 'win10', 'av_off', 'lab', 15, 52, 70],
    [40, 'Clinic', 'PAC-VET-OFFICE', 'Dr. Alvarez office', 'win11', 'disk_full', 'malvarez', 19, 64, 97],
    [40, 'Clinic', 'PAC-SURGERY', 'Surgery workstation', 'win11', 'online', 'surgery', 4, 40, 45],
    [40, 'Clinic', 'PAC-BOARDING', 'Boarding desk', 'win10', 'offline_days', 'boarding', 0, 0, 55],
    [40, 'Clinic', 'PAC-XRAY', 'Digital X-ray', 'win11', 'restart', 'xray', 26, 61, 73],
    [40, 'Clinic', 'PAC-PHARMACY', 'Pharmacy', 'win11', 'online', 'pharmacy', 8, 46, 42],
    [10, 'Main Street Office', 'CRD-BREAK', 'Break room PC', 'win11', 'online', 'staff', 1, 22, 26],
];
$os = [
    'win11' => ['Microsoft Windows 11 Pro', '10.0.26100', 'windows'],
    'win10' => ['Microsoft Windows 10 Pro', '10.0.19045', 'windows'],
    'win2022' => ['Microsoft Windows Server 2022 Standard', '10.0.20348', 'windows'],
    'win2019' => ['Microsoft Windows Server 2019 Standard', '10.0.17763', 'windows'],
    'mac' => ['macOS Sequoia', '15.7.1', 'macos'],
    'linux' => ['Ubuntu 24.04.3 LTS', '6.8.0-79-generic', 'linux'],
];
$winCaps = ['heartbeat_presence', 'inventory', 'powershell_jobs', 'metrics_stream', 'rustdesk_remote_in', 'service_monitoring', 'patch_scan', 'action_patch_install', 'action_patch_reboot', 'winget_scan', 'action_winget_install', 'lan_scan', 'snmp_collector', 'snmp_interface_polling', 'snmp_lldp_topology', 'self_update_signed', 'realtime_ws', 'sensor_av_posture', 'sensor_usb_storage', 'terminal', 'bitdefender_install'];
$macCaps = ['heartbeat_presence', 'inventory', 'macos_host_health', 'native_jobs_macos', 'native_telemetry_macos', 'native_command_macos', 'native_privileged_macos', 'native_update_macos', 'macos_rustdesk_remote_in', 'macos_rustdesk_managed_credential', 'macos_rustdesk_attended', 'macos_westy_companion'];
$linuxCaps = ['heartbeat_presence', 'inventory', 'linux_host_health', 'native_jobs_linux', 'native_telemetry_linux', 'native_command_linux', 'native_privileged_linux', 'native_update_linux'];

$software = [
    ['Google Chrome', '142.0.7444.60', 'Google LLC'], ['Microsoft 365 Apps for business', '16.0.19127.20154', 'Microsoft Corporation'],
    ['Adobe Acrobat Reader', '25.001.20756', 'Adobe Inc.'], ['Zoom Workplace', '6.6.2', 'Zoom Communications, Inc.'],
    ['7-Zip 24.09 (x64)', '24.09', 'Igor Pavlov'], ['Bitdefender Endpoint Security Tools', '7.9.21.483', 'Bitdefender'],
    ['RustDesk', '1.4.2', 'RustDesk'], ['Milepost Agent', '1.25.2', '8 West Ventures, LLC'], ['Microsoft Edge', '142.0.3595.53', 'Microsoft Corporation'],
    ['Notepad++ (64-bit x64)', '8.8.6', 'Notepad++ Team'], ['Microsoft Teams', '25290.205.4069.4894', 'Microsoft Corporation'],
];
$extraSoftware = [
    10 => [['Dentrix G7', '7.4.1', 'Henry Schein One'], ['Sidexis 4', '4.3.1', 'Dentsply Sirona']],
    20 => [['QuickBooks Desktop Accountant 2025', '35.0.R7', 'Intuit Inc.'], ['Drake Tax 2025', '25.1.4', 'Drake Software']],
    30 => [['Autodesk AutoCAD 2026', '26.0.55', 'Autodesk, Inc.'], ['Revit 2026', '26.0.4', 'Autodesk, Inc.'], ['Bluebeam Revu 21', '21.6.0', 'Bluebeam, Inc.']],
    40 => [['AVImark', '2025.3.1', 'Covetrus'], ['IDEXX VetConnect PLUS', '3.9.2', 'IDEXX Laboratories']],
];

$agentIds = [];
$agentRows = [];
$id = 1000;
foreach ($fleet as $i => [$cid, $site, $host, $display, $osKey, $state, $user, $cpu, $mem, $disk]) {
    $id++;
    [$osName, $osVersion, $platform] = $os[$osKey];
    $caps = $platform === 'windows' ? $winCaps : ($platform === 'macos' ? $macCaps : $linuxCaps);
    $version = $platform === 'windows' ? '1.25.2' : ($platform === 'macos' ? '0.6.0' : '0.2.1');
    if ($i % 9 === 4 && $platform === 'windows') $version = '1.24.0';
    $moduleReports = null;
    if (in_array($host, ['CRD-FRONT-01', 'CRD-OFFICE-MGR'], true)) {
        $version = '1.28.0';
        $caps[] = 'modules_v1';
        $gettingReady = $host === 'CRD-FRONT-01';
        $moduleReports = [
            ['name' => 'execution', 'version' => '0.160.1', 'state' => $gettingReady ? 'downloading' : 'blocked',
                'error' => $gettingReady ? '' : 'store_acl', 'pct' => $gettingReady ? 40 : 0],
            ['name' => 'computer_use', 'version' => '0.34.0', 'state' => 'ready', 'error' => '', 'pct' => 100],
        ];
    }
    $seen = match ($state) {
        'offline_days' => at(86400 * (2 + $i % 9) + 3600 * ($i % 7)),
        'never' => null,
        default => at(20 + ($i * 7) % 50),
    };
    $enrolled = $state === 'never' ? at(3600 * (5 + $i % 20)) : at(86400 * (30 + $i * 3));
    $lan = $cid === 10 ? '192.168.10.' : ($cid === 20 ? '10.20.0.' : ($cid === 30 ? '10.30.1.' : '172.16.40.'));
    $publicIp = ['203.0.113.10', '203.0.113.42', '198.51.100.77', '198.51.100.130'][intdiv($cid, 10) - 1];
    put($pdo, 'agents', [
        'id' => $id, 'tenant_id' => 1, 'client_id' => $cid, 'site' => $site, 'site_id' => $siteIds[$cid][$site] ?? null,
        'group_id' => str_starts_with($host, 'LRK-CAD') ? 1 : null, 'tags' => str_contains($host, 'SERVER') || str_contains($host, 'FS01') ? 'server,critical' : '',
        'agent_uid' => uuid(5000 + $id), 'auth_token_hash' => token(), 'hostname' => $host, 'display_name' => $display,
        'os_name' => $osName, 'os_version' => $osVersion, 'last_user' => $state === 'never' ? '' : (($platform === 'windows' ? strtoupper(substr($host, 0, 3)) . '\\' : '') . $user),
        'public_ip' => $state === 'never' ? '' : $publicIp, 'local_ip' => $state === 'never' ? '' : $lan . (20 + $i),
        'agent_version' => $state === 'never' ? '' : $version, 'rustdesk_id' => $platform === 'linux' || $state === 'never' ? null : (string)(318000000 + $id * 37),
        'rustdesk_pass' => $host === 'CRD-OFFICE-MGR' ? 'gallery-' . bin2hex(random_bytes(5)) : null, 'rustdesk_version' => $platform === 'linux' || $state === 'never' ? null : '1.4.2',
        'rustdesk_status_json' => $host === 'CRD-OFFICE-MGR'
            // The one computer whose Remote In is fully ready (Windows private-relay readiness v3).
            ? ['status_received_at' => gmdate('Y-m-d\TH:i:s\Z', $NOW - 40), 'id_present' => true, 'device_id_binding' => hash('sha256', (string)(318000000 + $id * 37)),
               'credential_present_current_heartbeat' => true, 'service' => 'running', 'readiness_contract' => 'windows_private_relay_v3', 'provision_status' => 'ok']
            : ($platform === 'linux' || $state === 'never' ? null : ['installed' => true, 'running' => $state !== 'offline_days', 'version' => '1.4.2', 'id' => (string)(318000000 + $id * 37), 'reported_at' => $NOW - 120]),
        'enrolled_at' => $enrolled, 'last_seen_at' => $seen, 'heartbeat_secs' => 60, 'is_archived' => 0,
        'presence' => $seen !== null && $state !== 'offline_days' ? 'online' : 'offline', 'rt_supported' => $platform === 'windows' ? 1 : 0,
        'rt_last_connect_at' => $seen, 'capabilities_json' => $state === 'never' ? null : $caps, 'isolated' => 0, 'update_held' => 0,
        'modules_json' => $moduleReports,
    ]);
    $agentIds[$host] = $id;
    if ($seen !== null && $state !== 'offline_days') {
        // Online computers must still look online minutes into a gallery run: the gallery's db()
        // re-stamps these "seconds ago" values on every request (gallery_fresh is gallery-only).
        $pdo->exec('CREATE TABLE IF NOT EXISTS gallery_fresh (agent_id INTEGER PRIMARY KEY, seen_secs INTEGER)');
        $pdo->prepare('INSERT INTO gallery_fresh VALUES (?, ?)')->execute([$id, 20 + ($i * 7) % 50]);
    }
    $agentRows[$id] = compact('cid', 'site', 'host', 'display', 'osKey', 'state', 'user', 'cpu', 'mem', 'disk', 'platform', 'osName');
    if ($state === 'never') continue;

    $sampled = $state === 'offline_days' ? $seen : at(45);
    put($pdo, 'agent_metrics_latest', ['agent_id' => $id, 'cpu' => $cpu, 'mem' => $mem, 'disk_c' => $disk, 'uptime_secs' => $state === 'restart' ? 86400 * 23 + 3600 * 4 : 3600 * (5 + $i * 11 % 140), 'logged_user' => $user, 'sampled_at' => $sampled]);
    $sizeGb = str_contains($osKey, '20') ? 931.0 : ($platform === 'macos' ? 494.4 : 476.3);
    $sw = array_merge($platform === 'windows' ? $software : [['Google Chrome', '142.0.7444.60', 'Google LLC'], ['Zoom Workplace', '6.6.2', 'Zoom Communications, Inc.']], $platform === 'windows' ? ($extraSoftware[$cid] ?? []) : []);
    if ($dataset === 'connected' && ($cid === 40 || in_array($id, [1002, 1003, 1004, 1005, 1007], true))) {
        $sw = array_filter($sw, static fn(array $app): bool => $app[0] !== 'Bitdefender Endpoint Security Tools');
        if ($id === 1002) $sw[] = ['Sophos Endpoint Agent', '1.0', 'Sophos'];
        if ($id === 1003) $sw[] = ['CrowdStrike Falcon Sensor 7.2', '7.2', 'CrowdStrike'];
        if ($id === 1005) $sw[] = ['Huntress Agent', '1.0', 'Huntress'];
        if ($id === 1007) $sw = [];
        if ($id === 1004) $sw[] = ['Bitdefender Total Security', '1.0', 'Bitdefender'];
        $sw = array_values($sw);
    }
    $inventory = [
        'system' => ['manufacturer' => $platform === 'macos' ? 'Apple Inc.' : ['Dell Inc.', 'HP', 'Lenovo'][$i % 3], 'model' => $platform === 'macos' ? 'MacBook Pro (14-inch, M3, 2023)' : ['OptiPlex 7010', 'EliteDesk 800 G9', 'ThinkCentre M90q Gen 4'][$i % 3],
            'serial' => strtoupper(substr(hash('crc32b', $host), 0, 8)) . 'GX', 'os' => $osName, 'os_build' => $osVersion, 'uptime' => $state === 'restart' ? '23d 4h' : (5 + $i * 11 % 140) . 'h',
            'architecture' => $platform === 'macos' ? 'arm64' : 'x64', 'ram_gb' => [16, 32, 16, 64][$i % 4]],
        'cpu' => ['name' => $platform === 'macos' ? 'Apple M3 Pro' : ['Intel(R) Core(TM) i7-13700', 'Intel(R) Core(TM) i5-13500', 'AMD Ryzen 7 PRO 7745'][$i % 3], 'cores' => [16, 14, 8][$i % 3]],
        'disks' => [['drive' => $platform === 'windows' ? 'C:' : '/', 'filesystem' => $platform === 'windows' ? 'NTFS' : ($platform === 'macos' ? 'APFS' : 'ext4'), 'size_gb' => $sizeGb, 'free_gb' => round($sizeGb * (100 - $disk) / 100, 1)]],
        'network' => [['name' => $platform === 'windows' ? 'Ethernet' : 'en0', 'ipv4' => $lan . (20 + $i), 'mac' => sprintf('3C:52:82:%02X:%02X:%02X', $cid, $i, $id % 256), 'subnet' => $lan . '0/24']],
        'software' => array_map(fn ($s) => ['name' => $s[0], 'version' => $s[1], 'publisher' => $s[2]], $sw),
    ];
    if (str_contains($osKey, '20')) $inventory['disks'][] = ['drive' => 'D:', 'filesystem' => 'NTFS', 'size_gb' => 3725.0, 'free_gb' => 1210.4];
    put($pdo, 'inventory', ['agent_id' => $id, 'data_json' => $inventory, 'updated_at' => $state === 'offline_days' ? $seen : at(3600 * 3)]);

    if ($platform === 'windows') {
        $pending = [];
        if (in_array($state, ['patches', 'restart'], true) || $i % 5 === 0) {
            $pending[] = ['kb' => 'KB5068861', 'title' => '2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5068861)', 'classification' => 'Security Updates', 'severity' => 'Critical', 'reboot' => true];
            $pending[] = ['kb' => 'KB5066131', 'title' => '2026-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5066131)', 'classification' => 'Security Updates', 'severity' => 'Important', 'reboot' => false];
            if ($state === 'patches') $pending[] = ['kb' => 'KB890830', 'title' => 'Windows Malicious Software Removal Tool x64 - v5.137 (KB890830)', 'classification' => 'Update Rollups', 'severity' => '', 'reboot' => false];
        }
        $critical = count(array_filter($pending, fn ($p) => $p['severity'] === 'Critical' || str_contains($p['classification'], 'Security')));
        put($pdo, 'agent_patch_status', ['agent_id' => $id, 'last_scan_at' => $state === 'offline_days' ? $seen : at(3600 * (2 + $i % 6)), 'compliance_pct' => $pending === [] ? 100.0 : 82.5 - $i % 10,
            'pending_count' => count($pending), 'critical_count' => $critical, 'reboot_pending' => $state === 'restart' ? 1 : 0, 'pending_json' => $pending, 'updated_at' => at(3600 * 2)]);
        $apps = $i % 3 === 0 ? [['id' => 'Google.Chrome', 'name' => 'Google Chrome', 'current' => '141.0.7390.123', 'available' => '142.0.7444.60'], ['id' => 'Zoom.Zoom', 'name' => 'Zoom Workplace', 'current' => '6.5.9', 'available' => '6.6.2']] : [];
        put($pdo, 'agent_app_updates', ['agent_id' => $id, 'last_scan_at' => at(3600 * 5), 'update_count' => count($apps), 'apps_json' => $apps]);
        // Antivirus posture sensor (Phase 6.1a): real-time protection, tamper protection, signature age.
        $avOff = $state === 'av_off' || ($dataset === 'connected' && $id === 1005);
        foreach (['av_rtp_enabled' => $avOff ? 0 : 1, 'av_tamper_protected' => $avOff ? 0 : 1, 'av_signature_age_days' => $avOff ? 9 : 0] as $metric => $value) {
            if ($dataset === 'connected' && $id === 1007 && $metric === 'av_rtp_enabled') continue;
            put($pdo, 'agent_metric_samples', ['agent_id' => $id, 'metric_key' => $metric, 'instance' => '', 'value' => $value, 'sampled_at' => $sampled]);
        }
    }
    // A day of CPU / memory / disk history for the charts (hourly).
    if ($state !== 'offline_days') {
        for ($h = 24; $h >= 1; $h--) {
            $wave = sin(($h + $i) / 3.0);
            foreach (['cpu' => $cpu, 'mem' => $mem, 'disk_c' => $disk] as $metric => $base) {
                $v = $metric === 'disk_c' ? $base - ($h > 12 ? 1 : 0) : max(1, min(99, $base + $wave * ($metric === 'cpu' ? 15 : 6)));
                put($pdo, 'agent_metric_samples', ['agent_id' => $id, 'metric_key' => $metric, 'instance' => '', 'value' => round($v, 1), 'sampled_at' => at(3600 * $h)]);
                put($pdo, 'agent_metric_rollup', ['agent_id' => $id, 'metric_key' => $metric, 'instance' => '', 'bucket' => 'hour', 'bucket_at' => gmdate('Y-m-d H:00:00', $NOW - 3600 * $h), 'min_v' => round($v - 3, 1), 'avg_v' => round($v, 1), 'max_v' => round($v + 5, 1), 'samples' => 60]);
            }
        }
    }
}
// One archived computer (retired last month) so filters have something to hide.
put($pdo, 'agents', ['id' => 1099, 'tenant_id' => 1, 'client_id' => 20, 'site' => 'Harbor Office', 'agent_uid' => uuid(9999), 'auth_token_hash' => token(), 'hostname' => 'BAG-OLD-TAX', 'display_name' => 'Retired tax PC', 'os_name' => 'Microsoft Windows 10 Pro', 'os_version' => '10.0.19045', 'agent_version' => '1.22.0', 'enrolled_at' => at(86400 * 500), 'last_seen_at' => at(86400 * 35), 'heartbeat_secs' => 60, 'is_archived' => 1, 'capabilities_json' => $winCaps]);

// ───────────────────────── alerts ─────────────────────────
$alertId = 5000;
$alert = function (string $host, string $rule, string $metric, string $instance, string $severity, string $status, string $message, int $openedAgo, ?float $value = null, ?float $threshold = null) use ($pdo, &$alertId, $agentIds) {
    $alertId++;
    put($pdo, 'alerts', ['id' => $alertId, 'agent_id' => $agentIds[$host], 'rule_key' => $rule, 'metric_key' => $metric, 'instance' => $instance, 'severity' => $severity, 'status' => $status,
        'compare_op' => '>', 'threshold' => $threshold, 'trigger_value' => $value, 'last_val' => $value, 'message' => $message, 'opened_at' => at($openedAgo),
        'acked_at' => $status === 'acked' ? at(intdiv($openedAgo, 2)) : null, 'acked_by' => $status === 'acked' ? 2 : null,
        'resolved_at' => $status === 'resolved' ? at(max(60, $openedAgo - 5400)) : null, 'updated_at' => at(max(30, intdiv($openedAgo, 3)))]);
    return $alertId;
};
$serverOpenAlert = $alert('CRD-SERVER', 'disk_pct:C:', 'disk_pct', 'C:', 'critical', 'open', 'Drive C: is 96% full (threshold 90%)', 3600 * 5, 96, 90);
// A second alert on the same computer, being reviewed: the open alerts block on the computer page shows both.
$serverReviewedAlert = $alert('CRD-SERVER', 'svc_running:wuauserv', 'svc_running', 'wuauserv', 'warning', 'acked', 'Service "Windows Update" is not running', 3600 * 50);
// And one on the Mac, so the Mac and Linux page shows the same block.
$macOpenAlert = $alert('CRD-DR-LAPTOP', 'disk_pct:/', 'disk_pct', '/', 'warning', 'open', 'Disk / is 92% full (threshold 90%)', 3600 * 4, 92, 90);
$alert('BAG-SCAN', 'disk_pct:C:', 'disk_pct', 'C:', 'warning', 'open', 'Drive C: is 94% full (threshold 90%)', 3600 * 26, 94, 90);
$alert('PAC-VET-OFFICE', 'disk_pct:C:', 'disk_pct', 'C:', 'critical', 'acked', 'Drive C: is 97% full (threshold 90%)', 3600 * 9, 97, 90);
$alert('CRD-OP2', 'offline', 'offline', '', 'warning', 'open', 'Computer has not checked in for 3 days', 86400 * 3);
$alert('BAG-TAX-03', 'offline', 'offline', '', 'warning', 'open', 'Computer has not checked in for 2 days', 86400 * 2 + 3600);
$alert('PAC-BOARDING', 'offline', 'offline', '', 'info', 'acked', 'Computer has not checked in for 6 days', 86400 * 6);
$alert('BAG-PARTNER-02', 'av_rtp_enabled', 'av_rtp_enabled', '', 'critical', 'open', 'Real-time antivirus protection is OFF', 3600 * 2, 0, 1);
$alert('LRK-CAD-04', 'av_rtp_enabled', 'av_rtp_enabled', '', 'critical', 'open', 'Real-time antivirus protection is OFF', 3600 * 7, 0, 1);
$alert('PAC-LAB', 'av_signature_age_days', 'av_signature_age_days', '', 'warning', 'open', 'Antivirus signatures are 9 days old', 3600 * 30, 9, 3);
$alert('LRK-RENDER', 'cpu_pct', 'cpu', '', 'warning', 'open', 'CPU above 90% for 15 minutes (91%)', 1800, 91, 90);
$alert('BAG-FS01', 'svc_running:Spooler', 'svc_running', 'Spooler', 'warning', 'open', 'Service "Print Spooler" is not running', 3600 * 3);
$alert('LRK-CAD-01', 'mem_pct', 'mem', '', 'info', 'open', 'Memory above 80% for 30 minutes (81%)', 2400, 81, 80);
$alert('CRD-XRAY-01', 'patch_reboot', 'reboot_pending', '', 'info', 'open', 'Restart needed to finish installing updates', 86400 * 4);
$alert('CRD-FRONT-01', 'cpu_pct', 'cpu', '', 'warning', 'resolved', 'CPU above 90% for 15 minutes (93%)', 86400 + 3600, 93, 90);
$alert('BAG-TAX-02', 'disk_pct:C:', 'disk_pct', 'C:', 'warning', 'resolved', 'Drive C: is 91% full (threshold 90%)', 86400 * 2, 91, 90);
$alert('LRK-CONF', 'offline', 'offline', '', 'warning', 'resolved', 'Computer has not checked in for 1 day', 86400 * 3);
$alert('PAC-FRONT', 'svc_running:Spooler', 'svc_running', 'Spooler', 'warning', 'resolved', 'Service "Print Spooler" is not running', 86400 * 5);
$alert('LRK-CAD-02', 'usb_storage_present', 'usb_storage_present', '', 'info', 'resolved', 'A USB storage device was connected', 86400 * 12, 1, 0);
put($pdo, 'alert_workflows', ['tenant_id' => 1, 'source_type' => 'endpoint', 'source_id' => 5001, 'assigned_user_id' => 2, 'muted_until' => null, 'updated_by' => 1, 'created_at' => at(3600 * 4), 'updated_at' => at(3600 * 4)]);
put($pdo, 'alert_ignores', ['tenant_id' => 1, 'scope' => 'device', 'agent_id' => $agentIds['LRK-RENDER'], 'client_id' => 30, 'alert_id' => null, 'rule_key' => 'cpu_pct', 'created_by' => 1, 'created_at' => at(86400 * 8)]);
foreach ([5001, 5007, 5008] as $aid) {
    put($pdo, 'alert_deliveries', ['alert_id' => $aid, 'tenant_id' => 1, 'event' => 'opened', 'channel' => 'email', 'target' => 'alerts@msp.example.test', 'status' => 'sent', 'attempts' => 1, 'created_at' => at(3600 * 2), 'sent_at' => at(3600 * 2 - 30)]);
}

// ───────────────────────── scripts and runs ─────────────────────────
$scripts = [
    [1, 'Clear temp files', 'Removes files older than 7 days from user and Windows temp folders.', 'powershell', "Get-ChildItem \$env:TEMP -Recurse -ErrorAction SilentlyContinue | Where-Object { \$_.LastWriteTime -lt (Get-Date).AddDays(-7) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue\nWrite-Output 'Temp cleanup finished.'", 'low', 'windows'],
    [2, 'Restart Print Spooler', 'Restarts the print spooler service and reports its state.', 'powershell', "Restart-Service -Name Spooler -Force\nGet-Service Spooler | Format-List Name,Status", 'medium', 'windows'],
    [3, 'Disk usage report', 'Lists the 20 largest folders under C:\\Users.', 'powershell', "Get-ChildItem C:\\Users -Directory | ForEach-Object { [pscustomobject]@{ Folder = \$_.FullName; GB = [math]::Round((Get-ChildItem \$_.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1GB, 2) } } | Sort-Object GB -Descending | Select-Object -First 20", 'low', 'windows'],
    [4, 'Flush DNS and renew IP', 'Fixes stale name resolution after a network change.', 'cmd', "ipconfig /flushdns\nipconfig /renew", 'medium', 'windows'],
    [5, 'Check FileVault status', 'Reports disk encryption state on a Mac.', 'bash', 'fdesetup status', 'low', 'macos'],
];
foreach ($scripts as [$sidS, $name, $desc, $lang, $body, $risk, $platform]) {
    put($pdo, 'scripts', ['id' => $sidS, 'tenant_id' => 1, 'name' => $name, 'description' => $desc, 'language' => $lang, 'body' => $body, 'version' => 2, 'run_count' => 10 + $sidS * 7, 'created_by' => 1, 'created_at' => at(86400 * 80), 'updated_at' => at(86400 * 9), 'platform' => $platform, 'risk_level' => $risk, 'generated_by_ai' => 0, 'ai_review_status' => 'none', 'review_required' => 0]);
}
put($pdo, 'scripts', ['id' => 6, 'tenant_id' => 1, 'name' => 'Remove stale Chrome profiles (draft)', 'description' => 'Drafted with the script assistant. Needs review before it can run.', 'language' => 'powershell', 'body' => "# Drafted by the script assistant\nGet-ChildItem \"\$env:LOCALAPPDATA\\Google\\Chrome\\User Data\" -Directory -Filter 'Profile *' | Where-Object { \$_.LastWriteTime -lt (Get-Date).AddDays(-90) } | Select-Object FullName", 'version' => 1, 'run_count' => 0, 'created_by' => 2, 'created_at' => at(86400), 'updated_at' => at(86400), 'platform' => 'windows', 'risk_level' => 'high', 'generated_by_ai' => 1, 'ai_review_status' => 'pending', 'review_required' => 1]);

$jobId = 9000;
$job = function (string $host, string $type, array $payload, string $status, ?int $exit, string $output, int $createdAgo, int $by = 2) use ($pdo, &$jobId, $agentIds) {
    $jobId++;
    put($pdo, 'jobs', ['id' => $jobId, 'agent_id' => $agentIds[$host], 'created_by' => $by, 'job_type' => $type, 'payload' => $payload, 'status' => $status, 'exit_code' => $exit, 'output' => $output,
        'created_at' => at($createdAgo), 'queued_at' => at($createdAgo), 'picked_at' => $status === 'queued' ? null : at($createdAgo - 5), 'finished_at' => in_array($status, ['done', 'error', 'expired'], true) ? at($createdAgo - 40) : null, 'delivered_via' => 'poll']);
    return $jobId;
};
$job('CRD-SERVER', 'script', ['script_id' => 3, 'name' => 'Disk usage report', 'language' => 'powershell'], 'done', 0, "Folder                         GB\n------                         --\nC:\\Users\\svc_backup         212.40\nC:\\Users\\dana.whitfield      18.72\nC:\\Users\\Public               4.05\nC:\\Users\\maria.lopez         2.31", 3600 * 4);
$failedJob = $job('BAG-FS01', 'script', ['script_id' => 2, 'name' => 'Restart Print Spooler', 'language' => 'powershell'], 'error', 1, "Restart-Service : Service 'Print Spooler (Spooler)' cannot be started due to the following error: Cannot start service Spooler on computer '.'.\nAt line:1 char:1\n+ Restart-Service -Name Spooler -Force\n+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n    + CategoryInfo          : OpenError: (System.ServiceProcess.ServiceController:ServiceController) [Restart-Service], ServiceCommandException\n    + FullyQualifiedErrorId : CouldNotStartService,Microsoft.PowerShell.Commands.RestartServiceCommand", 3600 * 2 + 600);
$job('CRD-FRONT-01', 'script', ['script_id' => 1, 'name' => 'Clear temp files', 'language' => 'powershell'], 'done', 0, "Removed 1,284 files (2.7 GB).\nTemp cleanup finished.", 3600 * 6);
$job('LRK-CAD-01', 'powershell', ['command' => 'Get-PSDrive C | Select-Object Used,Free'], 'done', 0, "        Used         Free\n        ----         ----\n318915362816 192870457344", 1500);
$job('BAG-TAX-01', 'patch_scan', [], 'done', 0, '{"pending":3,"reboot_pending":false}', 3600 * 3, 1);
$job('PAC-XRAY', 'restart', ['delay_sec' => 300, 'message' => 'Your computer will restart in 5 minutes to finish updates.'], 'queued', null, '', 120, 1);
$job('LRK-RENDER', 'script', ['script_id' => 3, 'name' => 'Disk usage report', 'language' => 'powershell'], 'running', null, '', 90);
$job('BAG-PARTNER-02', 'powershell', ['command' => 'Get-MpComputerStatus | Select RealTimeProtectionEnabled,AntivirusSignatureAge'], 'done', 0, "RealTimeProtectionEnabled AntivirusSignatureAge\n------------------------- ---------------------\n                    False                     0", 3600);
$job('CRD-OP2', 'script', ['script_id' => 4, 'name' => 'Flush DNS and renew IP', 'language' => 'cmd'], 'expired', null, '', 86400 * 3 + 600);
$job('LRK-MBP-JUNE', 'script', ['script_id' => 5, 'name' => 'Check FileVault status', 'language' => 'bash'], 'done', 0, 'FileVault is On.', 86400);

// Keep these deployments out of the computer and Protection screenshots. The window displays
// the package label, so name each synthetic package for its computer using the actual seeded name.
if ($progressSet) {
    foreach (['CRD-FRONT-02' => 'installing', 'CRD-XRAY-01' => 'failed', array_search(1005, $agentIds, true) => 'pending_verification'] as $host => $state) {
        $agentId = $agentIds[$host];
        $failed = $state === 'failed';
        $pending = $state === 'pending_verification';
        $reason = $failed ? 'download_failed' : ($pending ? 'result_missing' : '');
        $installJob = $job($host, 'bitdefender_install', [], $failed ? 'error' : ($pending ? 'expired' : 'running'), $failed ? 1 : null, '', 120);
        $deployment = put($pdo, 'bitdefender_deployments', [
            'tenant_id' => 1, 'agent_id' => $agentId, 'job_id' => $installJob, 'requested_by' => 2,
            'package_ref' => 'pkg_' . substr(token(), 0, 32), 'package_name' => 'Protection for ' . $agentRows[$agentId]['display'],
            'correlation_id' => uuid($installJob), 'idempotency_key' => uuid($agentId), 'ticket_hash' => token(),
            'link_issued_at' => at(117), 'link_delivered_at' => at(115),
            'state' => $state, 'state_reason' => $reason, 'created_at' => at(120), 'updated_at' => at(80),
        ]);
        $steps = ['requested' => 120, 'authorized' => 119, 'link_acquired' => 117, 'delivered' => 115, 'downloading' => 110];
        if (!$failed) $steps['verified'] = 85;
        $steps[$state] = 80;
        $from = '';
        foreach ($steps as $to => $age) {
            put($pdo, 'bitdefender_deployment_events', [
                'tenant_id' => 1, 'deployment_id' => $deployment, 'from_state' => $from, 'to_state' => $to,
                'reason_code' => $to === $state ? $reason : '', 'occurred_at' => at($age),
                'source' => match ($to) {
                    'requested', 'authorized' => 'portal',
                    'link_acquired' => 'gateway',
                    'pending_verification' => 'reconcile',
                    default => 'agent',
                },
            ]);
            $from = $to;
        }
    }
}

// Staff said which of Bitdefender's records are these computers', so a threat on them has a computer to open, and they can be
// cut off the network. One of them is, and with another one Bitdefender is not done yet.
if ($dataset === 'connected' && !$progressSet) {
    $endpointOf = static fn(string $host): string => 'ep_' . substr(hash('sha256', 'gallery-ep-' . $agentIds[$host]), 0, 32);
    foreach (['CRD-FRONT-01' => 10, 'CRD-OP2' => 10, 'CRD-BREAK' => 10, 'BAG-FS01' => 20, 'BAG-RECEPTION' => 20] as $host => $cid) {
        put($pdo, 'bitdefender_match_decisions', ['tenant_id' => 1, 'agent_id' => $agentIds[$host], 'client_id' => $cid, 'company_ref' => 'cmp_' . substr(hash('sha256', "gallery-company-$cid"), 0, 32),
            'endpoint_ref' => $endpointOf($host), 'decision' => 'same_computer', 'decided_by' => 2, 'decided_at' => at(86400)]);
    }
    foreach ([['CRD-BREAK', 10, 'Break room PC', 9000, true], ['BAG-RECEPTION', 20, 'Reception', 40, false]] as $n => [$host, $cid, $name, $ago, $done]) {
        put($pdo, 'bitdefender_actions', ['tenant_id' => 1, 'client_id' => $cid, 'agent_id' => $agentIds[$host], 'customer_id' => uuid($cid), 'kind' => 'isolate', 'subject' => $name,
            'target_ref' => $endpointOf($host), 'request_json' => ['computer_name' => $host], 'idempotency_key' => 'mpa_' . sprintf('%032x', $n + 1), 'action_ref' => 'cac_' . sprintf('%032x', $n + 1),
            'open_key' => $done ? null : 'isolate:' . $endpointOf($host), 'state' => $done ? 'done' : 'running', 'result_json' => ['progress' => $done ? '' : 'queued', 'completed_at' => $done ? gmdate('Y-m-d\TH:i:s\Z', strtotime(at($ago - 60) . ' UTC')) : null],
            'requested_by' => 1, 'requested_name' => 'Avery Quinn', 'created_at' => at($ago), 'checked_at' => at($done ? $ago - 60 : 5), 'settled_at' => $done ? at($ago - 60) : null,
            'held_at' => $done ? at(300) : null, 'mailed_at' => $done ? at($ago - 120) : null]);
    }
}

// Only the isolated old-command gallery copy has these synthetic histories.
if ($reviewSet) {
    $host = 'CRD-FRONT-01';
    $aid = $agentIds[$host];
    $job($host,'powershell',[],'expired',null,'',40*86400);
    for ($n=0;$n<5;$n++) $job($host,'powershell',[],'queued',null,'',(41+$n)*86400);
    $key = substr(token(),0,32);
    put($pdo,'endpoint_shell_actions',['action_id'=>$key,'tenant_id'=>1,'client_id'=>10,'agent_id'=>$aid,
        'session_id'=>$key,'subject'=>'sample','actor_scope_json'=>[],'conversation_id'=>$key,'run_id'=>$key,
        'origin_channel'=>'companion','request_key'=>$key,'request_hash'=>token(),'script_sha256'=>token(),
        'mode'=>'script','effect'=>'Synthetic','state'=>'unknown','created_at'=>at(42*86400),
        'started_at'=>at(42*86400-10),'expires_at'=>at(42*86400-120)]);
    foreach ([561=>'Check available storage',563=>'Review storage history'] as $runId=>$runName) {
        put($pdo,'script_runs',['id'=>$runId,'tenant_id'=>1,'request_key'=>uuid($runId),'script_name'=>$runName,'phase'=>'all',
            'creator_snapshot_json'=>['display_name'=>'Sample operator'],'created_at'=>at(600),'expires_at'=>ahead(86400)]);
    }
    put($pdo,'script_run_targets',['run_id'=>561,'tenant_id'=>1,'agent_id'=>$aid,'client_id_snapshot'=>10,
        'state'=>'pending','reason_code'=>'execution_guard_deny']);
    foreach (['CRD-OP2','CRD-DR-LAPTOP','BAG-FS01'] as $computer) $job($computer,'powershell',[],'expired',null,'',86400);
    $job('CRD-DR-LAPTOP','cmd',[],'queued',null,'',14*86400);
    $server = 'CRD-SERVER';
    $job($server,'powershell',[],'running',null,'',120);
    $saved = $job($server,'powershell',[],'queued',null,'',300);
    $pdo->prepare('UPDATE jobs SET script_run_id=? WHERE id=?')->execute([561,$saved]);
    $customer = $pdo->query('SELECT suite_customer_id FROM clients WHERE id=10')->fetchColumn();
    foreach (['automatic'=>null,'case'=>562,'linked'=>null] as $reason=>$sid) {
        $jid = $job($server,'powershell',[],'expired',null,'',10*86400);
        if ($reason==='linked') $pdo->prepare('UPDATE jobs SET script_run_id=? WHERE id=?')->execute([563,$jid]);
        if ($sid) put($pdo,'westy_diag_sessions',['id'=>$sid,'tenant_id'=>1,'agent_id'=>$agentIds[$server],'user_id'=>1,'status'=>'active']);
        put($pdo,'repair_executions',['tenant_id'=>1,'agent_id'=>$agentIds[$server],'client_id'=>10,'customer_id'=>$customer,
            'job_id'=>$jid,'session_id'=>$sid,'owner_kind'=>$sid?'westy':'operator','owner_token'=>token(),
            'script_sha256'=>token(),'expires_at'=>at(9*86400),'delivered_at'=>at(10*86400-5)]);
    }
}

// Checks and actions asked of the Mac and the Linux computer from their own page: a job of the platform's type,
// bound to that computer and its client by a request row, as mp_native_request() records them. The history
// (agent_timeline.php) shows a native job only when such a row binds it.
$nativeJob = function (string $host, int $clientId, string $platform, string $operation, array $args, string $status, ?int $exit, string $output, int $createdAgo) use ($pdo, $job, $agentIds): int {
    $payload = ['schema' => 'milepost.native_job.v1', 'operation' => $operation, 'args' => $args];
    $id = $job($host, $platform . '_operation', $payload, $status, $exit, $output, $createdAgo, 1);
    put($pdo, 'native_job_requests', ['tenant_id' => 1, 'client_id' => $clientId, 'agent_id' => $agentIds[$host], 'requested_by' => 1,
        'request_key' => substr(hash('sha256', 'gallery-native-request-' . $id), 0, 32), 'operation' => $operation,
        'payload_sha256' => hash('sha256', (string)json_encode($payload, JSON_UNESCAPED_SLASHES)), 'job_id' => $id,
        'expires_at' => ahead(86400), 'created_at' => at($createdAgo)]);
    return $id;
};
$macCheck = $nativeJob('CRD-DR-LAPTOP', 10, 'macos', 'diagnostics', [], 'done', 0, "Processor 18% in use\nMemory 57% in use\nDisk / 92% used", 3600 * 3);
$nativeJob('CRD-DR-LAPTOP', 10, 'macos', 'package_scan', [], 'done', 0, "Software Update Tool\n\nFinding available software\nNo new software available.", 86400 + 3600 * 2);
$macWaiting = $nativeJob('CRD-DR-LAPTOP', 10, 'macos', 'logs', ['lines' => 100], 'queued', null, '', 120);
$nativeJob('BAG-BACKUP', 20, 'linux', 'services', [], 'done', 0, "UNIT                 STATE    DESCRIPTION\nbackup-agent.service running  Backup agent\ncron.service         running  Regular background program processing", 3600 * 5);
$nativeJob('BAG-BACKUP', 20, 'linux', 'command', ['script' => 'df -h /srv/backups'], 'error', 1, 'df: /srv/backups: No such file or directory', 86400 * 2);

if ($approvalsSet !== '') {
    // A long script, so the inbox shows its first 12 lines and offers the rest.
    $longBody = ['# Clears the Windows Update download cache and restarts the update services.', '$ErrorActionPreference = \'Stop\'',
        '$services = \'wuauserv\', \'bits\', \'cryptsvc\'', '$root = Join-Path $env:SystemRoot \'SoftwareDistribution\'', '',
        'Write-Output "Stopping update services"', 'foreach ($name in $services) {', '    Stop-Service -Name $name -Force', '    Write-Output "  stopped $name"', '}', ''];
    foreach (['Download', 'DataStore', 'PostRebootEventCache.V2', 'SLS', 'ScanFile'] as $folder) {
        array_push($longBody, "# $folder", "\$target = Join-Path \$root '$folder'", 'if (Test-Path $target) {',
            '    $size = (Get-ChildItem $target -Recurse -File | Measure-Object Length -Sum).Sum', '    Remove-Item (Join-Path $target \'*\') -Recurse -Force',
            '    Write-Output ("  cleared {0} ({1:N0} MB)" -f $target, ($size / 1MB))', '} else {', "    Write-Output \"  nothing to clear in $folder\"", '}', '');
    }
    array_push($longBody, 'Write-Output "Starting update services"', 'foreach ($name in $services) {', '    Start-Service -Name $name', '    Write-Output "  started $name"', '}',
        '', 'Write-Output "Update cache cleared."');
    put($pdo, 'scripts', ['id' => 9, 'tenant_id' => 1, 'name' => 'Clear Windows Update cache', 'description' => 'Stops the update services, clears the download cache and starts them again.',
        'language' => 'powershell', 'body' => implode("\n", $longBody), 'version' => 3, 'run_count' => 4, 'created_by' => 1, 'created_at' => at(86400 * 20), 'updated_at' => at(7200),
        'platform' => 'windows', 'risk_level' => 'medium', 'generated_by_ai' => 0, 'ai_review_status' => 'none', 'review_required' => 0]);
    // Here the assistant-drafted script has passed its own review, so an approval of it counts.
    $pdo->exec("UPDATE scripts SET ai_review_status='approved', review_required=0 WHERE id=6");
}

// ───────────────────────── automations ─────────────────────────
put($pdo, 'automations', ['id' => 1, 'tenant_id' => 1, 'name' => 'Clean temp files when C: is nearly full', 'match_rule' => 'disk_pct:C:', 'match_severity' => 'warning', 'scope_type' => 'global', 'scope_id' => null, 'script_id' => 1, 'cooldown_min' => 240, 'max_per_day' => 2, 'is_enabled' => 1, 'created_by' => 1, 'created_at' => at(86400 * 40)]);
put($pdo, 'automations', ['id' => 2, 'tenant_id' => 1, 'name' => 'Restart Print Spooler when it stops', 'match_rule' => 'svc_running:Spooler', 'match_severity' => 'warning', 'scope_type' => 'client', 'scope_id' => 20, 'script_id' => 2, 'cooldown_min' => 60, 'max_per_day' => 3, 'is_enabled' => 0, 'created_by' => 2, 'created_at' => at(86400 * 2)]);
put($pdo, 'automations', ['id' => 3, 'tenant_id' => 1, 'name' => 'Remove stale Chrome profiles monthly', 'match_rule' => 'disk_pct:C:', 'match_severity' => 'critical', 'scope_type' => 'client', 'scope_id' => 30, 'script_id' => 6, 'cooldown_min' => 1440, 'max_per_day' => 1, 'is_enabled' => 0, 'created_by' => 2, 'created_at' => at(86400)]);
put($pdo, 'automation_approval_decisions', ['id' => 1, 'tenant_id' => 1, 'subject_type' => 'automation', 'subject_id' => 1, 'fingerprint' => token(), 'decision' => 'approved', 'note' => 'Reviewed script and scope.', 'decided_by' => 1, 'decided_at' => at(86400 * 39)]);
put($pdo, 'automation_runs', ['id' => 1, 'automation_id' => 1, 'alert_id' => 5002, 'agent_id' => $agentIds['BAG-SCAN'], 'job_id' => null, 'created_at' => at(3600 * 20), 'attempt_key' => token()]);
put($pdo, 'script_schedules', ['id' => 1, 'tenant_id' => 1, 'script_id' => 3, 'name' => 'Weekly disk report — servers', 'scope_type' => 'client', 'scope_id' => 10, 'recurrence' => 'weekly', 'at_time' => '06:00:00', 'dow' => 1, 'interval_min' => null, 'is_enabled' => 0, 'last_run_at' => at(86400 * 7), 'created_by' => 1, 'created_at' => at(86400 * 30)]);
put($pdo, 'maintenance_windows', ['id' => 1, 'tenant_id' => 1, 'name' => 'Bayside — Sunday night updates', 'scope_type' => 'client', 'scope_id' => 20, 'starts_at' => gmdate('Y-m-d 03:00:00', strtotime('next sunday', $NOW)), 'ends_at' => gmdate('Y-m-d 07:00:00', strtotime('next sunday', $NOW)), 'recurrence' => 'weekly', 'is_enabled' => 1, 'created_by' => 1, 'created_at' => at(86400 * 50)]);

// ───────────────────────── policies ─────────────────────────
put($pdo, 'policies', ['id' => 1, 'tenant_id' => 1, 'name' => 'Standard workstation', 'description' => 'Default monitoring for office PCs.', 'doc_json' => ['thresholds' => ['cpu' => ['warn' => 90, 'crit' => 97], 'mem' => ['warn' => 85, 'crit' => 95], 'disk' => ['warn' => 85, 'crit' => 92]], 'services' => ['Spooler'], 'offline_after_min' => 30], 'created_by' => 1, 'created_at' => at(86400 * 100), 'updated_at' => at(86400 * 12)]);
put($pdo, 'policies', ['id' => 2, 'tenant_id' => 1, 'name' => 'Servers — strict', 'description' => 'Tighter disk and offline limits for servers.', 'doc_json' => ['thresholds' => ['disk' => ['warn' => 80, 'crit' => 90]], 'offline_after_min' => 10], 'created_by' => 1, 'created_at' => at(86400 * 90), 'updated_at' => at(86400 * 30)]);
put($pdo, 'policy_assignments', ['id' => 1, 'tenant_id' => 1, 'policy_id' => 1, 'scope_type' => 'global', 'scope_id' => null, 'priority' => 10, 'is_enabled' => 1, 'created_at' => at(86400 * 100)]);
put($pdo, 'policy_assignments', ['id' => 2, 'tenant_id' => 1, 'policy_id' => 2, 'scope_type' => 'agent', 'scope_id' => $agentIds['CRD-SERVER'], 'priority' => 50, 'is_enabled' => 1, 'created_at' => at(86400 * 90)]);
put($pdo, 'policy_assignments', ['id' => 3, 'tenant_id' => 1, 'policy_id' => 2, 'scope_type' => 'agent', 'scope_id' => $agentIds['BAG-FS01'], 'priority' => 50, 'is_enabled' => 1, 'created_at' => at(86400 * 90)]);

// ───────────────────────── updates: rollouts ─────────────────────────
put($pdo, 'patch_rollouts', ['id' => 1, 'tenant_id' => 1, 'name' => 'November security updates — Cedar Ridge', 'scope_type' => 'client', 'scope_id' => 10, 'window_id' => null, 'ring_order' => '["pilot","broad"]', 'current_ring' => 'pilot', 'status' => 'running', 'advance_after_min' => 1440, 'max_failure_pct' => 20, 'ring_started_at' => at(3600 * 6), 'created_by' => 1, 'created_at' => at(3600 * 7), 'updated_at' => at(3600)]);
foreach (['CRD-FRONT-02' => 'installed', 'CRD-OP1' => 'pending', 'CRD-XRAY-01' => 'reboot_pending'] as $host => $st) {
    put($pdo, 'patch_rollout_targets', ['rollout_id' => 1, 'agent_id' => $agentIds[$host], 'ring' => 'pilot', 'state' => $st, 'kb_list' => '["KB5068861","KB5066131"]', 'attempts' => 1, 'updated_at' => at(3600)]);
}
put($pdo, 'software_licenses', ['id' => 1, 'tenant_id' => 1, 'product' => 'Microsoft 365 Business Premium', 'vendor' => 'Microsoft', 'match_name' => 'Microsoft 365 Apps', 'seats' => 30, 'license_key' => null, 'expires_at' => gmdate('Y-m-d', $NOW + 86400 * 210), 'notes' => 'Annual, renews in June.', 'created_by' => 1, 'created_at' => at(86400 * 100)]);
put($pdo, 'software_licenses', ['id' => 2, 'tenant_id' => 1, 'product' => 'AutoCAD 2026', 'vendor' => 'Autodesk', 'match_name' => 'Autodesk AutoCAD', 'seats' => 4, 'license_key' => null, 'expires_at' => gmdate('Y-m-d', $NOW + 86400 * 20), 'notes' => 'Renewal quote requested.', 'created_by' => 1, 'created_at' => at(86400 * 100)]);

// ───────────────────────── network ─────────────────────────
// The LAN scan also finds crd-switch, the SNMP device below (its MAC), so All devices shows it once, seen by both.
foreach ([['192.168.10.1', '3C:52:82:00:00:01', 'crd-gateway', 'Router', '80,443', 1], ['192.168.10.2', '3C:52:82:00:0B:01', 'crd-switch', 'Network device', '22,80,443', 0], ['192.168.10.40', '3C:52:82:00:00:28', 'CRD-PRINTER-HP', 'Printer', '80,443,9100', 0], ['192.168.10.55', '3C:52:82:00:00:37', '', 'Unknown', '22', 0]] as [$ip, $mac, $hn, $guess, $ports, $gw]) {
    put($pdo, 'lan_nodes', ['client_id' => 10, 'agent_id' => $agentIds['CRD-SERVER'], 'ip' => $ip, 'mac' => $mac, 'hostname' => $hn, 'os_guess' => $guess, 'open_ports' => $ports, 'is_online' => 1, 'is_gateway' => $gw, 'matched_agent_id' => null, 'first_seen_at' => at(86400 * 30), 'last_seen_at' => at(900)]);
}
put($pdo, 'network_scan_profiles', ['id' => 1, 'tenant_id' => 1, 'client_id' => 30, 'site_id' => $siteIds[30]['Studio'], 'credential_id' => null, 'name' => 'Studio network', 'cidrs_json' => ['10.30.1.0/24'], 'protocol_policy' => 'v2c_read_only', 'discovery_interval_min' => 60, 'polling_interval_sec' => 300, 'max_hosts' => 256, 'is_enabled' => 1, 'created_by' => 1, 'created_at' => at(86400 * 20), 'updated_at' => at(86400 * 2)]);
put($pdo, 'network_collectors', ['id' => 1, 'tenant_id' => 1, 'profile_id' => 1, 'agent_id' => $agentIds['LRK-RENDER'], 'collector_role' => 'primary', 'priority_rank' => 1, 'is_enabled' => 1, 'assigned_at' => at(86400 * 20), 'last_success_at' => at(240)]);
$devices = [
    [1, 'lrk-core-sw', 'Ubiquiti', 'USW-Pro-24-PoE', 'online', '10.30.1.2'],
    [2, 'lrk-ap-studio', 'Ubiquiti', 'U7-Pro', 'online', '10.30.1.3'],
    [3, 'lrk-nas', 'Synology', 'RS1221+', 'online', '10.30.1.10'],
    [4, 'lrk-printer-plotter', 'HP', 'DesignJet T850', 'unreachable', '10.30.1.60'],
];
foreach ($devices as [$did, $name, $vendor, $model, $status, $ip]) {
    put($pdo, 'network_devices', ['id' => $did, 'tenant_id' => 1, 'client_id' => 30, 'site_id' => $siteIds[30]['Studio'], 'discovery_profile_id' => 1, 'durable_key' => hash('sha256', $name), 'identity_source' => 'sys_name', 'base_mac' => sprintf('74:AC:B9:00:00:%02X', $did), 'serial_number' => 'GX' . (7000 + $did), 'sys_object_id' => '1.3.6.1.4.1.41112', 'sys_name' => $name, 'sys_description' => "$vendor $model", 'vendor' => $vendor, 'model' => $model, 'device_status' => $status, 'first_seen_at' => at(86400 * 20), 'last_seen_at' => $status === 'online' ? at(300) : at(86400), 'updated_at' => at(300)]);
    put($pdo, 'network_device_addresses', ['tenant_id' => 1, 'device_id' => $did, 'ip_address' => $ip, 'prefix_length' => 24, 'is_primary' => 1, 'first_seen_at' => at(86400 * 20), 'last_seen_at' => at(300)]);
    put($pdo, 'network_device_poll_state', ['tenant_id' => 1, 'device_id' => $did, 'profile_id' => 1, 'current_status' => $status === 'online' ? 'reachable' : 'unreachable', 'last_failure_code' => $status === 'online' ? null : 'timeout', 'consecutive_failures' => $status === 'online' ? 0 : 14, 'last_attempt_at' => at(240), 'last_success_at' => $status === 'online' ? at(240) : at(86400), 'next_poll_at' => ahead(60), 'sys_uptime_ticks' => 1203948000, 'response_ms' => 4 + $did, 'updated_at' => at(240)]);
    put($pdo, 'network_alert_policies', ['id' => $did, 'tenant_id' => 1, 'device_id' => $did, 'is_enabled' => 1, 'notifications_enabled' => 1, 'created_at' => at(86400 * 20), 'updated_at' => at(86400 * 20)]);
}
foreach ([[1, 'Port 1', 'Uplink to gateway', 1000, 'up', 41000000, 12000000], [2, 'Port 2', 'lrk-ap-studio', 1000, 'up', 8000000, 61000000], [3, 'Port 3', 'lrk-nas', 10000, 'up', 310000000, 95000000], [24, 'Port 24', 'Plotter', 100, 'down', 0, 0]] as [$if, $ifName, $alias, $speed, $oper, $in, $out]) {
    put($pdo, 'network_interfaces', ['tenant_id' => 1, 'device_id' => 1, 'if_index' => $if, 'if_name' => $ifName, 'if_descr' => $ifName, 'if_alias' => $alias, 'if_type' => 6, 'admin_status' => 'up', 'oper_status' => $oper, 'high_speed_mbps' => $speed, 'mac_address' => sprintf('74:AC:B9:00:01:%02X', $if), 'in_bps' => $in, 'out_bps' => $out, 'rate_state' => 'ok', 'is_present' => 1, 'last_seen_at' => at(300), 'updated_at' => at(300)]);
}
put($pdo, 'network_alerts', ['id' => 1, 'tenant_id' => 1, 'policy_id' => 4, 'device_id' => 4, 'rule_key' => 'device_unreachable', 'severity' => 'warning', 'status' => 'open', 'notification_snapshot_enabled' => 1, 'last_failure_code' => 'timeout', 'last_consecutive_failures' => 14, 'message' => 'lrk-printer-plotter has not answered SNMP for 24 hours', 'opened_at' => at(86400), 'last_observed_at' => at(240)]);

// ───────────────────────── network diagram (LLDP link mapping) ─────────────────────────
// Larkspur: the core switch, AP and NAS report each other (one link confirmed by both ends), the
// gateway answers LLDP but is not a saved device (unmanaged), the plotter has never had a link check.
// Cedar Ridge: two saved devices with complete checks and no neighbours ("don't share links yet").
// Bayside: two switches that report LLDP unsupported, like a real customer with LLDP off.
$lldpRunId = 0;
$lldpRun = static function (int $deviceId, int $profileId, string $status, ?string $chassis, string $failure = '') use ($pdo, &$lldpRunId): void {
    $lldpRunId++;
    put($pdo, 'network_lldp_runs', ['id' => $lldpRunId, 'tenant_id' => 1, 'profile_id' => $profileId, 'device_id' => $deviceId, 'collector_agent_id' => 1,
        'lease_generation' => $lldpRunId, 'run_status' => $status, 'failure_code' => $failure, 'neighbor_count' => 0,
        'sys_uptime_ticks' => $status === 'completed' ? 1203948000 : null, 'remote_table_change_ticks' => $status === 'completed' ? 1203000000 : null,
        'local_chassis_subtype' => $chassis === null ? null : 4, 'local_chassis_id_hex' => $chassis ?? '', 'report_hash' => hash('sha256', 'lldp' . $lldpRunId),
        'scheduled_at' => at(1500), 'started_at' => at(1490), 'observed_at' => $status === 'completed' ? at(1480) : null, 'finished_at' => at(1480)]);
};
$lldpNeighbor = static function (int $deviceId, string $localPort, string $remoteChassis, string $remotePortId, string $remotePortDesc, string $remoteName, string $remoteDesc) use ($pdo, &$lldpRunId): void {
    $key = hash('sha256', $deviceId . '|' . $localPort . '|' . $remoteChassis . '|' . $remotePortId);
    put($pdo, 'network_lldp_neighbors', ['tenant_id' => 1, 'device_id' => $deviceId, 'neighbor_key' => $key, 'last_lldp_run_id' => $lldpRunId,
        'local_port_num' => (int)preg_replace('/\D+/', '', $localPort) ?: 1, 'local_port_id_subtype' => 5, 'local_port_id_hex' => bin2hex($localPort),
        'local_port_desc' => $localPort, 'remote_chassis_id_subtype' => 4, 'remote_chassis_id_hex' => $remoteChassis,
        'remote_port_id_subtype' => 5, 'remote_port_id_hex' => bin2hex($remotePortId), 'remote_port_desc' => $remotePortDesc,
        'remote_system_name' => $remoteName, 'remote_system_desc' => $remoteDesc, 'remote_capabilities_supported' => '14', 'remote_capabilities_enabled' => '14',
        'is_present' => 1, 'missing_since' => null, 'last_seen_at' => at(1480), 'updated_at' => at(1480)]);
};
put($pdo, 'network_interface_runs', ['id' => 1, 'tenant_id' => 1, 'profile_id' => 1, 'device_id' => 1, 'collector_agent_id' => 1, 'lease_generation' => 1,
    'run_status' => 'completed', 'failure_code' => '', 'interface_count' => 4, 'sys_uptime_ticks' => 1203948000, 'report_hash' => hash('sha256', 'if1'),
    'scheduled_at' => at(330), 'started_at' => at(320), 'observed_at' => at(300), 'finished_at' => at(300)]);
$lldpRun(1, 1, 'completed', '74acb9000001');
$lldpNeighbor(1, 'Port 1', 'f09fc2000001', 'eth4', 'Port 4', 'lrk-gateway', 'UniFi Cloud Gateway Ultra');
$lldpNeighbor(1, 'Port 2', '74acb9000002', 'eth0', 'eth0', 'lrk-ap-studio', 'Ubiquiti U7-Pro');
$lldpNeighbor(1, 'Port 3', '74acb9000003', 'eth0', 'LAN 1', 'lrk-nas', 'Synology RS1221+');
$lldpRun(2, 1, 'completed', '74acb9000002');
$lldpNeighbor(2, 'eth0', '74acb9000001', 'Port 2', 'Port 2', 'lrk-core-sw', 'Ubiquiti USW-Pro-24-PoE');
$lldpRun(3, 1, 'completed', '74acb9000003');
foreach ([[10, 2, 'Main Street Office', [[11, 'crd-switch', 'Netgear', 'GS308T', '192.168.10.2'], [12, 'crd-ap-front', 'TP-Link', 'EAP650', '192.168.10.3']], 'completed', ''],
          [20, 3, 'Harbor Office', [[21, 'bay-core-sw', 'Cisco', 'CBS250-24P', '10.20.0.2'], [22, 'bay-poe-sw', 'Cisco', 'CBS250-8P', '10.20.0.3']], 'failed', 'unsupported']] as [$cid, $pid, $site, $rows, $status, $failure]) {
    put($pdo, 'network_scan_profiles', ['id' => $pid, 'tenant_id' => 1, 'client_id' => $cid, 'site_id' => $siteIds[$cid][$site], 'credential_id' => null, 'name' => $site . ' network', 'cidrs_json' => [$rows[0][4] . '/32'], 'protocol_policy' => 'v3_only', 'discovery_interval_min' => 60, 'polling_interval_sec' => 300, 'max_hosts' => 16, 'is_enabled' => 1, 'created_by' => 1, 'created_at' => at(86400 * 10), 'updated_at' => at(86400)]);
    foreach ($rows as [$did, $name, $vendor, $model, $ip]) {
        put($pdo, 'network_devices', ['id' => $did, 'tenant_id' => 1, 'client_id' => $cid, 'site_id' => $siteIds[$cid][$site], 'discovery_profile_id' => $pid, 'durable_key' => hash('sha256', $name), 'identity_source' => 'sys_name', 'base_mac' => sprintf('3C:52:82:00:%02X:01', $did), 'serial_number' => 'SN' . (9000 + $did), 'sys_object_id' => '1.3.6.1.4.1.9', 'sys_name' => $name, 'sys_description' => "$vendor $model", 'vendor' => $vendor, 'model' => $model, 'device_status' => 'reachable', 'first_seen_at' => at(86400 * 10), 'last_seen_at' => at(300), 'updated_at' => at(300)]);
        put($pdo, 'network_device_addresses', ['tenant_id' => 1, 'device_id' => $did, 'ip_address' => $ip, 'prefix_length' => 24, 'is_primary' => 1, 'first_seen_at' => at(86400 * 10), 'last_seen_at' => at(300)]);
        $lldpRun($did, $pid, $status, $status === 'completed' ? sprintf('3c5282%06x', $did) : null, $failure);
    }
}

// Only the two standalone map pages use the clinic's map. Let the regular builder discover its
// computers from the fleet above, then the pages apply these saved edits to the discovered keys.
if ($dataset === 'full' && !$reviewSet && $approvalsSet === '') {
    $switchKey = 'man:0000000000000040';
    $frontKey = 'agent:' . $agentIds['PAC-FRONT'];
    $pair = ['from' => $frontKey, 'to' => $switchKey];
    // network_map_media_subject() hashes the two keys in lexical order (agent before man).
    $mediaKey = 'p' . substr(hash('sha256', $frontKey . '|' . $switchKey), 0, 16);
    foreach ([
        ['manual_node', $switchKey, ['type' => 'switch', 'label' => 'Clinic switch']],
        ['manual_link', 'm0000000000000041', $pair + ['note' => 'Front desk']],
        ['link_media', $mediaKey, $pair + ['media' => 'copper']],
        ['manual_link', 'm0000000000000042', ['from' => 'agent:' . $agentIds['PAC-EXAM-1'], 'to' => $switchKey, 'note' => '']],
        ['manual_link', 'm0000000000000043', ['from' => 'agent:' . $agentIds['PAC-EXAM-2'], 'to' => $switchKey, 'note' => '']],
    ] as [$kind, $subject, $value]) {
        put($pdo, 'network_map_edits', ['tenant_id' => 1, 'client_id' => 40, 'edit_kind' => $kind,
            'subject_key' => $subject, 'value_json' => $value, 'revision' => 1, 'created_by' => 1,
            'updated_by' => 1, 'created_at' => at(900), 'updated_at' => at(900)]);
    }
}

// ───────────────────────── phones and tablets ─────────────────────────
put($pdo, 'android_enterprise_mappings', ['id' => 1, 'tenant_id' => 1, 'client_id' => 40, 'suite_customer_id' => uuid(40), 'binding_ref' => 'amb_' . substr(token(), 0, 20), 'enterprise_name' => 'enterprises/LC0gallery40', 'connection_ref' => 'conn_' . substr(token(), 0, 16), 'provider_verified_at' => at(86400 * 30), 'last_sync_status' => 'succeeded', 'last_sync_started_at' => at(3600), 'last_sync_finished_at' => at(3590), 'sync_revision' => 12, 'created_by' => 1, 'created_at' => at(86400 * 30), 'updated_at' => at(3590)]);
foreach ([[1, 'Exam tablet 1', 'Samsung', 'Galaxy Tab Active5', 'ACTIVE', 1], [2, 'Exam tablet 2', 'Samsung', 'Galaxy Tab Active5', 'ACTIVE', 1], [3, 'Front desk phone', 'Google', 'Pixel 9a', 'ACTIVE', 0], [4, 'Surgery tablet', 'Lenovo', 'Tab M11', 'DISABLED', 1]] as [$did, $name, $mfr, $model, $state, $ok]) {
    put($pdo, 'android_devices', ['id' => $did, 'tenant_id' => 1, 'client_id' => 40, 'mapping_id' => 1, 'resource_name' => 'enterprises/LC0gallery40/devices/3' . $did . 'a9f', 'device_id' => '3' . $did . 'a9f', 'display_name' => $name, 'manufacturer' => $mfr, 'model' => $model, 'serial_number' => 'R5' . (8100 + $did), 'management_mode' => 'DEVICE_OWNER', 'desired_state' => 'ACTIVE', 'applied_state' => $state, 'policy_compliant' => $ok, 'api_level' => 35, 'enrollment_time' => at(86400 * 25), 'last_status_report_at' => at(1800 * $did), 'last_policy_sync_at' => at(3600), 'inventory_state' => 'present', 'first_seen_at' => at(86400 * 25), 'last_seen_in_sync_at' => at(3600), 'updated_at' => at(3600)]);
}

// ───────────────────────── Westy ─────────────────────────
put($pdo, 'westy_tenant_policies', ['tenant_id' => 1, 'revision' => 3, 'capabilities_json' => ['diagnostics' => true, 'automatic_diagnostics' => true, 'alert_automation' => true, 'low_risk_actions' => true, 'temporary_cleanup' => true, 'print_repair' => true, 'screen_read' => true, 'computer_use' => false, 'shell_commands' => true, 'file_access' => false, 'system_tools' => true], 'updated_by' => 1, 'updated_at' => at(86400 * 6)]);
// A Westy alert queue the administrator started, parked on one approval.
$queueId = '7e57a11e-0b5e-4c1a-9d2e-00000000a11e';
put($pdo, 'westy_diag_sessions', ['id' => 2, 'tenant_id' => 1, 'user_id' => 1, 'agent_id' => $agentIds['CRD-SERVER'], 'problem' => 'Drive C: is 96% full (threshold 90%)', 'status' => 'awaiting_approval', 'permission_snapshot' => 'ask', 'report' => null, 'created_at' => at(900)]);
put($pdo, 'westy_alert_queues', ['id' => $queueId, 'tenant_id' => 1, 'user_id' => 1, 'request_key' => uuid(77), 'selection_sha256' => token(), 'status' => 'running', 'active_tenant' => 1, 'active_item_id' => 1, 'generation' => 1, 'reason' => 'awaiting_approval', 'created_at' => at(900), 'updated_at' => at(120)]);
put($pdo, 'westy_alert_queue_items', ['id' => 1, 'tenant_id' => 1, 'queue_id' => $queueId, 'position' => 1, 'alert_id' => 5001, 'agent_id' => $agentIds['CRD-SERVER'], 'client_id' => 10, 'customer_id' => uuid(10), 'rule_key' => 'disk_pct:C:', 'device_name' => 'Practice server', 'alert_message' => 'Drive C: is 96% full (threshold 90%)', 'status' => 'active', 'reason' => 'awaiting_approval', 'session_id' => 2, 'rule_sha256' => token(), 'started_at' => at(900)]);
put($pdo, 'westy_alert_queue_items', ['id' => 2, 'tenant_id' => 1, 'queue_id' => $queueId, 'position' => 2, 'alert_id' => 5002, 'agent_id' => $agentIds['BAG-SCAN'], 'client_id' => 20, 'customer_id' => uuid(20), 'rule_key' => 'disk_pct:C:', 'device_name' => 'Scanner station', 'alert_message' => 'Drive C: is 94% full (threshold 90%)', 'status' => 'pending', 'reason' => null, 'session_id' => null, 'rule_sha256' => token()]);
put($pdo, 'westy_alert_queue_items', ['id' => 3, 'tenant_id' => 1, 'queue_id' => $queueId, 'position' => 3, 'alert_id' => 5004, 'agent_id' => $agentIds['CRD-OP2'], 'client_id' => 10, 'customer_id' => uuid(10), 'rule_key' => 'offline', 'device_name' => 'Operatory 2', 'alert_message' => 'Computer has not checked in for 3 days', 'status' => 'deferred', 'reason' => 'device_offline', 'session_id' => null, 'rule_sha256' => token()]);
$cleanup = "Get-ChildItem C:\\Windows\\Temp -Recurse -ErrorAction SilentlyContinue | Where-Object { \$_.LastWriteTime -lt (Get-Date).AddDays(-7) } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue";
put($pdo, 'westy_queue_approvals', ['id' => 1, 'tenant_id' => 1, 'item_id' => 1, 'session_id' => 2, 'kind' => 'probe', 'subject_id' => null, 'script' => $cleanup, 'script_sha256' => hash('sha256', $cleanup), 'policy_sha256' => token(), 'approval_fingerprint' => token(), 'reason' => 'Free space by removing Windows temp files older than 7 days.', 'impact' => 'Deletes old temporary files only. No restart. Programs that are open keep working.', 'status' => 'pending', 'expires_at' => ahead(3 * 3600), 'created_at' => at(120)]);
put($pdo, 'westy_automatic_intake', ['tenant_id' => 1, 'revision' => 2, 'after_alert_id' => 5000, 'stopped' => 0, 'changed_by' => 1, 'updated_at' => at(86400 * 6)]);
put($pdo, 'westy_diag_sessions', ['id' => 1, 'tenant_id' => 1, 'user_id' => 2, 'agent_id' => $agentIds['BAG-FS01'], 'problem' => 'Print Spooler keeps stopping on the file server.', 'status' => 'done', 'permission_snapshot' => 'ask', 'report' => "Summary: the Print Spooler service stops within a minute of starting.\n\nEvidence: Event ID 7031 (service terminated unexpectedly) six times today; a third-party driver 'Larkspur Plotter v3' is loaded by spoolsv.exe.\n\nLikely cause: a faulty printer driver.\n\nSuggested next step: remove the old plotter driver, then restart the spooler. This needs your approval.", 'created_at' => at(3600 * 2), 'closed_at' => at(3600 * 2 - 600)]);
put($pdo, 'westy_diag_probes', ['id' => 1, 'session_id' => 1, 'seq' => 1, 'hypothesis' => 'A printer driver crashes the spooler.', 'explanation' => 'Read recent Service Control Manager events.', 'script' => "Get-WinEvent -FilterHashtable @{LogName='System'; Id=7031} -MaxEvents 10 | Select TimeCreated,Message", 'script_sha256' => token(), 'class' => 'read_only', 'decision' => 'auto', 'job_id' => null, 'result_excerpt' => "TimeCreated: 11/9 08:12 — The Print Spooler service terminated unexpectedly. It has done this 6 time(s).", 'created_at' => at(3600 * 2), 'decided_at' => at(3600 * 2)]);

// ───────────────────────── audit trail ─────────────────────────
$audit = [
    [1, null, 'login', 'success', 3600], [2, null, 'login', 'success', 7200],
    [2, 'BAG-FS01', 'run_script', 'job=' . $failedJob . ' type=script name="Restart Print Spooler"', 3600 * 2 + 600],
    [2, 'CRD-SERVER', 'run_script', 'type=script name="Disk usage report"', 3600 * 4],
    [1, 'PAC-XRAY', 'queue_job', 'type=restart delay=300', 120],
    [2, 'PAC-VET-OFFICE', 'alert_ack', 'alert=5003', 3600 * 4],
    [1, null, 'automation_approval', 'automation=1 "Clean temp files when C: is nearly full"', 86400 * 39],
    [2, null, 'automation_save', 'automation=2 "Restart Print Spooler when it stops" (saved off)', 86400 * 2],
    [1, null, 'policy_save', 'policy=1 "Standard workstation"', 86400 * 12],
    [1, null, 'user_delete', 'user=4 deactivated', 86400 * 100],
    [1, null, 'deploy_create', 'client=10 site="Main Street Office"', 86400 * 120],
    [2, 'BAG-FS01', 'assistant_diag_start', 'session=1', 3600 * 2],
    [null, 'LRK-CAD-02', 'alert_resolve', 'alert=5018 usb_storage_present', 86400 * 12 - 3600],
];
foreach ($audit as [$uid, $host, $action, $detail, $ago]) {
    put($pdo, 'audit_log', ['tenant_id' => 1, 'user_id' => $uid, 'agent_id' => $host === null ? null : $agentIds[$host], 'action' => $action, 'detail' => $detail, 'ip' => $uid === null ? '' : '198.51.100.24', 'created_at' => at($ago)]);
}

// Install results. Each download has its own ID, and its computer and server events share that ID.
require_once __DIR__.'/../lib/installer_funnel.php';
$stage = static function (int $ms, string $name, string $status, int $exit = 0, array $extra = []): array {
    $body = ['v'=>1, 'stage'=>$name, 'status'=>$status, 'exit_code'=>$exit, 'elapsed_ms'=>$ms] + $extra;
    return [$ms, 'installer_stage', mp_if_parse_stage(json_encode($body, JSON_THROW_ON_ERROR))];
};
$instructions = [1200, 'installer_manifest', ['result'=>'ok', 'reason'=>'ok', 'layout'=>'embedded', 'variant'=>'full']];
$filesReady = [$instructions,
    [4000, 'installer_artifact', ['result'=>'ok', 'module'=>'core', 'bytes'=>5200000, 'sent'=>5200000, 'aborted'=>0]],
    $stage(4200, 'artifact_download', 'completed', 0, ['duration_ms'=>2600, 'bytes'=>5200000]),
    $stage(5000, 'installer_launch', 'started')];
// Client, seconds since download, seconds before the computer starts, Windows build, then its timeline.
$installs = [
    [$clients[10][0], 1800, 15, 26100, [$stage(800, 'security_preflight', 'completed', 0, ['av'=>['Microsoft Defender']]),
        ...$filesReady, $stage(51000, 'installer_launch', 'completed'), $stage(52000, 'complete', 'completed')]],
    [$clients[40][0], 3600, 10, 19045, [$stage(800, 'protected_cache', 'failed', 224, ['detail'=>'programdata_acl'])]],
    [$clients[20][0], 6*3600, 5*3600, 26100, [
        [1000, 'installer_manifest', ['result'=>'refused', 'reason'=>'ticket_expired', 'layout'=>'embedded', 'variant'=>'full']],
        $stage(1200, 'manifest_request', 'failed', 1, ['http_status'=>401])]],
    [$clients[30][0], 86400, 30, 22631, [...$filesReady, $stage(172000, 'installer_launch', 'failed', 1603)]],
    [$clients[10][0], 90000, 12, 19045, [$stage(800, 'security_preflight', 'completed'), $instructions,
        [2000, 'installer_artifact', ['result'=>'ok', 'module'=>'core', 'bytes'=>5200000, 'sent'=>320000, 'aborted'=>1]]]],
    [$clients[40][0], 93000, 5, 26100, [...$filesReady, $stage(50000, 'installer_launch', 'restart_required', 3010),
        $stage(52000, 'complete', 'restart_required', 3010)]],
    ['Bayside Accounting Group and North Harbor Community Financial Services Cooperative', 2*86400, 0, null, []],
    [$clients[30][0], 3*86400, 20, 22631, [...$filesReady, $stage(51000, 'installer_launch', 'completed'),
        $stage(172000, 'complete', 'pending')]],
];
foreach ($installs as $index=>[$client,$ago,$delay,$build,$events]) {
    $attempt = ['dl'=>sprintf('%016x',$index+1)];
    $timeline = [[0, 'agent_download_immutable', ['variant'=>'full']]];
    if ($build !== null) {
        array_unshift($events, $stage(0, 'bootstrap_start', 'started', 0, ['os_build'=>$build]));
        foreach ($events as [$ms,$action,$fields]) $timeline[] = [$delay + intdiv($ms,1000), $action, $fields];
    }
    foreach ($timeline as [$seconds,$action,$fields]) {
        $detail = mp_if_detail($action,$attempt,$client,$fields);
        if ($detail === null) throw new RuntimeException('Invalid install gallery event: '.$action);
        put($pdo, 'audit_log', ['tenant_id'=>1, 'action'=>$action, 'detail'=>$detail, 'created_at'=>at($ago-$seconds)]);
    }
}
put($pdo, 'audit_log', ['tenant_id'=>1, 'agent_id'=>$agentIds['CRD-FRONT-02'], 'action'=>'enroll',
    'detail'=>'host=CRD-FRONT-02', 'created_at'=>at(1800-15-52)]);

// ───────────────────────── connected: UniFi ─────────────────────────
if ($dataset === 'connected') {
    // The encrypted-key columns hold a marker, not a key: the screens never open them, and only a
    // refresh (never run by the gallery) would. Inventory is what the hourly refresh would have saved.
    $siteStudio = '0a7c1e52-3b9d-4f60-8e21-5d4c3b2a1f09';
    $siteBay = '1b8d2f63-4cae-4071-9f32-6e5d4c3b2a10';
    $sites = [
        ['id' => '61f0aa01studio', 'host_id' => '0A1B2C3D4E5F60718293A4B5:1234567890', 'name' => 'Larkspur Studio', 'permission' => 'admin', 'host_name' => 'Larkspur UDM Pro',
            'counts' => ['totalDevice' => 4, 'offlineDevice' => 1, 'pendingUpdateDevice' => 2, 'wifiClient' => 23, 'wiredClient' => 11, 'guestClient' => 2]],
        ['id' => '61f0aa02harbor', 'host_id' => '1B2C3D4E5F60718293A4B5C6:2345678901', 'name' => 'Bayside Harbor Office', 'permission' => 'admin', 'host_name' => 'Bayside UCG Max',
            'counts' => ['totalDevice' => 3, 'offlineDevice' => 0, 'pendingUpdateDevice' => 0, 'wifiClient' => 14, 'wiredClient' => 9, 'guestClient' => 0]],
        ['id' => '61f0aa03clinic', 'host_id' => '2C3D4E5F60718293A4B5C6D7:3456789012', 'name' => 'Pinecrest Clinic', 'permission' => 'viewer', 'host_name' => 'Pinecrest Express',
            'counts' => ['totalDevice' => 2, 'offlineDevice' => 0, 'pendingUpdateDevice' => 1, 'wifiClient' => 8, 'wiredClient' => 4, 'guestClient' => 5]],
    ];
    put($pdo, 'unifi_accounts', ['tenant_id' => 1, 'public_ref' => 'ua_' . substr(hash('sha256', 'gallery-unifi'), 0, 24), 'key_enc' => 'gallery-placeholder', 'sites_json' => $sites,
        'revision' => 3, 'last_attempt_at' => at(120), 'last_success_at' => at(120), 'failure_code' => '', 'created_by' => 1, 'updated_at' => at(120)]);
    put($pdo, 'unifi_account_site_maps', ['tenant_id' => 1, 'site_id' => '61f0aa01studio', 'client_id' => 30, 'created_by' => 1, 'created_at' => at(86400 * 9)]);
    put($pdo, 'unifi_account_site_maps', ['tenant_id' => 1, 'site_id' => '61f0aa02harbor', 'client_id' => 20, 'created_by' => 1, 'created_at' => at(86400 * 9)]);
    // The core switch and studio AP are also saved SNMP devices (same MAC), and the gateway is the
    // unmanaged LLDP neighbour the switch reports, so the network map shows LLDP and UniFi together.
    $devices = [
        ['3f0e1d2c-0001-4a00-8000-000000000001', 'Studio gateway', 'UDM Pro', 'ONLINE', '10.30.1.1', 'f0:9f:c2:00:00:01', '4.3.6', false, ['gateway'], ''],
        ['3f0e1d2c-0002-4a00-8000-000000000002', 'Core switch', 'USW Pro 24 PoE', 'ONLINE', '10.30.1.2', '74:ac:b9:00:00:01', '7.2.123', true, ['switching'], '3f0e1d2c-0001-4a00-8000-000000000001'],
        ['3f0e1d2c-0003-4a00-8000-000000000003', 'Studio AP', 'U7 Pro', 'ONLINE', '10.30.1.3', '74:ac:b9:00:00:02', '8.0.24', true, ['accessPoint'], '3f0e1d2c-0002-4a00-8000-000000000002'],
        ['3f0e1d2c-0004-4a00-8000-000000000004', 'Conference AP', 'U6 Lite', 'OFFLINE', '10.30.1.4', '74:ac:b9:10:00:04', '6.6.77', false, ['accessPoint'], '3f0e1d2c-0002-4a00-8000-000000000002'],
    ];
    $snapshot = ['version' => 2, 'uplinks' => ['status' => 'ok', 'observed_at' => at(120), 'refresh_failure' => ''],
        'devices' => array_map(static fn ($d) => ['id' => $d[0], 'name' => $d[1], 'model' => $d[2], 'state' => $d[3], 'ip' => $d[4], 'mac' => $d[5], 'firmware' => $d[6], 'update_available' => $d[7], 'features' => $d[8], 'uplink_id' => $d[9]], $devices),
        'clients' => array_map(static fn ($i) => ['id' => sprintf('5e6f7a8b-%04x-4b00-9000-%012x', $i, $i), 'name' => ['Priya laptop', 'Tomás phone', 'Plotter', 'CAD 3', 'Conference TV', 'Hana iPad'][$i % 6], 'type' => $i % 3 === 2 ? 'WIRED' : 'WIRELESS',
            'ip' => '10.30.1.' . (100 + $i), 'mac' => sprintf('3c:52:82:aa:%02x:%02x', $i, $i * 3 % 256), 'uplink_id' => $i % 3 === 2 ? '3f0e1d2c-0002-4a00-8000-000000000002' : '3f0e1d2c-0003-4a00-8000-000000000003'], range(1, 12))];
    put($pdo, 'unifi_connections', ['id' => 1, 'tenant_id' => 1, 'client_id' => 30, 'public_ref' => 'uc_' . substr(hash('sha256', 'gallery-unifi-30'), 0, 24), 'label' => 'Larkspur Studio network',
        'console_id' => '0A1B2C3D4E5F60718293A4B5:1234567890', 'unifi_site_id' => $siteStudio, 'local_site_id' => $siteIds[30]['Studio'],
        'available_sites_json' => [['id' => $siteStudio, 'name' => 'Studio', 'reference' => 'default'], ['id' => $siteBay, 'name' => 'Guest network', 'reference' => 'guest']],
        'key_enc' => 'gallery-placeholder', 'revision' => 2, 'is_enabled' => 1, 'last_attempt_at' => at(120), 'last_success_at' => at(120), 'next_sync_at' => ahead(3480),
        'failure_code' => '', 'snapshot_json' => $snapshot, 'created_by' => 1, 'created_at' => at(86400 * 9), 'updated_at' => at(120)]);
    // Bayside: like a real UniFi site whose access points do not publish LLDP over SNMP. Its saved Cisco
    // switches report LLDP "unsupported", and the map still has links: the UniFi device uplinks.
    $harbor = ['4a1f2e3d-0001-4b00-8000-000000000001', '4a1f2e3d-0002-4b00-8000-000000000002', '4a1f2e3d-0003-4b00-8000-000000000003'];
    $baySnapshot = ['version' => 2, 'uplinks' => ['status' => 'ok', 'observed_at' => at(180), 'refresh_failure' => ''],
        'devices' => [
            ['id' => $harbor[0], 'name' => 'Harbor gateway', 'model' => 'UCG Ultra', 'state' => 'ONLINE', 'ip' => '10.20.0.1', 'mac' => '0c:ea:14:00:00:01', 'firmware' => '4.1.13', 'update_available' => false, 'features' => ['gateway', 'switching'], 'uplink_id' => ''],
            ['id' => $harbor[1], 'name' => 'Front desk AP', 'model' => 'U6 Pro', 'state' => 'ONLINE', 'ip' => '10.20.0.11', 'mac' => '0c:ea:14:00:00:11', 'firmware' => '6.6.77', 'update_available' => false, 'features' => ['accessPoint'], 'uplink_id' => $harbor[0]],
            ['id' => $harbor[2], 'name' => 'Back office AP', 'model' => 'U6 Lite', 'state' => 'ONLINE', 'ip' => '10.20.0.12', 'mac' => '0c:ea:14:00:00:12', 'firmware' => '6.6.77', 'update_available' => true, 'features' => ['accessPoint'], 'uplink_id' => $harbor[0]],
        ],
        'clients' => array_map(static fn ($i) => ['id' => sprintf('6f7a8b9c-%04x-4c00-9000-%012x', $i, $i), 'name' => 'Client ' . $i, 'type' => $i % 4 === 0 ? 'WIRED' : 'WIRELESS',
            'ip' => '10.20.0.' . (100 + $i), 'mac' => sprintf('5c:52:82:bb:%02x:%02x', $i, $i), 'uplink_id' => $i % 2 === 0 ? $harbor[1] : $harbor[2]], range(1, 8))];
    put($pdo, 'unifi_connections', ['id' => 2, 'tenant_id' => 1, 'client_id' => 20, 'public_ref' => 'uc_' . substr(hash('sha256', 'gallery-unifi-20'), 0, 24), 'label' => 'Harbor Office network',
        'console_id' => '1B2C3D4E5F60718293A4B5C6:2345678901', 'unifi_site_id' => '2c9e3074-5dbf-4182-8043-7f6e5d4c3b21', 'local_site_id' => $siteIds[20]['Harbor Office'],
        'available_sites_json' => [['id' => '2c9e3074-5dbf-4182-8043-7f6e5d4c3b21', 'name' => 'Harbor Office', 'reference' => 'default']],
        'key_enc' => 'gallery-placeholder', 'revision' => 1, 'is_enabled' => 1, 'last_attempt_at' => at(180), 'last_success_at' => at(180), 'next_sync_at' => ahead(3420),
        'failure_code' => '', 'snapshot_json' => $baySnapshot, 'created_by' => 1, 'created_at' => at(86400 * 4), 'updated_at' => at(180)]);
}

echo json_encode(['dataset' => $dataset, 'agents' => count($agentIds), 'alerts' => $alertId - 5000, 'jobs' => $jobId - 9000, 'failed_job' => $failedJob,
    'agent' => ['bd_sophos' => 1002, 'bd_other_av' => 1003, 'bd_consumer' => 1004, 'bd_no_av' => 1005, 'bd_empty' => 1007, 'remote_ready' => $agentIds['CRD-OFFICE-MGR'],'online_windows' => $agentIds['CRD-FRONT-01'], 'offline_windows' => $agentIds['CRD-OP2'], 'mac' => $agentIds['CRD-DR-LAPTOP'], 'linux' => $agentIds['BAG-BACKUP'], 'never' => $agentIds['CRD-SPARE'], 'server' => $agentIds['CRD-SERVER'], 'fs' => $agentIds['BAG-FS01'],
        'cut_off' => $agentIds['CRD-BREAK'], 'being_cut_off' => $agentIds['BAG-RECEPTION'], 'not_linked' => $agentIds['BAG-TAX-02']],
    'alert' => ['server_open' => $serverOpenAlert, 'server_reviewed' => $serverReviewedAlert, 'mac_open' => $macOpenAlert],
    'job' => ['mac_check' => $macCheck, 'mac_waiting' => $macWaiting]], JSON_UNESCAPED_SLASHES), "\n";
