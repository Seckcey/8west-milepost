/**
 * Milepost screens gallery — every signed-in screen, rendered with a made-up MSP, saved as PNGs.
 * TEST TOOLING ONLY: nothing here is deployed, and nothing reaches MySQL, an agent, a provider or
 * production.
 *
 * How it works (the same approach as the portal browser tests):
 *   1. Copy portal/lib, portal/public and portal/resources into a temporary folder.
 *   2. Build a SQLite database from db/schema.sql + db/migrations (screens_gallery_db.php) and fill
 *      copies with screens_gallery_seed.php: "full" (a working day), "connected" (full plus UniFi),
 *      "empty", "first_run" and "fresh_install".
 *   3. In the COPY only: point db() at that SQLite file through a small MySQL-dialect shim, write a
 *      throwaway config.php (sample config, features on, every outside URL made unreachable), add a
 *      synthetic sign-in page for the two seeded people, and swap in the local stand-ins from
 *      screens_gallery_stubs.php (8 West ID AI context and authorization feed, real-time channel,
 *      Bitdefender Security Gateway, Microsoft Intune). Production code is otherwise unchanged.
 *      "connected" states set a gallery cookie that turns those stand-ins on; "default" states keep
 *      the not-set-up screen. 8 West ID sign-in uses tokens this script signs with a per-run key.
 *   4. Serve the copy with PHP's built-in server and visit every screen with Playwright (Chromium) as
 *      the administrator and, where the page lets them in, the technician: 1440x900 light, 1440x900
 *      dark and 390x844 light, full page. Requests to any other host are blocked.
 *   5. Write <out>/<screen>__<role>__<state>__<viewport>-<theme>.png (plus …__part01.png, … slices of
 *      one viewport height each for pages taller than 3,000px), manifest.json (status, title, page
 *      width and height, horizontal overflow with the widest elements, console and page errors,
 *      failed requests, PHP errors and refused SQL per screenshot), summary.md and index.html.
 *
 * Run it (Playwright 1.62.0 + Chromium, PHP 8.3 with pdo_sqlite):
 *   NODE_PATH=<dir>/node_modules node portal/tests/screens_gallery.mjs --out <folder>
 * Options:
 *   --out <dir>        where the gallery goes (default: <tmp>/milepost-screens-gallery)
 *   --only a.php,b.php render just these screens
 *   --views desktop-light,desktop-dark,mobile-light   pick viewports (default all three)
 *   --serve            build the copy, print the URL and keep serving (no screenshots)
 * Environment: MP_PHP_BINARY (php), MP_GALLERY_PORT (default: a free port), MP_GALLERY_KEEP=1 keeps the temp copy.
 * --out must be empty, new, or an earlier gallery; anything else stops the run before a file is touched.
 *
 * Exit code: non-zero for an unexpected screen or contract failure, after writing the gallery and
 * diagnostics. Explicitly asserted refusal pages and documented external-service limitations remain
 * visible in the report; an arbitrary HTTP error is never treated as a successful render.
 */
import { spawn, spawnSync } from 'node:child_process';
import { ONE_LINE_BUTTON_SCREENS, scanWrappedButtons } from './screens_gallery_button_check.mjs';
import { scanWideTables } from './screens_gallery_table_check.mjs';
import { scriptRunBrowserContracts } from './script_run_browser_contracts.mjs';
import { galleryRouteContracts } from './screens_gallery_route_contracts.mjs';
import { createHmac, randomBytes } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, readdir, realpath, rm, stat, writeFile, copyFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const argv = process.argv.slice(2);
const arg = (name, fallback = null) => {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : fallback;
};
const PORTAL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PHP = process.env.MP_PHP_BINARY || 'php';
// A free loopback port chosen now, so the gallery never talks to some other server that happens to listen.
const PORT = process.env.MP_GALLERY_PORT ? Number(process.env.MP_GALLERY_PORT) : await freePort();
function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
  });
}
const BASE = `http://127.0.0.1:${PORT}`;
const OUT = path.resolve(arg('--out', path.join(os.tmpdir(), 'milepost-screens-gallery')));
const ONLY = (arg('--only', '') || '').split(',').map((s) => s.trim()).filter(Boolean);
const SERVE = argv.includes('--serve');
const VIEWS = [
  { key: 'desktop-light', width: 1440, height: 900, theme: 'light' },
  { key: 'desktop-dark', width: 1440, height: 900, theme: 'dark' },
  { key: 'mobile-light', width: 390, height: 844, theme: 'light' },
].filter((v) => !arg('--views') || arg('--views').split(',').includes(v.key));

// The two seeded people (screens_gallery_seed.php).
const ROLES = { admin: 1, tech: 2 };

/**
 * 8 West ID sign-in for the copy. The copy trusts a per-run random HS256 key at an unreachable issuer,
 * so the only tokens it accepts are these, signed here for the seeded made-up people.
 */
const SUITE_ISSUER = 'https://gallery-blocked.invalid';
const SUITE_SECRET = randomBytes(48).toString('hex');
const SUITE_PEOPLE = {
  'house-admin': { sub: 't1u1', email: 'avery.quinn@example.test', name: 'Avery Quinn', tenant: '8west', role: 'owner' },
  'msp-admin': { sub: 't2u3', email: 'morgan.ellis@tidewater.example.test', name: 'Morgan Ellis', tenant: 'tidewater-tech', role: 'msp_owner' },
  // New MSPs at the other points of the first-run path (see the seed): nothing set up, waiting, reporting.
  'msp-new': { sub: 't3u5', email: 'riley.tanaka@northgate-it.example.test', name: 'Riley Tanaka', tenant: 'northgate-it', role: 'msp_owner' },
  'msp-waiting': { sub: 't4u6', email: 'dana.whitfield@copperline-it.example.test', name: 'Dana Whitfield', tenant: 'copperline-it', role: 'msp_owner' },
  'msp-reporting': { sub: 't5u7', email: 'priya.raman@saltmarsh-it.example.test', name: 'Priya Raman', tenant: 'saltmarsh-it', role: 'msp_owner' },
  // A new MSP whose administrator ran the guided tour to its end before any computer checked in.
  'msp-tour': { sub: 't6u9', email: 'noor.haddad@harborview-it.example.test', name: 'Noor Haddad', tenant: 'harborview-it', role: 'msp_owner' },
};
function suiteToken(who) {
  const p = SUITE_PEOPLE[who];
  if (!p) throw new Error(`unknown gallery suite person ${who}`);
  const now = Math.floor(Date.now() / 1000);
  const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
  const head = b64({ alg: 'HS256', typ: 'JWT' });
  const body = b64({ iss: SUITE_ISSUER, sub: p.sub, email: p.email, name: p.name, iat: now, auth_time: now, exp: now + 6 * 3600,
    amr: ['pwd', 'otp'], '8west:tenant': p.tenant, '8west:role': p.role,
    '8west:products': ['milepost', 'safeharbor', 'coastmark', 'cloudline'] });
  return `${head}.${body}.${createHmac('sha256', SUITE_SECRET).update(`${head}.${body}`).digest('base64url')}`;
}

/**
 * Files in portal/public that are not screens a signed-in person looks at. Everything else in
 * portal/public/*.php is treated as a screen, so a new page shows up in the gallery by itself.
 */
const SKIP = {
  'file_transfer.php': 'administrator Files page captured by file_transfer_browser_test.mjs',
  'file_transfer_api.php': 'administrator transfer JSON and attachment endpoint',
  'script_run_export.php': 'private CSV download; exercised from script run results',
  'agent_bitdefender.php': 'HTML fragment for the Bitdefender panel on the computer page',
  'bitdefender_refresh.php': 'POST-only JSON for the Protection pages, covered by its own MySQL and browser tests',
  'westy_threat.php': 'POST-only action of the threat page, covered by its own MySQL and browser tests',

  'bitdefender_progress.php': 'JSON read by the installation progress window, exercised through that window',
  'agent_jobs.php': 'JSON endpoint (job list for the device page)',
  'agent_live.php': 'JSON endpoint (live device status)',
  'agent_timeline.php': 'JSON endpoint (device timeline)',
  'agent_update_policy.php': 'form action (POST-only, redirects back)',
  'alerts_action.php': 'JSON action endpoint',
  'alerts_data.php': 'JSON endpoint (alerts table data)',
  'assistant_action.php': 'JSON action endpoint',
  'attention_action.php': 'form action (POST-only, redirects back)',
  'audit_export.php': 'file download (CSV)',
  'bitdefender_provision.php': 'form action (POST-only, redirects to the review page)',
  'compliance_export.php': 'file download (compliance export)',
  'download.php': 'file download (agent installer)',
  'frontera.php': 'POST-only connection status reached from the computer page',
  'frontera-policy.php': 'POST-only administrator action on the computer page, redirects after a switch change',
  'frontera-v2.php': 'POST-only attended viewer opened from the computer page',
  'frontera-v2-css.php': 'private stylesheet loaded by the attended viewer',
  'frontera-v2-js.php': 'private script loaded by the attended viewer',
  'installer_artifact.php': 'file download (installer artifact for agents)',
  'installer_enrollment.php': 'JSON endpoint for installers',
  'installer_manifest.php': 'JSON endpoint for installers',
  'installer_stage.php': 'POST-only endpoint for installer progress',
  'job_status.php': 'JSON endpoint (job status polling)',
  'linux-install.php': 'shell script download for the Linux installer',
  'logout.php': 'action (signs out and redirects)',
  'mac-install.php': 'shell script download for the macOS installer',
  'metrics_history.php': 'JSON endpoint (metric charts)',
  'noc_data.php': 'JSON endpoint (NOC wall data)',
  'onboarding_state.php': 'JSON endpoint (setup-guide state)',
  'palette_data.php': 'JSON endpoint (command palette)',
  'patches_action.php': 'JSON action endpoint',
  'patches_data.php': 'JSON endpoint (updates table data)',
  'patch_rollout_holds.php': 'JSON endpoint (waiting computers for a rollout)',
  'patch_stop_action.php': 'POST-only JSON action for the Updates controls',
  'patches_export.php': 'file download (CSV)',
  'snmp_interface_history_data.php': 'JSON endpoint (interface charts)',
  'status.php': 'JSON health endpoint',
  'suite_client_company.php': 'HMAC-signed suite service endpoint',
  'tenant-brand-logo.php': 'image endpoint (tenant logo)',
  'terminal_open.php': 'JSON action endpoint',
  'tools_action.php': 'JSON action endpoint',
  'tools_data.php': 'JSON endpoint (quick actions)',
  'westy_feedback_export.php': 'file download (CSV)',
  'westy_help_health_action.php': 'POST-only form action',
  'westy_help_health_export.php': 'file download (CSV)',
  'westy_feedback_scope.php': 'JSON endpoint',
  // Form steps: these pages are the answer to a submitted form, so a plain visit cannot show them.
  'script_library_import.php': 'form step: shown only as the answer to a submitted import (GET answers 405)',
  'script_library_publish.php': 'form step: shown only as the answer to a submitted publish (GET answers 405)',
  'script_library_upgrade.php': 'form step: shown only as the answer to a submitted replacement (GET answers 405)',
  'script_library_withdraw.php': 'form step: shown only as the answer to a submitted withdrawal (GET answers 405)',
  'script_library_publish_review.php': 'form step: review page that needs the one-time review token a publish request creates (GET answers 400)',
  'script_library_upgrade_review.php': 'form step: review page that needs the one-time review token a replacement request creates (GET answers 400)',
  'bitdefender_provision_review.php': 'form step: review page that needs the operation reference bitdefender_provision.php creates (GET answers 404)',
};

/** Screens that need something the gallery cannot provide: captured anyway, reported apart from failures. */
const NEEDS = {
  'suite_customer_metadata.php': 'opened from 8 West ID: with a local Milepost sign-in it answers 401 (the "8west-id-sign-in" state shows the real editor)',
};

/** Screens that are reached signed out. */
const PUBLIC_SCREENS = ['login.php', 'setup.php', 'password_reset.php'];

const blockSummary = '#upd-controls details:has(#upd-block-form) > summary';
const blockForm = [
  { click: blockSummary },
  { fill: ['#upd-block-kb', 'KB7000001'] },
  { fill: ['#upd-block-note', 'Wait for the next test results.'] },
];

/**
 * Per-screen query strings and extra states. `{agent.online}` style tokens are filled from the
 * seed's output. Screens not listed render as /<file> with state "default".
 *
 * A state can also open a part of the shell before the screenshot, so a review sees it:
 *   open: 'menu'    presses the phone menu button (the rail, with the current page marked and its
 *                   links grouped); use with views: ['mobile-light'], the button exists only there
 *   open: 'search'  presses the search field in the top bar and types `type` into the panel
 *   keys: [...]     then presses these keys in the panel, in order (ArrowRight opens a row's second level)
 *   escape: true    then presses Escape and records that it closed and where the focus went
 *   click: '<css>'  presses the first element that matches once the page has loaded (a row's "…" menu, say)
 *   prepare: 'three' | 'done'  first records the decisions of that Automation Approvals dataset (once per
 *                   dataset; see __gallery_approvals.php). Use with dataset: 'approvals_three' | 'approvals_done'
 *   paused: true    the two server switches for scheduled tasks and alert-triggered fixes read off for this
 *                   one screenshot (the cookie mp_gallery_paused; see screens_gallery_stubs.php)
 *   waitFor: '<css>' waits for that element before the screenshot (something a script builds after the page loads)
 *   holdTimers: true  the page's timers of two seconds or more do not fire, so a mark that is shown briefly
 *                   (the outline on a row a link points at) is still there when the screenshot is taken
 *   steps: [...]    what a person does on the page before the screenshot, in order, each one of
 *                   { fill: ['<css>', 'text'] }, { check: '<css>' }, { click: '<css>' } or
 *                   { submit: '<css>' } (a click that loads the next page). A filled form and the page a
 *                   form leads to can then be photographed, not only an empty one.
 *   own: true       gives the state a browser context of its own, so what its steps leave behind on the
 *                   server (a review in progress, say) cannot show up in another screen's picture
 * and `views: [...]` limits a state to some viewports. What was found is written to the manifest
 * (`shell`), so a missing mark or a panel without focus shows up as a fact, not only as a picture.
 */
const SCREEN_STATES = {
  'execution_review.php': [
    { state:'empty', query:'id={agent.online_windows}', roles:['admin'] },
    { state:'mixed-and-waiting', query:'id={agent.online_windows}', dataset:'review', roles:['admin'] },
    { state:'confirm-close', query:'id={agent.online_windows}', dataset:'review', roles:['admin'], own:true,
      steps:[{submit:'button:has-text("Close all that can be closed")'}] },
    { state:'confirm-cancel', query:'id={agent.online_windows}', dataset:'review', roles:['admin'], own:true,
      steps:[{submit:'button:has-text("Cancel all that were never sent")'}] },
    { state:'offline', query:'id={agent.offline_windows}', dataset:'review', roles:['admin'] },
    { state:'no-reading', query:'id={agent.mac}', dataset:'review', roles:['admin'] },
    { state:'no-restart', query:'id={agent.fs}', dataset:'review', roles:['admin'] },
    { state:'read-only', query:'id={agent.server}', dataset:'review', roles:['admin'] },
    { state:'after-close', query:'id={agent.online_windows}', reviewFlash:'closed', roles:['admin'], own:true },
    { state:'after-cancel', query:'id={agent.mac}', reviewFlash:'cancelled', roles:['admin'], own:true },
    { state:'new-wait', query:'id={agent.online_windows}', dataset:'review', reviewFlash:'waiting', roles:['admin'], own:true },
    { state:'picked-up', query:'id={agent.server}', dataset:'review', reviewFlash:'picked', roles:['admin'], own:true },
    { state:'restart-needed', query:'id={agent.fs}', dataset:'review', reviewFlash:'no_restart', roles:['admin'], own:true },
    { state:'reading-lost', query:'id={agent.offline_windows}', dataset:'review', reviewFlash:'no_reading', roles:['admin'], own:true },
    { state:'changed', query:'id={agent.online_windows}', dataset:'review', reviewFlash:'changed', roles:['admin'], own:true },
    { state:'access-changed', query:'id={agent.online_windows}', dataset:'review', reviewFlash:'access', roles:['admin'], own:true },
  ],
  'script_run_new.php': [
    { state:'choose-computers', query:'script=3&client=10', dataset:'approvals_done', prepare:'done', prepareRuns:true },
    { state:'review', query:'script=3&client=10', dataset:'approvals_done', prepare:'done', prepareRuns:true, roles:['admin'], own:true,
      steps:[{check:'[data-sr-choice]:first-child input[name="computers[]"]'},{submit:'[data-sr-selection] button.btn-primary'}] },
    // The last step presses the page's own button: a request the test builds itself would pass with a dead button.
    { state:'started', query:'script=3&client=10', dataset:'approvals_done', prepare:'done', prepareRuns:true, roles:['admin'], own:true,
      steps:[{check:'[data-sr-choice]:first-child input[name="computers[]"]'},{submit:'[data-sr-selection] button.btn-primary'},{submit:'[data-sr-create] button'}] },
  ],
  'script_run.php': [
    {state:'running',query:'id=1',dataset:'approvals_done',prepare:'done',prepareRuns:true},
    {state:'paused',query:'id=2',dataset:'approvals_done',prepare:'done',prepareRuns:true,roles:['admin']},
    {state:'finished-mixed',query:'id=3',dataset:'approvals_done',prepare:'done',prepareRuns:true,roles:['admin']},
    {state:'changed-version',query:'id=4',dataset:'approvals_done',prepare:'done',prepareRuns:true,roles:['admin']},
    {state:'latest-review',query:'id=4',dataset:'approvals_done',prepare:'done',prepareRuns:true,roles:['admin'],own:true,
      steps:[{submit:'[data-sr-latest] button'}]},
    {state:'pilot-review',query:'id=5',dataset:'approvals_done',prepare:'done',prepareRuns:true,roles:['admin']},
  ],
  'script_runs.php': [{state:'history',dataset:'approvals_done',prepare:'done',prepareRuns:true}],
  'script_run_output.php': [{state:'output',query:'id=1&computer={agent.online_windows}',dataset:'approvals_done',prepare:'done',prepareRuns:true}],
  // The shell's own states, over a screen that sits inside a rail group (Technician tools).
  'computers.php': [{ state: 'default' },
    { state: 'menu-open', open: 'menu', views: ['mobile-light'] },
    { state: 'search-open', open: 'search' },
    { state: 'search-typed', open: 'search', type: 'ca' },
    { state: 'menu-closed-by-escape', open: 'menu', escape: true, views: ['mobile-light'] },
    { state: 'search-closed-by-escape', open: 'search', type: 'ca', escape: true, views: ['desktop-light', 'mobile-light'] },
    // Search's second version (D10): a name and a part found from the top, one computer's second
    // level, and the list of keys from the rail's last item.
    { state: 'search-name-and-part', open: 'search', type: 'front run' },
    { state: 'search-client-part', open: 'search', type: 'cedar alerts', views: ['desktop-light', 'mobile-light'] },
    { state: 'search-second-level', open: 'search', type: 'front desk 1', keys: ['ArrowRight'] },
    { state: 'keyboard-shortcuts', click: '[data-mp-shortcuts-open]', views: ['desktop-light', 'desktop-dark'] }],
  // The computer page has many states. Each layout is drawn once in all three views; a variation of a
  // layout is drawn where it differs (one role, or light and phone only), so the page does not take a
  // fifth of the whole gallery's time.
  'agent.php': [
    { state:'old-commands', query:'id={agent.online_windows}', dataset:'review' },
    { state:'native-old-commands', query:'id={agent.mac}', dataset:'review' },
    ...[
      ['placeholder', 'online_windows', '[data-bd-panel-src]'],
      ['protected', 'online_windows', '[data-bd-protection] .tag-st-resolved'],
      ['offline', 'offline_windows', '[data-bd-why]:has-text("offline since")'],
      ['sophos', 'bd_sophos', '[data-bd-protection]:has-text("Sophos Endpoint Agent")'],
      ['consumer', 'bd_consumer', '[data-bd-protection]:has-text("a home product")'],
      ['no-antivirus', 'bd_no_av', '[data-bd-protection] strong:has-text("No antivirus seen")'],
      ['empty-list', 'bd_empty', '[data-bd-protection]:has-text("not known")'],
      ['failed', 'online_windows', '[data-bd-protection] .tag:has-text("Can\'t tell")'],
      ['load-failed', 'online_windows', '[data-bd-panel-src] button:has-text("Try again")'],
    ].map(([scenario, agent, waitFor]) => ({
      state: 'bitdefender-' + scenario, query: 'id={agent.' + agent + '}&tab=actions#bitdefender-deploy',
      connected: true, own: true, waitFor, roles: ['tech'], views: ['desktop-light', 'mobile-light'],
      bdFail: scenario === 'failed' ? '10' : null, holdTimers: scenario === 'placeholder',
    })),
    // Nobody knows how the installation ended; and a Bitdefender record that only shares the computer's name.
    { state: 'bitdefender-needs-check', query: 'id={agent.bd_no_av}&tab=actions#bitdefender-deploy', dataset: 'progress', connected: true, own: true,
      waitFor: 'input[value="bitdefender_not_installed"]', roles: ['tech'] },
    { state: 'bitdefender-same-name', query: 'id={agent.bd_other_av}&tab=actions#bitdefender-deploy', connected: true, own: true, bdSameName: '1003',
      waitFor: 'input[value="bitdefender_match_answer"]', roles: ['tech'] },
    // An administrator can also cut the computer off the network from there.
    { state: 'bitdefender-network', query: 'id={agent.online_windows}&tab=actions#bitdefender-network', connected: true, own: true,
      waitFor: '[data-bd-protection] .tag-st-resolved' },
    { state: 'online', query: 'id={agent.online_windows}' },
    { state: 'offline', query: 'id={agent.offline_windows}', roles: ['admin'] },
    { state: 'server-disk-full', query: 'id={agent.server}', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    { state: 'never-checked-in', query: 'id={agent.never}', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    // The page head by state: Connect when remote access is ready; otherwise the callout carries the next step
    { state: 'remote-ready', query: 'id={agent.remote_ready}', roles: ['admin'] },
    { state: 'run-a-tool-menu', query: 'id={agent.online_windows}', click: '[data-cp-menu] > summary', views: ['desktop-light', 'mobile-light'] },
    { state: 'more-actions-menu', query: 'id={agent.offline_windows}', click: '[data-cp-menu]:last-of-type > summary', views: ['desktop-light'] },
    // More actions with the terminal link (the live channel stands in as set up)
    { state: 'more-actions-terminal', query: 'id={agent.online_windows}', connected: true, click: '.cp-actions > details:last-of-type > summary', views: ['desktop-light'], roles: ['tech'] },
    { state: 'restart-chosen', query: 'id={agent.online_windows}', click: '[data-cp-restart]', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    // The five tabs: Run shows tools, a command, a saved script and recent commands; Details ends with the chart
    { state: 'updates-tab', query: 'id={agent.online_windows}&tab=software', roles: ['admin'] },
    { state: 'run-tab', query: 'id={agent.online_windows}&tab=actions' },
    { state: 'details-tab', query: 'id={agent.online_windows}&tab=details', roles: ['admin'] },
    { state: 'westy-tools-getting-ready', query: 'id={agent.online_windows}&tab=details', click: '#ws-panel-details summary:text-is("Advanced computer details")', roles: ['admin'], views: ['desktop-light'] },
    { state: 'westy-tools-blocked', query: 'id={agent.remote_ready}&tab=details', click: '#ws-panel-details summary:text-is("Advanced computer details")', roles: ['admin'], views: ['desktop-light'] },
    // The page's own confirmation dialog: an ordinary action, and one that cannot be undone
    { state: 'confirm-run-script', query: 'id={agent.online_windows}&tab=scripts', click: '#ws-panel-scripts form button', views: ['desktop-light'], roles: ['admin'] },
    { state: 'confirm-remove', query: 'id={agent.online_windows}&tab=details', openDetails: true, click: '#remove-computer form button', roles: ['admin'] },
    // Links from before the five tabs still open the right tab, at their section
    { state: 'old-link-scripts', query: 'id={agent.online_windows}&tab=scripts', views: ['desktop-light'], roles: ['admin'] },
    { state: 'old-link-performance', query: 'id={agent.online_windows}&tab=performance', views: ['desktop-light'], roles: ['admin'] },
    // Recent commands: a failed run, with its result open in the result panel
    { state: 'failed-script-run', query: 'id={agent.fs}&tab=console', click: '[data-job-result]', waitFor: '#qa-output-card:not([hidden]) #qa-out-when:not(:empty)', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    // Run tab: a tool that asks first (its question), and a result open beside the list (the gallery's data cannot run a tool)
    { state: 'tool-question', query: 'id={agent.online_windows}&tab=actions', click: '#qa-actions .tool-row:has-text("Restart the print spooler") .tool-run', waitFor: '#cp-confirm[open]', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    { state: 'result-beside-tools', query: 'id={agent.fs}&tab=actions', click: '[data-job-result]', waitFor: '#qa-output-card:not([hidden]) #qa-out-when:not(:empty)', roles: ['admin'] },
    { state: 'activity', query: 'id={agent.online_windows}&tab=timeline', roles: ['admin'] },   // no open alert: the block is absent
    // Open alerts on this computer: one unassigned, one being reviewed; then the row a link points at
    { state: 'open-alerts', query: 'id={agent.server}&tab=timeline', waitFor: '.oa-row', roles: ['admin'] },
    { state: 'alert-deep-link', query: 'id={agent.server}&tab=timeline#alert-{alert.server_open}', waitFor: '.oa-row.is-target', holdTimers: true, views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
  ],
  'native_device.php': [
    { state: 'mac', query: 'id={agent.mac}' },
    { state: 'linux', query: 'id={agent.linux}' },
    { state: 'mac-open-alert', query: 'id={agent.mac}&tab=activity', waitFor: '.oa-row' },
    { state: 'linux-activity', query: 'id={agent.linux}&tab=activity', waitFor: '[data-tl-list] .ws-tl-item' },      // no open alert: the block is absent
    // The same history as on the Windows page (P16 slice 4): a check the page names, opened from its row
    { state: 'mac-activity-result', query: 'id={agent.mac}&tab=activity&job={job.mac_check}#result-{job.mac_check}', waitFor: '[data-tl-list] .ws-tl-item', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
    // The question before Remove: the same dialog as on the Windows page (P16 slice 1)
    { state: 'confirm-remove', query: 'id={agent.mac}&tab=details', openDetails: true, click: 'form[data-cp-confirm] button', roles: ['admin'] },
    // The one computer head on a Mac (P16 slice 2): its "Run a tool" menu open
    { state: 'run-a-tool-menu', query: 'id={agent.mac}', click: '.cp-actions > details:first-of-type > summary', views: ['desktop-light', 'mobile-light'], roles: ['admin'] },
  ],
  // "connected": the same screen with its outside service stood in for locally (screens_gallery_stubs.php)
  // and the "connected" dataset (the full workspace plus UniFi). "default" keeps the not-set-up state.
  // Connect: not ready (no ID, password or launch link on the page), ready, and ready with the viewer help open
  'remote.php': [{ state: 'default', query: 'id={agent.online_windows}' }, { state: 'ready', query: 'id={agent.remote_ready}' },
    { state: 'ready-viewer-help', query: 'id={agent.remote_ready}', click: '.rc-viewer > summary', views: ['desktop-light'], roles: ['admin'] }],
  'terminal.php': [{ state: 'default' }, { state: 'connected', connected: true },
    // the address a computer's own page links to: that one computer, its button ready
    { state: 'connected-one-computer', query: '#computer-{agent.online_windows}', connected: true, waitFor: '[data-term-only]:not([hidden])', views: ['desktop-light', 'mobile-light'], roles: ['tech'] }],
  'automation_assistant.php': [{ state: 'default' }, { state: 'connected', connected: true }],
  // Updates: the plan form (its three steps, then with the safety settings open) and a plan row's More menu.
  // Updates: Status, Update plans and Update rules are three parts of the page, chosen by ?tab=.
  'patches.php': [{ state: 'default' }, { state: 'update-plans', query: 'tab=plans' }, { state: 'update-rules', query: 'tab=rules' },
    { state: 'updates-stopped', own: true, updateAction: 'stop', steps: [{ click: '#upd-stop-toggle' }] },
    { state: 'kb-blocked', own: true, updateAction: 'block',
      steps: [...blockForm, { click: '#upd-block-submit' }, { click: blockSummary }] },
    { state: 'block-form-open', own: true, roles: ['admin'], steps: blockForm },
    { state: 'new-plan', click: '#ro-add', roles: ['admin'] },
    { state: 'new-plan-safety-settings', steps: [{ click: '#ro-add' }, { click: '.upd-safety > summary' }], roles: ['admin'] },
    { state: 'plan-more-menu', query: 'tab=plans', waitFor: 'button.upd-more', click: 'button.upd-more', roles: ['admin'] }],
  'bitdefender_progress_view.php': [
    { state: 'installing', query: 'id={agent.bd_sophos}', dataset: 'progress', waitFor: '#bd-steps li.current' },
    { state: 'failed', query: 'id={agent.bd_consumer}', dataset: 'progress', waitFor: '#bd-steps li.failed' },
    { state: 'needs-check', query: 'id={agent.bd_no_av}', dataset: 'progress', waitFor: '#bd-steps li.current' },
  ],
  // Saved status: "full" holds none, "connected" one complete check, "progress" one where client 20 failed after an
  // earlier answer and its plan was never read. The page asks again when that is over 2 minutes old, so for its pictures
  // client 20 keeps failing.
  'bitdefender.php': [{ state: 'default' }, { state: 'connected', connected: true },
    { state: 'connected-no-js', connected: true, own: true, noJS: true, roles: ['tech'] },
    { state: 'connected-needs-a-look', query: 'tab=computers&state=look', connected: true, roles: ['tech'] },
    { state: 'connected-search', query: 'tab=computers&q=nothing-like-this', connected: true, roles: ['tech'] },
    { state: 'one-failed', dataset: 'progress', connected: true, own: true, bdFail: '20', roles: ['tech'] },
    { state: 'one-client-failed', query: 'tab=computers&client_id=20', dataset: 'progress', connected: true, own: true, bdFail: '20', roles: ['tech'] },
    { state: 'companies-off', connected: true, own: true, roles: ['tech'] },
    { state: 'connected-one-client', query: 'tab=computers&client_id=10', connected: true },
    { state: 'several-chosen', query: 'tab=computers&client_id=10', connected: true, roles: ['tech'],
      steps: [{ check: '[name="agent_ids[]"][value="1002"]' }, { check: '[name="agent_ids[]"][value="1003"]' }] },
    { state: 'what-milepost-can-do', query: 'tab=computers&client_id=10', connected: true, click: '.bd-abilities > summary', roles: ['tech'] },
    { state: 'installing', query: 'tab=computers&client_id=10', dataset: 'progress', connected: true, roles: ['tech'] },
    { state: 'unconnected-one-client', query: 'tab=computers&client_id=40', connected: true, roles: ['tech'] },
    { state: 'install-other-antivirus', query: 'client_id=10&agent_id={agent.bd_other_av}', connected: true, waitFor: '#client-installation form', roles: ['tech'] },
    { state: 'install-same-name', query: 'client_id=10&agent_id={agent.bd_other_av}', connected: true, own: true, bdSameName: '1003',
      waitFor: 'input[value="bitdefender_match_answer"]', roles: ['tech'] },
    { state: 'install-no-answer', query: 'client_id=10&agent_id={agent.bd_other_av}', connected: true, waitFor: '#client-installation button:has-text("Try again")', roles: ['tech'] },
    { state: 'threats', query: 'tab=threats', connected: true },
    { state: 'threats-one-client', query: 'tab=threats&client_id=10', connected: true, roles: ['tech'] },
    { state: 'threats-all-of-one-client', query: 'tab=threats&client_id=10&state=all', connected: true, roles: ['tech'] },
    { state: 'threats-none', query: 'tab=threats&client_id=20', connected: true, roles: ['tech'] },
    { state: 'threats-not-allowed', query: 'tab=threats&client_id=30', connected: true, roles: ['tech'] },
    { state: 'detections', query: 'tab=detections', connected: true },
    { state: 'detections-one-client', query: 'tab=detections&client_id=10', connected: true, roles: ['tech'] },
    { state: 'detections-none', query: 'tab=detections&client_id=20', connected: true, roles: ['tech'] },
    { state: 'detections-not-sending', query: 'tab=detections&client_id=20', dataset: 'progress', connected: true, roles: ['tech'] },
    { state: 'detections-company-suspended', query: 'tab=detections&client_id=30', connected: true, roles: ['tech'] },
    { state: 'detections-no-clients', query: 'tab=detections', dataset: 'empty', connected: true, roles: ['tech'] },
    { state: 'connected-packages', query: 'tab=products', connected: true },
    { state: 'connected-client-packages', query: 'tab=products&client_id=10', connected: true, roles: ['tech'] },
    { state: 'connected-history', query: 'tab=deployments', dataset: 'progress', connected: true, roles: ['tech'] },
    { state: 'connected-licenses', query: 'tab=billing', connected: true, roles: ['tech'] },
    { state: 'setup-all-clients', query: 'tab=setup', connected: true, roles: ['admin'] },
    { state: 'setup-connected-client', query: 'tab=setup&client_id=10', connected: true },
    { state: 'setup-new-client', query: 'tab=setup&client_id=40', connected: true, roles: ['admin'] },
    { state: 'setup-plan-failed', query: 'tab=setup&client_id=20', dataset: 'progress', connected: true, roles: ['admin'] }],
  // Computers that can be installed on together, one with an agent that is too old, and a server that has to be installed on by itself.
  'bitdefender_group.php': [{ state: 'review', connected: true, roles: ['tech'],
    query: 'client_id=10&' + ['bd_sophos', 'bd_other_av', 'bd_consumer', 'bd_no_av', 'server'].map((name) => 'agent_ids%5B%5D={agent.' + name + '}').join('&') }],
  'bitdefender_review.php': [{ state: 'live', query: 'client_id=10&agent_id={agent.bd_other_av}', connected: true, roles: ['tech'] }],
  // Made-up incidents of client 10 (mp_gallery_bitdefender_incidents() in screens_gallery_stubs.php), and one that is gone.
  'bitdefender_threat.php': [{ state: 'how-it-unfolded', query: 'client_id=10&incident=inc_00000000000000000000000000000001', connected: true, waitFor: '.bd-unfold', roles: ['tech'] },
    { state: 'several-computers', query: 'client_id=10&incident=inc_00000000000000000000000000000002', connected: true, waitFor: '.bd-unfold', roles: ['tech'] },
    { state: 'gone', query: 'client_id=10&incident=inc_00000000000000000000000000000009', connected: true, waitFor: '#bd-threat [role="status"]', roles: ['tech'] },
    { state: 'set-off-by-our-agent', query: 'client_id=10&incident=inc_00000000000000000000000000000006', connected: true, waitFor: 'a[href^="bitdefender_exclude.php"]', roles: ['admin'] },
    { state: 'antivirus-on-our-agent', query: 'client_id=10&incident=inc_00000000000000000000000000000007', connected: true, waitFor: '#bd-threat a[href="bitdefender_exclusions.php"]', roles: ['admin'] }],
  // What the seed asked Bitdefender for decides whether a computer is cut off (mp_gallery_bitdefender_control() in screens_gallery_stubs.php).
  'bitdefender_isolate.php': [{ state: 'not-cut-off', query: 'id={agent.online_windows}', connected: true, waitFor: '#bd-do-isolate', roles: ['admin'] },
    { state: 'server', query: 'id={agent.fs}', connected: true, waitFor: '#bd-typed-name', roles: ['admin'] },
    { state: 'cut-off', query: 'id={agent.cut_off}', connected: true, waitFor: '#bd-isolation .bd-facts' },
    { state: 'on-its-way', query: 'id={agent.being_cut_off}', connected: true, waitFor: '#bd-isolation .tag-running', roles: ['admin'] },
    { state: 'not-linked', query: 'id={agent.not_linked}', connected: true, roles: ['admin'] },
    { state: 'no-js', query: 'id={agent.online_windows}', connected: true, own: true, noJS: true, roles: ['admin'] },
    { state: 'no-js-state', query: 'id={agent.online_windows}&live=1', connected: true, own: true, noJS: true, roles: ['admin'] }],
  'bitdefender_agent.php': [{ state: 'ready', query: 'id={agent.online_windows}', connected: true, waitFor: '#bd-modules', roles: ['admin'] },
    { state: 'server', query: 'id={agent.fs}', connected: true, waitFor: '#bd-modules', roles: ['admin'] },
    { state: 'not-linked', query: 'id={agent.not_linked}', connected: true, roles: ['admin'] }],
  'bitdefender_exclude.php': [{ state: 'several-clients', query: 'client_id=10&incident=inc_00000000000000000000000000000006', connected: true, roles: ['admin'] },
    { state: 'no-js', query: 'client_id=10&incident=inc_00000000000000000000000000000006', connected: true, own: true, noJS: true, roles: ['admin'] }],
  'bitdefender_exclusions.php': [{ state: 'ours-and-others', connected: true, waitFor: '#bd-exclusions article' },
    { state: 'before-removing', connected: true, waitFor: '#bd-exclusions details', click: '#bd-exclusions details > summary', roles: ['admin'] },
    { state: 'none', connected: true, own: true, bdRules: 'none', waitFor: '#bd-exclusions .bd-empty', roles: ['admin'] },
    { state: 'no-answer', connected: true, own: true, bdRules: 'fail', waitFor: '#bd-exclusions [role="alert"]', roles: ['admin'] },
    { state: 'no-js', connected: true, own: true, noJS: true, roles: ['admin'] },
    { state: 'no-js-list', query: 'live=1', connected: true, own: true, noJS: true, roles: ['admin'] }],
  'unifi_account.php': [{ state: 'default' }, { state: 'connected', connected: true }],
  // A newly provisioned MSP that is still in onboarding, signed in through 8 West ID (a gallery-signed token).
  // Get set up at every point of the first-run path, each a different new MSP.
  'onboarding.php': [{ state: 'first-sign-in-nothing-set-up', sso: 'msp-new', roles: ['admin'] },
    { state: 'msp-in-onboarding', sso: 'msp-admin', roles: ['admin'] },
    { state: 'waiting-for-first-computer', sso: 'msp-waiting', roles: ['admin'] },
    { state: 'first-computer-reporting', sso: 'msp-reporting', roles: ['admin'] }],
  // Home for a new MSP that set the path aside: the reminder, and the same route in Start here.
  'index.php': [{ state: 'default' }, { state: 'new-msp-setup-set-aside', sso: 'msp-admin', roles: ['admin'] },
    // Home for a brand-new MSP that has done nothing yet: it opens (no redirect), with the same route.
    { state: 'brand-new-msp', sso: 'msp-new', roles: ['admin'] },
    // Finished the intro, then opened Home: Home opens (it never redirects) and offers "Continue the tour".
    { state: 'tour-finished-then-home', sso: 'msp-tour', roles: ['admin'] }],
  'policy_preview.php': [{ state: 'default', query: 'agent_id={agent.server}' }, { state: 'a-workstation', query: 'agent_id={agent.online_windows}' }, { state: 'pick-a-computer' }],
  'hardware_outcome.php': [{ state: 'default', query: 'id={agent.online_windows}' }],
  'client.php': [{ state: 'default', query: 'id=10' },
    { state: 'setup-link-and-no-computer', query: 'id=60', sso: 'msp-waiting', roles: ['admin'] }],
  'client_report.php': [{ state: 'default', query: 'id=10' }],
  'client_autonomy.php': [{ state: 'default', query: 'id=10' }],
  'customer_monitoring.php': [{ state: 'default', query: 'id=10' }],
  'unifi_network.php': [{ state: 'default', query: 'id=30' }, { state: 'connected', query: 'id=30', connected: true }],
  // All devices (administrators only): one client's computers, LAN scan and SNMP devices merged into one
  // list; the same with UniFi's saved inventory joined in; and a new MSP's client with nothing seen yet.
  'network_inventory.php': [{ state: 'default', query: 'id=10' },
    { state: 'connected-with-unifi', query: 'id=30', connected: true },
    { state: 'no-devices-yet', query: 'id=60', sso: 'msp-waiting', roles: ['admin'] }],
  // Device scan (administrators only): one client's page, which the gallery otherwise opened with no client (404).
  'network_device_scan.php': [{ state: 'default', query: 'id=10' }],
  'network_topology.php': [{ state: 'default', query: 'id=30' }],
  // The clinic's saved edits belong only to these two captures. Probe both roles as usual.
  'network_map_designer.php': [{ state: 'default', query: 'id=40' }],
  'network_map_view.php': [{ state: 'default', query: 'id=40' }],
  // The automatic network map: LLDP links, agents and scans (default); LLDP and UniFi together; UniFi
  // uplinks where the saved switches report LLDP unsupported; neither UniFi nor LLDP links (only
  // inferred ones from the network scan's gateway); and the legend's "Show all" opened.
  'network_integrations.php': [{ state: 'default', query: 'id=30' },
    { state: 'map-lldp-and-unifi', query: 'id=30', connected: true },
    { state: 'map-unifi-links-lldp-unsupported', query: 'id=20', connected: true },
    { state: 'map-neither-unifi-nor-lldp', query: 'id=10' },
    { state: 'map-legend-show-all', query: 'id=30', connected: true, click: 'details.nm-legend-all > summary' }],
  // Team with someone removed: the list under "Removed people", opened.
  // Platform operations with one MSP's Manage menu open (the second row: the house workspace has none).
  'tenants.php': [{ state: 'default' }, { state: 'manage-open', click: 'table.tenants-grid > tbody > tr:nth-child(2) details.platform-manage > summary', roles: ['admin'] }],
  'users.php': [{ state: 'default' }, { state: 'removed-people-open', click: 'details[data-users-removed] > summary', roles: ['admin'] },
    // one person's Manage menu, open (the second person: your own row has no menu)
    { state: 'manage-open', click: 'table.users-grid > tbody > tr:nth-child(2) [data-users-manage] > summary', roles: ['admin'] }],
  // Add a client on the first-run path, as a new MSP with no client yet: the form as it opens, filled
  // in, and the review it leads to. Nothing is added: the review is not confirmed.
  'clients.php': [{ state: 'default' }, { state: 'add-client', query: 'add=1' },
    { state: 'add-client-empty', query: 'onboarding=1', sso: 'msp-new', roles: ['admin'] },
    { state: 'add-client-filled', query: 'onboarding=1', sso: 'msp-new', roles: ['admin'],
      steps: [{ fill: ['#customer-name', 'Harbor Dental'] }, { fill: ['#customer-report-email', 'office@harbor-dental.example.test'] }] },
    // Only the house administrator has the separate first-owner address under More options.
    { state: 'add-client-more-options', query: 'add=1&onboarding=1', sso: 'house-admin', roles: ['admin'],
      steps: [{ fill: ['#customer-name', 'Harbor Dental'] }, { fill: ['#customer-report-email', 'office@harbor-dental.example.test'] }, { click: '#customer-more-options > summary' }] },
    { state: 'add-client-review', query: 'onboarding=1', sso: 'msp-new', roles: ['admin'], own: true,
      steps: [{ fill: ['#customer-name', 'Harbor Dental'] }, { fill: ['#customer-report-email', 'office@harbor-dental.example.test'] }, { submit: '#customer-onboarding-form button.btn-primary' }] }],
  // Step 3 of Add a computer on the first-run path: waiting, checking after the person pressed "Keep
  // checking for me" (the page asks its yes-or-no question and stays as it is), the first computer
  // reporting, and the "It didn't show up?" help open. Technical details stays closed in every one of
  // them: it holds the setup link. (The links here belong to made-up MSPs and are made-up words.)
  'deploy.php': [{ state: 'default' },
    { state: 'step-3-waiting', query: 'resume=60&onboarding=1', sso: 'msp-waiting', roles: ['admin'] },
    { state: 'step-3-checking', query: 'resume=60&onboarding=1', sso: 'msp-waiting', roles: ['admin'], waitFor: '[data-setup-check-toggle]:not([hidden])', click: '[data-setup-check-toggle]' },
    { state: 'step-3-first-computer-reporting', query: 'resume=70&onboarding=1', sso: 'msp-reporting', roles: ['admin'] },
    { state: 'step-3-not-showing-help', query: 'resume=60&onboarding=1', sso: 'msp-waiting', roles: ['admin'], click: 'details.setup-not-showing > summary' },
    // P7: the Many computers tab on the same link, and the Setup links list with one row's Manage menu open.
    { state: 'step-3-many-computers', query: 'resume=60&onboarding=1', sso: 'msp-waiting', roles: ['admin'], click: '[data-setup-target="many"]' },
    { state: 'setup-links-manage-open', roles: ['admin'], click: 'details.setup-link-manage > summary' }],
  // The Audit trail in plain words: a 90-day window (every made-up entry), one entry's stored values opened,
  // and a filter that matches nothing.
  'audit_trail.php': [{ state: 'default' },
    { state: '90-days-details-open', query: 'days=90', roles: ['admin'], click: 'details.audit-more > summary' },
    { state: 'no-match', query: 'days=1&action=archive', roles: ['admin'] }],
  'westy_diag.php': [{ state: 'report', query: 'session=1' }, { state: 'report-connected', query: 'session=1', connected: true }],
  'westy_queue.php': [{ state: 'awaiting-approval', query: 'id=7e57a11e-0b5e-4c1a-9d2e-00000000a11e' }],
  'compliance_pack.php': [{ state: 'default', query: 'id=10' }],
  'suite_customer_metadata.php': [{ state: 'default', query: 'customer_id={client10.customer_id}' },
    { state: '8west-id-sign-in', query: 'customer_id={client10.customer_id}', sso: 'house-admin', roles: ['admin'] }],
  'mobile_devices.php': [{ state: 'default' }, { state: 'clinic', query: 'client=40' },
    { state: 'connected', connected: true }, { state: 'connected-clinic', query: 'client=40', connected: true }],
  'security.php': [{ state: 'default' }, { state: 'connected', connected: true }],
  'work_queue.php': [{ state: 'default' }, { state: 'row-menu', click: '#wq-table .attention-menu > summary' },
    // the last row that has a menu: the panel must not be clipped by the card or the page
    { state: 'row-menu-last', click: '#wq-table tbody tr:nth-last-child(1 of :has(.attention-menu)) .attention-menu > summary' }],
  'alerts.php': [{ state: 'default' }, { state: 'row-menu', click: '#alerts-body .attention-menu > summary' },
    { state: 'row-menu-last', click: '#alerts-body tr:last-child .attention-menu > summary' }],
  // Scripts and fixes: the four tabs, the forms behind the "New" buttons, and the statuses a row can have.
  // "approved" uses the dataset where every item is approved for the version it has, so rows read On and Off;
  // "paused-by-server" is the same with both server switches off.
  'automation.php': [{ state: 'default' },
    { state: 'approved', dataset: 'approvals_done', prepare: 'done' },
    { state: 'paused-by-server', dataset: 'approvals_done', prepare: 'done', paused: true },
    { state: 'administrator-details', paused: true, click: 'a[data-open="sec-switches"]' },   // the callout's link, followed in the page
    { state: 'new-scheduled-task', query: 'new=schedule', roles: ['admin'] },                  // as the server opens it
    { state: 'new-alert-triggered-fix', click: 'a[data-new="au"]', roles: ['admin'] },        // as the button opens it
    { state: 'safety-limits-open', click: '#automation-1 .fx-limits > summary' },
    { state: 'fix-library', query: 'tab=library' },
    // The shared in-page confirm dialog (assets/js/confirm.js) open, asking before a script is deleted.
    { state: 'delete-script-confirm', query: 'tab=library', roles: ['admin'],
      click: '[data-tab-panel="library"] form[data-confirm] button.btn-danger', waitFor: '#mp-confirm[open]' },
    { state: 'new-script', query: 'tab=library&new=script', roles: ['admin'] },
    { state: 'activity', query: 'tab=activity' },
    { state: 'activity-from-a-link', query: 'from=guide#sec-activity' },                          // a link to a place on another tab
    { state: 'safety-checks', query: 'tab=safety' }],
  // The inbox. "default" is the full workspace, where nothing has a decision for its current version.
  // The other states use two copies of it in which the gallery has recorded real decisions.
  'automation_approvals.php': [{ state: 'default' },
    { state: 'three-waiting', dataset: 'approvals_three', prepare: 'three' },
    { state: 'reject-reason-open', dataset: 'approvals_three', prepare: 'three', click: '#schedule-1 .ap-reject > summary' },
    { state: 'long-script', dataset: 'approvals_three', prepare: 'three', query: 'focus=script-9' },
    { state: 'approved-tab', dataset: 'approvals_three', prepare: 'three', query: 'tab=approved' },
    { state: 'rejected-tab', dataset: 'approvals_three', prepare: 'three', query: 'tab=rejected' },
    { state: 'opened-from-approved', dataset: 'approvals_three', prepare: 'three', query: 'tab=approved&focus=script-1' },
    { state: 'nothing-waiting', dataset: 'approvals_done', prepare: 'done' }],
  // Item 26: public entry pages, including generic errors and the post-setup sign-in notice.
  'login.php': [{ state: 'default' }, { state: 'account-created', query: 'setup=done' },
    { state: 'password-refused', own: true, steps: [
      { fill: ['input[name="username"]', 'not-signed-in@example.test'] },
      { fill: ['input[name="password"]', 'deliberately-incorrect'] }, { submit: 'button[type="submit"]' }] }],
  'password_reset.php': [{ state: 'default' },
    { state: 'request-sent', own: true, steps: [
      { fill: ['input[name="email"]', 'not-signed-in@example.test'] }, { submit: 'button[type="submit"]' }] }],
  'setup.php': [{ state: 'already-finished' }],
  // Retain the no-link refusal screenshots and also exercise both valid setup-status answers.
  'setup_status.php': [{ state: 'default' },
    { state: 'waiting', query: 'link=60', sso: 'msp-waiting', roles: ['admin'] },
    { state: 'first-computer', query: 'link=70', sso: 'msp-reporting', roles: ['admin'] }],
  // Item 25: unavailable house workspace, refused technician, and the enrolled MSP's logo previews.
  'branding.php': [{ state: 'default', roles: ['admin'] },
    { state: 'technician-refused', roles: ['tech'] },
    { state: 'logo-previews', sso: 'msp-new', roles: ['admin'] }],
  // Item 31: the stored mix of enabled/restricted capabilities and the unchanged administrator boundary.
  'westy_settings.php': [{ state: 'stored-capabilities', roles: ['admin'] },
    { state: 'technician-refused', roles: ['tech'] }],
};

/** Extra datasets: [screen, dataset, state]. */
// Item 32: the tile opens the complete pending-client list using only Home's existing data.
SCREEN_STATES['index.php'].push(
  { state: 'pending-clients', click: '[data-home-tile="setups"]' },
  { state: 'pending-first-connection', sso: 'msp-waiting', roles: ['admin'], click: '[data-home-tile="setups"]' }
);

// Item 33: triage filters, footer guidance, and the separate administrator settings row.
SCREEN_STATES['alerts.php'].push(
  { state: 'filtered-computer', steps: [{ fill: ['#alert-search', 'Practice server'] }] },
  { state: 'how-alerts-work', click: '.alerts-explainer > summary' },
  { state: 'alert-rules', click: '#alert-settings-open', roles: ['admin'] },
  { state: 'quiet-hours', steps: [{ click: '#alert-settings-open' }, { click: '#section-tabs [data-section="windows"]' }], roles: ['admin'] },
  // A computer alert and a network incident ticked: the bar, its counts and the network note.
  { state: 'rows-ticked', steps: [{ check: '#alerts-body tr:first-child .alert-pick' }, { check: '#alerts-body .alert-pick[value^="network"]' }] },
  // On a phone: what waits behind the bar's More (Pause and Select all)
  { state: 'rows-ticked-more', steps: [{ check: '#alerts-body tr:first-child .alert-pick' }, { click: '#alert-bulk-more-toggle' }], views: ['mobile-light'] },
  // The question before a bulk change: the page's own dialog, here for Mark resolved on two ticked alerts.
  { state: 'bulk-confirm', steps: [{ check: '#alerts-body tr:nth-child(1) .alert-pick' }, { check: '#alerts-body tr:nth-child(2) .alert-pick' }, { click: '#alert-bulk-resolve' }] }
);

const DATASET_STATES = [
  ['index.php', 'empty', 'empty-workspace'],
  ['clients.php', 'empty', 'empty-workspace'],
  ['computers.php', 'empty', 'empty-workspace'],
  ['work_queue.php', 'empty', 'empty-workspace'],
  ['automation.php', 'empty', 'empty-workspace'],
  ['index.php', 'first_run', 'first-run'],
  ['deploy.php', 'first_run', 'first-run'],
  ['setup.php', 'fresh_install', 'fresh-install'],
];

const log = (...a) => console.log('[gallery]', ...a);
const parent = await realpath(os.tmpdir());
const root = await mkdtemp(path.join(parent, 'mp-screens-gallery-'));
let server = null;
let browser = null;
let serverLog = '';

function runPhp(args, opts = {}) {
  const r = spawnSync(PHP, args, { encoding: 'utf8', ...opts });
  if (r.status !== 0) throw new Error(`php ${args.join(' ')} failed (${r.status}):\n${r.stdout}\n${r.stderr}`);
  return r.stdout;
}

async function prepareCopy() {
  for (const dir of ['lib', 'public', 'resources']) {
    await cp(path.join(PORTAL, dir), path.join(root, dir), { recursive: true });
  }
  await mkdir(path.join(root, 'config'));
  await mkdir(path.join(root, 'data'));
  await mkdir(path.join(root, 'gallery'));
  await mkdir(path.join(root, 'logs'));
  await copyFile(path.join(PORTAL, 'config', 'config.sample.php'), path.join(root, 'config', 'config.sample.php'));
  await copyFile(path.join(PORTAL, 'tests', 'screens_gallery_db.php'), path.join(root, 'gallery', 'db.php'));
  await copyFile(path.join(PORTAL, 'tests', 'screens_gallery_stubs.php'), path.join(root, 'gallery', 'stubs.php'));
  await copyFile(path.join(PORTAL, 'tests', 'bitdefender_action_fixture.php'), path.join(root, 'gallery', 'bitdefender_action_fixture.php'));
  await copyFile(path.join(PORTAL, 'tests', 'script_run_gallery_seed.php'), path.join(root, 'gallery', 'script_run_seed.php'));
  await writeFile(path.join(root, 'public', '__gallery_script_runs.php'), `<?php define('MP_SCRIPT_RUN_GALLERY_COPY',true); require __DIR__.'/../gallery/script_run_seed.php';`);
  // Each stubbed function is renamed in the COPY's lib file so the stand-in can take its name.
  const stubs = JSON.parse(runPhp(['-r', "require $argv[1]; echo json_encode(MP_GALLERY_STUBS);", path.join(PORTAL, 'tests', 'screens_gallery_stubs.php')]));
  for (const [rel, names] of Object.entries(stubs)) {
    const file = path.join(root, ...rel.split('/'));
    let src = await readFile(file, 'utf8');
    for (const name of names) {
      const re = new RegExp('\\bfunction\\s+' + name + '\\s*\\(', 'g');
      const hits = src.match(re) || [];
      if (hits.length !== 1) throw new Error(`${rel} should define ${name} once (found ${hits.length}); update screens_gallery_stubs.php`);
      src = src.replace(re, `function mp_gallery_real_${name}(`);
    }
    await writeFile(file, src);
  }
  // Production's .user.ini sends errors to a server path; the copy logs to its own file instead.
  await rm(path.join(root, 'public', '.user.ini'), { force: true });

  // db() → the gallery SQLite file for the dataset this browser context asked for.
  const bootstrapFile = path.join(root, 'lib', 'bootstrap.php');
  const bootstrap = await readFile(bootstrapFile, 'utf8');
  const signature = /function db\(\): PDO\s*\{/;
  if (!signature.test(bootstrap)) throw new Error('lib/bootstrap.php no longer defines db() as expected; update screens_gallery.mjs');
  await writeFile(bootstrapFile, bootstrap.replace(signature, 'function mp_gallery_unused_mysql_db(): PDO\n{') + `
// ── screens gallery (temporary copy only) ──
require_once APP_ROOT . '/gallery/db.php';
require_once APP_ROOT . '/gallery/stubs.php';
// No request leaves the machine through PHP's http/https stream wrappers: they all go to a dead proxy.
stream_context_set_default(['http' => ['proxy' => 'tcp://127.0.0.1:9', 'request_fulluri' => true, 'timeout' => 2]]);
function db(): PDO
{
    static $pdo = [];
    $set = (string)($_COOKIE['mp_gallery_dataset'] ?? 'full');
    if (!in_array($set, ['full', 'connected', 'empty', 'first_run', 'fresh_install', 'approvals_three', 'approvals_done', 'review', 'progress'], true)) $set = 'full';
    return $pdo[$set] ??= mp_gallery_pdo(APP_ROOT . '/data/' . $set . '.sqlite', APP_ROOT . '/data/information_schema.sqlite');
}
`);

  // Throwaway config: the sample config, features on, every outside service unreachable. Random keys
  // are made per run and written next to the copy's config only.
  const on = { enabled: true };
  const randomKey = (encoding = 'hex') => randomBytes(32).toString(encoding);
  const overrides = {
    db: { host: 'gallery-sqlite.invalid', name: 'gallery', user: 'gallery', pass: '', charset: 'utf8mb4' },
    app_secret: randomKey(),
    installer_delivery: { mode: 'immutable' },
    service_secret: randomKey(),
    base_url: BASE,
    force_https: false,
    tenancy: { mode: 'pool' },
    realtime: { enabled: false },
    // 8 West ID sign-in works only with tokens the gallery itself signs (see suiteToken()).
    suite_sso: { enabled: true, issuer: SUITE_ISSUER, sso_secret: SUITE_SECRET, authorization_feed_secret: randomKey(),
      token_algorithms: ['HS256'], revocation_url: SUITE_ISSUER + '/suite-revocations.php', mfa_policy_mode: 'report',
      revocation_cache_path: path.join(root, 'logs', 'suite-revocations.json').replace(/\\/g, '/') },
    alerts: on, patch: on, winget: on, lan_discovery: on,
    unifi_network: { enabled: true, credential_master_key_b64: randomKey('base64') },
    automation: { enabled: true, scheduled_enabled: true },
    script_runs: { enabled: true },
    tools: on, terminal: on, vuln: on, compliance: on,
    mac_agent: on, linux_agent: on,
    network_snmp: { discovery_enabled: true, polling_enabled: true, interfaces_enabled: true, lldp_topology_enabled: true,
      allow_v2c: true, alerts_enabled: true, rules_enabled: true, credential_master_key_b64: randomKey('base64') },
    westy_queue: on, westy_workflow: on,
    // Westy and the script assistant answer from the portal's built-in test provider, never a real model.
    ai: { enabled: true, provider: 'stub', allow_stub: true, api_key: '' },
    // Bitdefender pages read the gateway at an unreachable address, so they show their real "cannot reach" states.
    security_gateway: { enabled: true, base_url: 'https://gallery-blocked.invalid', key_id: 'gallery-reader', hmac_secret: randomKey(), tenant_slugs: ['8west'], timeout_seconds: 1,
      customer_companies_enabled: true, customer_tenant_slugs: ['8west'],
      deploy_enabled: true, deploy_key_id: 'gallery-packages', deploy_hmac_secret: randomKey(),
      customer_mapping_enabled: true, customer_mapping_key_id: 'gallery-companies', customer_mapping_hmac_secret: randomKey(),
      customer_provisioning_enabled: true, customer_provisioning_key_id: 'gallery-creations', customer_provisioning_hmac_secret: randomKey(),
      customer_auto_provision_enabled: true, customer_incidents_enabled: true, customer_events_enabled: true,
      customer_actions_key_id: 'gallery-changes', customer_actions_hmac_secret: randomKey(), customer_isolation_enabled: true, customer_exclusions_enabled: true,
      customer_modules_enabled: true, customer_uninstall_enabled: true, customer_logs_enabled: true },
  };
  await writeFile(path.join(root, 'config', 'gallery-overrides.json'), JSON.stringify(overrides, null, 2));
  await writeFile(path.join(root, 'config', 'config.php'), `<?php
$c = require __DIR__ . '/config.sample.php';
// Every absolute URL in the sample becomes unreachable: nothing the copy does can reach a real host.
array_walk_recursive($c, static function (&$v): void {
    if (is_string($v) && preg_match('~^(https?|wss?)://~i', $v)) $v = preg_replace('~^((?:https?|wss?)://)[^/]+~i', '$1gallery-blocked.invalid', $v);
});
$overrides = json_decode((string)file_get_contents(__DIR__ . '/gallery-overrides.json'), true, 32, JSON_THROW_ON_ERROR);
if (($_COOKIE['mp_gallery_setup'] ?? '') !== '1') {
    unset($overrides['security_gateway']['deploy_enabled'], $overrides['security_gateway']['customer_companies_enabled']); // and with it mapping and creating
}
if (isset($_COOKIE['mp_gallery_companies_off'])) $overrides['security_gateway']['customer_companies_enabled'] = false;
return array_replace_recursive($c, $overrides);
`);

  // Decisions for the Automation Approvals inbox states (the copy's public folder; never in the repo tree).
  // An item is approved only for the exact version it has, so a seeded decision with a made-up version is
  // "changed since approval". This records decisions against each item's real current version, read the
  // way the page reads it, and only in the two approvals datasets, so every other screen keeps "full".
  await writeFile(path.join(root, 'public', '__gallery_approvals.php'), `<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/scripts.php';
require_once __DIR__ . '/../lib/automation.php';
require_once __DIR__ . '/../lib/automation_approval.php';
require_once __DIR__ . '/../lib/ai.php';
$user = require_admin();
$set = (string)($_GET['set'] ?? '');
header('Content-Type: text/plain; charset=utf-8');
if (!in_array($set, ['three', 'done'], true) || (string)($_COOKIE['mp_gallery_dataset'] ?? '') !== 'approvals_' . $set) { http_response_code(400); exit('wrong dataset for this set'); }
$pdo = db();
$seen = $pdo->prepare('SELECT COUNT(*) FROM automation_approval_decisions WHERE note LIKE ?');
$seen->execute(['Gallery:%']);
if ((int)$seen->fetchColumn() > 0) exit('already recorded');
$waiting  = $set === 'three' ? ['script-9', 'schedule-1', 'automation-2'] : [];
$rejected = $set === 'three' ? ['automation-3' => 'It deletes browser profiles that people may still need.'] : [];
$n = 0;
$record = static function (string $kind, int $id, string $version, string $decision, string $note) use ($pdo, $user, &$n): void {
    if (preg_match('/^[0-9a-f]{64}$/', $version) !== 1) throw new RuntimeException("no current version for $kind $id");
    $pdo->prepare('INSERT INTO automation_approval_decisions (tenant_id, subject_type, subject_id, fingerprint, decision, note, decided_by, decided_at) VALUES (?,?,?,?,?,?,?,?)')
        ->execute([(int)$user['tenant_id'], $kind, $id, $version, $decision, 'Gallery: ' . $note, (int)$user['id'], gmdate('Y-m-d H:i:s', time() - 3600 * (5 + $n++))]);
};
$a = ai_assistant_review_context();
$record('assistant', MP_ASSISTANT_SUBJECT_ID, (string)$a['fingerprint'], 'approved', 'Checked the provider, the model and the instructions.');
foreach (['script' => scripts_list(), 'schedule' => schedules_list(), 'automation' => automations_list()] as $kind => $rows) {
    foreach ($rows as $row) {
        $id = (int)$row['id'];
        $key = $kind . '-' . $id;
        if (in_array($key, $waiting, true)) continue;
        $ctx = automation_approval_review_context($kind, $id);
        if (isset($rejected[$key])) $record($kind, $id, (string)$ctx['fingerprint'], 'rejected', $rejected[$key]);
        else $record($kind, $id, (string)$ctx['fingerprint'], 'approved', 'Read the script and checked where it applies.');
    }
}
echo 'recorded ' . $n;
`);

  // The background check of the Protection pages, run for real against the stand-in Gateway (the copy's public folder;
  // never in the repo tree). With the cookie mp_gallery_bd_fail it asks about that client once more, and fails.
  await writeFile(path.join(root, 'public', '__gallery_bitdefender.php'), `<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';
require_once __DIR__ . '/../lib/bitdefender_saved_refresh.php';
require_once __DIR__ . '/../lib/bitdefender_saved_software.php';
header('Content-Type: application/json');
echo json_encode(tenant_scope(1, static function (): array {
    $fail = (int)($_COOKIE['mp_gallery_bd_fail'] ?? 0);
    if ($fail > 0) mp_bd_saved_ask_again(db(), $fail, ['computers']);
    else mp_bd_software_refresh(db(), 500);
    return mp_bd_saved_pass(db(), '8west', cfg('security_gateway'), hrtime(true) + 3600 * 1_000_000_000, null, null, static fn(int $ns) => null);
}));
`);

  // Synthetic sign-in for the seeded people only (the copy's public folder; never in the repo tree).
  await writeFile(path.join(root, 'public', '__gallery_signin.php'), `<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bootstrap.php';
require_once __DIR__ . '/../lib/auth.php';
// ?who=<name>: one of the made-up 8 West ID people (a new MSP's administrator cannot sign in with a
// local password). The token is signed with this run's random key for an unreachable issuer, so it is
// worth nothing anywhere else. It lets a person open each point of the first-run path by hand.
$who = (string)($_GET['who'] ?? '');
if ($who !== '') {
    $tokens = json_decode('${JSON.stringify(Object.fromEntries(Object.keys(SUITE_PEOPLE).map((w) => [w, suiteToken(w)])))}', true);
    if (!is_array($tokens) || !isset($tokens[$who])) { http_response_code(400); exit('unknown gallery user'); }
    setcookie('ewid_token', (string)$tokens[$who], ['path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
    header('Content-Type: text/plain; charset=utf-8');
    exit('signed in');
}
$uid = (int)($_GET['uid'] ?? 0);
if (!in_array($uid, [${Object.values(ROLES).join(', ')}], true)) { http_response_code(400); exit('unknown gallery user'); }
session_start_secure();
session_regenerate_id(true);
$_SESSION = ['uid' => $uid, 'auth_origin' => 'local'];
// Gallery-only one-request messages. No form confirmation, database changes or command records.
$review = $_GET['reviewFlash'] ?? '';
$device = (int)($_GET['device'] ?? 0);
if ($uid===1 && $device>0 && in_array($review,['closed','cancelled','waiting','picked','no_restart','no_reading','changed','access'],true)) {
    $count = match ($review) { 'closed'=>2, 'cancelled'=>5, default=>1 };
    $_SESSION['execution_results']['1-1-'.$device] = ['results'=>array_fill(0,$count,$review),'labels'=>[]];
}
header('Content-Type: text/plain; charset=utf-8');
echo 'signed in';
`);
}

async function buildData() {
  const report = JSON.parse(runPhp([path.join(root, 'gallery', 'db.php'), 'build', PORTAL, path.join(root, 'data', 'schema.sqlite'), path.join(root, 'data', 'information_schema.sqlite')]));
  log(`schema: ${report.tables} tables${report.notes.length ? `, notes: ${report.notes.join('; ')}` : ''}`);
  const seeds = {};
  for (const set of ['full', 'connected', 'empty', 'first_run', 'fresh_install', 'approvals_three', 'approvals_done', 'review', 'progress']) {
    seeds[set] = JSON.parse(runPhp([path.join(PORTAL, 'tests', 'screens_gallery_seed.php'), path.join(root, 'data', 'schema.sqlite'), path.join(root, 'data', `${set}.sqlite`), set]).trim().split('\n').pop());
  }
  return { schema: report, seeds };
}

/**
 * The PHP process gets a proxy that points nowhere, so no request can leave the machine even if some
 * library code names a real host (libcurl reads these variables; the copy's bootstrap sends PHP's own
 * http/https stream wrappers to the same dead proxy).
 */
const NO_NETWORK = Object.fromEntries(['http_proxy', 'https_proxy', 'all_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY']
  .map((k) => [k, 'http://127.0.0.1:9']).concat([['no_proxy', ''], ['NO_PROXY', '']]));

async function startServer() {
  const phpLog = path.join(root, 'logs', 'php.log');
  server = spawn(PHP, [
    '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', `error_log=${phpLog}`, '-d', 'error_reporting=E_ALL',
    '-d', `session.save_path=${path.join(root, 'logs')}`, '-d', 'max_execution_time=60',
    '-S', `127.0.0.1:${PORT}`, '-t', path.join(root, 'public'),
  ], { cwd: root, stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, ...NO_NETWORK, MP_GALLERY_FAILURES: path.join(root, 'logs', 'sql-failures.jsonl') } });
  server.stderr.on('data', (d) => { serverLog += d; });
  for (let i = 0; i < 100; i++) {
    if (server.exitCode !== null) break;
    // Only the copy has this page; its exact refusal proves the answer comes from our own server.
    try { const r = await fetch(`${BASE}/__gallery_signin.php?uid=0`); if (r.status === 400 && (await r.text()) === 'unknown gallery user') return; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`PHP server did not start:\n${serverLog}`);
}

async function fileSize(file) { try { return (await stat(file)).size; } catch { return 0; } }
/** Width and height from a PNG's IHDR chunk (bytes 16..23). */
async function pngSize(file) {
  try { const b = await readFile(file); return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) }; } catch { return { width: 0, height: 0 }; }
}
/** Pages taller than this also get viewport-height slices (…__part01.png, …). */
const SLICE_ABOVE = 3000;
async function readFrom(file, offset) {
  try { const buf = await readFile(file); return buf.subarray(offset).toString('utf8'); } catch { return ''; }
}

async function screenList() {
  const files = (await readdir(path.join(PORTAL, 'public'))).filter((f) => f.endsWith('.php')).sort();
  const screens = files.filter((f) => !SKIP[f]);
  const skipped = files.filter((f) => SKIP[f]).map((f) => ({ file: f, reason: SKIP[f] }));
  for (const f of (await readdir(path.join(PORTAL, 'public', 'api'))).filter((x) => x.endsWith('.php')).sort()) {
    skipped.push({ file: `api/${f}`, reason: 'API endpoint (agent, service or JSON)' });
  }
  for (const d of ['assets']) skipped.push({ file: `${d}/`, reason: 'static assets' });
  for (const f of files.filter((x) => !x.endsWith('.php'))) skipped.push({ file: f, reason: 'not PHP' });
  return { screens: ONLY.length ? screens.filter((s) => ONLY.includes(s)) : screens, skipped };
}

function fill(query, seed) {
  return (query || '').replace(/\{([a-z0-9_.]+)\}/gi, (_, key) => {
    const v = key.split('.').reduce((o, k) => (o == null ? undefined : o[k]), seed);
    return v == null ? '' : String(v);
  });
}

async function signedInContext(role, view, dataset, { state, connected = false, sso = null, noJS = false, bdFail = null, bdSameName = null, bdRules = null, reviewFlash, query } = {}) {
  const context = await browser.newContext({
    javaScriptEnabled: !noJS,
    viewport: { width: view.width, height: view.height }, colorScheme: view.theme, reducedMotion: 'reduce',
    deviceScaleFactor: 1, locale: 'en-US', timezoneId: 'UTC', isMobile: view.width < 768, hasTouch: view.width < 768,
  });
  const cookies = [{ name: 'mp_gallery_dataset', value: dataset, url: BASE }];
  if (connected) cookies.push({ name: 'mp_gallery_setup', value: '1', url: BASE });
  if (state === 'companies-off') cookies.push({ name: 'mp_gallery_companies_off', value: '1', url: BASE });
  if (bdFail) cookies.push({ name: 'mp_gallery_bd_fail', value: bdFail, url: BASE });
  if (bdSameName) cookies.push({ name: 'mp_gallery_bd_same_name', value: bdSameName, url: BASE });
  if (bdRules) cookies.push({ name: 'mp_gallery_bd_rules', value: bdRules, url: BASE });
  if (sso) cookies.push({ name: 'ewid_token', value: suiteToken(sso), url: BASE });
  await context.addCookies(cookies);
  await context.addInitScript((theme) => { try { localStorage.setItem('mp-theme', theme); } catch {} }, view.theme);
  const blocked = [];
  await context.route('**/*', (route) => {
    const u = new URL(route.request().url());
    if (u.origin === BASE) return route.continue();
    blocked.push(u.origin + u.pathname);
    return route.abort('blockedbyclient');
  });
  if (role && !sso) {
    const extra = reviewFlash ? '&' + new URLSearchParams({ reviewFlash, device:new URLSearchParams(query).get('id') }) : '';
    const r = await context.request.get(`${BASE}/__gallery_signin.php?uid=${ROLES[role]}${extra}`);
    if (r.status() !== 200) throw new Error(`synthetic sign-in failed for ${role}: ${r.status()} ${await r.text()}`);
  }
  return { context, blocked };
}

/**
 * --out must be empty or hold an earlier gallery. Only gallery files are replaced, so pointing it at a
 * folder with anything else in it (the repository root, say) stops the run instead of deleting files.
 */
async function prepareOut() {
  await mkdir(OUT, { recursive: true });
  const entries = await readdir(OUT);
  if (entries.length === 0) return;
  let previous = false;
  try {
    const m = JSON.parse(await readFile(path.join(OUT, 'manifest.json'), 'utf8'));
    previous = Array.isArray(m.shots) && Array.isArray(m.screens) && Array.isArray(m.skipped);
  } catch {}
  const galleryFile = (f) => ['manifest.json', 'summary.md', 'index.html'].includes(f)
    || /^[A-Za-z0-9_.-]+__[a-z-]+__[a-z0-9-]+__[a-z]+-[a-z]+(__part\d\d)?\.png$/.test(f);
  const strangers = entries.filter((f) => !galleryFile(f));
  if (!previous || strangers.length) {
    throw new Error(`--out ${OUT} is not empty and is not a previous gallery (${strangers.slice(0, 3).join(', ') || 'no gallery manifest.json'}); choose an empty or new folder`);
  }
  for (const f of entries) await rm(path.join(OUT, f));
}

const manifest = { generator: 'milepost-screens-gallery', generated_at: new Date().toISOString(), base: BASE, commit: process.env.GITHUB_SHA || gitHead(), views: VIEWS.map((v) => v.key), screens: [], skipped: [], shots: [] };
function gitHead() {
  const r = spawnSync('git', ['-C', PORTAL, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

async function capture(ctx, { screen, role, state, dataset, view, query, openDetails, connected, sso, open, type, keys, escape, click, waitFor, holdTimers, steps, prepare, prepareRuns, paused, updateAction }, agents) {
  const name = `${screen.replace(/\.php$/, '')}__${role || 'signed-out'}__${state}__${view.key}`;
  const file = `${name}.png`;
  const url = `/${screen}${query ? `?${query}` : ''}`;
  const phpLog = path.join(root, 'logs', 'php.log');
  const sqlLog = path.join(root, 'logs', 'sql-failures.jsonl');
  const phpStart = await fileSize(phpLog);
  const sqlStart = await fileSize(sqlLog);
  const blockedStart = ctx.blocked.length;
  if (prepare && role === 'admin') {
    const r = await ctx.context.request.get(`${BASE}/__gallery_approvals.php?set=${prepare}`);
    if (r.status() !== 200) throw new Error(`the gallery could not record the "${prepare}" approvals (${r.status()}): ${(await r.text()).slice(0, 300)}`);
  }
  if (paused) await ctx.context.addCookies([{ name: 'mp_gallery_paused', value: '1', url: BASE }]);
  if (prepareRuns && role === 'admin') {
    const r = await ctx.context.request.get(`${BASE}/__gallery_script_runs.php`);
    if (r.status() !== 200) throw new Error(`script-run gallery seed failed: ${r.status()} ${(await r.text()).slice(0,300)}`);
  }
  if (screen === 'setup_status.php' && sso) {
    // The status API reads an existing session. Enter through the real setup page first, as its
    // browser poll does; this also works when --only starts with no earlier signed-in screen.
    const link = new URLSearchParams(query).get('link');
    const r = await ctx.context.request.get(`${BASE}/deploy.php?resume=${encodeURIComponent(link)}`);
    if (r.status() !== 200 || new URL(r.url()).pathname !== '/deploy.php') throw new Error('setup-status fixture could not open its own setup page');
  }
  const page = await ctx.context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    const t = m.text();
    if (/ERR_BLOCKED_BY_CLIENT/.test(t)) return; // requests the gallery blocks on purpose (listed separately)
    consoleErrors.push(t);
  });
  page.on('pageerror', (e) => pageErrors.push(String(e && e.message || e)));
  const pendingBodies = [];
  page.on('response', (r) => {
    const u = new URL(r.url());
    if (u.origin !== BASE || r.status() < 400 || r.request().resourceType() === 'document') return;
    const item = { status: r.status(), method: r.request().method(), path: u.pathname + u.search, action: new URLSearchParams(r.request().postData() || '').get('action') || undefined };
    failedRequests.push(item);
    pendingBodies.push(r.text().then((t) => { item.body = t.replace(/\s+/g, ' ').slice(0, 300); }).catch(() => {}));
  });
  const entry = { file, screen, url, role: role || 'signed-out', state, dataset, viewport: `${view.width}x${view.height}`, theme: view.theme, connected: Boolean(connected), sign_in: sso ? `8 West ID (${sso})` : (role ? 'local' : 'none') };
  try {
    if (holdTimers) {
      await page.addInitScript(() => {
        const real = window.setTimeout;
        window.setTimeout = (fn, ms, ...rest) => (Number(ms) >= 2000 ? 0 : real(fn, ms, ...rest));
      });
    }
    // Stop at a deterministic in-flight frame without delaying the shared PHP server.
    if (['bitdefender-placeholder', 'bitdefender-load-failed', 'install-no-answer'].includes(state)) {
      await page.addInitScript((scenario) => {
        const send = window.fetch.bind(window);
        window.fetch = (input, options) => {
          const url = new URL(input instanceof Request ? input.url : input, location.href);
          if (url.origin !== location.origin || !['/agent_bitdefender.php', '/bitdefender_review.php'].includes(url.pathname)) return send(input, options);
          return scenario === 'bitdefender-placeholder' ? new Promise(() => {}) : Promise.resolve(new Response('', { status: 503,
            headers: { 'X-Milepost-Fragment': url.pathname === '/agent_bitdefender.php' ? 'bitdefender-panel' : 'bitdefender-review' } }));
        };
      }, state);
    }
    // Exercise the real form and result renderer without writing to the shared gallery database.
    if (updateAction) {
      await page.route(BASE + '/patch_stop_action.php', route => {
        const fields = new URLSearchParams(route.request().postData());
        if (fields.get('action') !== updateAction) return route.abort();
        const at = '2026-12-14 14:30:00';
        const by = ROLES[role], name = role === 'admin' ? SUITE_PEOPLE['house-admin'].name : 'Jordan Reyes';
        const kb = fields.get('kb');
        const running = [agents.online_windows, agents.remote_ready];
        const settings = updateAction === 'stop'
          ? { stopped_at: at, stopped_by: by, stopped_name: name, blocks: {}, live: { installs_running: running } }
          : { stopped_at: null, stopped_by: null, blocks: { [kb]: { kb, at, by, by_name: name, note: fields.get('note') } } };
        return route.fulfill({ json: { ok: true, state: settings, installs: 1, installs_running: running.length,
          computer_ids: { installs: [agents.offline_windows], installs_running: running } } });
      });
    }
    const response = await page.goto(BASE + url, { waitUntil: 'load', timeout: 45000 });
    entry.status = response ? response.status() : null;
    if (waitFor) entry.waited_for = await page.waitForSelector(waitFor, { timeout: 8000 }).then(() => true).catch(() => false);
    await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
    await page.evaluate(() => document.fonts && document.fonts.ready).catch(() => {});
    for (const step of steps || []) {
      if (step.fill) await page.fill(step.fill[0], step.fill[1], { timeout: 5000 });
      else if (step.check) await page.check(step.check, { timeout: 5000 });
      else if (step.click) await page.click(step.click, { timeout: 5000 });
      else if (step.submit) {
        await Promise.all([page.waitForNavigation({ waitUntil: 'load', timeout: 20000 }), page.click(step.submit, { timeout: 5000 })]);
        await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
      } else throw new Error(`unknown gallery step ${JSON.stringify(step)}`);
    }
    if (updateAction) {
      const work = updateAction === 'stop' ? '#upd-live-work' : '#upd-stop-result';
      await page.locator(work + ' a[href="agent.php?id=' + agents.remote_ready + '"]').waitFor({ timeout: 5000 });
    }
    if (steps && steps.length) {
      await page.waitForTimeout(300);
      await page.evaluate(() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); window.scrollTo(0, 0); });
      entry.steps = steps.length;
      entry.after_steps_path = new URL(page.url()).pathname + new URL(page.url()).search;
    }
    if (openDetails) { await page.evaluate(() => document.querySelectorAll('main details').forEach((d) => { d.open = true; })); await page.waitForTimeout(300); }
    try {
      entry.expected_refusal = await galleryRouteContracts(page, {screen, state, role, response});
    } catch (error) { entry.route_contract_error = String(error); throw error; }
    try {
      await scriptRunBrowserContracts(page,{screen,state,role,status:response?.status(),response});
    } catch(error) { entry.script_run_contract_error=String(error); throw error; }
    // A page that refuses this role (401, 403) has nothing to press: the refusal is the finding, and it is
    // recorded below like any other refused screen.
    const refusedHere = response && [401, 403].includes(response.status());
    if (click && !refusedHere) {
      await page.click(click, { timeout: 5000 });
      // The click scrolls its target into view. A full-page screenshot of a scrolled page also draws what
      // sits just above the window: the skip link, which is parked there until it has keyboard focus,
      // would show as a chip on the page although nobody can see it. Back to the top, as a person who
      // opens the first row's menu would be; what the click opened stays open.
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(300);
      entry.after_click = await page.evaluate(() => {
        const skip = document.querySelector('.skip-link');
        return { scroll_y: Math.round(window.scrollY), skip_link_focused: Boolean(skip) && document.activeElement === skip,
          focus: document.activeElement ? document.activeElement.tagName.toLowerCase() : null };
      });
    }
    if (open === 'menu') {
      await page.click('#nav-toggle', { timeout: 5000 });
      await page.waitForTimeout(300);
      entry.shell = await page.evaluate(() => {
        const nav = document.getElementById('topnav');
        const current = nav ? nav.querySelector('a[aria-current="page"]') : null;
        const group = current ? current.closest('details[data-nav-group]') : null;
        return {
          menu_open: Boolean(nav && nav.classList.contains('is-open')),
          menu_button_expanded: document.getElementById('nav-toggle').getAttribute('aria-expanded'),
          current_page: current ? current.textContent.replace(/\s+/g, ' ').trim() : null,
          current_page_visible: Boolean(current && current.getBoundingClientRect().height > 0),
          current_page_group_open: group ? group.open : null,
          groups: nav ? [...nav.querySelectorAll('details[data-nav-group] > summary')].map((s) => s.textContent.replace(/\s+/g, ' ').trim()) : [],
        };
      });
      if (escape) {
        await page.keyboard.press('Escape');
        await page.waitForTimeout(300);
        entry.shell.after_escape = await page.evaluate(() => {
          const nav = document.getElementById('topnav');
          const button = document.getElementById('nav-toggle');
          return {
            menu_open: Boolean(nav && nav.classList.contains('is-open')),
            menu_button_expanded: button.getAttribute('aria-expanded'),
            focus_on_menu_button: document.activeElement === button,
          };
        });
      }
    }
    if (open === 'search') {
      await page.click('[data-mp-palette-open]', { timeout: 5000 });
      await page.waitForSelector('#mp-palette-input', { state: 'visible', timeout: 5000 });
      if (type) await page.keyboard.type(type);
      await page.waitForTimeout(600); // the list is filled from palette_data.php after the panel opens
      for (const key of keys || []) { await page.keyboard.press(key); await page.waitForTimeout(150); }
      entry.shell = await page.evaluate(() => {
        const input = document.getElementById('mp-palette-input');
        return {
          search_open: Boolean(input && input.getBoundingClientRect().height > 0),
          search_has_focus: document.activeElement === input,
          search_text: input ? input.value : null,
          search_results: document.querySelectorAll('[role="option"]').length,
        };
      });
      if (escape) {
        await page.keyboard.press('Escape');
        await page.waitForTimeout(300);
        entry.shell.after_escape = await page.evaluate(() => {
          const input = document.getElementById('mp-palette-input');
          return {
            search_open: Boolean(input && input.getBoundingClientRect().height > 0),
            focus_on_search_button: Boolean(document.activeElement && document.activeElement.matches('[data-mp-palette-open]')),
          };
        });
      }
    }
    const chain = [];
    for (let req = response?.request(); req; req = req.redirectedFrom()) chain.unshift(new URL(req.url()).pathname);
    entry.status = response ? response.status() : null;
    entry.final_path = new URL(page.url()).pathname + new URL(page.url()).search;
    entry.redirected = chain.length > 1 ? chain : undefined;
    entry.title = await page.title();
    // Layout facts before the capture. The widest-element scan catches content that pokes out of a
    // body with overflow-x hidden, which documentElement.scrollWidth alone does not report.
    const box = await page.evaluate(() => {
      const de = document.documentElement;
      const iw = de.clientWidth || innerWidth;
      const wide = [];
      let right = 0;
      // Content inside a box that scrolls or clips horizontally (a wide table in its own scroller)
      // does not widen the page, so it is not counted.
      const clipped = new Map();
      const isClipped = (el) => {
        const p = el.parentElement;
        if (!p || p === document.body || p === de) return false;
        if (clipped.has(p)) return clipped.get(p);
        const ox = getComputedStyle(p).overflowX;
        const v = ox !== 'visible' || isClipped(p);
        clipped.set(p, v);
        return v;
      };
      for (const el of document.body ? document.body.querySelectorAll('*') : []) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (isClipped(el)) continue;
        const edge = r.right + scrollX;
        if (edge > right) right = edge;
        if (edge > iw + 1 && wide.length < 400) {
          const cls = typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.') : '';
          wide.push({ sel: el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + cls, right: Math.round(edge), depth: (() => { let d = 0; for (let p = el; p; p = p.parentElement) d++; return d; })() });
        }
      }
      // Report the outermost offenders: the shallowest elements, widest first.
      wide.sort((a, b) => a.depth - b.depth || b.right - a.right);
      return { sw: Math.max(de.scrollWidth, document.body ? document.body.scrollWidth : 0), sh: Math.max(de.scrollHeight, document.body ? document.body.scrollHeight : 0), iw, right: Math.round(right), wide: wide.slice(0, 5).map(({ sel, right: r }) => `${sel} → ${r}px`) };
    });
    // From the top of the page: a full-page screenshot of a scrolled page also draws what is parked just above
    // the window (the skip link), and a link to a row (#alert-…) scrolls the page as it opens.
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: path.join(OUT, file), fullPage: true, animations: 'disabled', caret: 'hide', timeout: 60000 });
    const png = await pngSize(path.join(OUT, file));
    entry.viewport_width = view.width;
    entry.page_width = Math.max(png.width, box.sw);
    entry.page_height = Math.max(png.height, box.sh);
    entry.page_size = `${entry.page_width}x${entry.page_height}`;
    entry.document_scroll_width = box.sw;
    entry.content_right_edge = box.right;
    entry.horizontal_overflow = entry.page_width > view.width + 1 || box.right > view.width + 1;
    if (entry.horizontal_overflow) entry.overflowing_elements = box.wide;
    // Buttons whose label takes more than one line (a squeezed button stands one letter per line).
    // Read for every screenshot; screens_gallery_button_check.mjs fails the job for the screens it lists.
    entry.wrapped_buttons = await page.evaluate(scanWrappedButtons);
    // Tables that do not fit the card they sit in: sticking out, cut off, or scrolling sideways.
    // Read for every screenshot; screens_gallery_table_check.mjs decides which of them fail the job.
    entry.wide_tables = await page.evaluate(scanWideTables);
    // Very tall pages also get viewport-height slices, readable at full size.
    if (png.height > SLICE_ABOVE) {
      entry.parts = [];
      for (let i = 0, y = 0; y < png.height; i++, y += view.height) {
        const part = `${name}__part${String(i + 1).padStart(2, '0')}.png`;
        await page.screenshot({ path: path.join(OUT, part), fullPage: true, animations: 'disabled', caret: 'hide', timeout: 60000,
          clip: { x: 0, y, width: png.width, height: Math.min(view.height, png.height - y) } });
        entry.parts.push(part);
      }
    }
    // The listed screens are read once more at 1280 wide (no screenshot), so each is checked at 1440,
    // 1280 and 390. Last step on purpose: the window is resized after everything else was captured.
    if (view.key === 'desktop-light' && ONE_LINE_BUTTON_SCREENS.includes(screen)) {
      await page.setViewportSize({ width: 1280, height: view.height });
      await page.waitForTimeout(300);
      entry.wrapped_buttons_at_1280 = await page.evaluate(scanWrappedButtons);
    }
  } catch (e) {
    entry.capture_error = String(e && e.message || e).split('\n')[0];
  }
  await Promise.all(pendingBodies);
  await page.close();
  if (paused) await ctx.context.clearCookies({ name: 'mp_gallery_paused' });
  await new Promise((r) => setTimeout(r, 50));
  entry.console_errors = consoleErrors;
  entry.page_errors = pageErrors;
  entry.failed_requests = failedRequests;
  entry.blocked_requests = [...new Set(ctx.blocked.slice(blockedStart))];
  entry.php_errors = (await readFrom(phpLog, phpStart)).split('\n').map((l) => l.replace(/^\[[^\]]+\]\s*/, '').trim()).filter(Boolean);
  entry.sql_refused = (await readFrom(sqlLog, sqlStart)).split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { error: l }; } });
  if (NEEDS[screen] && entry.status >= 400) entry.limitation = NEEDS[screen];
  entry.ok = !entry.capture_error && entry.status !== null && (entry.status < 400 || entry.expected_refusal?.status === entry.status)
    && entry.php_errors.every((l) => !/PHP (Fatal|Parse) error/.test(l));
  manifest.shots.push(entry);
  return entry;
}

function sqliteLimit(entry) {
  // A screen that fails only because SQLite refused MySQL-only SQL is reported as that, not as a bug.
  const fatal = entry.php_errors.find((l) => /PHP Fatal error/.test(l)) || '';
  if (entry.ok || !/gallery sqlite|SQLSTATE\[HY000\]/.test(fatal)) return null;
  return entry.sql_refused.length ? entry.sql_refused[entry.sql_refused.length - 1] : { error: fatal.slice(0, 300) };
}

async function main() {
  await prepareOut();
  await prepareCopy();
  const data = await buildData();
  const seed = data.seeds.full;
  if (SERVE && argv.includes('--file-transfer')) {
    log(`transfer computers: ${seed.agent.online_windows} ${seed.agent.offline_windows} ${seed.agent.linux}`);
  }
  seed.client10 = { customer_id: '6a1b000a-0d1e-4a5b-9c2d-5ca1ab1e000a' };
  await startServer();
  log(`serving ${root} at ${BASE}`);
  for (const [dataset, fail, failures] of [['connected', '', 0], ['progress', '', 1], ['progress', '20', 1]]) {
    const r = await fetch(`${BASE}/__gallery_bitdefender.php`, { headers: { Cookie: `mp_gallery_dataset=${dataset}; mp_gallery_setup=1; mp_gallery_bd_fail=${fail}` } });
    const checked = await r.text();
    if (r.status !== 200 || JSON.parse(checked).failed !== failures) throw new Error(`the gallery could not check Bitdefender for ${dataset}${fail && ` with client ${fail} failing`}: ${r.status} ${checked.slice(0, 300)}`);
  }
  if (SERVE) {
    log(`sign in: ${BASE}/__gallery_signin.php?uid=1 (administrator) or ?uid=2 (technician), then open any page`);
    log(`a new MSP on the first-run path: ${BASE}/__gallery_signin.php?who=msp-new (nothing set up), msp-admin (a client), msp-waiting (a setup link), msp-reporting (first computer)`);
    await new Promise((resolve) => { process.once('SIGINT', resolve); process.once('SIGTERM', resolve); });
    return;
  }
  browser = await chromium.launch({ headless: true });
  const { screens, skipped } = await screenList();
  manifest.skipped = skipped;
  manifest.schema = data.schema;

  const jobs = [];
  for (const screen of screens) {
    const isPublic = PUBLIC_SCREENS.includes(screen);
    const states = (SCREEN_STATES[screen] || [{ state: 'default' }]).map((s) => ({ ...s, dataset: s.dataset || (s.connected ? 'connected' : 'full') }));
    for (const [s, dataset, state] of DATASET_STATES) if (s === screen) states.push({ state, dataset, query: '' });
    manifest.screens.push({ screen, public: isPublic, states: states.map((s) => s.state) });
    for (const s of states) {
      for (const role of isPublic ? [null] : (s.roles || ['admin', 'tech'])) jobs.push({ screen, role, ...s, query: fill(s.query, seed) });
    }
  }
  if (PUBLIC_SCREENS.some((s) => screens.includes(s))) {
    // The sign-in page as someone who has never signed in, and setup on an installed portal.
    jobs.push({ screen: 'password_reset.php', role: null, state: 'bad-link', dataset: 'full', query: 't=expired-gallery-link' });
  }

  const contexts = new Map();
  const techRefused = new Map();
  let n = 0;
  for (const view of VIEWS) {
    for (const job of jobs) {
      if (job.views && !job.views.includes(view.key)) continue;
      const key = `${job.role}|${view.key}|${job.dataset}|${job.connected ? 'connected' : ''}|${job.sso || ''}|${job.own ? `${job.screen}:${job.state}` : ''}`;
      if (job.role === 'tech') {
        const refusedKey = `${job.screen}|${job.state}`;
        if (techRefused.has(refusedKey)) continue;
      }
      if (!contexts.has(key)) contexts.set(key, await signedInContext(job.role, view, job.dataset, job));
      if (server.exitCode !== null) throw new Error(`the gallery's PHP server stopped (exit ${server.exitCode})`);
      const entry = await capture(contexts.get(key), { ...job, view }, seed.agent);
      n++;
      if (job.role === 'tech' && view === VIEWS[0]) {
        const refused = entry.status === 403 || entry.status === 401 || entry.status === 409 || (entry.redirected && /login\.php|index\.php/.test(entry.final_path) && !entry.url.startsWith(entry.final_path));
        if (refused) {
          techRefused.set(`${job.screen}|${job.state}`, entry.status);
          entry.tech_refused = true;
          entry.ok = true;
          for (const f of [entry.file, ...(entry.parts || [])]) await rm(path.join(OUT, f), { force: true });
          entry.file = null;
          entry.parts = undefined;
        }
      }
      const flag = entry.tech_refused ? 'TECH' : entry.limitation ? 'NEED' : entry.ok ? (entry.console_errors.length || entry.page_errors.length ? 'WARN' : 'OK  ') : 'FAIL';
      log(`${flag} ${String(n).padStart(4)} ${entry.file || entry.url} ${entry.status ?? '-'}${entry.capture_error ? ` ${entry.capture_error}` : ''}`);
    }
    for (const [k, c] of [...contexts]) if (k.includes(`|${view.key}|`)) { await c.context.close(); contexts.delete(k); }
  }
  manifest.tech_refused = [...techRefused].map(([k, status]) => ({ screen: k.split('|')[0], state: k.split('|')[1], status }));
  for (const shot of manifest.shots) { const lim = sqliteLimit(shot); if (lim) shot.sqlite_limitation = lim; }

  await writeFile(path.join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2));
  await writeFile(path.join(OUT, 'summary.md'), summary());
  await writeFile(path.join(OUT, 'index.html'), contactSheet());
  log(`done: ${manifest.shots.length} screenshots in ${OUT}`);
  const failures = manifest.shots.filter(s => s.script_run_contract_error || s.route_contract_error || (!s.ok && !s.limitation));
  if (failures.length) throw new Error(`${failures.length} gallery screens or browser contracts failed; see manifest.json`);
}

function summary() {
  const shots = manifest.shots.filter((s) => !s.tech_refused);
  const failed = shots.filter((s) => !s.ok && !s.limitation);
  const limited = new Map(shots.filter((s) => s.limitation).map((s) => [s.screen, s.limitation]));
  const errs = shots.filter((s) => s.ok && (s.console_errors.length || s.page_errors.length || s.failed_requests.length));
  const php = shots.filter((s) => s.php_errors.length);
  const lines = [
    `# Milepost screens gallery`, '',
    `Commit \`${manifest.commit || 'unknown'}\` · ${shots.length} screenshots of ${manifest.screens.length} screens · ${failed.length} failed · ${manifest.skipped.length} files skipped`, '',
  ];
  if (failed.length) {
    lines.push('## Screens that did not render', '', '| Screen | Role | State | View | Status | Why |', '|---|---|---|---|---|---|');
    for (const s of failed) {
      const why = s.capture_error || (s.sqlite_limitation ? `SQLite cannot run this SQL: ${String(s.sqlite_limitation.error).slice(0, 160)}` : (s.php_errors.find((l) => /Fatal/.test(l)) || '').slice(0, 200)) || `HTTP ${s.status}`;
      lines.push(`| ${s.screen} | ${s.role} | ${s.state} | ${s.viewport} ${s.theme} | ${s.status ?? '-'} | ${why.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }
  const overflow = shots.filter((s) => s.horizontal_overflow);
  if (overflow.length) {
    lines.push('## Pages wider than the screen (horizontal scrolling)', '', '| Screen | Role | State | View | Page width | Widest elements |', '|---|---|---|---|---|---|');
    for (const s of overflow) lines.push(`| ${s.screen} | ${s.role} | ${s.state} | ${s.viewport} ${s.theme} | ${s.page_width}px (content to ${s.content_right_edge}px) | ${(s.overflowing_elements || []).slice(0, 3).join('; ').replace(/\|/g, '\\|')} |`);
    lines.push('');
  }
  if (limited.size) {
    lines.push('## Screens the gallery cannot fully show', '', ...[...limited].map(([screen, why]) => `- \`${screen}\`: ${why}`), '');
  }
  const expectedRefusals = shots.filter(s => s.expected_refusal && s.ok);
  if (expectedRefusals.length) {
    lines.push('## Refusal screens checked against their route contracts', '', '| Screen | Role | State | Status | Expected behavior |', '|---|---|---|---|---|');
    for (const s of expectedRefusals) lines.push(`| ${s.screen} | ${s.role} | ${s.state} | ${s.status} | ${s.expected_refusal.reason} |`);
    lines.push('');
  }
  if (errs.length) {
    lines.push('## Console errors, page errors and failed requests', '');
    const seen = new Set();
    for (const s of errs) for (const e of [...s.page_errors.map((x) => `page error: ${x}`), ...s.console_errors.filter((x) => !/^Failed to load resource/.test(x)).map((x) => `console: ${x}`), ...s.failed_requests.map((r) => `request failed: ${r.status} ${r.method} ${r.path}${r.action ? ` (action ${r.action})` : ''}${r.body ? ` → ${r.body}` : ''}`)]) {
      const k = `${s.screen}|${e}`;
      if (seen.has(k)) continue;
      seen.add(k);
      lines.push(`- \`${s.screen}\` (${s.role}, ${s.state}): ${e.slice(0, 300)}`);
    }
    lines.push('');
  }
  if (php.length) {
    lines.push('## PHP warnings and errors', '');
    const seen = new Set();
    for (const s of php) for (const e of s.php_errors) {
      const k = `${s.screen}|${e}`;
      if (seen.has(k)) continue;
      seen.add(k);
      lines.push(`- \`${s.screen}\`: ${e.slice(0, 300)}`);
    }
    lines.push('');
  }
  if (manifest.tech_refused.length) {
    lines.push('## Screens the technician may not open (captured as administrator only)', '', [...new Set(manifest.tech_refused.map((t) => `\`${t.screen}\` (${t.status === 200 ? 'redirected away' : t.status})`))].join(', '), '');
  }
  lines.push('## Skipped files', '', '| File | Why |', '|---|---|', ...manifest.skipped.map((s) => `| ${s.file} | ${s.reason} |`), '');
  return lines.join('\n');
}

function contactSheet() {
  const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const groups = new Map();
  for (const s of manifest.shots.filter((x) => x.file)) {
    if (!groups.has(s.screen)) groups.set(s.screen, []);
    groups.get(s.screen).push(s);
  }
  const sections = [...groups].map(([screen, shots]) => `<section id="${esc(screen)}"><h2>${esc(screen)}</h2><div class="row">${shots.map((s) => `
    <figure class="${s.ok ? '' : 'bad'}${s.console_errors.length || s.page_errors.length ? ' warn' : ''}"><a href="${esc(s.file)}"><img loading="lazy" src="${esc(s.file)}" alt="${esc(s.file)}"></a>
    <figcaption>${esc(s.role)} · ${esc(s.state)} · ${esc(s.viewport)} ${esc(s.theme)} · ${esc(s.status ?? '-')}${s.title ? ` · ${esc(s.title)}` : ''}${s.page_errors.length + s.console_errors.length ? ` · ${s.page_errors.length + s.console_errors.length} errors` : ''}${s.horizontal_overflow ? ` · <b>${esc(s.page_width)}px wide</b>` : ''}${s.parts ? ` · parts ${s.parts.map((p, i) => `<a href="${esc(p)}">${i + 1}</a>`).join(' ')}` : ''}</figcaption></figure>`).join('')}</div></section>`).join('\n');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Milepost screens gallery</title>
<style>:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#18202b;--card:#fff;--line:#d9dee5}@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--fg:#e6ebf2;--card:#18202b;--line:#2a3441}}
body{margin:0;padding:16px 24px;background:var(--bg);color:var(--fg);font:14px/1.4 system-ui,sans-serif}h1{font-size:20px}h2{font-size:16px;margin:28px 0 8px}
nav{columns:4 180px;font-size:13px}nav a{color:inherit}.row{display:flex;gap:12px;overflow-x:auto;padding-bottom:8px}
figure{margin:0;flex:0 0 auto;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px;width:260px}figure.bad{border-color:#d33}figure.warn{border-color:#d9a400}
img{display:block;width:100%;height:220px;object-fit:cover;object-position:top;border-radius:4px}figcaption{font-size:12px;margin-top:6px;word-break:break-word}</style></head>
<body><h1>Milepost screens gallery</h1><p>Commit <code>${esc(manifest.commit)}</code> · ${manifest.shots.length} screenshots · generated ${esc(manifest.generated_at)} · red = did not render, yellow = console or page errors. Details in <a href="manifest.json">manifest.json</a> and <a href="summary.md">summary.md</a>.</p>
<nav>${[...groups.keys()].map((s) => `<a href="#${esc(s)}">${esc(s)}</a><br>`).join('')}</nav>${sections}</body></html>`;
}

try {
  await main();
} catch (e) {
  console.error('[gallery] could not produce the gallery:', e);
  if (serverLog) console.error(serverLog.slice(-4000));
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  if (server) { server.kill(); await new Promise((r) => server.once('exit', r)); }
  if (process.env.MP_GALLERY_KEEP === '1') log(`kept temporary copy: ${root}`);
  else await rm(root, { recursive: true, force: true }).catch(() => {});
}
