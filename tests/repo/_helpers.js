'use strict';

/**
 * Shared helpers for the repo-level guard tests (Phase 1A, test-only).
 *
 * These tests read repository FILES only. They never touch a database, a network,
 * a production system, or Mission Control.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

// The C# harness lists every expected baseline key. Compare the two literal arrays
// so a same-count substitution also fails when a repository guard runs on its own.
function assertWindowsCapabilityBaseline(worker, harness) {
  const advertised = worker.match(/public static readonly string\[\] AdvertisedCapabilities =\s*\{([^}]*)\};/);
  const expected = harness.match(/private static void AssertBaselineCapabilities\(string\[\] caps\)\s*\{[^{}]*?var expected = new\[\]\s*\{([^}]*)\};/);
  assert.ok(advertised, 'the Windows agent must advertise a literal array of capability keys');
  assert.ok(expected, 'the Windows assertion harness must list its expected baseline keys');
  const keys = match => JSON.parse('[' + match[1].trim().replace(/,$/, '') + ']').sort();
  const actual = keys(advertised);
  assert.equal(actual.length, 31, 'the Windows agent must advertise exactly 31 baseline keys');
  assert.ok(actual.includes('computer_rename'), 'the Windows baseline must keep PC rename');
  assert.ok(actual.includes('file_transfer'), 'the Windows baseline must include file transfer');
  assert.ok(actual.includes('frontera_support_v1'), 'the Windows baseline must include Frontera support approval');
  assert.ok(actual.includes('rustdesk_inbound_watch_v1'), 'the Windows baseline must include the inbound watch');
  assert.deepStrictEqual(actual, keys(expected), 'the Windows baseline must match the harness key for key');
  return actual;
}

/**
 * Serialize tests that share the checkout `portal/config/config.php` SENTINEL path.
 *
 * node:test runs each guard FILE in its own child process, and two guard files
 * (phase4a2_containment, phase4_readiness_audit) both write/remove a sentinel config.php at the
 * same path to prove their PHP suites never touch it. Unserialized, one file's cleanup can vanish
 * the sentinel mid-assertion in the other — an intermittent, innocent-PR-reddening race (observed
 * twice on 2026-07-19). The lock lives in the OS tmpdir (never inside the checkout), uses mkdir as
 * the atomic primitive, and steals locks older than 3 minutes so a killed process cannot wedge the
 * suite. Synchronous on purpose — the sentinel test bodies are synchronous.
 */
function withCheckoutConfigLock(fn) {
  const os = require('node:os');
  const crypto = require('node:crypto');
  const key = crypto.createHash('sha256').update(REPO_ROOT).digest('hex').slice(0, 12);
  const lockDir = path.join(os.tmpdir(), `mp-sentinel-lock-${key}`);
  const STALE_MS = 180000;
  const deadline = Date.now() + STALE_MS;
  for (;;) {
    try { fs.mkdirSync(lockDir); break; } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      try {
        if (Date.now() - fs.statSync(lockDir).mtimeMs > STALE_MS) {
          try { fs.rmdirSync(lockDir); } catch (_) { /* raced another stealer */ }
          continue;
        }
      } catch (_) { continue; /* lock vanished between mkdir and stat — retry immediately */ }
      if (Date.now() > deadline) throw new Error('checkout-config sentinel lock: timed out waiting for the other guard file');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100 + (process.pid % 97));
    }
  }
  try { return fn(); } finally { try { fs.rmdirSync(lockDir); } catch (_) { /* already stolen as stale */ } }
}

/** Iterate a document's lines as { n, line }, skipping any line carrying `marker`. */
function lines(text, marker) {
  return text
    .split(/\r?\n/)
    .map((line, i) => ({ n: i + 1, line }))
    .filter(({ line }) => !(marker && line.includes(marker)));
}

/**
 * Thrown when the change set cannot be determined and the guard must FAIL rather than skip.
 * The security guards use this to fail closed in CI.
 */
class ChangeSetError extends Error {}

/**
 * Default git runner. Returns { ok, out } so a genuine command FAILURE (non-zero exit / spawn error) is
 * distinguishable from a command that SUCCEEDED with empty output (a valid "nothing changed"). Injectable
 * so the fail-closed behaviour can be unit-tested without a real git.
 */
function defaultRunGit(args) {
  try {
    return { ok: true, out: execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' }) };
  } catch (_) {
    return { ok: false, out: '' };
  }
}

/** A full 40-char hex commit SHA. */
const SHA_RE = /^[0-9a-f]{40}$/i;
const ZERO_SHA = '0000000000000000000000000000000000000000';

/**
 * Read and parse the GitHub event payload. GitHub writes the event JSON to GITHUB_EVENT_PATH on every run.
 * Throws (caught by the caller and turned into a fail-closed error) if the path is unset, the file is
 * unreadable, or the JSON is malformed. Injectable for the self-tests.
 */
function defaultReadEvent(env) {
  const p = env.GITHUB_EVENT_PATH;
  if (!p) throw new Error('GITHUB_EVENT_PATH is not set');
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

/**
 * The set of files that make up this run's change set: the committed diff against the correct base, plus
 * staged / untracked / unstaged-tracked (all empty after a clean CI checkout, kept for local runs). This
 * is what the secret and prohibited-artifact guards scan, so its integrity is a security property.
 *
 * EVENT-AWARE BASE (M1). The base a change set is measured against depends on the EVENT, not on a fixed
 * ref. The old merge-base-with-main approach was correct for pull_request but VACUOUS on push-to-main:
 * after a push, origin/main already points at HEAD, so `merge-base HEAD origin/main` collapses to HEAD and
 * `HEAD...HEAD` finds nothing — a secret introduced by a merge or direct push would sail through a green
 * push run. So in CI we read the exact base from GitHub's event payload:
 *
 *   - pull_request     → event.pull_request.base.sha, diffed DIRECTLY against HEAD (the checkout is the
 *                        merge ref, so base→HEAD is exactly the PR's changes).
 *   - push             → event.before (the prior tip), diffed directly against HEAD — captures every
 *                        commit in a multi-commit push. NOT origin/main, which may already equal HEAD.
 *   - workflow_dispatch→ no change range exists; fall back to the branch-relative merge base. An empty
 *                        committed set on a manual main run is acceptable (nothing new is being evaluated).
 *
 * FAIL-CLOSED IN CI (F3, still). Any unreadable/malformed event, any missing/malformed/zero/unresolvable
 * base SHA, or any failed git command THROWS in CI — never null, never an empty list, never a silent
 * fallback from a malformed event base to origin/main. Locally (not CI), a genuinely unavailable git
 * returns null so a developer can skip.
 *
 * SAFETY. Every SHA/ref is validated (40-hex) and passed as an execFile ARGUMENT — never concatenated into
 * a shell string — and each event base is verified to resolve to a real commit before it is used. No fetch
 * or network call is made here; providing enough history (fetch-depth: 0) is the workflow's job.
 *
 * `runGit` / `env` / `readEvent` are injectable purely for the self-tests.
 */
function computeChangedFiles(runGit = defaultRunGit, env = process.env, readEvent = defaultReadEvent) {
  const ci = env.GITHUB_ACTIONS === 'true';
  const failClosed = (msg) => { if (ci) throw new ChangeSetError(msg); return null; };

  // Is git usable at all? This fails only when git is missing or we are not inside a work tree.
  if (!runGit(['rev-parse', '--git-dir']).ok) {
    return failClosed('git is not available in CI — the change-set security guards must not silently skip');
  }

  const eventName = ci ? (env.GITHUB_EVENT_NAME || '') : '';
  let base = null;
  let exactBase = false; // an exact event base uses a DIRECT base→HEAD diff; a merge base uses three-dot.

  if (eventName === 'pull_request' || eventName === 'push') {
    // Read the exact base from the event payload. A read/parse failure is fatal in CI.
    let event;
    try {
      event = readEvent(env);
    } catch (e) {
      return failClosed(`could not read the ${eventName} event payload (GITHUB_EVENT_PATH): ${e.message}`);
    }
    if (!event || typeof event !== 'object') {
      return failClosed(`the ${eventName} event payload was empty or not an object`);
    }

    let sha;
    if (eventName === 'pull_request') {
      sha = event.pull_request && event.pull_request.base && event.pull_request.base.sha;
    } else {
      sha = event.before;
      if (sha === ZERO_SHA) {
        return failClosed('push event.before is the all-zero SHA (branch creation): no prior tip to scope the change set against');
      }
    }
    if (!SHA_RE.test(String(sha == null ? '' : sha))) {
      return failClosed(`the ${eventName} event base SHA is missing or malformed: ${JSON.stringify(sha)}`);
    }
    // Verify the base resolves to a commit in THIS checkout (fetch-depth must be deep enough).
    if (!runGit(['rev-parse', '--verify', '--quiet', `${sha}^{commit}`]).ok) {
      return failClosed(`the ${eventName} event base ${sha} does not resolve to a commit in the checkout (fetch-depth too shallow?)`);
    }
    base = sha;
    exactBase = true;
  } else {
    // workflow_dispatch in CI, or any local run: branch-relative merge base.
    const candidates = [];
    const baseRef = (env.GITHUB_BASE_REF || '').trim();
    if (baseRef) candidates.push(`origin/${baseRef}`, baseRef);
    candidates.push('origin/main', 'main');
    for (const ref of candidates) {
      const mb = runGit(['merge-base', 'HEAD', ref]); // ref is an argv element, never shell-interpolated
      if (mb.ok && mb.out.trim()) { base = mb.out.trim(); break; }
    }
    if (!base) {
      return failClosed(
        'Could not resolve a base commit to diff against (tried: ' + candidates.join(', ') + '). The secret ' +
        'and prohibited-artifact guards must FAIL CLOSED, not skip. Ensure the workflow checks out enough ' +
        'history (fetch-depth: 0) and that the base branch is present.'
      );
    }
  }

  // Committed diff: an exact event base is compared DIRECTLY (git diff base HEAD), so a base that equals a
  // merge-base cannot collapse the range to nothing; a merge base keeps the three-dot form.
  const committedArgs = exactBase
    ? ['diff', '--name-only', base, 'HEAD']
    : ['diff', '--name-only', `${base}...HEAD`];

  // In CI a failure of ANY category is fatal: an unknown category must never silently become empty.
  const categories = {
    committed: committedArgs,
    staged: ['diff', '--name-only', '--cached'],
    untracked: ['ls-files', '--others', '--exclude-standard'],
    unstaged: ['diff', '--name-only'],
  };
  const parts = [];
  for (const [label, args] of Object.entries(categories)) {
    const r = runGit(args);
    if (!r.ok) {
      return failClosed(`the '${label}' git command failed in CI; refusing to report a possibly-empty change set`);
    }
    parts.push(r.out);
  }

  return [...new Set(parts.join('\n').split(/\r?\n/).map((s) => s.trim()).filter(Boolean))];
}

/**
 * Files changed on this run relative to the correct event base. Returns null only when git is genuinely
 * unavailable AND we are not in CI (the caller may then skip). In CI it never returns null — it throws.
 */
function changedFiles() {
  return computeChangedFiles();
}

/**
 * Milepost's one list of screens (portal/lib/screens.php, audit D, D5), as the shell reads it: every
 * row of mp_screens() with `lit`, the rail item it lights (mp_screen_rail_item()), and `offered`, the
 * people its link is offered to ('house', 'admin', 'tech', 'viewer', 'nobody' for no session). The file
 * is pure (it reads no database, config or session), so this runs the real functions, not a copy:
 * nothing is signed in and nothing is changed. Read once per guard file.
 */
let screensCache = null;
function screens() {
  if (screensCache) return screensCache;
  const lib = (f) => JSON.stringify(path.join(REPO_ROOT, 'portal', 'lib', f));
  const code = `define('MP_SINGLE_TENANT_ID', 1); require ${lib('settings_access.php')}; require ${lib('screens.php')};
    $people = ['house' => ['role' => 'admin', 'tenant_id' => 1], 'admin' => ['role' => 'admin', 'tenant_id' => 2],
      'tech' => ['role' => 'tech', 'tenant_id' => 2], 'viewer' => ['role' => 'viewer', 'tenant_id' => 2], 'nobody' => null];
    $rows = array_map(static fn(array $s): array => $s + ['lit' => mp_screen_rail_item($s['file']),
      'offered' => array_keys(array_filter($people, static fn(?array $u): bool => mp_screen_offered($s, $u)))], mp_screens());
    echo json_encode(['screens' => $rows, 'groups' => MP_SCREEN_GROUPS]);`;
  const out = execFileSync(process.env.MP_PHP_BINARY || 'php', ['-r', code], { encoding: 'utf8' });
  const data = JSON.parse(out);
  const rail = data.screens.filter((s) => ['rail', 'tools', 'admin'].includes(s.place));
  screensCache = { ...data, rail, byFile: Object.fromEntries(data.screens.map((s) => [s.file, s])) };
  return screensCache;
}

module.exports = {
  REPO_ROOT, lines, assertWindowsCapabilityBaseline,
  changedFiles, computeChangedFiles, ChangeSetError, defaultReadEvent,
  withCheckoutConfigLock, screens,
};
