'use strict';

/**
 * SECRET-PATTERN AND PROHIBITED-ARTIFACT GUARD — Phase 1A (test-only).
 *
 * The repository is PUBLIC. A leaked secret is a production incident, not a code-review nit.
 *
 * This scans the files CHANGED ON THIS BRANCH (relative to main) for:
 *   - credential-shaped literals (private keys, API keys, long secrets assigned to secret-ish names)
 *   - prohibited artifacts (installers, binaries, signing material, dumps, .env, config.php, archives)
 *
 * It also asserts the standing invariant that the real portal/config/config.php is never tracked.
 *
 * Reads files only. No network, no database, no production system, no Mission Control.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');

const { REPO_ROOT, changedFiles } = require('./_helpers');

/* --------------------------------------------------------------------------
 * Prohibited artifacts — never commit these to a public repo.
 * ------------------------------------------------------------------------ */
const PROHIBITED_EXT = new Set([
  '.msi', '.exe', '.dll', '.cab',          // installers / binaries
  '.deb', '.rpm', '.pkg', '.dmg',           // Linux/macOS packages and disk images
  '.pfx', '.p12', '.snk', '.key', '.pem',  // signing + private key material
  '.zip', '.7z', '.tar', '.gz',            // archives (deploy bundles)
  '.sql.gz', '.dump', '.bak',              // database dumps / backups
  '.log',                                  // logs
]);

const PROHIBITED_NAMES = [
  /(^|\/)config\.php$/,          // the real portal config — secrets
  /(^|\/)\.env$/,                // env files
  /(^|\/)\.env\.[^/]*$/,         // .env.local etc (.env.sample is explicitly allowed below)
  /(^|\/)state\.json$/,          // agent state — holds the bearer token + RustDesk password
  /(^|\/)agent-(?:mac|linux)\/dist\//, // generated agent build/package output
  /(^|\/)agent-(?:mac|linux)\/milepost-agent(?:-|$)/, // extensionless Go binaries
  /(^|\/)portal\/installers\/(?:mac|linux)\//, // out-of-band platform release artifacts
];

const NAME_ALLOWLIST = [
  /(^|\/)\.env\.sample$/,        // template only, no values
];

/* --------------------------------------------------------------------------
 * Secret-shaped content.
 *
 * Deliberately value-oriented: naming a config KEY (`service_secret`, `api_key`) in prose or in a
 * sample is fine and necessary. Assigning a long literal VALUE to one is not.
 *
 * Two properties are load-bearing and were both broken in the first cut of this guard:
 *
 *   1. The real config.php is a PHP array, so its keys are QUOTED: `'service_secret' => '<hex>'`.
 *      A pattern that jumps straight from the keyword to the separator with `\s*` cannot cross that
 *      closing quote and silently matches nothing. The key may therefore be followed by an optional
 *      quote/bracket before the separator.
 *   2. Every secret name in this codebase is snake_case (`app_secret`, `service_secret`, `relay_key`,
 *      `api_key`). `\bsecret\b` does NOT match inside `service_secret` — `_` is a word character, so
 *      there is no word boundary in front of `secret`. Leading `\b` is therefore fatal here and is
 *      deliberately omitted; a trailing boundary is kept where it is safe.
 *
 * `pass` is included because that is the actual DB-password key in config.php.
 * ------------------------------------------------------------------------ */

/** Key names that must never be assigned a real literal value. Matched as a substring, not a word. */
const SECRET_KEY = String.raw`(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|apikey|token|auth[_-]?token|access[_-]?token|bearer|relay[_-]?key|enroll[_-]?key|private[_-]?key|app[_-]?secret|service[_-]?secret)`;

/**
 * PLACEHOLDER RECOGNITION — deliberately STRICT.
 *
 * A sample config MUST be able to show the SHAPE of a credential without tripping the guard, or the guard
 * gets switched off and protects nothing. But the exemption is the guard's soft underbelly: anything it
 * waves through is, by construction, invisible.
 *
 * The first cut was PREFIX-anchored, so a real credential that merely BEGAN with a placeholder-ish word
 * sailed through. All three of these scanned clean on a PUBLIC repo:
 *
 *     'password' => 'YourStrongPass2026!'      (starts with "your")
 *     'pass'     => 'example8Wk2LmQz!vT4'      (starts with "example")
 *     'secret'   => 'RealSecret123...'         (bare `...$` allowance — any value ending in an ellipsis)
 *
 * The rule now: a placeholder must **be** the value — a plainly synthetic template — not merely prefix it.
 * The discriminator is that templates are SCREAMING_SNAKE identifiers or bracketed tokens; real secrets
 * carry mixed case and punctuation. `CHANGE_ME_64_HEX` is a template. `YourStrongPass2026!` is a password.
 */
const PLACEHOLDER_WORD =
  /(?:change[_-]?me|replace[_-]?me|paste|your|example|sample|placeholder|redacted|dummy|fake|todo|fixme|none|null|here|xxx+)/i;

function looksLikePlaceholder(value) {
  if (!value) return true;                          // empty value
  if (/^<[^>]*>$/.test(value)) return true;         // <token>, <64-hex>
  if (/^\$\{[^}]*\}$/.test(value)) return true;     // ${VAR}
  if (/^\$\([A-Za-z_][A-Za-z0-9_.]*\)$/.test(value)) return true; // $(Var) — WiX/MSBuild preprocessor reference
  if (/^%[A-Za-z_]+%$/.test(value)) return true;    // %VAR%
  if (/^[x*._-]+$/i.test(value)) return true;       // xxxxx, *****, ....., -----

  // A template CONSTANT: a single-case identifier, made only of words and separators, that NAMES itself a
  // placeholder. The discriminator is ENTROPY, not the prefix. Templates are written in one case with no
  // symbols; real credentials mix case, digits and punctuation.
  //
  //   ALL-UPPER (digits ok — "64" in CHANGE_ME_64_HEX is part of the template's name):
  //     CHANGE_ME · CHANGE_ME_64_HEX · YOUR_PASSWORD_HERE · EXAMPLE_TOKEN · PASTE_RUSTDESK_PUBLIC_KEY
  //   all-lower (NO digits — a digit in a lowercase value is an entropy signal, not a template):
  //     your-db-password · change_me · your_password_here
  //
  // Rejected, because each mixes case and/or carries digits/symbols:
  //     YourStrongPass2026!   example8Wk2LmQz!vT4   RealSecret123...
  const upperTemplate = /^[A-Z0-9_-]+$/.test(value);
  const lowerTemplate = /^[a-z][a-z_-]*$/.test(value);
  if ((upperTemplate || lowerTemplate) && PLACEHOLDER_WORD.test(value)) return true;

  // A deliberately TRUNCATED synthetic example: all-caps/digit filler ending in an ellipsis. Narrow, and
  // it replaces the old blanket `...$` rule.
  //   '123456:ABC-DEF...'  -> template (no lowercase)
  //   'RealSecret123...'   -> NOT a template; a real-looking value that happens to end in dots
  if (/^[A-Z0-9:_-]{1,24}\.\.\.$/.test(value)) return true;

  return false;
}

const SECRET_PATTERNS = [
  { name: 'private key block', re: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/ },
  { name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { name: 'OpenAI-style API key', re: /\bsk-[A-Za-z0-9]{32,}/ },
  { name: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{20,}/ },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  {
    // Connection string carrying inline credentials: mysql://user:pass@host, postgres://…, redis://…
    name: 'connection string with embedded credentials',
    re: /\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s:@/]+:([^\s:@/]+)@/i,
    valueGroup: 1,
  },
  {
    // Quoted-key tolerant: `'service_secret' => '<value>'`, `service_secret: "<value>"`, `PASS=<value>`.
    name: 'secret assigned a long literal value',
    re: new RegExp(
      SECRET_KEY + String.raw`['"\]]?\s*(?:=>|[:=])\s*['"]([^'"\s]{12,})['"]`,
      'i'
    ),
    valueGroup: 1,
  },
  {
    // Unquoted shell/env form ONLY: `export MILEPOST_SERVICE_SECRET=<64 hex>`.
    //
    // Anchored to the start of the line and to a bare credential-shaped token, because an unanchored
    // version matches ordinary code: `$pass = (string)($_POST['password'] ?? '');` in portal/public/
    // users.php:16 tripped it. A guard that cries wolf on normal PHP gets switched off, so the value
    // may not contain `$ ( ) [ ]` and must run to end of line.
    name: 'secret assigned a long unquoted value (env/shell form)',
    re: new RegExp(
      String.raw`^\s*(?:export\s+)?[A-Za-z0-9_]*` + SECRET_KEY +
        String.raw`[A-Za-z0-9_]*\s*=\s*([A-Za-z0-9+/=_.-]{16,})\s*$`,
      'i'
    ),
    valueGroup: 1,
  },
  {
    // NOTE: no leading \b — it would blind this to every snake_case name in the codebase.
    name: '64-hex secret near a secret keyword',
    re: /(?:secret|key|token|hash|password|passwd|pwd)[^\n]{0,40}\b[a-f0-9]{64}\b/i,
  },
];

/** Files whose whole purpose is to describe secret patterns — this test itself. */
const CONTENT_SCAN_SKIP = [/(^|\/)tests\/repo\/repo_hygiene\.test\.js$/];

const CONSOLE_BINDING = 'agent/FronteraTunnel.Tests/fixtures/console-binding-v1.json';
const CONSOLE_BINDING_SHA256 = 'eaa198a1385cabc7351e7d3fb8e149c752aafd224ab09e53c437d203f582a1cf';

// This shared PHP/Go contract fixture contains a public SHA-256 quote digest, not a
// credential. Admit only its exact field after recomputing it from the public quote;
// every other line and every secret pattern in that fixture is still scanned.
function verifiedPublicQuoteDigest(rel, line, text, pattern) {
  // This is a public provenance-hash placeholder in the frozen cross-app contract,
  // not a credential. Only that exact field/value at that exact path is admitted.
  if (rel === 'docs/contracts/westy-workflow-hardware-v3.json'
      && pattern === '64-hex secret near a secret keyword'
      && /^\s*"device_binding_key": "a{64}",\s*$/.test(line)) return true;
  // The invented sign-in of the Frontera wire fixture. PHP, Go and C# tests derive their expected values from exactly this text,
  // so it cannot become another placeholder. Only that line of that file is admitted.
  if (rel === 'agent/FronteraTunnel.Tests/fixtures/wire.json' && pattern === 'secret assigned a long literal value'
      && line.trim() === '"bearer": "synthetic-frontera-stage-one-only",') return true;
  // Digests of invented data that Milepost, the relay and the Agent have to agree on. Only this reviewed file, byte for byte.
  if (rel === CONSOLE_BINDING && pattern === '64-hex secret near a secret keyword'
      && /^"(?:device_key_hash|reference_hash)": "[a-f0-9]{64}",?$/.test(line.trim())) {
    return createHash('sha256').update(text.replace(/\r\n/g, '\n')).digest('hex') === CONSOLE_BINDING_SHA256;
  }
  if (rel !== 'portal/tests/fixtures/customer_orders/coastmark_secure_plus_v1.json'
      || pattern !== '64-hex secret near a secret keyword'
      || !/^\s*"quote_hash": "[a-f0-9]{64}"\s*$/.test(line)) return false;
  try {
    const quote = JSON.parse(text).quote;
    const { quote_hash: digest, ...publicQuote } = quote;
    // The cross-language fixture stores the contract's explicit field order.
    return line.trim() === '"quote_hash": "' + digest + '"'
      && createHash('sha256').update(JSON.stringify(publicQuote)).digest('hex') === digest;
  } catch { return false; }
}

test('only the reproducible public quote digest is admitted by the secret guard', () => {
  const rel = 'portal/tests/fixtures/customer_orders/coastmark_secure_plus_v1.json';
  const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
  const line = text.split(/\r?\n/).find(value => value.includes('"quote_hash"'));
  const pattern = '64-hex secret near a secret keyword';
  assert.equal(verifiedPublicQuoteDigest(rel, line, text, pattern), true);
  assert.equal(verifiedPublicQuoteDigest('portal/config/config.php', line, text, pattern), false);
  assert.equal(verifiedPublicQuoteDigest(rel, line, text.replace('1500', '1501'), pattern), false);
  assert.equal(verifiedPublicQuoteDigest(rel, line.replace('quote_hash', 'api_key'), text, pattern), false);
  assert.equal(verifiedPublicQuoteDigest(rel, line + ', "secret": "unrelated-value"', text, pattern), false);
  assert.equal(verifiedPublicQuoteDigest(rel, line, text, 'another secret pattern'), false);
  const hardware='docs/contracts/westy-workflow-hardware-v3.json';
  const example='    "device_binding_key": "'+'a'.repeat(64)+'",';
  assert.equal(verifiedPublicQuoteDigest(hardware,example,'',pattern),true);
  assert.equal(verifiedPublicQuoteDigest(hardware,example.replace('device_binding_key','service_secret'),'',pattern),false);
  assert.equal(verifiedPublicQuoteDigest('portal/config/config.php',example,'',pattern),false);
  assert.equal(verifiedPublicQuoteDigest(hardware,example.replace('a'.repeat(64),'0123456789abcdef'.repeat(4)),'',pattern),false);
  const wire = 'agent/FronteraTunnel.Tests/fixtures/wire.json', literal = 'secret assigned a long literal value';
  const bearer = '  "bearer": "synthetic-frontera-stage-one-only",';
  assert.equal(verifiedPublicQuoteDigest(wire, bearer, '', literal), true);
  assert.equal(verifiedPublicQuoteDigest(wire, bearer.replace('-only', '-only2'), '', literal), false);
  assert.equal(verifiedPublicQuoteDigest(wire, bearer.replace('bearer', 'password'), '', literal), false);
  assert.equal(verifiedPublicQuoteDigest(wire, bearer + ' "secret": "unrelated-value"', '', literal), false);
  assert.equal(verifiedPublicQuoteDigest(wire, bearer, '', pattern), false);
  assert.equal(verifiedPublicQuoteDigest('agent/EightWestAgent/Worker.cs', bearer, '', literal), false);
  const agreed = fs.readFileSync(path.join(REPO_ROOT, CONSOLE_BINDING), 'utf8');
  const agreedLine = agreed.split(/\r?\n/).find(value => value.includes('"device_key_hash"'));
  assert.equal(verifiedPublicQuoteDigest(CONSOLE_BINDING, agreedLine, agreed, pattern), true);
  assert.equal(verifiedPublicQuoteDigest(CONSOLE_BINDING, agreedLine, agreed + ' ', pattern), false);
  assert.equal(verifiedPublicQuoteDigest(CONSOLE_BINDING, agreedLine.replace('device_key_hash', 'app_secret'), agreed, pattern), false);
  assert.equal(verifiedPublicQuoteDigest(wire, agreedLine, agreed, pattern), false);
});

const TEXT_EXT = new Set([
  '.md', '.js', '.mjs', '.cjs', '.json', '.php', '.sql', '.cs', '.ps1', '.yml', '.yaml',
  '.txt', '.css', '.html', '.xml', '.wxs', '.sample', '.csproj', '.gitignore',
]);

function isText(rel) {
  const ext = path.extname(rel).toLowerCase();
  return TEXT_EXT.has(ext) || !ext;
}

// Only the four supplied public certificates, with their exact contents, may use these paths.
const signerFixtures = new Map(Object.entries({
  'leaf-2026-11-15.pem': 'c8caff72f1fc14aff40e30a31f22c746e11a326e60702ab347e487eef3d5a7ee',
  'intermediate-eoc-ca-03.pem': 'c54a2d79d8fbeb3d45363c479777cae364118eeb4e680e73663ac38b9abb6e0c',
  'intermediate-pca-2021.pem': '73841bf1d081f69b12b59c772ecb71d8ef0a9d7cd57225bac990514b9a432e19',
  'root-2020.pem': '9749b1f206faf93d02255757d354d23abc56ac3310c2a3f3d8d146f4c45d2d97',
}).map(([name, hash]) => ['agent/EightWestAgent.Tests/fixtures/signer/' + name, hash]));

function exactSignerFixture(rel, body) {
  return signerFixtures.get(rel) === createHash('sha256').update(body.replace(/\r\n/g, '\n')).digest('hex');
}

test('only the supplied public signer fixtures get a PEM exception', () => {
  for (const rel of signerFixtures.keys()) {
    const body = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    assert.deepEqual(prohibitedArtifactReasons(rel), []);
    assert.ok(!exactSignerFixture(rel, body + 'extra') && !exactSignerFixture(rel + '.pem', body));
  }
});

function prohibitedArtifactReasons(rel) {
  if (signerFixtures.has(rel) && exactSignerFixture(rel, fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8'))) return [];
  if (NAME_ALLOWLIST.some((re) => re.test(rel))) return [];
  const lower = rel.toLowerCase();
  const ext = path.extname(lower);
  const reasons = [];
  if (PROHIBITED_EXT.has(ext)) reasons.push(`prohibited extension ${ext}`);
  if (PROHIBITED_NAMES.some((re) => re.test(rel))) reasons.push('prohibited filename');
  return reasons;
}

test('no prohibited artifact (installer, binary, key material, dump, .env, config.php) is added on this branch', (t) => {
  const changed = changedFiles();
  if (changed === null) {
    t.skip('git not available — cannot determine the change set');
    return;
  }

  const violations = [];
  for (const rel of changed) {
    for (const reason of prohibitedArtifactReasons(rel)) violations.push(`${rel}  (${reason})`);
  }

  assert.deepEqual(violations, [], `Prohibited artifact(s) in the change set:\n  ${violations.join('\n  ')}`);
});

test('the artifact guard catches current Windows, macOS, and Linux release shapes (guard self-test)', () => {
  const mustReject = [
    'portal/installers/agent-template-full.msi',
    'portal/installers/linux/milepost-agent-amd64.deb',
    'portal/installers/mac/milepost-agent-arm64',
    'agent-linux/dist/milepost-agent-linux-amd64',
    'agent-mac/dist/milepost-agent-macos-arm64',
    'agent-mac/milepost-agent',
    'release/Milepost.pkg',
    'release/Milepost.dmg',
  ];
  assert.deepEqual(
    mustReject.filter((rel) => prohibitedArtifactReasons(rel).length === 0),
    [],
    'A forced git add must not bypass package/binary hygiene for any supported platform'
  );

  for (const rel of [
    'agent-linux/scripts/package-deb.sh',
    'agent-linux/README.md',
    'agent-mac/README.md',
    'portal/installers/README.txt',
  ]) {
    assert.deepEqual(prohibitedArtifactReasons(rel), [], `source/documentation must remain allowed: ${rel}`);
  }
});

test('no secret-shaped literal is introduced in the files changed on this branch', (t) => {
  const changed = changedFiles();
  if (changed === null) {
    t.skip('git not available — cannot determine the change set');
    return;
  }

  const violations = [];

  for (const rel of changed) {
    if (CONTENT_SCAN_SKIP.some((re) => re.test(rel))) continue;
    if (!isText(rel)) continue;

    const abs = path.join(REPO_ROOT, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;

    const text = fs.readFileSync(abs, 'utf8');
    text.split(/\r?\n/).forEach((line, i) => {
      for (const p of SECRET_PATTERNS) {
        const m = p.re.exec(line);
        if (!m) continue;
        if (verifiedPublicQuoteDigest(rel, line, text, p.name)) continue;

        // A sample/doc is allowed to show the SHAPE of a credential (CHANGE_ME_64_HEX, <token>, ...).
        // Only a value that does not look like a placeholder counts as a leak.
        if (p.valueGroup && looksLikePlaceholder(m[p.valueGroup])) continue;

        violations.push(`${rel}:${i + 1}  [${p.name}]`);
      }
    });
  }

  assert.deepEqual(violations, [], `Possible secret(s) in the change set:\n  ${violations.join('\n  ')}`);
});

/**
 * GUARD SELF-TEST.
 *
 * A secret scanner that matches nothing passes every run and protects nothing. The first cut of this
 * guard did exactly that: the quoted-key form and the snake_case names used by the real config.php
 * evaded every pattern, so a doc containing the entire live credential set scanned clean.
 *
 * These cases are the shapes that actually appear in portal/config/config.php and the RT .env. If any
 * MUST-CATCH line stops matching, the guard has regressed to being decorative — fail loudly.
 */
const MUST_CATCH = [
  ["config.php DB password", "        'pass' => 'Hg7#Kd92LmQz!vT4',"],
  ["config.php app_secret", "    'app_secret' => 'a3f1c09e7b2d4856a3f1c09e7b2d4856a3f1c09e7b2d4856a3f1c09e7b2d4856',"],
  ["config.php service_secret", "    'service_secret'        => 'b4e2d18f6c3a5967b4e2d18f6c3a5967b4e2d18f6c3a5967b4e2d18f6c3a5967',"],
  ["config.php RustDesk relay_key", "        'relay_key'  => 'OeQr8vK2mNbXcZaSdFgHjKlPoIuYtRe0wQ=',"],
  ["config.php AI api_key", "    'api_key' => 'sk-ant-api03-REALLOOKINGKEYMATERIAL0123456789',"],
  ["RT env service secret (unquoted)", 'export MILEPOST_SERVICE_SECRET=c5f3e29a7d4b6178c5f3e29a7d4b6178c5f3e29a7d4b6178c5f3e29a7d4b6178'],
  ["yaml-style password", '  password: "S3cretPassw0rd!!"'],

  // --- Placeholder-bypass regressions (found in review, 2026-07-13) -------------------------------
  // The prefix-anchored allowlist waved these through: a real credential that merely BEGAN with a
  // placeholder word, or ANY value ending in an ellipsis, was treated as a sample.
  ["real password beginning with 'Your'", "        'password' => 'YourStrongPass2026!',"],
  ["real password beginning with 'example'", "        'pass' => 'example8Wk2LmQz!vT4',"],
  ["real secret ending in an ellipsis", "    'secret' => 'RealSecret123...',"],

  // --- Do-not-weaken checklist: each key class must stay detectable ------------------------------
  ["connection string with inline password", "    'dsn' => 'mysql://milepost:Tr0ub4dor&3@db.internal:3306/milepost',"],
  ["bare token key", "    'token' => '7492013845:AAHxK2mNbXcZaSdFgHjKlPoIuYtRe0wQ',"],
  ["private key material", '-----BEGIN OPENSSH PRIVATE KEY-----'],
];

/** Legitimate shapes that MUST NOT trip the guard, or the guard gets switched off and stops working. */
const MUST_IGNORE = [
  ["sample DB password", "        'pass' => 'CHANGE_ME_STRONG_PASSWORD',"],
  ["sample app_secret", "    'app_secret' => 'CHANGE_ME_64_HEX_CHARS',"],
  ["sample service_secret", "    'service_secret'        => 'CHANGE_ME_64_HEX',"],
  ["sample relay_key", "        'relay_key'  => 'PASTE_RUSTDESK_PUBLIC_KEY',"],
  ["empty value", "            'pass'   => '',"],
  ["prose naming the key", 'The `service_secret` is a shared secret used to authenticate the RT backend.'],
  ["telegram example placeholder", "            // ['type' => 'telegram', 'token' => '123456:ABC-DEF...', 'chat_id' => '-1001234567890'],"],
  // Real code from portal/public/users.php:16 — reading a password off a form is not leaking one.
  ["PHP reads a password from POST", "        $pass     = (string)(\$_POST['password'] ?? '');"],
  ["PHP password length check", "        if (strlen($pass) < 10) { $err = 'New password must be at least 10 characters.'; }"],

  // Templates the STRICT placeholder rule must still recognise (SCREAMING_SNAKE / bracketed / bare word).
  ["YOUR_PASSWORD_HERE template", "    'password' => 'YOUR_PASSWORD_HERE',"],
  ["EXAMPLE_TOKEN template", "    'token' => 'EXAMPLE_TOKEN_VALUE_HERE',"],
  ["angle-bracket token", "    'service_secret' => '<64-hex-service-secret>',"],
  ["env-var interpolation", "    'app_secret' => '${MILEPOST_APP_SECRET}',"],
  ["TODO placeholder", "    'api_key' => 'TODO',"],
  // Real line from DEPLOYMENT.md:153 — a lowercase, digit-free, word-only doc placeholder.
  ["lowercase kebab doc placeholder", "    'pass' => 'your-db-password',"],
  ["angle-bracket prose placeholder", "'app_secret' => '<64 random hex chars>',   // see below"],
  // Real line from agent/installer/Product.wxs:152 — a WiX condition comparing ENROLLKEY to the
  // $(EnrollDefault) preprocessor constant (whose value is itself a PLACEHOLDER string). A
  // reference is a variable NAME, not key material — same class as ${VAR} and %VAR% above.
  ["WiX preprocessor reference", "                 Condition='EXISTINGENROLLKEY64 AND ENROLLKEY = \"$(EnrollDefault)\"' />"],
];

test('the secret guard actually catches the real config.php credential shapes (guard self-test)', () => {
  const missed = MUST_CATCH
    .filter(([, line]) => !SECRET_PATTERNS.some((p) => {
      const m = p.re.exec(line);
      return m && !(p.valueGroup && looksLikePlaceholder(m[p.valueGroup]));
    }))
    .map(([label]) => label);

  assert.deepEqual(
    missed, [],
    'The secret guard FAILED to catch a real credential shape. It is not protecting this public repo:\n  ' +
      missed.join('\n  ')
  );
});

test('the secret guard does not flag placeholders and prose (guard self-test)', () => {
  const falsePositives = MUST_IGNORE
    .filter(([, line]) => SECRET_PATTERNS.some((p) => {
      const m = p.re.exec(line);
      return m && !(p.valueGroup && looksLikePlaceholder(m[p.valueGroup]));
    }))
    .map(([label]) => label);

  assert.deepEqual(
    falsePositives, [],
    'The secret guard flagged a legitimate placeholder/prose line. False positives get guards disabled:\n  ' +
      falsePositives.join('\n  ')
  );
});

test('the real portal/config/config.php is never tracked by git (standing invariant)', (t) => {
  let tracked;
  try {
    tracked = execFileSync('git', ['ls-files', 'portal/config'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
  } catch (_) {
    t.skip('git not available');
    return;
  }

  const files = tracked.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  assert.ok(
    !files.includes('portal/config/config.php'),
    'portal/config/config.php must NEVER be tracked — it holds DB credentials, app_secret, service_secret, ' +
      'the RustDesk relay key, and the AI API key, and this repository is PUBLIC'
  );
  assert.ok(
    files.includes('portal/config/config.sample.php'),
    'the sample config (no values) should remain tracked'
  );
});

test('.gitignore still covers the secret config file', () => {
  const gi = fs.readFileSync(path.join(REPO_ROOT, '.gitignore'), 'utf8');
  assert.ok(
    /portal\/config\/config\.php/.test(gi),
    '.gitignore must keep ignoring portal/config/config.php'
  );
});
