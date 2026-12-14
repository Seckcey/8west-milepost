'use strict';

/** Linux native-agent release bundle and combined-publication guards (test-only). */
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { REPO_ROOT } = require('./_helpers');
const TOOLS = path.join(REPO_ROOT, 'tools', 'linux-release');
const COMMIT = '1234567890abcdef1234567890abcdef12345678';
const VERSION = '0.3.0-1';
const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const sha256 = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const commandAvailable = (command, args = ['--version']) => spawnSync(command, args, { encoding: 'utf8' }).status === 0;
const haveLinuxPackageTools = process.platform !== 'win32'
  && commandAvailable('bash', ['--version'])
  && commandAvailable('dpkg-deb', ['--version'])
  && commandAvailable('php', ['--version']);

function run(command, args, options = {}) {
  return spawnSync(command, args, { encoding: 'utf8', ...options });
}

test('root-owned 0600 canonical lock allows root flock and refuses an ordinary open', {
  skip: process.platform === 'win32' || !commandAvailable('bash', ['--version']),
}, (t) => {
  const uid = process.getuid();
  if (uid !== 0 && run('sudo', ['-n', 'true']).status !== 0) return t.skip('root fixture capability unavailable');
  if (uid === 0 && !commandAvailable('setpriv', ['--version'])) return t.skip('setpriv unavailable');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'milepost-root-lock-'));
  fs.chmodSync(root, 0o755);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const lock = path.join(root, 'canonical.lock');
  const rootRun = args => uid === 0 ? run('bash', args) : run('sudo', ['-n', 'bash', ...args]);
  let result = rootRun(['-c', 'printf fixture-lock > "$1"; chmod 0600 "$1"', 'root-fixture', lock]);
  assert.equal(result.status, 0, result.stderr);
  const before = fs.statSync(lock);
  assert.equal(before.uid, 0);
  assert.equal(before.mode & 0o777, 0o600);
  result = rootRun(['-c', 'exec 9< "$1"; flock -n 9', 'root-reader', lock]);
  assert.equal(result.status, 0, result.stderr);
  const args = ['-c', 'exec 9< "$1"; flock -n 9', 'ordinary-reader', lock];
  result = uid === 0
    ? run('setpriv', ['--reuid', '65534', '--regid', '65534', '--clear-groups', 'bash', ...args])
    : run('bash', args);
  assert.notEqual(result.status, 0, 'an ordinary user must not open the root-only lock');
  const after = fs.statSync(lock);
  for (const key of ['dev', 'ino', 'uid', 'gid', 'mode', 'size', 'nlink']) assert.equal(after[key], before[key]);
});

function lockIdentity(file) {
  const stat = fs.statSync(file);
  return { dev: stat.dev, ino: stat.ino, mode: stat.mode, uid: stat.uid,
    gid: stat.gid, nlink: stat.nlink, bytes: stat.size, sha256: sha256(file) };
}

function exerciseLockFailures(root, lock, args, backup, portal) {
  const identity = lockIdentity(lock);
  const config = fs.readFileSync(path.join(portal, 'config/config.php'));
  const unchanged = () => {
    assert.deepEqual(lockIdentity(lock), identity, 'the canonical lock object and bytes must persist');
    assert.deepEqual(fs.readFileSync(path.join(portal, 'config/config.php')), config);
    assert.deepEqual(fs.readdirSync(backup), [], 'lock failure must precede recovery copies');
    assert.equal(fs.existsSync(path.join(portal, 'installers')), false, 'lock failure must precede live artifact copies');
  };
  let result = run('bash', ['-c',
    'exec 9< "$1"; flock -n 9 || exit 90; shift; bash "$@"',
    'held-lock', lock, ...args]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /another production operation is active/);
  unchanged();

  const install = run('bash', ['-c', 'command -v install']).stdout.trim();
  const shim = path.join(root, 'fault-tools');
  fs.mkdirSync(shim);
  for (const fault of ['nonzero', 'crash']) {
    const script = [
      '#!/bin/bash', 'set -eu', 'exec 9< "$NATIVE_TEST_LOCK"',
      'if flock -n 9; then',
      '  flock -u 9; exec 9<&-; exec "$NATIVE_TEST_REAL_INSTALL" "$@"', 'fi',
      'echo LOCK_HELD_AT_FAILURE >&2',
      fault === 'crash' ? 'kill -KILL "$NATIVE_TEST_PUBLISHER"' : 'exit 73',
      'exit 73', '',
    ].join('\n');
    fs.writeFileSync(path.join(shim, 'install'), script, { mode: 0o755 });
    result = run('bash', ['-c',
      'export NATIVE_TEST_PUBLISHER=$$; exec bash "$@"', 'fault-publisher', ...args], {
      env: { ...process.env, PATH: shim + ':' + process.env.PATH,
        NATIVE_TEST_LOCK: lock, NATIVE_TEST_REAL_INSTALL: install },
    });
    if (fault === 'crash') assert.equal(result.signal, 'SIGKILL', result.stderr);
    else assert.equal(result.status, 73, result.stderr);
    assert.match(result.stderr, /LOCK_HELD_AT_FAILURE/);
    assert.equal(run('bash', ['-c', 'exec 9< "$1"; flock -w 2 9', 'released-lock', lock]).status, 0);
    unchanged();
  }
}


function makeConfig(root, state = false) {
  const file = path.join(root, `config-${state === null ? 'absent' : String(state)}.php`);
  const linux = state === null ? '' : `
  'linux_agent' => [
    'enabled' => ${state ? 'true' : 'false'},
    'package_version' => '0.0.9-1',
    'sha256_amd64' => '${'a'.repeat(64)}',
    'sha256_arm64' => '${'b'.repeat(64)}',
    'future_key' => 'preserve-me',
  ],`;
  fs.writeFileSync(file, `<?php
return [
  'db' => ['host' => 'private-db', 'pass' => 'fixture'],
  'feature_that_must_survive' => ['enabled' => true, 'limit' => 17],${linux}
];
`);
  return file;
}

function makeManifest(bundle, artifacts) {
  const manifest = {
    kind: 'milepost-linux-agent-release',
    schemaVersion: '1.0.0',
    sourceCommit: COMMIT,
    agentVersion: '0.3.0',
    packageVersion: VERSION,
    artifacts: artifacts.map(({ arch, file, packageName = 'milepost-agent', version = VERSION }) => ({
      architecture: arch,
      file: path.basename(file),
      package: packageName,
      version,
      sha256: sha256(file),
      bytes: fs.statSync(file).size,
    })),
  };
  fs.writeFileSync(path.join(bundle, 'linux-agent-release.json'), `${JSON.stringify(manifest, null, 2)}\n`);
}

function buildDeb(bundle, arch, { actualVersion = VERSION, ownsConfig = false, ownsSwitch = false, omitTemplate = false, compression = 'xz' } = {}) {
  const root = fs.mkdtempSync(path.join(bundle, `.pkg-${arch}-`));
  fs.mkdirSync(path.join(root, 'DEBIAN'), { recursive: true });
  fs.mkdirSync(path.join(root, 'usr', 'lib', 'milepost-agent'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib', 'systemd', 'system'), { recursive: true });
  fs.writeFileSync(path.join(root, 'DEBIAN', 'control'), `Package: milepost-agent
Version: ${actualVersion}
Section: admin
Priority: optional
Architecture: ${arch}
Maintainer: Test <test@example.invalid>
Description: fixture
`);
  for (const script of ['preinst', 'postinst', 'prerm', 'postrm']) {
    const scriptPath = path.join(root, 'DEBIAN', script);
    fs.writeFileSync(scriptPath, '#!/bin/sh\nexit 0\n');
    fs.chmodSync(scriptPath, 0o755);
  }
  const binary = path.join(root, 'usr', 'lib', 'milepost-agent', 'milepost-agent');
  fs.writeFileSync(binary, 'fixture binary bytes\n');
  fs.chmodSync(binary, 0o755);
  const helper = path.join(root, 'usr', 'lib', 'milepost-agent', 'milepost-helper');
  fs.writeFileSync(helper, 'fixture helper bytes\n');
  fs.chmodSync(helper, 0o755);
  fs.writeFileSync(path.join(root, 'lib', 'systemd', 'system', 'milepost-agent.service'), '[Service]\nExecStart=/usr/lib/milepost-agent/milepost-agent\n');
  fs.writeFileSync(path.join(root, 'lib', 'systemd', 'system', 'milepost-agent-helper.service'), '[Service]\nExecStart=/usr/lib/milepost-agent/milepost-helper\n');
  fs.writeFileSync(path.join(root, 'lib', 'systemd', 'system', 'milepost-agent-update-supervisor.service'), '[Service]\nExecStart=/var/lib/milepost-agent-updater/supervisor --supervise-update\n');
  if (!omitTemplate) {
    const template = path.join(root, 'lib', 'systemd', 'system', 'milepost-agent-terminal@.service');
    fs.writeFileSync(template, '[Service]\n');
    fs.chmodSync(template, 0o644);
  }
  fs.mkdirSync(path.join(root, 'etc', 'milepost-agent'), { recursive: true });
  const policy = path.join(root, 'etc', 'milepost-agent', 'helper-policy.json');
  fs.writeFileSync(policy, '{"schema":"milepost.linux_helper_policy.v1","allowed_services":[],"allowed_packages":[],"allow_reboot":false,"allow_agent_update":true}\n');
  fs.chmodSync(policy, 0o600);
  if (ownsSwitch) fs.writeFileSync(path.join(root, 'etc', 'milepost-agent', 'terminal-policy.json'), '{}\n');
  fs.writeFileSync(path.join(root, 'DEBIAN', 'conffiles'), '/etc/milepost-agent/helper-policy.json\n');
  if (ownsConfig) {
    fs.writeFileSync(path.join(root, 'etc', 'milepost-agent', 'config.json'), '{}\n');
  }
  const output = path.join(bundle, `milepost-agent-${arch}.deb`);
  const result = run('dpkg-deb', ['--build', '--root-owner-group', '-Z' + compression, root, output]);
  fs.rmSync(root, { recursive: true, force: true });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return output;
}

function makeBundle(t, overrides = {}) {
  const bundle = fs.mkdtempSync(path.join(os.tmpdir(), 'milepost-linux-release-'));
  t.after(() => fs.rmSync(bundle, { recursive: true, force: true }));
  const amd64 = buildDeb(bundle, 'amd64', overrides.amd64);
  const arm64 = buildDeb(bundle, 'arm64', overrides.arm64);
  makeManifest(bundle, [
    { arch: 'amd64', file: amd64, version: overrides.manifestVersion || VERSION },
    { arch: 'arm64', file: arm64, version: overrides.manifestVersion || VERSION },
  ]);
  return bundle;
}

test('release tooling is source-bound and publishes packages before the atomic config activation', () => {
  for (const file of ['release.php', 'build-release.sh', 'validate-bundle.sh', 'prepare-stage.sh',
    'validate-stage.sh', 'publish-stage.sh']) {
    assert.ok(fs.existsSync(path.join(TOOLS, file)), `${file} must exist`);
  }
  const build = read('tools/linux-release/build-release.sh');
  assert.match(build, /git rev-parse HEAD[\s\S]*SOURCE_COMMIT/);
  assert.match(build, /git status --porcelain=v1 --untracked-files=all --[\s\S]*agent-linux[\s\S]*tools\/linux-release[\s\S]*tools\/native-release[\s\S]*portal\/lib\/native_update\.php/,
    'the source-commit claim must fail closed on dirty agent, release tooling, or native signing-authority inputs');
  assert.match(build, /VERSION" == '0\.3\.0-1'/,
    'the 0.3.0 source bundle cannot be relabeled as another Debian release');
  assert.match(build, /package-deb\.sh" amd64[\s\S]*package-deb\.sh" arm64/);

  const validate = read('tools/linux-release/validate-bundle.sh');
  assert.doesNotMatch(validate, /dpkg(?:-deb)?\s+(?:--install|-i|--extract|-x)\b/,
    'release validation must never install or extract an untrusted package root');
  assert.match(validate, /dpkg-deb --field/);
  assert.match(validate, /dpkg-deb --contents/);
  assert.match(validate, /package must not own endpoint configuration/);
  assert.match(validate, /terminal template is missing/);
  assert.match(validate, /package must not own the terminal switch/);
  assert.match(validate, /helper policy must be the only preserved conffile/);

  const publish = read('tools/linux-release/publish-stage.sh');
  assert.match(publish, /DEPLOYED_SHA_FILE[\s\S]*SOURCE_COMMIT/,
    'publication must bind to the already-deployed combined source commit');
  const packageMove = publish.indexOf('milepost-agent-amd64.deb"');
  const activationComment = publish.indexOf('Atomic config rename is deliberately last');
  const configMove = publish.indexOf('"$tmp_config" "$live_config"');
  assert.ok(packageMove >= 0 && activationComment > packageMove && configMove > activationComment,
    'both package paths must be prepared before config atomically enables their public route');
  assert.match(publish, /validate-stage\.sh[\s\S]*flock -n 8/,
    'validation and optimistic config checking must happen before the publication lock/mutations');
});

test('config renderer handles absent, disabled, and already-enabled baselines without changing unrelated values', (t) => {
  if (!commandAvailable('php', ['--version'])) return t.skip('PHP CLI unavailable');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'milepost-linux-config-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bundle = path.join(root, 'bundle');
  fs.mkdirSync(bundle);
  const payloadA = path.join(bundle, 'milepost-agent-amd64.deb');
  const payloadB = path.join(bundle, 'milepost-agent-arm64.deb');
  fs.writeFileSync(payloadA, 'amd64 reviewed package fixture');
  fs.writeFileSync(payloadB, 'arm64 reviewed package fixture');
  makeManifest(bundle, [{ arch: 'amd64', file: payloadA }, { arch: 'arm64', file: payloadB }]);
  const probe = `
$base = include $argv[1]; $staged = include $argv[2];
$linux = $staged['linux_agent']; unset($base['linux_agent'], $staged['linux_agent']);
echo json_encode(['same' => $base === $staged, 'linux' => $linux], JSON_THROW_ON_ERROR);
`;
  for (const state of [null, false, true]) {
    const base = makeConfig(root, state);
    const staged = path.join(root, `staged-${state === null ? 'absent' : String(state)}.php`);
    let result = run('php', [path.join(TOOLS, 'release.php'), 'render-config', bundle, COMMIT, base, staged]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    result = run('php', [path.join(TOOLS, 'release.php'), 'check-config', bundle, COMMIT, base, staged, '-']);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.doesNotMatch(result.stdout + result.stderr, /fixture/,
      'config validation output must never expose unrelated secrets');

    result = run('php', ['-r', probe, base, staged]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const observed = JSON.parse(result.stdout);
    assert.equal(observed.same, true);
    assert.equal(observed.linux.enabled, true);
    assert.equal(observed.linux.package_version, VERSION);
    assert.equal(observed.linux.source_commit, COMMIT);
    if (state !== null) assert.equal(observed.linux.future_key, 'preserve-me');
    assert.equal(observed.linux.sha256_amd64, sha256(payloadA));
    assert.equal(observed.linux.sha256_arm64, sha256(payloadB));

    if (state === false) {
      fs.appendFileSync(staged, "<?php /* unrelated tamper */\n");
      result = run('php', [path.join(TOOLS, 'release.php'), 'check-config', bundle, COMMIT, base, staged, '-']);
      assert.notEqual(result.status, 0, 'a changed or output-producing staged config must fail closed');
    }
  }
});

test('bundle validator accepts both reviewed packages and rejects corruption or a missing architecture',
  { skip: !haveLinuxPackageTools && 'Linux dpkg-deb/bash/PHP tools unavailable' }, (t) => {
    const bundle = makeBundle(t);
    const validator = path.join(TOOLS, 'validate-bundle.sh');
    let result = run('bash', [validator, bundle, COMMIT]);
    assert.equal(result.status, 0, result.stdout + result.stderr);

    fs.appendFileSync(path.join(bundle, 'milepost-agent-amd64.deb'), 'corrupt');
    result = run('bash', [validator, bundle, COMMIT]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /size mismatch|SHA-256 mismatch/);

    const fresh = makeBundle(t);
    fs.rmSync(path.join(fresh, 'milepost-agent-arm64.deb'));
    result = run('bash', [validator, fresh, COMMIT]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /missing or unsafe/);
  });

test('bundle validator rejects mismatched Debian metadata and package-owned endpoint config',
  { skip: !haveLinuxPackageTools && 'Linux dpkg-deb/bash/PHP tools unavailable' }, (t) => {
    const wrongVersion = makeBundle(t, { arm64: { actualVersion: '0.3.0-2' } });
    let result = run('bash', [path.join(TOOLS, 'validate-bundle.sh'), wrongVersion, COMMIT]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Debian metadata mismatch/);

    const ownsConfig = makeBundle(t, { amd64: { ownsConfig: true } });
    result = run('bash', [path.join(TOOLS, 'validate-bundle.sh'), ownsConfig, COMMIT]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /must not own endpoint configuration/);
    for (const [options, reason] of [[{ ownsSwitch: true }, /must not own the terminal switch/],
      [{ omitTemplate: true }, /terminal template is missing/],
      [{ compression: 'gzip' }, /unexpected Debian archive members/]]) {
      const invalid = makeBundle(t, { amd64: options });
      result = run('bash', [path.join(TOOLS, 'validate-bundle.sh'), invalid, COMMIT]);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, reason);
    }
  });

test('publisher makes packages service-readable, preserves config, and refuses a stale baseline before mutation',
  { skip: !haveLinuxPackageTools && 'Linux dpkg-deb/bash/PHP tools unavailable' }, (t) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'milepost-linux-publish-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const bundle = makeBundle(t);
    const portal = path.join(root, 'portal');
    const backup = path.join(root, 'backups');
    const stage = path.join(root, 'stage');
    const shaFile = path.join(root, 'current-sha');
    const operationLock = path.join(root, 'production-operation.lock');
    fs.writeFileSync(operationLock, 'fixture-lock\n', { mode: 0o600 });
    const originalLock = lockIdentity(operationLock);
    fs.mkdirSync(path.join(portal, 'config'), { recursive: true });
    fs.mkdirSync(backup);
    const config = makeConfig(path.join(portal, 'config'), null);
    fs.renameSync(config, path.join(portal, 'config', 'config.php'));
    fs.writeFileSync(shaFile, `${COMMIT}\n`);

    let result = run('bash', [path.join(TOOLS, 'prepare-stage.sh'), bundle,
      path.join(portal, 'config', 'config.php'), COMMIT, stage]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    exerciseLockFailures(root, operationLock,
      [path.join(TOOLS, 'publish-stage.sh'), stage, portal, backup, shaFile, COMMIT, operationLock], backup, portal);
    result = run('bash', [path.join(TOOLS, 'publish-stage.sh'), stage, portal, backup, shaFile, COMMIT, operationLock]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.deepEqual(lockIdentity(operationLock), originalLock);

    for (const dir of [path.join(portal, 'installers'), path.join(portal, 'installers', 'linux')]) {
      assert.equal(fs.statSync(dir).mode & 0o777, 0o755,
        'the web-service account must be able to traverse the non-public package directory');
    }
    for (const arch of ['amd64', 'arm64']) {
      assert.equal(fs.statSync(path.join(portal, 'installers', 'linux', `milepost-agent-${arch}.deb`)).mode & 0o777,
        0o644, 'the web-service account must be able to read the reviewed package');
    }
    const probe = run('php', ['-r', '$c=include $argv[1]; echo json_encode($c);',
      path.join(portal, 'config', 'config.php')]);
    assert.equal(probe.status, 0, probe.stdout + probe.stderr);
    const published = JSON.parse(probe.stdout);
    assert.equal(published.linux_agent.enabled, true);
    assert.deepEqual(published.feature_that_must_survive, { enabled: true, limit: 17 });
    assert.equal(published.db.pass, 'fixture');
    assert.ok(fs.readdirSync(backup).some((name) => name.startsWith('linux-agent-')),
      'publication must retain private rollback material');

    const stalePortal = path.join(root, 'stale-portal');
    const staleStage = path.join(root, 'stale-stage');
    fs.mkdirSync(path.join(stalePortal, 'config'), { recursive: true });
    const staleGenerated = makeConfig(path.join(stalePortal, 'config'), null);
    const staleConfig = path.join(stalePortal, 'config', 'config.php');
    fs.renameSync(staleGenerated, staleConfig);
    result = run('bash', [path.join(TOOLS, 'prepare-stage.sh'), bundle, staleConfig, COMMIT, staleStage]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    fs.appendFileSync(staleConfig, "\n// coordinated config change after staging\n");
    const staleBytes = fs.readFileSync(staleConfig);
    result = run('bash', [path.join(TOOLS, 'publish-stage.sh'), staleStage, stalePortal, backup,
      shaFile, COMMIT, operationLock]);
    assert.notEqual(result.status, 0, 'publisher must refuse a config changed after staging');
    assert.deepEqual(fs.readFileSync(staleConfig), staleBytes, 'refusal must preserve the newer live config bytes');
    assert.equal(fs.existsSync(path.join(stalePortal, 'installers')), false,
      'stale config refusal must happen before placing either package');
  });

test('config renderer keeps the live file text, so a required settings file is never frozen', (t) => {
  if (!commandAvailable('php', ['--version'])) return t.skip('PHP CLI unavailable');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'milepost-linux-config-text-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bundle = path.join(root, 'bundle');
  fs.mkdirSync(bundle);
  const payloadA = path.join(bundle, 'milepost-agent-amd64.deb');
  const payloadB = path.join(bundle, 'milepost-agent-arm64.deb');
  fs.writeFileSync(payloadA, 'amd64 reviewed package fixture');
  fs.writeFileSync(payloadB, 'arm64 reviewed package fixture');
  makeManifest(bundle, [{ arch: 'amd64', file: payloadA }, { arch: 'arm64', file: payloadB }]);
  const activation = path.join(root, 'activation.php');
  fs.writeFileSync(activation, "<?php\nreturn ['westy' => ['key' => 'before']];\n");
  const comment = '// The live config pulls part of its settings from another file; that must stay a require.';
  const base = path.join(root, 'live-config.php');
  fs.writeFileSync(base, `<?php
${comment}
$activation = require ${JSON.stringify(activation)};
return [
  'db' => ['host' => 'private-db', 'pass' => 'fixture'],
  'westy' => $activation['westy'],
  'linux_agent' => [
    'enabled' => false,
    'package_version' => '0.0.9-1',
    'sha256_amd64' => '${'a'.repeat(64)}',
    'sha256_arm64' => '${'b'.repeat(64)}',
  ],
];
`);
  const staged = path.join(root, 'staged.php');
  let result = run('php', [path.join(TOOLS, 'release.php'), 'render-config', bundle, COMMIT, base, staged]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  result = run('php', [path.join(TOOLS, 'release.php'), 'check-config', bundle, COMMIT, base, staged, '-']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const stagedText = fs.readFileSync(staged, 'utf8');
  assert.ok(stagedText.includes(comment) && stagedText.includes(`$activation = require ${JSON.stringify(activation)};`),
    'the staged config keeps the live file text');

  fs.writeFileSync(activation, "<?php\nreturn ['westy' => ['key' => 'after']];\n");
  const probe = run('php', ['-r', '$c=include $argv[1];echo $c["westy"]["key"];', staged]);
  assert.equal(probe.stdout, 'after', 'the staged config still reads the activation file instead of a frozen copy');
});
