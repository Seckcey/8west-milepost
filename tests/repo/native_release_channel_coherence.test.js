'use strict';

// Synthetic filesystem releases only. No real configuration, keys, agents or endpoints.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');
const COMMIT = 'a'.repeat(40);
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const run = (command, args) => spawnSync(command, args, { encoding: 'utf8' });
const available = name => run(name, ['--version']).status === 0;
const supported = process.platform !== 'win32' && ['php', 'bash', 'dpkg-deb'].every(available);
const php = code => run('php', ['-r', code]);
const literal = (value, legacy = false) => {
  if (typeof value === 'string') return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  if (typeof value !== 'object' || value === null) return JSON.stringify(value);
  const entries = Object.entries(value).map(([key, item]) => `${literal(key)} => ${literal(item, legacy)}`);
  return legacy ? `array(${entries.join(', ')})` : `[${entries.join(', ')}]`;
};
function checked(result) {
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return result.stdout;
}
function write(file, bytes, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, bytes, { mode });
}

function fixture(t, previousRelease = false) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'native-channel-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const portal = path.join(root, 'portal');
  const config = path.join(portal, 'config/config.php');
  const include = path.join(portal, 'config/dynamic.php');
  const bundles = {};
  const base = {
    db: { pass: 'fixture' }, agent_update: { fleet_wide: false },
    linux_agent: { enabled: true, package_version: previousRelease ? '0.2.4-1' : '0.3.0-1', source_commit: '1'.repeat(40) },
    mac_agent: { enabled: true, companion_sha256: 'c'.repeat(64) },
    native_agent_management: {
      pilot_customers: [{ tenant_id: 73, client_id: 81 }], enabled: false, unknown_policy: 'retain',
      releases: { linux: {}, macos: {} },
    },
  };
  const expectedPins = { linux: {}, macos: {} };
  const key = path.join(root, 'private/fixture.key');
  fs.mkdirSync(path.dirname(key));
  base.native_agent_management.update_public_key = checked(php(`
    $p=sodium_crypto_sign_keypair();
    file_put_contents(${literal(key)},base64_encode(sodium_crypto_sign_secretkey($p)));
    chmod(${literal(key)},0600); echo base64_encode(sodium_crypto_sign_publickey($p));
  `));
  base.native_agent_management.update_signing_key_file = key;
  for (const platform of ['linux', 'macos']) {
    const folder = platform === 'linux' ? 'linux' : 'mac';
    const bundle = path.join(root, 'bundles', folder);
    fs.mkdirSync(bundle, { recursive: true });
    bundles[platform] = bundle;
    const artifacts = [];
    for (const arch of ['amd64', 'arm64']) {
      const filename = `milepost-agent-${arch}${platform === 'linux' ? '.deb' : ''}`;
      const target = path.join(bundle, filename);
      if (platform === 'linux') {
        const pkg = path.join(root, `pkg-${arch}`);
        write(path.join(pkg, 'DEBIAN/control'), `Package: milepost-agent\nVersion: 0.3.0-1\nArchitecture: ${arch}\nMaintainer: Fixture <test@example.invalid>\nDescription: synthetic archive\n`);
        write(path.join(pkg, 'DEBIAN/conffiles'), '/etc/milepost-agent/helper-policy.json\n');
        for (const name of ['preinst', 'postinst', 'prerm', 'postrm']) write(path.join(pkg, `DEBIAN/${name}`), '#!/bin/sh\nexit 0\n', 0o755);
        for (const name of ['milepost-agent', 'milepost-helper']) write(path.join(pkg, `usr/lib/milepost-agent/${name}`), crypto.randomBytes(4096), 0o755);
        for (const name of ['milepost-agent', 'milepost-agent-helper', 'milepost-agent-update-supervisor', 'milepost-agent-terminal@']) write(path.join(pkg, `lib/systemd/system/${name}.service`), '[Service]\n');
        write(path.join(pkg, 'etc/milepost-agent/helper-policy.json'), '{}\n', 0o600);
        checked(run('dpkg-deb', ['--build', '--root-owner-group', '-Zxz', pkg, target]));
      } else {
        // Only the archive validator's Mach-O header is represented; never executable code.
        write(target, Buffer.concat([Buffer.from(arch === 'amd64' ? 'cffaedfe07000001' : 'cffaedfe0c000001', 'hex'), crypto.randomBytes(4096)]));
      }
      const bytes = fs.readFileSync(target);
      const old = crypto.randomBytes(2057 + (arch === 'arm64' ? 1 : 0));
      const published = path.join(portal, 'installers', folder, filename);
      write(published, old);
      const prior = { version: platform === 'linux' ? (previousRelease ? '0.2.4' : '0.3.0') : '0.6.0', sha256: sha(old),
        size_bytes: old.length, source_commit: (platform === 'linux' ? '1' : '2').repeat(40),
        artifact_file: published, unknown_release_field: 'keep' };
      if (platform === 'linux') prior.package_version = base.linux_agent.package_version;
      base.native_agent_management.releases[platform][arch] = prior;
      base[`${folder}_agent`][`sha256_${arch}`] = prior.sha256;
      expectedPins[platform][arch] = { sha256: sha(bytes), size_bytes: bytes.length, source_commit: COMMIT };
      const artifact = { architecture: arch, file: filename, sha256: sha(bytes), bytes: bytes.length };
      if (platform === 'linux') Object.assign(artifact, { package: 'milepost-agent', version: '0.3.0-1' });
      else Object.assign(artifact, { format: 'mach-o-64', cpu: arch === 'amd64' ? 'x86_64' : 'arm64' });
      artifacts.push(artifact);
    }
    const manifest = { kind: `milepost-${folder}-agent-release`, schemaVersion: '1.0.0', sourceCommit: COMMIT,
      agentVersion: platform === 'linux' ? '0.3.0' : '0.6.0', artifacts };
    if (platform === 'linux') manifest.packageVersion = '0.3.0-1';
    write(path.join(bundle, `${folder}-agent-release.json`), JSON.stringify(manifest));
  }
  write(include, "<?php return ['revision' => 'before'];\n");
  function save(value = base) {
    const ordinary = { ...value }; delete ordinary.native_agent_management;
    // Config is assembled in a variable and returned separately; native arrays use array(...).
    const fields = Object.entries(ordinary).map(([k, v]) => {
      let value = literal(v, k === 'linux_agent' || k === 'mac_agent');
      if (k === 'linux_agent') value = value.replace(/^array\(/, 'array /* preserve token comment */ (');
      return `${literal(k)} => ${value}`;
    });
    if (Object.hasOwn(value, 'native_agent_management')) fields.push(`'native_agent_management' => ${literal(value.native_agent_management, true)}`);
    write(config, `<?php\n// Preserve this include and comment exactly.\n$dynamic = require ${literal(include)};\n$config = [${fields.join(',\n')}];\n$config['dynamic'] = $dynamic;\nreturn $config;\n`);
  }
  save();
  const backup = path.join(root, 'backups'); fs.mkdirSync(backup);
  const marker = path.join(root, 'deployed-sha'); write(marker, `${COMMIT}\n`);
  write(path.join(root, 'operation.lock'), 'fixture-lock\n', 0o600);
  const tools = platform => path.join(REPO_ROOT, 'tools', `${platform === 'linux' ? 'linux' : 'mac'}-release`);
  const tool = (platform, verb, ...args) => run('php', [path.join(tools(platform), 'release.php'), verb, bundles[platform], COMMIT, ...args]);
  const load = file => JSON.parse(checked(php(`echo json_encode(include ${literal(file)});`)));
  const stage = platform => {
    const dir = path.join(root, `stage-${platform}`);
    checked(run('bash', [path.join(tools(platform), 'prepare-stage.sh'), bundles[platform], config, COMMIT, dir]));
    return dir;
  };
  const publish = (platform, dir) => run('bash', [path.join(tools(platform), 'publish-stage.sh'), dir, portal, backup, marker, COMMIT, path.join(root, 'operation.lock')]);
  return { root, portal, config, include, base, expectedPins, bundles, save, tool, load, stage, publish };
}

test('serialized Linux then fresh Mac publication keeps all four ordinary/native targets coherent', { skip: !supported }, t => {
  const f = fixture(t);
  const before = f.load(f.config);
  // Show the precise failure caused by replacing bytes without changing the old native tuple.
  const broken = php(`require ${literal(path.join(REPO_ROOT, 'portal/lib/native_update.php'))};
    $c=include ${literal(f.config)}; $r=$c['native_agent_management']['releases']['linux']['amd64'];
    $r['artifact_file']=${literal(path.join(f.bundles.linux, 'milepost-agent-amd64.deb'))};
    try {mp_native_release_open($r,${literal(path.join(f.root, 'bundles'))});exit(9);}catch(RuntimeException $e){echo 'old-pins-reject-new-bytes';}`);
  assert.equal(checked(broken), 'old-pins-reject-new-bytes');
  const linuxStage = f.stage('linux');
  const staleMacStage = f.stage('macos');
  checked(f.publish('linux', linuxStage));
  const middle = f.load(f.config);
  assert.deepEqual(middle.native_agent_management.releases.macos, before.native_agent_management.releases.macos);
  assert.deepEqual(middle.mac_agent, before.mac_agent);
  assert.notEqual(f.publish('macos', staleMacStage).status, 0, 'Mac must be staged against the fresh Linux config commit');
  fs.renameSync(staleMacStage, `${staleMacStage}-stale`);
  checked(f.publish('macos', f.stage('macos')));
  const actual = f.load(f.config);
  const expected = structuredClone(before);
  for (const platform of ['linux', 'macos']) {
    const folder = platform === 'linux' ? 'linux' : 'mac';
    for (const arch of ['amd64', 'arm64']) {
      Object.assign(expected.native_agent_management.releases[platform][arch], f.expectedPins[platform][arch]);
      expected[`${folder}_agent`][`sha256_${arch}`] = f.expectedPins[platform][arch].sha256;
    }
  }
  expected.linux_agent.source_commit = COMMIT;
  assert.deepEqual(actual, expected, 'only the ordinary pins and matching native SHA/size/source leaves change');
  const text = fs.readFileSync(f.config, 'utf8');
  assert.ok(text.includes(`$dynamic = require ${literal(f.include)};`));
  assert.ok(text.includes('// Preserve this include and comment exactly.'));
  assert.ok(text.includes('array /* preserve token comment */ ('));
  write(f.include, "<?php return ['revision' => 'after'];\n");
  assert.equal(f.load(f.config).dynamic.revision, 'after', 'included values remain dynamic');
  // Normal signer contract with a newly generated, temporary fixture key only.
  // Root signing intentionally needs the protected runtime selector; test as the ordinary user.
  const phpUid = Number(checked(php('echo function_exists("posix_geteuid")?posix_geteuid():-1;')));
  if (phpUid === 0) return;
  assert.ok(phpUid > 0);
  const signed = php(`require ${literal(path.join(REPO_ROOT, 'portal/lib/native_update.php'))};
    $c=include ${literal(f.config)}; $n=$c['native_agent_management'];
    foreach($n['releases'] as $p=>$arches)foreach($arches as $a=>$r){
      $h=mp_native_release_open($r,${literal(path.join(f.portal, 'installers'))});fclose($h);
      $m=mp_native_release_manifest($r,$p,$a,time());
      $s=mp_native_release_sign($m,$n,${literal(f.portal)});
      if(!sodium_crypto_sign_verify_detached(base64_decode($s['signature_b64']),base64_decode($s['manifest_b64']),base64_decode($n['update_public_key'])))exit(8);
    }echo 'four-fixture-manifests-verified';`);
  assert.equal(checked(signed), 'four-fixture-manifests-verified');
  t.diagnostic(`Four synthetic manifests verified by the unchanged signer as PHP UID ${phpUid}`);
});

test('config checks reject ordinary-only, native-only and size/source tampering', { skip: !supported }, t => {
  const f = fixture(t);
  for (const platform of ['linux', 'macos']) {
    const staged = path.join(f.root, `rendered-${platform}.php`);
    checked(f.tool(platform, 'render-config', f.config, staged));
    checked(f.tool(platform, 'check-config', f.config, staged, '-'));
    const correct = fs.readFileSync(staged, 'utf8');
    const old = f.base.native_agent_management.releases[platform].amd64;
    const next = f.expectedPins[platform].amd64;
    for (const changed of [
      correct.replace(`'sha256' => '${next.sha256}'`, `'sha256' => '${old.sha256}'`),
      correct.replace(`'sha256_amd64' => '${next.sha256}'`, `'sha256_amd64' => '${old.sha256}'`),
      correct.replace(`'size_bytes' => ${next.size_bytes}`, `'size_bytes' => ${next.size_bytes + 1}`),
      correct.replace(`'source_commit' => '${COMMIT}'`, `'source_commit' => '${'f'.repeat(40)}'`),
    ]) {
      assert.notEqual(changed, correct);
      fs.writeFileSync(staged, changed);
      assert.notEqual(f.tool(platform, 'check-config', f.config, staged, '-').status, 0);
    }
  }
});

test('a Linux rebuild cannot silently replace the previous release', { skip: !supported }, t => {
  const f = fixture(t, true);
  const out = path.join(f.root, 'previous.php');
  assert.notEqual(f.tool('linux', 'render-config', f.config, out).status, 0);
  assert.equal(fs.existsSync(out), false);
});

test('rebuild rendering preserves an absent native channel and refuses a different native version', { skip: !supported }, t => {
  const f = fixture(t);
  const absent = structuredClone(f.base); delete absent.native_agent_management;
  f.save(absent);
  const out = path.join(f.root, 'no-channel.php');
  checked(f.tool('linux', 'render-config', f.config, out));
  assert.equal(Object.hasOwn(f.load(out), 'native_agent_management'), false);
  const absentPlatform = structuredClone(f.base); delete absentPlatform.native_agent_management.releases.macos;
  f.save(absentPlatform);
  const noMac = path.join(f.root, 'no-native-mac.php');
  checked(f.tool('macos', 'render-config', f.config, noMac));
  assert.equal(Object.hasOwn(f.load(noMac).native_agent_management.releases, 'macos'), false);
  for (const [platform, field, value] of [['macos', 'version', '0.5.0'], ['linux', 'package_version', '0.3.0-2']]) {
    const base = structuredClone(f.base); base.native_agent_management.releases[platform].amd64[field] = value;
    f.save(base);
    const rejected = path.join(f.root, `wrong-${platform}.php`);
    assert.notEqual(f.tool(platform, 'render-config', f.config, rejected).status, 0);
    assert.equal(fs.existsSync(rejected), false);
  }
});

test('nested token updates preserve every other byte and refuse ambiguous or computed leaves', { skip: !supported }, t => {
  const f = fixture(t);
  const helper = path.join(REPO_ROOT, 'tools/native-release/config_pins.php');
  const source = "<?php $x = ['native_agent_management'=>array('releases'=>['linux'=>['amd64'=>['sha256'=>'old',/*retain*/'size_bytes'=>12,'source_commit'=>'source'],'arm64'=>['sha256'=>'other']]])]; return $x;";
  const patch = code => php(`require ${literal(helper)};echo mp_config_set_path_values(${literal(code)},['native_agent_management','releases','linux','amd64'],['sha256'=>'new','size_bytes'=>123,'source_commit'=>'commit']);`);
  assert.equal(checked(patch(source)), source.replace("'sha256'=>'old'", "'sha256'=>'new'").replace("'size_bytes'=>12", "'size_bytes'=>123").replace("'source_commit'=>'source'", "'source_commit'=>'commit'"));
  for (const malformed of [
    source.replace("'sha256'=>'old'", "'sha256'=>'old','sha256'=>'duplicate'"),
    source.replace("'arm64'=>[", "'amd64'=>["),
    source.replace("'sha256'=>'old'", "'sha256'=>'old'.'computed'"),
    source.replace("'size_bytes'=>12", "'size_bytes'=>'12'"),
    source.replace("'amd64'=>[", "'amd64'=>array_merge([], [").replace("'source_commit'=>'source']", "'source_commit'=>'source'])"),
  ]) assert.notEqual(patch(malformed).status, 0);
});
