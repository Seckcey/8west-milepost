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

function fixture(t, { priorLinuxVersion, configOnly = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'native-channel-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const portal = path.join(root, 'portal');
  const config = path.join(portal, 'config/config.php');
  const include = path.join(portal, 'config/dynamic.php');
  const bundles = {};
  const base = {
    db: { pass: 'fixture' }, agent_update: { fleet_wide: false },
    linux_agent: { enabled: true, package_version: '0.3.0-1', source_commit: '1'.repeat(40) },
    mac_agent: { enabled: true, companion_sha256: 'c'.repeat(64) },
    native_agent_management: {
      pilot_customers: [{ tenant_id: 73, client_id: 81 }], enabled: false, unknown_policy: 'retain',
      releases: { linux: {}, macos: {} },
    },
  };
  const expectedPins = { linux: {}, macos: {} };
  if (!configOnly) {
    const key = path.join(root, 'private/fixture.key');
    fs.mkdirSync(path.dirname(key));
    base.native_agent_management.update_public_key = checked(php(`
      $p=sodium_crypto_sign_keypair();
      file_put_contents(${literal(key)},base64_encode(sodium_crypto_sign_secretkey($p)));
      chmod(${literal(key)},0600); echo base64_encode(sodium_crypto_sign_publickey($p));
    `));
    base.native_agent_management.update_signing_key_file = key;
  }
  for (const platform of ['linux', 'macos']) {
    const folder = platform === 'linux' ? 'linux' : 'mac';
    const bundle = path.join(root, 'bundles', folder);
    fs.mkdirSync(bundle, { recursive: true });
    bundles[platform] = bundle;
    const artifacts = [];
    for (const arch of ['amd64', 'arm64']) {
      const filename = `milepost-agent-${arch}${platform === 'linux' ? '.deb' : ''}`;
      const target = path.join(bundle, filename);
      if (configOnly) {
        // render-config and check-config read only the manifest and config, never the archive.
        write(target, crypto.randomBytes(4096));
      } else if (platform === 'linux') {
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
      const prior = { version: platform === 'linux' ? '0.3.0' : '0.6.0', sha256: sha(old),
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
  const linuxManifest = JSON.parse(fs.readFileSync(path.join(bundles.linux, 'linux-agent-release.json'), 'utf8'));
  if (priorLinuxVersion !== undefined) {
    base.linux_agent.package_version = `${priorLinuxVersion}-1`;
    for (const prior of Object.values(base.native_agent_management.releases.linux)) {
      prior.version = priorLinuxVersion;
      prior.package_version = base.linux_agent.package_version;
    }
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
  return { root, portal, config, include, base, expectedPins, bundles, linuxManifest, save, tool, load, stage, publish };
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

function assertForwardConfig(f, before, file) {
  const expected = structuredClone(before);
  const { agentVersion, packageVersion, sourceCommit, artifacts } = f.linuxManifest;
  Object.assign(expected.linux_agent, { enabled: true, package_version: packageVersion, source_commit: sourceCommit });
  for (const { architecture: arch, sha256, bytes } of artifacts) {
    Object.assign(expected.native_agent_management.releases.linux[arch], {
      version: agentVersion, package_version: packageVersion, sha256, size_bytes: bytes, source_commit: sourceCommit,
    });
    expected.linux_agent[`sha256_${arch}`] = sha256;
  }
  assert.deepEqual(f.load(file), expected);
  const text = fs.readFileSync(file, 'utf8');
  assert.ok(text.includes(`$dynamic = require ${literal(f.include)};`));
  assert.ok(text.includes('// Preserve this include and comment exactly.'));
  assert.ok(text.includes('array /* preserve token comment */ ('));
  assert.ok(text.includes("'native_agent_management' => array("));
  write(f.include, "<?php return ['revision' => 'after'];\n");
  assert.equal(f.load(file).dynamic.revision, 'after');
}

test('forward Linux publication moves exactly the installer and native pins and preserves live config text', { skip: !supported }, t => {
  const f = fixture(t, { priorLinuxVersion: '0.2.3' });
  f.base.linux_agent.enabled = false;
  f.save();
  const before = f.load(f.config);
  checked(f.publish('linux', f.stage('linux')));
  assertForwardConfig(f, before, f.config);
});

// These config-only cases also run on hosts without the Linux packaging tools.
const configOnly = { skip: !available('php') };
test('both forward Linux pins agree with the installer and produce portal manifests', configOnly, t => {
  const f = fixture(t, { priorLinuxVersion: '0.2.3', configOnly: true });
  f.base.linux_agent.enabled = false;
  f.save();
  const before = f.load(f.config);
  const out = path.join(f.root, 'forward.php');
  checked(f.tool('linux', 'render-config', f.config, out));
  assertForwardConfig(f, before, out);
  const config = f.load(out);
  for (const arch of ['amd64', 'arm64']) {
    const pin = config.native_agent_management.releases.linux[arch];
    assert.equal(pin.package_version, config.linux_agent.package_version);
    assert.equal(pin.sha256, config.linux_agent[`sha256_${arch}`]);
    const manifest = JSON.parse(checked(php(`require ${literal(path.join(REPO_ROOT, 'portal/lib/native_update.php'))};
      $c=include ${literal(out)};
      echo json_encode(mp_native_release_manifest($c['native_agent_management']['releases']['linux']['${arch}'],'linux','${arch}',time()));`)));
    assert.equal(manifest.version, f.linuxManifest.agentVersion);
    assert.equal(manifest.package_version, f.linuxManifest.packageVersion);
    assert.equal(manifest.sha256, f.expectedPins.linux[arch].sha256);
  }
});

test('check-config refuses partial forward Linux moves', configOnly, t => {
  const f = fixture(t, { priorLinuxVersion: '0.2.3', configOnly: true });
  const staged = path.join(f.root, 'staged.php');
  checked(f.tool('linux', 'render-config', f.config, staged));
  const correct = f.load(staged);
  const next = correct.native_agent_management.releases.linux;
  const check = config => {
    write(staged, `<?php return ${literal(config)};\n`);
    return f.tool('linux', 'check-config', f.config, staged, '-');
  };
  checked(check(correct));
  const before = f.load(f.config);
  for (const move of ['version', 'package_version', 'amd64', 'ordinary']) {
    const partial = structuredClone(before);
    const pins = partial.native_agent_management.releases.linux;
    if (move === 'ordinary') partial.linux_agent = correct.linux_agent;
    else if (move === 'amd64') pins.amd64 = next.amd64;
    else for (const arch of ['amd64', 'arm64']) pins[arch][move] = next[arch][move];
    const rejected = check(partial);
    assert.equal(rejected.status, 1, move);
    assert.match(rejected.stderr, /outside the reviewed/, move);
  }
});

test('a same-version Linux rebuild leaves native version literals byte-identical despite stale installer pins', configOnly, t => {
  const f = fixture(t, { configOnly: true });
  f.base.linux_agent.package_version = `${f.linuxManifest.agentVersion}-2`;
  f.base.linux_agent.sha256_arm64 = 'e'.repeat(64);
  f.save();
  const source = fs.readFileSync(f.config, 'utf8');
  const start = source.indexOf("'native_agent_management' =>");
  const native = source.slice(start).replace(/('(package_)?version' => )'([^']+)'/g, '$1"$3"');
  write(f.config, source.slice(0, start) + native);
  const out = path.join(f.root, 'rebuild.php');
  checked(f.tool('linux', 'render-config', f.config, out));
  checked(f.tool('linux', 'check-config', f.config, out, '-'));
  const literals = text => text.match(/'(?:package_)?version' => "[^"]+"/g);
  assert.equal(literals(native).length, 6); // Both Linux pairs and the two Mac versions.
  assert.deepEqual(literals(fs.readFileSync(out, 'utf8')), literals(native));
});

test('Linux first publication does not create native pins', configOnly, t => {
  const f = fixture(t, { configOnly: true });
  for (const key of ['linux', 'releases', 'native_agent_management']) {
    const base = structuredClone(f.base);
    const native = base.native_agent_management;
    if (key === 'linux') delete native.releases.linux;
    else if (key === 'releases') delete native.releases;
    else delete base.native_agent_management;
    f.save(base);
    const out = path.join(f.root, `without-${key}.php`);
    checked(f.tool('linux', 'render-config', f.config, out));
    assert.deepEqual(f.load(out).native_agent_management, base.native_agent_management);
  }
});

test('invalid Linux transitions and forward Mac moves leave no rendered output', configOnly, t => {
  const f = fixture(t, { priorLinuxVersion: '0.2.3', configOnly: true });
  const out = path.join(f.root, 'refused.php');
  function refused(change, reason, platform = 'linux') {
    const base = structuredClone(f.base);
    change(base.native_agent_management.releases[platform], base.linux_agent);
    f.save(base);
    const result = f.tool(platform, 'render-config', f.config, out);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, reason);
    assert.equal(fs.existsSync(out), false);
  }
  function pinned(version, pkg, reason) {
    refused((pins, installer) => {
      installer.package_version = pkg;
      for (const pin of Object.values(pins)) Object.assign(pin, { version, package_version: pkg });
    }, reason);
  }
  pinned('9.9.9', '9.9.9-1', /older/);
  pinned(f.linuxManifest.agentVersion, `${f.linuxManifest.packageVersion}0`, /match the rebuild/);
  for (const bad of ['0.2', '0.2.3-rc1', '00.2.3', 23]) pinned(bad, `${bad}-1`, /malformed/);
  refused(pins => { pins.arm64.version = f.linuxManifest.agentVersion; }, /architectures/);
  refused(pins => { pins.amd64.package_version = f.linuxManifest.packageVersion; }, /architectures/);
  refused(pins => { delete pins.arm64; }, /architectures/);
  refused(pins => { delete pins.arm64; delete pins.amd64; }, /architectures/);
  for (const field of ['package_version', 'sha256_amd64', 'sha256_arm64']) {
    refused((pins, installer) => { installer[field] = field === 'package_version' ? f.linuxManifest.packageVersion : 'f'.repeat(64); }, /edit by hand/);
  }
  refused(pins => { for (const pin of Object.values(pins)) pin.version = '0.5.0'; }, /match the rebuild/, 'macos');

  for (const pkg of [f.linuxManifest.agentVersion, `${f.linuxManifest.agentVersion}-0`, `${f.linuxManifest.agentVersion}-01`, '9.9.9-1']) {
    const manifest = structuredClone(f.linuxManifest);
    manifest.packageVersion = pkg;
    for (const artifact of manifest.artifacts) artifact.version = pkg;
    write(path.join(f.bundles.linux, 'linux-agent-release.json'), JSON.stringify(manifest));
    refused(() => {}, /malformed.*package/);
  }
});

test('Linux helper compares numeric components and checks manifest versions independently of the CLI pin', configOnly, t => {
  const f = fixture(t, { priorLinuxVersion: '0.2.3', configOnly: true });
  delete f.base.linux_agent;
  const updates = (agentVersion, packageVersion, priorVersion) => {
    const base = structuredClone(f.base);
    if (priorVersion !== undefined) {
      for (const pin of Object.values(base.native_agent_management.releases.linux)) {
        pin.version = priorVersion;
        pin.package_version = `${priorVersion}-1`;
      }
    }
    const manifest = { ...f.linuxManifest, agentVersion, packageVersion };
    manifest.artifacts = manifest.artifacts.map(artifact => ({ ...artifact, version: packageVersion }));
    const result = php(`require ${literal(path.join(REPO_ROOT, 'tools/native-release/config_pins.php'))};
      try {echo json_encode(mp_config_native_release_updates(${literal(base)},${literal(manifest)},'linux'));}
      catch (RuntimeException $e) {echo json_encode($e->getMessage());}`);
    return JSON.parse(checked(result));
  };
  const next = '0.2.10';
  const pkg = `${next}-12`;
  const pins = updates(next, pkg);
  for (const arch of ['amd64', 'arm64']) {
    assert.deepEqual(pins[arch], { ...f.expectedPins.linux[arch], version: next, package_version: pkg });
  }
  // The first differing component decides, even when later components decrease.
  for (const [from, to] of [['0.2.4', '0.3.0'], ['0.9.9', '1.0.0']]) {
    const result = updates(to, `${to}-1`, from);
    for (const arch of ['amd64', 'arm64']) {
      assert.equal(result[arch]?.version, to, `${from} -> ${to} (${arch})`);
    }
  }
  for (const [from, to] of [['0.2.10', '0.2.4'], ['1.0.0', '0.9.9']]) {
    assert.match(updates(to, `${to}-1`, from), /older/, `${from} -> ${to}`);
  }
  for (const bad of ['0.3', '0.3.0-rc1', '0.03.0', 30]) assert.match(updates(bad, `${bad}-1`), /malformed/);
  f.linuxManifest.artifacts.pop();
  assert.match(updates(next, pkg), /architectures/);
});
