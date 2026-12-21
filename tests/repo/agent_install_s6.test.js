'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const root = path.join(REPO_ROOT, 'agent/EightWestAgent');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

test('installed updater groups have separate Windows runners and complete historical sources', () => {
  const job = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/windows-agent.yml'), 'utf8').split('\n  installed-updater:')[1];
  assert.match(job, /fail-fast: false/);
  assert.match(job, /timeout-minutes: 44\b/);
  const groups = /group: \[([^\]]+)\]/.exec(job);
  assert.ok(groups);
  assert.deepEqual(groups[1].split(',').map(s => s.trim()), ['park', 'chain', 'direct', 'refusals', 'selfheal', 'rollback']);
  assert.match(job, /Invoke-UpdaterProductTest\.ps1 -Group/);
  const media = fs.readFileSync(path.join(REPO_ROOT, 'agent/installer/tests/New-UpdaterTestMedia.ps1'), 'utf8');
  assert.match(media, /git -C \$repo archive [^\n]+ \$Revision\s*\r?\n/);
});

test('S6 cache lookup uses the installer UpgradeCode', () => {
  const product = fs.readFileSync(path.join(REPO_ROOT, 'agent/installer/Product.wxs'), 'utf8');
  const guid = /<Package\b[^>]*\bUpgradeCode\s*=\s*"\{?([\da-f-]{36})\}?"/i.exec(product);
  assert.ok(guid, 'WiX package UpgradeCode');
  const constant = /const string UpgradeCode = "\{([\da-f-]{36})\}"/i.exec(read('PackageCache.cs'));
  assert.ok(constant, 'Windows Installer cache lookup UpgradeCode');
  assert.equal(constant[1].toUpperCase(), guid[1].toUpperCase());
});

test('S7 removes the temporary S6 release thumbprint route one release later', () => {
  const policy = read('PackageSignerPolicy.cs');
  assert.match(policy, /\/\/ S7 removes this fallback one release after the first release carrying S6\.\s+if \(directiveThumbprints[^\n]+\n\s*return SignerRoute\.ReleaseThumbprint;/);
  assert.equal((policy.match(/return SignerRoute\.ReleaseThumbprint;/g) || []).length, 1);
});

test('a 401 publishes an update only after enrollment answers', () => {
  const worker = read('Worker.cs');
  const handler = /catch \(ApiException aex\) when \(aex\.StatusCode == 401\)\s*\{([\s\S]*?)\n\s*catch \(Exception/.exec(worker);
  assert.ok(handler);
  assert.doesNotMatch(handler[1], /PublishUpdate\(null\)/);
  assert.match(handler[1], /if \(portalContact\)\s*\{\s*PublishUpdate\(_pendingUpdate\)/);
});

test('S6 installs packages only through the compiled signer policy', () => {
  const policy = read('PackageSignerPolicy.cs');
  for (const [name, value] of Object.entries({
    CommonName: '8 West Ventures, LLC', Organization: '8 West Ventures, LLC',
    IdentityEku: '1.3.6.1.4.1.311.97.54029777.674671753.350979685.720445093',
    RootThumbprint: 'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2'
  })) assert.ok(policy.includes(`const string ${name} = "${value}";`), name);
  const media = read('WindowsPackageUpdate.cs');
  assert.match(media, /VerifySignature\([^)]*\)\s*=>\s*PackageSignerPolicy\.VerifyFile\(/);
  assert.equal((media.match(/"expected_publisher"/g) || []).length, 1);
  assert.match(media, /IsNullOrWhiteSpace\(Text\(auth,"expected_publisher"\)\)/);
  assert.doesNotMatch(media, /WinVerifyTrust|CreateFromSignedFile|SignerRoute/);
  const lanPath = 'LanInstall/LanInstallPackage.cs';
  const callers = fs.readdirSync(root, { recursive: true }).filter(name => name.endsWith('.cs')
    && !/^(bin|obj)[\\/]/.test(name) && name !== 'PackageSignerPolicy.cs' && /PackageSignerPolicy\b/.test(read(name)))
    .map(name => name.split(path.sep).join('/')).sort();
  assert.deepEqual(callers, ['FleetInstaller.cs', lanPath, 'WindowsPackageUpdate.cs']);
  assert.match(read('FleetInstaller.cs'), /PackageSignerPolicy\.VerifyFile\(source, null\) == SignerRoute\.None\) return null;[\s\S]*?"ProductVersion"[\s\S]*?"MP_PACKAGE_LAYOUT"[\s\S]*?return null;/);
  assert.equal((media.match(/PackageSignerPolicy\./g) || []).length, 1);

  const lan = read(lanPath);
  assert.equal((lan.match(/\bPackageSignerPolicy\b/g) || []).length, 1, 'LAN install has exactly one signer policy reference');
  const lanCode = lan.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g, '');
  assert.match(lanCode, /file\s*=>\s*PackageSignerPolicy\.VerifyFile\(\s*file,\s*Array\.Empty<string>\(\)\s*\)\s*,/,
    'the LAN verifier supplies an empty thumbprint list');
  assert.deepEqual(Array.from(lan.matchAll(/\bSignerRoute\s*\.\s*(\w+)/g), match => match[1]), ['Identity', 'SameSigner']);
  assert.match(lanCode, /\broute\s*=\s*signer\(\s*file\s*\)\s*;/, 'the route comes from verifying the file');
  assert.match(lanCode, /if\s*\(\s*route\s*!=\s*SignerRoute\.Identity\s*&&\s*route\s*!=\s*SignerRoute\.SameSigner\s*\)\s*return\s+Untrusted\s*;/,
    'every other LAN signer route is refused');
});

test('S6 updater and restart run fixed actions without a shell', () => {
  for (const name of fs.readdirSync(root, { recursive: true })) {
    if (!name.endsWith('.cs') || /^(bin|obj)[\\/]/.test(name)) continue;
    assert.doesNotMatch(read(name), /schtasks|DownloadVerifyAndLaunch/i, name);
  }
  for (const name of ['Updater.cs', 'SelfHeal.cs', 'SystemTask.cs', 'WindowsPackageUpdate.cs']) {
    assert.doesNotMatch(read(name), /cmd\.exe|\.cmd\b/i, name);
  }
});
