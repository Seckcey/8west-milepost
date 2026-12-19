'use strict';
// The private Frontera pilot: what it adds to the installer, that no other build can contain it, and the way back from it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');
const wxs = read('agent/installer/Product.wxs');
const blocks = [...wxs.matchAll(/^ *<\?ifdef FronteraConsoleBin \?>\n([\s\S]*?)^ *<\?endif \?>\n/gm)].map(match => match[1]);
const number = version => version.split('.').reduce((sum, part) => sum * 100000 + Number(part), 0);

test('the pilot adds exactly two programs, their manifest, its catalog, a license and one service', () => {
  assert.equal(blocks.length, 3);
  const added = blocks.join('');
  assert.deepEqual([...added.matchAll(/<File [^>]*Source="\$\(var\.FronteraConsoleBin\)\\([^"]+)"/g)].map(match => match[1]),
    ['Frontera.Peer.exe', 'Frontera.Console.exe', 'frontera-console.json', 'frontera-console.cat', 'libsodium-LICENSE.txt']);
  assert.equal((added.match(/<ServiceInstall\b/g) || []).length, 1);
  assert.match(added, /Name="EightWestFronteraPeer"[\s\S]*?Type="ownProcess"\s+Start="demand"\s+Account="NT AUTHORITY\\LocalService"/);
  assert.match(added, /<ServiceConfig Id="svcFronteraPeerSid" ServiceSid="unrestricted" OnInstall="yes" OnReinstall="yes">\s*<RequiredPrivilege Name="SeChangeNotifyPrivilege" \/>\s*<\/ServiceConfig>/);
  assert.match(added, /<ServiceControl Id="svcFronteraPeerControl" Name="EightWestFronteraPeer" Stop="both" Remove="uninstall" Wait="yes" \/>/);
  // It is never started by the installer, never restarted by Windows, and opens no rights and no custom action.
  assert.doesNotMatch(added, /Start="install"|Start="auto"|util:|FailureAction|ServiceDependency|PermissionEx|CustomAction|RegistryKey|Interactive/);
});

test('only the pilot script can put the pilot into a package', () => {
  for (const file of ['agent/build-agent.ps1', 'agent/Build-Installer.ps1', 'agent/build-templates.ps1',
    '.github/workflows/sign-release.yml', '.github/workflows/sign-private-acceptance.yml', '.github/workflows/windows-agent.yml']) {
    assert.doesNotMatch(read(file), /FronteraConsole|Frontera\.Peer|Build-FronteraPilot/, file);
  }
  const pilot = read('agent/Build-FronteraPilot.ps1');
  assert.match(pilot, /FronteraConsoleBin=/);
  // It only builds. Signing, publishing and installing stay separate steps.
  assert.doesNotMatch(pilot, /signtool|msiexec|Invoke-MilepostAuthenticode|Set-AuthenticodeSignature|Invoke-WebRequest|Invoke-MilepostHttpsDownload|\bscp\b|\bssh\b|git push|Start-Service|New-Service/i);
});

test('the way back is the accepted pilot with a version above this one', () => {
  const recovery = read('agent/New-FronteraRecoverySource.ps1');
  assert.match(recovery, /\$accepted = '7437e772b40e556651220b9d52059dfbd369d81a'/);
  assert.match(recovery, /return \$Matches\[1\] \+ '\.' \+ \(\[int\]\$Matches\[2\] \+ 1\)/);
  assert.doesNotMatch(recovery, /git push|signtool|msiexec/i);
  const pilot = /<Version>([\d.]+)<\/Version>/.exec(read('agent/EightWestAgent/EightWestAgent.csproj'))[1];
  assert.ok(number(pilot) > number('1.33.7'), 'a pilot comes after the last accepted one');
});
