'use strict';
// Shared desktop, fleet console and forward recovery package boundaries.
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
  assert.equal(blocks.length, 2);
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

test('the desktop takes over the known helper, while both build paths use the same layout', () => {
  assert.match(wxs, /<Upgrade Id="F53D597C-7D26-49FF-ABFE-8F630B069BDB">[\s\S]*?Maximum="0\.1\.27" IncludeMaximum="yes"[\s\S]*?Property="MP_LEGACY_HELPER"/);
  assert.match(wxs, /Minimum="0\.1\.27" IncludeMinimum="no" OnlyDetect="yes" Property="MP_NEWER_HELPER"/);
  assert.match(wxs, /Installed OR NOT MP_NEWER_HELPER/);
  assert.match(wxs, /MajorUpgrade Schedule="afterInstallExecute"/);
  assert.deepEqual([...wxs.matchAll(/Source="\$\(var\.FronteraDesktopBin\)\\([^"]+)"/g)].map(m => m[1]),
    ['Frontera.exe', 'BouncyCastle.Cryptography.dll', 'ui\\index.html', 'ui\\main.js', 'ui\\style.css']);
  for (const file of ['agent/build-agent.ps1', 'agent/build-templates.ps1']) {
    assert.match(read(file), /New-MpFleetLayout/);
    assert.match(read(file), /-FronteraConsole:/);
    assert.doesNotMatch(read(file), /rustdesk-setup\.exe/i);
  }
  assert.match(read('agent/build-templates.ps1'), /-Approved \$FronteraSha256 -Signed:\(\$SigningMode -eq 'Production'\)/);
  const pilot = read('agent/Build-FronteraPilot.ps1');
  assert.match(pilot, /FronteraConsoleBin=/);
  // It only builds. Signing, publishing and installing stay separate steps.
  assert.doesNotMatch(pilot, /signtool|msiexec|Invoke-MilepostAuthenticode|Set-AuthenticodeSignature|Invoke-WebRequest|Invoke-MilepostHttpsDownload|\bscp\b|\bssh\b|git push|Start-Service|New-Service/i);
});

test('the way back is the accepted pilot with a version above this one', () => {
  const recovery = read('agent/New-FronteraRecoverySource.ps1');
  assert.match(recovery, /\$accepted = 'e20f1141a4d10d3b0cb06aec7000d57cc6d280e4'/);
  assert.match(recovery, /return \$Matches\[1\] \+ '\.' \+ \(\[int\]\$Matches\[2\] \+ 1\)/);
  assert.doesNotMatch(recovery, /git push|signtool|msiexec/i);
  // The older tunnel comes with every Agent file that writes its records. One left behind does not build.
  for (const file of fs.readdirSync(path.join(REPO_ROOT, 'agent/EightWestAgent')).filter((name) => name.endsWith('.cs'))) {
    if (/new FronteraControlMessage\(/.test(read(`agent/EightWestAgent/${file}`))) assert.ok(recovery.includes(`'agent/EightWestAgent/${file}'`), file);
  }
  const pilot = /<Version>([\d.]+)<\/Version>/.exec(read('agent/EightWestAgent/EightWestAgent.csproj'))[1];
  assert.ok(number(pilot) > number('1.40.0'), 'a pilot comes after the last accepted one');
});
