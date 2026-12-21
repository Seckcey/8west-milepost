const { test } = require('node:test');
const assert = require('node:assert/strict');
const { REPO_ROOT } = require('./_helpers');
const read = file => require('node:fs').readFileSync(require('node:path').join(REPO_ROOT, file), 'utf8');
const fixture = name => read('agent/installer/tests/' + name + '.ps1');
const guide = read('docs/frontera/FLEET.md');

test('Both Windows workflows prepare the screen files before architecture validation', () => {
  for (const workflow of ['companion-launch', 'windows-agent']) {
    const steps = read('.github/workflows/' + workflow + '.yml');
    assert.match(steps, /New-FronteraFixture\.ps1[\s\S]*Test-InstallerArchitecture\.ps1/);
  }
  assert.match(fixture('New-FronteraFixture'), /Join-Path \$dest 'fixture\.cs'/);
  assert.match(fixture('New-FronteraFixture'), /Join-Path \$dest "\$name\.exe"/);
});
test('Updater media uses console-bearing builds, never the recovery number', () => {
  const source = fixture('Invoke-UpdaterProductTest');
  const build = Number(read('agent/EightWestAgent/EightWestAgent.csproj').match(/<Version>\d+\.\d+\.(\d+)/)[1]);
  const versions = [...source.matchAll(/\$baseVersion\.Build\+(\d+)/g)].map(m => build + Number(m[1]));
  assert.equal(versions.length, 3);
  assert.ok(versions[0] > build && versions[1] > versions[0] && versions[2] > versions[1]);
  if (/<Version>1\.40\./.test(read('agent/EightWestAgent/EightWestAgent.csproj'))) assert.ok(!versions.includes(3));
});
test('Installed payload assertions take only their declared parameters', () => {
  assert.doesNotMatch(fixture('Invoke-CrossArchitectureUpgradeTest'), /Assert-InstalledPayload .* -FronteraConsole/);
});
test('Fresh proves ID after a runtime transfer even when RustDesk arrives first', () => {
  assert.match(fixture('Invoke-ModuleFetcherProductTest'), /\$firstModule = .*name -in 'execution','computer_use'/);
});
test('every current rollback derivative carries the fleet layout', () => {
  for (const file of ['Invoke-CoreUpgradeScenario', 'Invoke-CrossArchitectureUpgradeTest', 'Test-InstallerArchitecture']) {
    const builds = fixture(file).replace(/[\x60]\r?\n/g, ' ').split('\n')
      .filter(line => /build .*?\$(?:rollbackWxs|wxs)\b/i.test(line));
    assert.ok(builds.length && builds.every(line => line.includes('@fleet')), file);
    assert.match(fixture(file), /\$fleet = @\(New-MpFleetLayout/);
  }
});
test('rehearsal builds its media from verified 1.36.0 and the helper source', () => {
  const job = read('.github/workflows/frontera-pilot.yml');
  assert.match(job, /gh run download[\s\S]*Get-VerifiedPredecessor[\s\S]*1\.36\.0\.0/);
  assert.match(job, /New-FronteraFixture[\s\S]*FronteraHelper\.wxs[\s\S]*Invoke-FronteraPilotRehearsal/);
  assert.doesNotMatch(job, /media_run|frontera-rehearsal/);
  assert.match(job, /\/frontera\r?\n\s+ref: 3e739a467e73023c71fd39c1b41da1d7d52675e6\b/);
});
test('the disposable runner checks both final wake targets and the installed predecessor helper', () => {
  const script = fixture('Invoke-FronteraPilotRehearsal');
  assert.match(script, /foreach .*?\$pilot\.msi, \$recovery\.msi[\s\S]*check_fleet_build\.py/);
  assert.match(script, /Invoke-Installer 'legacy'[\s\S]*Test-FronteraHelperTakeover\.ps1[\s\S]*Invoke-Installer 'pilot'/);
});
test('Manual rehearsal verifies media and binds all three inputs', () => {
  const job = read('.github/workflows/frontera-pilot.yml');
  assert.match(job, /workflow_dispatch:/);
  assert.doesNotMatch(job, /^\s*push:/m);
  assert.match(job, /Get-FileHash[\s\S]*Invoke-FronteraPilotRehearsal\.ps1[\s\S]*-PreviousMsi .* -LegacyHelperMsi .* -DesktopDirectory /);
});
for (const [label, rule] of [
  ['rollback blind spot', /1\.36\.0 .*cannot report.*rollback/],
  ['manual watcher coverage', /no fleet delivery/i],
  ['safe clear order', /hold.*multiple_bad_reports.*before/i],
  ['offer timing', /start offers while PCs are in use.*ten minutes/i],
  ['helper inventory', /Test-FronteraHelperTakeover/],
  ['profile spelling', /profile's/],
]) test('Fleet runbook explains ' + label, () => assert.match(guide, rule));
