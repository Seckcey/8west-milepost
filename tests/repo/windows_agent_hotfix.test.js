'use strict';

/**
 * Milepost 1.21.1 Windows hotfix guard.
 *
 * These source/CI contract checks complement (and do not replace) the Windows
 * artifact tests that compile and inspect real MSI databases and exercise a
 * faithful reconstruction of the guarded x86-to-x64 major upgrade on an
 * ephemeral runner.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const exists = (rel) => fs.existsSync(path.join(REPO_ROOT, rel));

const BUILD_AGENT = read('agent/build-agent.ps1');
const BUILD_TEMPLATES = read('agent/build-templates.ps1');
const READINESS = read('agent/signing/Test-AuthenticodeReadiness.ps1');
const PRODUCT = read('agent/installer/Product.wxs');
const MSI_VALIDATOR = read('agent/Test-MilepostMsi.ps1');
const WORKER = read('agent/EightWestAgent/Worker.cs');
const AGENT_STATE = read('agent/EightWestAgent/AgentState.cs');
const RUSTDESK = read('agent/EightWestAgent/RustDeskManager.cs');
const TRUST = read('agent/EightWestAgent/RustDeskInstallerTrust.cs');
const HTTPS_DOWNLOADER = read('agent/Invoke-MilepostHttpsDownload.ps1');
const BOOTSTRAP = read('portal/resources/immutable_installer_bootstrap.ps1');
const INSTALLER_DELIVERY = read('portal/lib/installer_delivery.php');
const CI = read('.github/workflows/ci.yml');

test('every Milepost MSI build path explicitly selects WiX v5 x64 and validates its artifact', () => {
  assert.match(BUILD_AGENT, /wix build -arch x64/);
  assert.equal((BUILD_TEMPLATES.match(/^\s*wix build -arch x64/gm) || []).length, 1,
    'the sole core build must select x64');
  assert.doesNotMatch(BUILD_TEMPLATES, /\$(?:Variant|PackageLayout)\b|Fetch-Runtime\.ps1/i);
  assert.match(PRODUCT, /<Property Id="MP_PACKAGE_LAYOUT" Value="core-v2"/);
  assert.match(PRODUCT, /<Property Id="MSIFASTINSTALL" Value="7"/);
  assert.doesNotMatch(PRODUCT, /BundleRustDesk|ModularPackage|Id="cmp(?:Codex|Cua)Runtime"/);
  assert.match(READINESS, /wix build -arch x64/);
  for (const source of [BUILD_AGENT, BUILD_TEMPLATES, READINESS]) {
    assert.match(source, /Test-MilepostMsi\.ps1/,
      'each build path must invoke the MSI database validator');
  }
});

test('the product is a true x64 major upgrade with protected enrollment logging', () => {
  assert.match(PRODUCT, /\$\(sys\.BUILDARCH\) != "x64"/);
  assert.match(PRODUCT, /<\?error[^?]+-arch x64/);
  assert.match(PRODUCT, /StandardDirectory Id="ProgramFiles64Folder"/);
  assert.doesNotMatch(PRODUCT, /StandardDirectory Id="ProgramFilesFolder"/);
  assert.match(PRODUCT, /MajorUpgrade Schedule="afterInstallExecute"/);
  assert.match(PRODUCT, /<Launch Condition="VersionNT64"/);
  assert.match(PRODUCT, /Property Id="ENROLLKEY" Secure="yes" Hidden="yes"/);
  assert.match(PRODUCT, /RegistrySearch[^>]+Bitness="always64"/);
  assert.match(PRODUCT, /RegistrySearch[^>]+Bitness="always32"/);
<<<<<<< HEAD
  assert.match(PRODUCT, /<Version>1\.36\.0<\/Version>|AgentVersion = "1\.36\.0\.0"/);
=======
  assert.match(PRODUCT, /<Version>1\.34\.0<\/Version>|AgentVersion = "1\.34\.0\.0"/);
>>>>>>> claude/frontera-140s-agent-78442df3
});

test('artifact proof inspects MSI metadata, component flags, install root, and WiX helper architecture', () => {
  assert.match(MSI_VALIDATOR, /SummaryInformation/);
  assert.match(MSI_VALIDATOR, /\^x64/);
  assert.match(MSI_VALIDATOR, /Attributes/);
  assert.match(MSI_VALIDATOR, /-band 256/);
  assert.match(MSI_VALIDATOR, /ProgramFiles64Folder/);
  assert.match(MSI_VALIDATOR, /Wix4ExecServiceConfig_X64/);
  assert.match(MSI_VALIDATOR, /_X86/);
  assert.ok(exists('agent/installer/tests/Test-InstallerArchitecture.ps1'));
});


test('core startup health precedes optional RustDesk and uses cached remote-support state', () => {
  const healthy = WORKER.indexOf('RuntimeDiagnostics.Phase("first_heartbeat_succeeded")');
  const mainLoop = WORKER.slice(WORKER.indexOf('private void MainLoop()'),
    WORKER.indexOf('private int RunCoreHeartbeatPhase()'));
  const core = mainLoop.indexOf('var pending = RunCoreHeartbeatPhase();');
  const queue = mainLoop.indexOf('QueueRustDeskProvisioningIfDue();', core);
  assert.ok(healthy >= 0 && core >= 0 && queue > core,
    'RustDesk provisioning must follow first core heartbeat success');
  assert.match(WORKER, /private void QueueRustDeskProvisioningIfDue\(\)[\s\S]*if \(!_coreHealthy\) return;/,
    'optional provisioning helper must fail closed until core health is established');
  assert.match(WORKER, /CachedRustDeskId\(\)/);
  assert.match(WORKER, /CachedRustDeskVersion\(\)/);
  assert.match(WORKER, /BackgroundWork\.Start\("RustDeskSetup"/);
  assert.match(AGENT_STATE, /RustDeskProvisionRetryDelay/);
});

test('RustDesk execution remains HTTPS, hash, Authenticode, and vendor gated', () => {
  assert.match(RUSTDESK, /URL must be absolute HTTPS with no userinfo/);
  assert.match(RUSTDESK, /VerifyFileSha256/);
  assert.match(RUSTDESK, /ValidateInstallerForExecution/);
  assert.match(TRUST, /WinVerifyTrust/);
  assert.match(TRUST, /PURSLANE/);
  assert.match(TRUST, /RUSTDESK/);
  assert.match(RUSTDESK, /installer_timeout/);
  assert.match(RUSTDESK, /installer_bad_exit/);
  assert.match(RUSTDESK, /service_not_running/);
});

test('build-time RustDesk downloads manually validate every bounded HTTPS redirect hop', () => {
  for (const source of [BUILD_AGENT, BUILD_TEMPLATES]) {
    assert.match(source, /Invoke-MilepostHttpsDownload\.ps1/);
    assert.match(source, /Invoke-MilepostHttpsDownload -Url/);
    assert.doesNotMatch(source, /Invoke-WebRequest/);
  }
  assert.match(HTTPS_DOWNLOADER, /AllowAutoRedirect = \$false/);
  assert.match(HTTPS_DOWNLOADER, /MaximumRedirects/);
  assert.match(HTTPS_DOWNLOADER, /Scheme -cne 'https'/);
  assert.match(HTTPS_DOWNLOADER, /UserInfo/);
  assert.match(HTTPS_DOWNLOADER, /Resolve-MilepostHttpsRedirectUri/);
});


test('startup and provisioning phases leave fail-soft, secret-safe evidence', () => {
  const diagnostics = read('agent/EightWestAgent/RuntimeDiagnostics.cs');
  const program = read('agent/EightWestAgent/Program.cs');
  assert.match(program, /InstallProcessHandlers\(\)[\s\S]*phase_started|InstallProcessHandlers\(\)[\s\S]*"process_started"/);
  assert.match(diagnostics, /UnhandledException/);
  assert.match(diagnostics, /UnobservedTaskException/);
  assert.match(diagnostics, /Deliberately excludes Exception\.Message/);
  for (const phase of [
    'config_loaded', 'state_loaded', 'api_initialized', 'first_heartbeat_attempted',
    'first_heartbeat_succeeded', 'rustdesk_provisioning_queued',
    'rustdesk_provisioning_failed',
  ]) assert.ok(WORKER.includes(phase) || RUSTDESK.includes(phase), `missing phase ${phase}`);
  assert.match(RUSTDESK,
    /var phasePrefix = isUpdate \? "rustdesk_update_installer" : "rustdesk_installer"/,
    'both initial provisioning and controlled update must use the installer launch checkpoints');
  assert.match(RUSTDESK,
    /RuntimeDiagnostics\.Phase\(phasePrefix \+ "_launch_attempted"[\s\S]*InstallerProcessRunner[\s\S]*RuntimeDiagnostics\.Phase\(phasePrefix \+ "_launch_returned"/,
    'the attempted checkpoint must precede Process.Start and returned must follow it');
});

test('immutable bootstrap installs from a protected stable repair source', () => {
  assert.match(BOOTSTRAP, /8WestIT[\s\S]*InstallerCache/);
  assert.match(BOOTSTRAP, /milepost-agent-' \+ \$Sha256 \+ '-' \+ \$suffix \+ '\.msi'/);
  assert.match(BOOTSTRAP, /SetAccessRuleProtection\(\$true, \$false\)/);
  assert.match(BOOTSTRAP, /FileAttributes\]::ReparsePoint/);
  assert.match(BOOTSTRAP, /Assert-MpRegularPath -Path \$paths\.Vendor/);
  assert.match(BOOTSTRAP, /Assert-MpRegularPath -Path \$final -ExpectedType File/);
  assert.match(BOOTSTRAP, /Get-Acl -LiteralPath \$Path/);
  assert.match(BOOTSTRAP, /does not contain exactly two explicit rules/);
  assert.match(BOOTSTRAP, /S-1-5-18/);
  assert.match(BOOTSTRAP, /S-1-5-32-544/);
  assert.match(BOOTSTRAP, /Publish-MpVerifiedInstaller/);
  assert.match(BOOTSTRAP, /Set-MpInstallerCacheAcl -Path \$paths\.Vendor/);
  assert.match(BOOTSTRAP, /Set-MpInstallerCacheAcl -Path \$paths\.Cache/);
  assert.match(BOOTSTRAP, /Assert-MpTrustedInstallerOwner/);
  assert.match(BOOTSTRAP, /Assert-MpSafeProgramDataParentAcl/);
  assert.match(BOOTSTRAP, /CREATOR_OWNER_SID/);
  assert.match(BOOTSTRAP, /Assert-MpSafeExistingVendorAcl/);
  assert.match(BOOTSTRAP, /Assert-MpSafeExistingInstallerCacheAcl/);
  assert.match(BOOTSTRAP, /DeleteSubdirectoriesAndFiles/);
  assert.match(BOOTSTRAP, /ChangePermissions/);
  assert.match(BOOTSTRAP, /TakeOwnership/);
  assert.match(BOOTSTRAP, /WriteData/);
  assert.match(BOOTSTRAP, /AppendData/);
  assert.match(BOOTSTRAP, /WriteExtendedAttributes/);
  assert.match(BOOTSTRAP, /WriteAttributes/);
  assert.match(BOOTSTRAP, /0x40000000/);
  assert.match(BOOTSTRAP, /Get-MpRandomInstallerCacheSuffix[\s\S]*RandomNumberGenerator[\s\S]*GetBytes/);
  assert.match(BOOTSTRAP, /Set-MpInstallerFileAcl -Path \$fullStaging[\s\S]*Assert-MpProtectedAcl -Path \$fullStaging[\s\S]*Move-MpFileNoReplace[\s\S]*Assert-MpProtectedAcl -Path \$final/);
  assert.match(BOOTSTRAP, /GetDirectoryName[\s\S]*expectedNamePattern[\s\S]*\[a-f0-9\]\{32\}/);
  assert.doesNotMatch(BOOTSTRAP, /if \(Test-Path -LiteralPath \$final\)/,
    'a pre-existing final path must never be probed, adopted, or reused');
  assert.match(BOOTSTRAP, /\[IO\.File\]::Move\(\$Source, \$Destination\)/);
  assert.doesNotMatch(BOOTSTRAP, /Move-Item[^\r\n]*(?:-Force|\$final)/);
  assert.match(BOOTSTRAP, /Assert-MpCachedInstallerReady[\s\S]*Invoke-MpInstaller/);
  assert.match(BOOTSTRAP, /Invoke-MpInstaller -MsiPath \$cachedMsi/);
  assert.doesNotMatch(BOOTSTRAP, /Remove-MpPath -Path \$cachedMsi/);
});

test('immutable bootstrap pins its inert payload before UAC and keeps install secrets off process command lines and logs', () => {
  assert.match(INSTALLER_DELIVERY, /\$payloadSha256 = hash\('sha256', \$payload\)[\s\S]*str_replace\('__MP_RENDERED_PAYLOAD_SHA__'/,
    'PHP must pin the exact generated payload into the already-parsed executable line');
  assert.match(INSTALLER_DELIVERY, /\$firstLine = '@setlocal EnableExtensions DisableDelayedExpansion'[\s\S]*set "MP_SELF=%~f0"[\s\S]*set "__APPDIR__="[\s\S]*call "%%__APPDIR__%%WindowsPowerShell\\v1\.0\\powershell\.exe"/,
    'the first and only executable line must derive PowerShell beside the already-running inbox cmd.exe');
  const outerStart = INSTALLER_DELIVERY.indexOf("MP_OUTER_POWERSHELL'");
  const outerEnd = INSTALLER_DELIVERY.indexOf('MP_OUTER_POWERSHELL;', outerStart);
  const outer = INSTALLER_DELIVERY.slice(outerStart, outerEnd);
  assert.ok(outer.indexOf('Equals($payloadActual,$payloadExpect') > 0
    && outer.indexOf('Equals($payloadActual,$payloadExpect') < outer.indexOf('Start-Process -FilePath $trustedPs'),
  'the renderer-owned payload digest must be checked before any UAC child is started');
  assert.match(outer, /\[IO\.FileShare\]::Read[\s\S]*ComputeHash\(\$bytes,\$payloadOffset,\$payloadLength\)/,
    'outer PowerShell must hash one write/delete-locked payload snapshot');
  assert.match(outer, /Start-Process -FilePath \$trustedPs[\s\S]*-NoNewWindow[\s\S]*Start-Process -FilePath \$trustedPs[\s\S]*-Verb RunAs/,
    'both already-admin and UAC paths must execute a separate trusted PowerShell child');
  assert.match(INSTALLER_DELIVERY, /NativeErrorCode -eq 1223[\s\S]*Read-Host 'Press Enter to close'/);
  assert.match(INSTALLER_DELIVERY, /MilepostInstallerResult\.log[\s\S]*Read-Host 'Press Enter to close'/);
  assert.match(INSTALLER_DELIVERY, /::MP_HANDOFF_B64:[\s\S]*::MP_PORTAL_B64:[\s\S]*::MP_TICKET_B64:[\s\S]*::MP_SCRIPT_B64:/,
    'all helper, portal, ticket, and bootstrap bytes must remain inert digest-bound records');
  assert.match(INSTALLER_DELIVERY, /\$expectFile='__MP_EXPECT_FILE_SHA__'[\s\S]*\$expectPayload='__MP_EXPECT_PAYLOAD_SHA__'[\s\S]*\$payloadText=\[Text\.Encoding\]::UTF8\.GetString\(\$bytes,\$payloadOffset,\$payloadLength\)/,
    'elevated PowerShell must revalidate complete-file coherence and the renderer-pinned payload before parsing');
  assert.doesNotMatch(INSTALLER_DELIVERY, /goto mp_elevated|:mp_elevated|--mp-elevated|set "MP_TICKET=|Start-Process -FilePath \$env:MP_CMD/,
    'the old line-by-line elevated CMD and secret-bearing environment handoff must stay removed');
  assert.doesNotMatch(INSTALLER_DELIVERY, /\$lines\[\] = 'powershell\b/i,
    'the generated installer must never resolve PowerShell through current-directory/PATH search');
  assert.doesNotMatch(INSTALLER_DELIVERY, /-ExecutionPolicy\b/i,
    'in-memory commands need no policy override, and endpoint security can reject that flag');
  assert.match(INSTALLER_DELIVERY, /\$block=\[ScriptBlock\]::Create\(\$scriptText\)[\s\S]*& \$block -PortalBaseUrl \$portal -Ticket \$ticket/,
    'the elevated bootstrap must be reconstructed and executed in memory from verified bytes');
  assert.doesNotMatch(INSTALLER_DELIVERY, /MP_B64F|MP_PS1|%TEMP%\\\\mp-ib|mkdir "%MP_DIR%"/,
    'no executable bootstrap may be staged in the unelevated user temp tree');

  assert.match(BOOTSTRAP, /Assert-MpAdministrator[\s\S]*Initialize-MpInstallerCache[\s\S]*Invoke-MpManifestRequest/,
    'PowerShell must independently reject non-admin execution before ProgramData/network work');
  assert.match(BOOTSTRAP, /MsiInstallProduct[\s\S]*Invoke-MpNativeInstaller/);
  assert.doesNotMatch(BOOTSTRAP, /Start-Process -FilePath 'msiexec\.exe'/,
    'the enrollment key must not be exposed in an msiexec process command line');
  assert.doesNotMatch(BOOTSTRAP, /\/l\*v/i, 'verbose MSI logging is forbidden for enrollment installs');
  assert.match(BOOTSTRAP, /Write-MpInstallerResult[\s\S]*ValidateSet[\s\S]*stage=[\s\S]*status=[\s\S]*exit_code=/,
    'durable results must use closed stage/status fields rather than raw exception or request data');
});

test('fresh-bootstrap residue recovery is exact, non-recursive, and refuses legitimate state', () => {
  assert.match(BOOTSTRAP, /Repair-MpPoisonedFreshBootstrapResidue/);
  assert.match(BOOTSTRAP, /Test-MpAgentServiceExists[\s\S]*Test-MpAgentProductRegistered[\s\S]*Test-MpAgentRegistryStateExists[\s\S]*Test-MpAgentInstallDirectoryExists/);
  assert.match(BOOTSTRAP, /vendorChildren\.Count -ne 1[\s\S]*CACHE_NAME/);
  assert.match(BOOTSTRAP, /cacheChildren\.Count -ne 0/);
  assert.match(BOOTSTRAP, /\[IO\.Directory\]::Delete\(\$Path, \$false\)/,
    'recovery may delete only a rechecked empty directory and must never recurse');
  assert.match(BOOTSTRAP, /CreateDirectory\(\$Path, \$acl\)/,
    'replacement protected directories must receive their ACL at creation');
});

