# Hermetic refusal tests: no login, certificate, signing, build, network or install.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Test-PrivateAcceptanceCandidate.ps1')
. (Join-Path $PSScriptRoot 'New-PrivateAcceptanceReceipt.ps1')
$script:Count = 0
function Check([string]$Name, [scriptblock]$Body) {
    & $Body
    $script:Count++
    Write-Host "PASS $Name"
}
function Refuses([scriptblock]$Body) {
    $refused = $false
    try { & $Body | Out-Null } catch { $refused = $true }
    if (!$refused) { throw 'Expected refusal did not occur.' }
}
function Policy {
    $p = Get-Content (Join-Path $PSScriptRoot 'private-acceptance-allowlist.json') -Raw | ConvertFrom-Json
    $p.variant='core'; $p.agentVersion='1.29.0'; $p.msiVersion='1.29.0.0'; $p.companionVersion='0.1.22'
    $p.signingAuthorized = $true
    $p.executionApproval = [pscustomobject]@{approvedBy='synthetic reviewer';approvedAtUtc='2026-10-04T00:00:00Z';reference='synthetic exact review'}
    $p.backendReadyReceipt = [pscustomobject]@{kind='westy-private-backend-readiness';verifiedBy='codex:local:01a12151-7a43-7c02-893a-9f87ccbb8705';
        verifiedAtUtc='2026-10-04T00:00:00Z';evidenceReference=('sha256:'+('a'*64));evidenceSha256=('a'*64);
        milepostSourceCommit='6ff48db4f5baf8e2a2baadb01e78bc820c490f52';safeharborSourceCommit='4b1ff4fdf7efc4519f140de78f4d2cde6494c6bc'}
    $p.expiresAtUtc = '2026-10-04T02:00:00Z'
    return $p
}
function Context {
    return @{CandidateSha='6ff48db4f5baf8e2a2baadb01e78bc820c490f52';ExpectedMainSha=('1'*40);
        RunSha=('1'*40);CurrentMainSha=('1'*40);EventName='workflow_dispatch';Ref='refs/heads/main';
        Repository='Seckcey/8west-milepost';Confirmation='SIGN PRIVATE 8WV-FRANKIE ONLY';Now=[DateTimeOffset]'2026-10-04T01:00:00Z'}
}
Check 'synthetic exact reviewed policy passes' { $c=Context; Assert-PrivateAcceptancePolicy (Policy) @c }
Check 'committed policy has a supported authorization lifecycle state' {
    $p=Get-Content (Join-Path $PSScriptRoot 'private-acceptance-allowlist.json') -Raw | ConvertFrom-Json
    if ($p.signingAuthorized -isnot [bool]) { throw 'Authorization must be a boolean.' }
    $c=Context
    if ($p.variant -cne 'core') {
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    } elseif (!$p.signingAuthorized) {
        foreach ($field in @('executionApproval','backendReadyReceipt','expiresAtUtc')) {
            if ($null -ne $p.$field) { throw 'Disabled authorization must clear its execution fields.' }
        }
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    } else {
        # Validate the committed structure without making historical CI expire.
        # Only this fixture supplies Now; actual dispatch retains genuine UtcNow.
        $c.Now = ConvertTo-PrivateUtcTimestamp $p.executionApproval.approvedAtUtc
        $verified = ConvertTo-PrivateUtcTimestamp $p.backendReadyReceipt.verifiedAtUtc
        if ($verified -gt $c.Now) { $c.Now = $verified }
        Assert-PrivateAcceptancePolicy $p @c
    }
}
Check 'disabled authorization refuses even with valid receipts' {
    $p=Policy; $p.signingAuthorized=$false; $c=Context
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'default disabled authorization refuses with null execution fields' {
    $p=Policy; $p.signingAuthorized=$false
    $p.executionApproval=$null; $p.backendReadyReceipt=$null; $p.expiresAtUtc=$null
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'reviewed source can pass scope while closed preparation still refuses signing' {
    $p=Policy; $p.signingAuthorized=$false
    $p.executionApproval=$null; $p.backendReadyReceipt=$null; $p.expiresAtUtc=$null
    Assert-PrivateAcceptanceScope $p $p.candidateCommit
    $c=Context; $reason=''
    try { Assert-PrivateAcceptancePolicy $p @c } catch { $reason=$_.Exception.Message }
    if ($reason -cne 'Private acceptance signing is DISABLED.') { throw 'Source readiness must not authorize signing.' }
}
Check 'partially enabled authorization refuses without receipts' {
    $p=Policy; $p.executionApproval=$null; $p.backendReadyReceipt=$null; $p.expiresAtUtc=$null
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'future approval refuses' {
    $p=Policy; $p.executionApproval.approvedAtUtc='2026-10-04T01:00:01Z'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'authorization refuses at exact expiry' {
    $c=Context; $c.Now=[DateTimeOffset]'2026-10-04T02:00:00Z'
    Refuses { Assert-PrivateAcceptancePolicy (Policy) @c }
}
Check 'authorization longer than twenty-four hours refuses while otherwise current' {
    $p=Policy; $p.expiresAtUtc='2026-10-05T00:00:01Z'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($field in @('approvedBy','approvedAtUtc','reference')) {
    Check "missing approval field $field refuses" {
        $p=Policy; $p.executionApproval.PSObject.Properties.Remove($field)
        $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'missing backend receipt refuses' {
    $p=Policy; $p.backendReadyReceipt=$null; $c=Context
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'missing expiry refuses' {
    $p=Policy; $p.expiresAtUtc=$null; $c=Context
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($representation in @('ISO string','UTC DateTime','UTC DateTimeOffset')) {
    Check "$representation preserves UTC and exact authorization boundaries" {
        $p=Policy
        $approved=[DateTimeOffset]'2026-10-04T00:00:00Z'
        $expires=[DateTimeOffset]'2026-10-04T02:00:00Z'
        if ($representation -eq 'UTC DateTime') {
            $p.executionApproval.approvedAtUtc=$approved.UtcDateTime; $p.expiresAtUtc=$expires.UtcDateTime
        } elseif ($representation -eq 'UTC DateTimeOffset') {
            $p.executionApproval.approvedAtUtc=$approved; $p.expiresAtUtc=$expires
        }
        $actual=ConvertTo-PrivateUtcTimestamp $p.executionApproval.approvedAtUtc
        if ($actual.UtcTicks -ne $approved.UtcTicks -or $actual.Offset -ne [TimeSpan]::Zero) {
            throw 'UTC approval instant shifted.'
        }
        $c=Context; $c.Now=$approved.AddTicks(-1); Refuses { Assert-PrivateAcceptancePolicy $p @c }
        $c.Now=$approved; Assert-PrivateAcceptancePolicy $p @c
        $c.Now=$expires.AddTicks(-1); Assert-PrivateAcceptancePolicy $p @c
        $c.Now=$expires; Refuses { Assert-PrivateAcceptancePolicy $p @c }
        $p.expiresAtUtc=$approved.AddHours(24).AddTicks(1).UtcDateTime
        $c.Now=$approved; Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'actual JSON deserialization preserves UTC in this PowerShell runtime' {
    $dates='{"approved":"2026-10-04T00:00:00Z","expires":"2026-10-04T02:00:00Z"}' | ConvertFrom-Json
    $p=Policy; $p.executionApproval.approvedAtUtc=$dates.approved; $p.expiresAtUtc=$dates.expires
    $c=Context; Assert-PrivateAcceptancePolicy $p @c
    if ((ConvertTo-PrivateUtcTimestamp $dates.approved).UtcTicks -ne ([DateTimeOffset]'2026-10-04T00:00:00Z').UtcTicks) {
        throw 'JSON approval instant shifted.'
    }
}
foreach ($badDate in @($null,'','not-a-date','2026-02-30T00:00:00Z','10/04/2026 00:00:00',
    '2026-10-04T00:00:00','2026-10-04T00:00:00-07:00','2026-10-04T00:00:00Z ',42,
    [pscustomobject]@{utc='2026-10-04T00:00:00Z'},
    [DateTime]::SpecifyKind([DateTime]'2026-10-04T00:00:00',[DateTimeKind]::Unspecified),
    [DateTime]::SpecifyKind([DateTime]'2026-10-04T00:00:00',[DateTimeKind]::Local))) {
    Check 'malformed or non-UTC approval and expiry refuse' {
        $p=Policy; $p.executionApproval.approvedAtUtc=$badDate; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
        $p=Policy; $p.expiresAtUtc=$badDate
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
foreach ($case in @(
    @('CandidateSha',('2'*40)),@('ExpectedMainSha',('2'*40)),@('RunSha',('2'*40)),@('CurrentMainSha',('2'*40)),
    @('EventName','push'),@('Ref','refs/heads/private'),@('Repository','foreign/repo'),@('Confirmation','SIGN MILEPOST RELEASE')
)) {
    Check "invocation refuses changed $($case[0])" { $c=Context; $c[$case[0]]=$case[1]; Refuses { Assert-PrivateAcceptancePolicy (Policy) @c } }
}
foreach ($case in @(
    @('targetComputer','OTHER-PC'),@('variant','Both'),@('agentVersion','1.25.2'),@('baseCommit',('2'*40)),
    @('signingAuthorized','true'),@('expiresAtUtc','2026-10-03T00:00:00Z'),@('expiresAtUtc','2026-10-06T00:00:00Z'),
    @('backendReadyReceipt',''),@('executionApproval',$null)
)) {
    Check "policy refuses changed $($case[0])/$($case[1])" { $p=Policy; $p.($case[0])=$case[1]; $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
Check 'unknown policy field refused' {
    $p=Policy; $p | Add-Member NoteProperty allowAnything $true; $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($case in @(@('agentVersion','1.26.6'),@('msiVersion','1.26.6.0'),@('companionVersion','0.1.2'),
    @('agentVersion','1.26.7'),@('msiVersion','1.26.7.0'),@('companionVersion','0.1.3'),
    @('agentVersion','1.26.8'),@('msiVersion','1.26.8.0'),@('companionVersion','0.1.4'),
    @('agentVersion','1.26.11'),@('msiVersion','1.26.11.0'),@('companionVersion','0.1.7'),
    @('agentVersion','1.26.12'),@('msiVersion','1.26.12.0'),@('companionVersion','0.1.8'),
    @('agentVersion','1.26.13'),@('msiVersion','1.26.13.0'),@('companionVersion','0.1.9'))) {
    Check "previous private version $($case[0]) refuses for the repaired candidate" {
        $p=Policy; $p.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
foreach ($previous in @('03ef3a0facff47b1b40d0881306b46db6dc07db3',
    '359a3a9df9e39bc2483a825d0da0056f8fd8db9c',
    '0143bda1f1761efe59cb06619576ca36c88e5a57','a1a28d59156c6269e9236235d06b3e2f999c3b68',
    'f068406c6e6f07df85d89f073384eee8e31776ea')) {
    Check "signed predecessor, unversioned repair and whole next-wave main cannot replace the frozen candidate: $previous" {
        $p=Policy; $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
        $c=Context; $c.CandidateSha=$previous
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
foreach ($previous in @(@('milepostSourceCommit','03ef3a0facff47b1b40d0881306b46db6dc07db3'),
    @('milepostSourceCommit','359a3a9df9e39bc2483a825d0da0056f8fd8db9c'),
    @('safeharborSourceCommit','e50ad5198d9267fb1fa469c7a303f365de2b6694'),
    @('safeharborSourceCommit','74e36c17942103227e6e6f144adfaaf6e9a921f8'),
    @('milepostSourceCommit','f068406c6e6f07df85d89f073384eee8e31776ea'),
    @('safeharborSourceCommit','d35c657a185e06d54d1012b87fe4fff8f0284a40'))) {
    Check "a previous backend receipt cannot supply either half of the new pair: $($previous[0])" {
        $p=Policy; $p.backendReadyReceipt.($previous[0])=$previous[1]
        $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'previous private candidate cannot be readmitted by changing both mutable source identities' {
    $p=Policy; $previous='ae18462e885dd60f3c90b4bcf59b1f42eda27017'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'previous private backend attestation cannot authorize the repaired source' {
    $p=Policy; $p.backendReadyReceipt.milepostSourceCommit='ae18462e885dd60f3c90b4bcf59b1f42eda27017'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the 1.26.7 candidate cannot be readmitted by changing both mutable source identities' {
    $p=Policy; $previous='8b3799ff1a46871908ca4876652a34253209bd08'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the 1.26.7 backend attestation cannot authorize the acceptance repair' {
    $p=Policy; $p.backendReadyReceipt.milepostSourceCommit='8b3799ff1a46871908ca4876652a34253209bd08'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the 1.26.8 candidate cannot be readmitted by changing both mutable source identities' {
    $p=Policy; $previous='96a758c888bd324d0be1769437255d89f4808b2b'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the 1.26.8 backend attestation cannot authorize the general-control source' {
    $p=Policy; $p.backendReadyReceipt.milepostSourceCommit='96a758c888bd324d0be1769437255d89f4808b2b'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the previous 1.26.9 candidate cannot be readmitted after the native runtime correction' {
    $p=Policy; $previous='233c69e25b65c5afbbdd32e14b53de0d8531d29b'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the previous 1.26.9 backend attestation cannot authorize the corrected native source' {
    $p=Policy; $p.backendReadyReceipt.milepostSourceCommit='233c69e25b65c5afbbdd32e14b53de0d8531d29b'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the installed 1.26.9 candidate cannot replace the connection repair' {
    $p=Policy; $previous='954d8f701f2e37be51b276c93635b4c5f3bf357d'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($case in @(@('agentVersion','1.26.9'),@('msiVersion','1.26.9.0'),@('companionVersion','0.1.5'))) {
    Check "installed 1.26.9 version $($case[0]) cannot replace the connection repair" {
        $p=Policy; $p.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
foreach ($case in @(@('milepostSourceCommit','954d8f701f2e37be51b276c93635b4c5f3bf357d'),@('safeharborSourceCommit','e9e3990c317d0229dcf624e7a538603a2f9810d4'))) {
    Check "installed 1.26.9 attestation $($case[0]) cannot authorize the connection repair" {
        $p=Policy; $p.backendReadyReceipt.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'the former composite attestor cannot replace the explicitly assigned release owner' {
    $p=Policy; $p.backendReadyReceipt.verifiedBy='codex:local:01a11706-186d-7ed3-a321-f68b628eef03'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'the installed 1.26.10 candidate cannot replace the browser and deliberate takeover repair' {
    $p=Policy; $previous='71b20143bed6760e0faeb70482e1f5a31890c519'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($case in @(@('agentVersion','1.26.10'),@('msiVersion','1.26.10.0'),@('companionVersion','0.1.6'))) {
    Check "installed 1.26.10 version $($case[0]) cannot replace the browser repair" {
        $p=Policy; $p.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
foreach ($case in @(@('milepostSourceCommit','71b20143bed6760e0faeb70482e1f5a31890c519'),@('safeharborSourceCommit','9c5e6b25728a2d4bb28ca8dcd52453155b1a506a'))) {
    Check "installed 1.26.10 attestation $($case[0]) cannot authorize the browser repair" {
        $p=Policy; $p.backendReadyReceipt.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'installed 1.26.15 source cannot replace the capture-clock and launch correction' {
    $p=Policy; $previous='93cfa3dd2703e2795b5bab219fa935c957373e26'
    $p.candidateCommit=$previous; $p.milepost.candidateCommit=$previous
    $c=Context; $c.CandidateSha=$previous
    Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
foreach ($case in @(@('agentVersion','1.26.15'),@('msiVersion','1.26.15.0'),@('companionVersion','0.1.11'))) {
    Check "installed 1.26.15 version $($case[0]) cannot replace the correction" {
        $p=Policy; $p.($case[0])=$case[1]; $c=Context
        Refuses { Assert-PrivateAcceptancePolicy $p @c }
    }
}
Check 'prior native-source attestation cannot authorize the corrected candidate' {
    $p=Policy; $p.backendReadyReceipt.milepostSourceCommit='93cfa3dd2703e2795b5bab219fa935c957373e26'
    $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c }
}
Check 'omitted peer fixture source cannot authenticate a reduced inventory' {
    $p=Policy
    $p.milepost.files=@($p.milepost.files | Where-Object path -NE 'agent/WestyDesktop.Peer.Tests/WestyDesktop.Peer.Tests.csproj')
    if ($p.milepost.files.Count -ne 36) { throw 'Fixture did not remove the reviewed peer fixture path.' }
    $p.milepost.fileCount=$p.milepost.files.Count
    $p.milepost.rawDeltaSha256=Get-PrivateLinesSha256 @($p.milepost.files | ForEach-Object { ":$($_.oldMode) $($_.newMode) $($_.oldBlob) $($_.newBlob) $($_.status)`t$($_.path)" })
    $p.milepost.inventorySha256=Get-PrivateLinesSha256 @($p.milepost.files | ForEach-Object { "$($_.path)`t$($_.status)`t$($_.oldMode)`t$($_.newMode)`t$($_.oldBlob)`t$($_.newBlob)`t$($_.bytes)`t$($_.sha256)" })
    Refuses { Assert-PrivateSourceInventory $p.milepost 'milepost' }
}
foreach ($field in @('kind','targetComputer','variant','baseCommit','candidateCommit','agentVersion','msiVersion','companionVersion','nativeSourceArchiveSha256')) {
    Check "singleton array policy $field refused without coercion" { $p=Policy; $p.$field=@($p.$field); $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
foreach ($version in @('2',[double]2,$true)) {
    Check 'non-integer schema version refused without coercion' { $p=Policy; $p.schemaVersion=$version; $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
function RawDelta($p) {
    return @($p.milepost.files | ForEach-Object { ":$($_.oldMode) $($_.newMode) $($_.oldBlob) $($_.newBlob) $($_.status)`t$($_.path)" })
}
Check 'the production isolated reader cannot be replaced in policy and delta together' {
    $p=Policy; $helper=@($p.milepost.files | Where-Object path -CEQ 'agent/WestyDesktop/DesktopReadProcess.cs')
    if ($helper.Count -ne 1) { throw 'The complete source inventory must include the production isolated reader.' }
    $helper[0].newBlob='2'*40; $helper[0].sha256='3'*64
    Refuses { Assert-PrivateSourceInventory $p.milepost 'milepost' }
    Refuses { Assert-PrivateDelta $p (RawDelta $p) $p.milepost.ancestry }
}
Check 'the production executable resolver cannot be replaced in policy and delta together' {
    $p=Policy; $helper=@($p.milepost.files | Where-Object path -CEQ 'agent/WestyDesktop/DesktopLaunch.cs')
    if ($helper.Count -ne 1) { throw 'The complete source inventory must include the production executable resolver.' }
    $helper[0].newBlob='2'*40; $helper[0].sha256='3'*64
    Refuses { Assert-PrivateSourceInventory $p.milepost 'milepost' }
    Refuses { Assert-PrivateDelta $p (RawDelta $p) $p.milepost.ancestry }
}
Check 'exact 37 native paths with reviewed modes and installed-base ancestry pass' {
    $p=Policy; Assert-PrivateDelta $p (RawDelta $p) $p.milepost.ancestry
    if (@($p.milepost.files | Where-Object { $_.newMode -cne '100644' -or !$_.path.StartsWith('agent/') }).Count -or @($p.milepost.files | Where-Object status -CEQ 'D').Count -ne 0 -or $p.milepost.ancestry.Count -ne 11 -or @($p.milepost.ancestry | Where-Object { ($_ -split ' ').Count -ne 2 }).Count) { throw 'Fixture lost the actual reviewed modes or installed-base ancestry.' }
}
Check 'extra candidate path refused' { $p=Policy; Refuses { Assert-PrivateDelta $p (@(RawDelta $p)+':extra') $p.milepost.ancestry } }
Check 'missing candidate path refused' { $p=Policy; Refuses { Assert-PrivateDelta $p @((RawDelta $p)[0..35]) $p.milepost.ancestry } }
Check 'changed actual blob refused' { $p=Policy; $d=RawDelta $p; $d[0]=$d[0].Replace($p.milepost.files[0].newBlob,('2'*40)); Refuses { Assert-PrivateDelta $p $d $p.milepost.ancestry } }
Check 'changed actual mode refused' { $p=Policy; $d=RawDelta $p; $d[0]=$d[0].Replace(':100644 100644',':100644 100755'); Refuses { Assert-PrivateDelta $p $d $p.milepost.ancestry } }
Check 'unreviewed ancestor refused' { $p=Policy; $a=@($p.milepost.ancestry); $a[0]=$a[0].Replace(($a[0] -split ' ')[0],('2'*40)); Refuses { Assert-PrivateDelta $p (RawDelta $p) $a } }
Check 'missing parent from each reviewed installed-base commit refuses' {
    $p=Policy; $tested=0
    for ($i=0; $i -lt $p.milepost.ancestry.Count; $i++) {
        if (($p.milepost.ancestry[$i] -split ' ').Count -ne 2) { throw 'Unexpected reviewed ancestry shape.' }
        $a=@($p.milepost.ancestry); $a[$i]=($a[$i] -split ' ')[0]
        Refuses { Assert-PrivateDelta $p (RawDelta $p) $a }; $tested++
    }
    if ($tested -ne 11) { throw 'Fixture must exercise every reviewed parent.' }
}
Check 'both passive takeover sources must be absent from Git and the checkout' {
    $temporaryBase=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $temporaryRoot=Join-Path $temporaryBase ('westy-takeover-absence-'+[Guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path (Join-Path $temporaryRoot 'agent/WestyDesktop')
    try {
        Assert-PrivateTakeoverAbsence $temporaryRoot @()
        foreach ($path in @('agent/WestyDesktop/TakeoverInput.cs','agent/WestyDesktop/UserTakeoverMonitor.cs')) {
            Refuses { Assert-PrivateTakeoverAbsence $temporaryRoot @($path) }
            $file=Join-Path $temporaryRoot $path
            [IO.File]::WriteAllText($file,'synthetic stale source')
            Refuses { Assert-PrivateTakeoverAbsence $temporaryRoot @() }
            Remove-Item -LiteralPath $file
        }
    } finally {
        $resolved=[IO.Path]::GetFullPath($temporaryRoot)
        if ([IO.Path]::GetDirectoryName($resolved) -cne $temporaryBase.TrimEnd([IO.Path]::DirectorySeparatorChar) -or
            [IO.Path]::GetFileName($resolved) -cnotmatch '\Awesty-takeover-absence-[a-f0-9]{32}\z') { throw 'Unexpected synthetic cleanup path.' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
foreach ($case in @(@('path','agent/WestyDesktop/Other.cs'),@('status','M'),@('oldMode','100755'),
    @('oldBlob',('2'*40)),@('newMode','100644'),@('newBlob',('2'*40)),@('bytes',1),@('sha256',('2'*64)))) {
    Check "unreviewed passive hook deletion refuses changed $($case[0])" {
        $p=Policy
        if (@($p.milepost.files | Where-Object status -CEQ 'D').Count) { throw 'Installed-base candidate must not contain a deletion.' }
        $removed=@([pscustomobject]@{path='agent/WestyDesktop/UserTakeoverMonitor.cs';status='D';oldMode='100644';newMode='000000';oldBlob='9a068e739238eccf1855a319e0418742967d57ba';newBlob=('0'*40);bytes=0;sha256='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'})
        $p.milepost.files[0]=$removed[0]
        $removed[0].($case[0])=$case[1]
        Refuses { Assert-PrivateSourceInventory $p.milepost 'milepost' }
    }
}
Check 'unselected backlog source cannot replace a reviewed native path' {
    $p=Policy
    if (@($p.milepost.files | Where-Object path -CLike 'internal/*').Count) { throw 'Backlog is outside this installed-base repair.' }
    $p.milepost.files[0].path='internal/backlog-board/app.js'
    Refuses { Assert-PrivateSourceInventory $p.milepost 'milepost' }
}
foreach ($repo in @('milepost','safeharbor')) {
    Check "$repo full inventory passes its independent trusted pins" { $p=Policy; Assert-PrivateSourceInventory $p.$repo $repo }
    foreach ($field in @('path','status','oldMode','newMode','oldBlob','newBlob','sha256')) {
        Check "$repo singleton array $field cannot retain an accepted interpolated inventory digest" {
            $p=Policy; $p.$repo.files[0].$field=@($p.$repo.files[0].$field)
            Refuses { Assert-PrivateSourceInventory $p.$repo $repo }
        }
    }
    foreach ($field in @('oldMode','newMode')) {
        Check "$repo numeric $field refused without string coercion" {
            $p=Policy; $p.$repo.files[0].$field=[int]$p.$repo.files[0].$field
            Refuses { Assert-PrivateSourceInventory $p.$repo $repo }
        }
    }
    foreach ($field in @('baseCommit','candidateCommit','rawDeltaSha256','ancestrySha256','sourceArchiveSha256','inventorySha256','repository')) {
        Check "$repo changed $field refused" { $p=Policy; $p.$repo.$field='changed'; Refuses { Assert-PrivateSourceInventory $p.$repo $repo } }
    }
    foreach ($case in @(@('newMode','120000'),@('newMode','100755'),@('oldMode','100755'),@('newBlob',('2'*40)),@('sha256',('2'*64)),@('bytes',1),@('status','R'),@('path','agent/../injected'))) {
        Check "$repo mutually changed policy and delta $($case[0]) refused" {
            $p=Policy; $p.$repo.files[0].($case[0])=$case[1]
            Refuses { Assert-PrivateSourceInventory $p.$repo $repo }
            if ($repo -ceq 'milepost') { Refuses { Assert-PrivateDelta $p (RawDelta $p) $p.milepost.ancestry } }
        }
    }
    Check "$repo recomputed mutable pins cannot bless changed inventory" {
        $p=Policy; $p.$repo.files[0].newBlob='2'*40
        $p.$repo.rawDeltaSha256=Get-PrivateLinesSha256 @($p.$repo.files | ForEach-Object { ":$($_.oldMode) $($_.newMode) $($_.oldBlob) $($_.newBlob) $($_.status)`t$($_.path)" })
        $p.$repo.inventorySha256=Get-PrivateLinesSha256 @($p.$repo.files | ForEach-Object { "$($_.path)`t$($_.status)`t$($_.oldMode)`t$($_.newMode)`t$($_.oldBlob)`t$($_.newBlob)`t$($_.bytes)`t$($_.sha256)" })
        Refuses { Assert-PrivateSourceInventory $p.$repo $repo }
    }
    Check "$repo duplicate path refused" { $p=Policy; $p.$repo.files[0].path=$p.$repo.files[1].path; Refuses { Assert-PrivateSourceInventory $p.$repo $repo } }
    Check "$repo altered policy ancestry refused" { $p=Policy; $p.$repo.ancestry[0]=('2'*40)+' '+('3'*40); Refuses { Assert-PrivateSourceInventory $p.$repo $repo } }
    Check "$repo extra record field refused" { $p=Policy; $p.$repo.files[0] | Add-Member NoteProperty bypass $true; Refuses { Assert-PrivateSourceInventory $p.$repo $repo } }
}
foreach ($case in @(@('kind','other'),@('verifiedBy','human'),@('verifiedBy','codex:local:other'),
    @('verifiedBy','codex:local:01a11ca3-b30d-7890-a5e4-d3d8ec190e1e'),
    @('verifiedBy','codex:local:01a11f44-bfa1-7f62-bed3-8f41e3ccfffc'),
    @('verifiedBy','codex:local:01a0d6b7-18cb-7741-bc4c-5189ff6a2b24'),@('verifiedAtUtc','2026-10-04T01:00:01Z'),
    @('verifiedAtUtc','2026-10-03T01:00:00Z'),@('verifiedAtUtc','2026-10-04T00:00:00-07:00'),@('evidenceSha256',('A'*64)),
    @('evidenceReference','https://example.test/private'),@('evidenceReference','secret-containing-reference'),@('evidenceReference',('sha256:'+('b'*64))),
    @('milepostSourceCommit',('2'*40)),@('safeharborSourceCommit',('2'*40)))) {
    Check "backend attestation refuses $($case[0])/$($case[1])" { $p=Policy; $p.backendReadyReceipt.($case[0])=$case[1]; $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
foreach ($field in @('kind','verifiedBy','verifiedAtUtc','evidenceReference','evidenceSha256','milepostSourceCommit','safeharborSourceCommit')) {
    Check "backend attestation missing $field refused" { $p=Policy; $p.backendReadyReceipt.PSObject.Properties.Remove($field); $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
Check 'backend attestation unknown field refused' { $p=Policy; $p.backendReadyReceipt | Add-Member NoteProperty liveProof $true; $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
foreach ($field in @('kind','verifiedBy','evidenceReference','evidenceSha256','milepostSourceCommit','safeharborSourceCommit')) {
    Check "backend attestation array-valued $field refused" { $p=Policy; $p.backendReadyReceipt.$field=@($p.backendReadyReceipt.$field); $c=Context; Refuses { Assert-PrivateAcceptancePolicy $p @c } }
}
Check 'backend freshness boundary measured independently of execution approval' {
    $p=Policy; $now=[DateTimeOffset]'2026-10-04T00:00:00Z'
    Assert-PrivateBackendAttestation $p.backendReadyReceipt $now
    Assert-PrivateBackendAttestation $p.backendReadyReceipt $now.AddHours(24).AddTicks(-1)
    Refuses { Assert-PrivateBackendAttestation $p.backendReadyReceipt $now.AddHours(24) }
    Refuses { Assert-PrivateBackendAttestation $p.backendReadyReceipt $now.AddTicks(-1) }
}
function Proof {
    return [pscustomobject]@{mode='Production';signingProvider='ArtifactSigning';allVerified=$true;
        buildCommitSha='6ff48db4f5baf8e2a2baadb01e78bc820c490f52';artifacts=@([pscustomobject]@{
            filename='EightWestAgent.exe';sha256=('a'*64);fileSizeBytes=123;certificateThumbprint=('A'*40);
            signingProvider='ArtifactSigning';signatureDigestAlgorithm='SHA256';verificationResult='verified';
            timestampTimeUtc='2026-10-04T01:00:00Z';timestampAuthority='http://timestamp.acs.microsoft.com'})}
}
function Signature { return [pscustomobject]@{Status='Valid';TimestampPresent=$true;Publisher='8 West Ventures, LLC';Thumbprint=('A'*40)} }
function ValidateProof($p,$s) { Assert-PrivateArtifactProof $p $s ('a'*64) 123 '6ff48db4f5baf8e2a2baadb01e78bc820c490f52' 'EightWestAgent.exe' }
Check 'synthetic actual signature and receipt agree' { ValidateProof (Proof) (Signature) }
foreach ($case in @(@('sha256',('b'*64)),@('fileSizeBytes',124),@('certificateThumbprint',('B'*40)),@('signatureDigestAlgorithm','SHA1'),@('timestampTimeUtc',''),@('verificationResult','unknown'))) {
    Check "artifact refuses changed $($case[0])" { $p=Proof; $p.artifacts[0].($case[0])=$case[1]; Refuses { ValidateProof $p (Signature) } }
}
Check 'test signing receipt refused' { $p=Proof; $p.mode='Test'; Refuses { ValidateProof $p (Signature) } }
Check 'missing actual timestamp refused' { $s=Signature; $s.TimestampPresent=$false; Refuses { ValidateProof (Proof) $s } }
Check 'invalid actual trust refused' { $s=Signature; $s.Status='UnknownError'; Refuses { ValidateProof (Proof) $s } }
Check 'wrong actual publisher refused' { $s=Signature; $s.Publisher='Other'; Refuses { ValidateProof (Proof) $s } }
Check 'different native peers refused' { Refuses { Assert-PrivatePeerSigners ('A'*40) ('B'*40) } }
Check 'matching native peers accepted' { Assert-PrivatePeerSigners ('A'*40) ('A'*40) }
function RuntimeProof {
    return [pscustomobject]@{sha256='9e7c59c05cc1ce5677b1f94e835b2ac038ca3be14504e78d558eacdb0ea3f55d';bytes=326875440;signatureStatus='Valid';publisher='OpenAI OpCo, LLC';
        licenseSha256='d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc';noticeSha256='9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915';licenseBytes=10926;noticeBytes=242}
}
Check 'exact upstream artifact and notice proof passes trusted main' { Assert-PrivateNoticeProof (RuntimeProof) }
foreach ($case in @(@('licenseBytes',1),@('noticeBytes',1),@('licenseSha256',('b'*64)),@('noticeSha256',('b'*64)))) {
    Check "upstream proof rejects changed $($case[0])" { $p=RuntimeProof; $p.($case[0])=$case[1]; Refuses { Assert-PrivateNoticeProof $p } }
}
Check 'exact reviewed icon and mascot pins pass' { Assert-PrivateIconPins '453899ae368467c6576144ce9c5693e307d95769ce127877a0f3faa0214c5fff' '5aa937b51bf74a8b468f951cc813423377a80f821c02837fab1ab2d43681a422' }
Check 'changed icon refused' { Refuses { Assert-PrivateIconPins ('a'*64) '5aa937b51bf74a8b468f951cc813423377a80f821c02837fab1ab2d43681a422' } }
Check 'changed mascot refused' { Refuses { Assert-PrivateIconPins '453899ae368467c6576144ce9c5693e307d95769ce127877a0f3faa0214c5fff' ('a'*64) } }
Write-Host "$script:Count private acceptance policy checks passed. No signing or trust changes."
