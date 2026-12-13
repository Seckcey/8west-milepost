[CmdletBinding()]
param([string]$MainRoot, [string]$CandidateRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-PrivateKeys($Object, [string[]]$Keys) {
    if ($null -eq $Object -or (Compare-Object @($Object.PSObject.Properties.Name | Sort-Object) @($Keys | Sort-Object))) {
        throw 'Private acceptance record has missing or unknown fields.'
    }
}

function ConvertTo-PrivateUtcTimestamp($Value) {
    # PowerShell 5.1 leaves JSON dates as strings; PowerShell 7 can emit UTC
    # DateTime values. Never stringify a typed date through the local culture.
    if ($Value -is [DateTime] -and $Value.Kind -eq [DateTimeKind]::Utc) {
        return [DateTimeOffset]::new($Value)
    }
    if ($Value -is [DateTimeOffset] -and $Value.Offset -eq [TimeSpan]::Zero) {
        return $Value
    }
    if ($Value -isnot [string] -or $Value -cnotmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z\z') {
        throw 'Authorization timestamps must be explicit ISO UTC instants.'
    }
    return [DateTimeOffset]::ParseExact($Value,
        [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"),
        [Globalization.CultureInfo]::InvariantCulture,
        ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal))
}

function Get-PrivateLinesSha256([string[]]$Lines) {
    if (!$Lines.Count) { throw 'Empty source evidence.' }
    foreach ($line in $Lines) { if (!$line -or $line.Contains("`r") -or $line.Contains("`n")) { throw 'Ambiguous evidence line.' } }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($Lines -join "`n") + "`n")))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# Independent trusted-main pins prevent a changed policy and changed candidate
# from authenticating each other. Historical acceptance records remain untouched.
function Get-PrivateReviewedSource([string]$Name) {
    if ($Name -ceq 'milepost') {
        return [pscustomobject]@{
            repository='https://github.com/Seckcey/8west-milepost.git'
            baseCommit='d749cd03674e7a13982296f28c5155f323fd67e4'
            candidateCommit='6ff48db4f5baf8e2a2baadb01e78bc820c490f52';fileCount=37
            rawDeltaSha256='2fce10e1f5d90fd26adf1418c12f39dc73e02ae74ce9cff941b44b6965d86fa8'
            ancestrySha256='cd1049e646c6c6f561635418466fcb6aa63bdfc5ce5161a6a9f5baa70c7f5805'
            sourceArchiveSha256='8f871d1a2a9e30a59e6a692aae428def695127891274985b6fe3510f8ef21d66'
            inventorySha256='82aea5cfdd5fe63d5b07d7ee7799042884b60a91a3b20cc2d227ea4558743e2f'
        }
    }
    if ($Name -ceq 'safeharbor') {
        return [pscustomobject]@{
            repository='https://github.com/Seckcey/8_west_helpdesk.git'
            baseCommit='c0bab8901e7fbfcb25275dfa7696a9b7c66c93e0'
            candidateCommit='4b1ff4fdf7efc4519f140de78f4d2cde6494c6bc';fileCount=16
            rawDeltaSha256='1acaf340491cd4ad78e9213fe65fff5eb90f8b507883eb1a34d2a59f89c2a989'
            ancestrySha256='d9dd4071d55ec4295b5451bfff62e36381c0ee019ede8ad10e00dc1c8fcf7f36'
            sourceArchiveSha256='82f036863054724c5eb887595458373b9b19b0f21d839009867603c46a44e631'
            inventorySha256='e510a893b04a3987bf9d4c5fdb5237d37ec330ab2e5888689369877b2e63e72b'
        }
    }
    throw 'Unknown source repository.'
}

function Assert-PrivateSourceInventory($Source, [string]$Name) {
    Assert-PrivateKeys $Source @('repository','baseCommit','candidateCommit','fileCount','rawDeltaSha256','ancestrySha256','sourceArchiveSha256','inventorySha256','ancestry','files')
    $trusted = Get-PrivateReviewedSource $Name
    foreach ($key in @('repository','baseCommit','candidateCommit','rawDeltaSha256','ancestrySha256','sourceArchiveSha256','inventorySha256')) {
        if ($Source.$key -isnot [string] -or $Source.$key -cne $trusted.$key) { throw 'Source identity differs from trusted review.' }
    }
    if (($Source.fileCount -isnot [int] -and $Source.fileCount -isnot [long]) -or $Source.fileCount -ne $trusted.fileCount -or
        $Source.files -isnot [array] -or $Source.files.Count -ne $trusted.fileCount) { throw 'Candidate path inventory changed.' }
    $seen = @{}; $inventory = @(); $raw = @()
    foreach ($f in $Source.files) {
        Assert-PrivateKeys $f @('path','status','oldMode','newMode','oldBlob','newBlob','bytes','sha256')
        foreach ($field in @('path','status','oldMode','newMode','oldBlob','newBlob','sha256')) {
            if ($f.$field -isnot [string]) { throw 'Source record fields must be scalar strings.' }
        }
        $regular = ((($f.status -ceq 'M' -and $f.oldMode -cmatch '\A100(?:644|755)\z' -and $f.oldBlob -cne ('0'*40)) -or
                     ($f.status -ceq 'A' -and $f.oldMode -ceq '000000' -and $f.oldBlob -ceq ('0'*40))) -and
                     $f.newMode -cmatch '\A100(?:644|755)\z' -and $f.newBlob -cne ('0'*40))
        # Exactly one base-tracked hook is deleted. No other deletion, rename,
        # symlink or empty destination is admitted by this exception.
        $removed = ($Name -ceq 'milepost' -and $f.path -ceq 'agent/WestyDesktop/UserTakeoverMonitor.cs' -and
                    $f.status -ceq 'D' -and $f.oldMode -ceq '100644' -and
                    $f.oldBlob -ceq '9a068e739238eccf1855a319e0418742967d57ba' -and
                    $f.newMode -ceq '000000' -and $f.newBlob -ceq ('0'*40) -and $f.bytes -eq 0 -and
                    $f.sha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        if ($f.path -isnot [string] -or $f.path -cnotmatch '\A(?:\.github|agent|app|deploy|docs|portal|tests|tools|web|internal/backlog-board)/[A-Za-z0-9_./-]+\z' -or
            $f.path.Contains('..') -or $f.path.Contains('//') -or $f.path.EndsWith('/') -or $seen.ContainsKey($f.path) -or
            $f.newBlob -cnotmatch '\A[a-f0-9]{40}\z' -or $f.oldBlob -cnotmatch '\A[a-f0-9]{40}\z' -or
            $f.sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or ($f.bytes -isnot [int] -and $f.bytes -isnot [long]) -or $f.bytes -lt 0 -or
            !($regular -or $removed)) { throw 'Unsafe or ambiguous allowed path record.' }
        $seen[$f.path] = $true
        $inventory += "$($f.path)`t$($f.status)`t$($f.oldMode)`t$($f.newMode)`t$($f.oldBlob)`t$($f.newBlob)`t$($f.bytes)`t$($f.sha256)"
        $raw += ":$($f.oldMode) $($f.newMode) $($f.oldBlob) $($f.newBlob) $($f.status)`t$($f.path)"
    }
    if ((Get-PrivateLinesSha256 $inventory) -cne $trusted.inventorySha256 -or
        (Get-PrivateLinesSha256 $raw) -cne $trusted.rawDeltaSha256) { throw 'Inventory differs from the trusted closed blob and mode set.' }
    if ($Source.ancestry -isnot [array] -or $Source.ancestry.Count -gt 512) { throw 'Invalid ancestry evidence.' }
    foreach ($line in $Source.ancestry) {
        if ($line -isnot [string] -or $line -cnotmatch '\A[a-f0-9]{40}(?: [a-f0-9]{40}){1,2}\z') { throw 'Invalid ancestry record.' }
    }
    if ((Get-PrivateLinesSha256 $Source.ancestry) -cne $trusted.ancestrySha256) { throw 'Reviewed ancestry changed.' }
}

function Assert-PrivateAcceptanceScope($Policy, [string]$CandidateSha) {
    Assert-PrivateKeys $Policy @('schemaVersion','kind','targetComputer','variant','signingAuthorized','executionApproval',
        'backendReadyReceipt','expiresAtUtc','baseCommit','candidateCommit','agentVersion','msiVersion','companionVersion',
        'nativeSourceArchiveSha256','milepost','safeharbor')
    if ($Policy.schemaVersion -isnot [int] -and $Policy.schemaVersion -isnot [long]) { throw 'Schema version must be an integer.' }
    foreach ($field in @('kind','targetComputer','variant','baseCommit','candidateCommit','agentVersion','msiVersion','companionVersion','nativeSourceArchiveSha256')) {
        if ($Policy.$field -isnot [string]) { throw 'Scope fields must be scalar strings.' }
    }
    if ($Policy.schemaVersion -ne 2 -or $Policy.kind -cne 'milepost-private-acceptance-authorization' -or
        $Policy.targetComputer -cne '8WV-FRANKIE' -or $Policy.variant -cne 'core' -or
        $Policy.baseCommit -cne 'd749cd03674e7a13982296f28c5155f323fd67e4' -or
        $Policy.candidateCommit -cne '6ff48db4f5baf8e2a2baadb01e78bc820c490f52' -or $CandidateSha -cne $Policy.candidateCommit -or
        $Policy.agentVersion -cne '1.29.0' -or $Policy.msiVersion -cne '1.29.0.0' -or $Policy.companionVersion -cne '0.1.22' -or
        $Policy.nativeSourceArchiveSha256 -cne '68f3326e9f56915ed38e6610c83e3a257eaa82cff3c519e40bcfdf280f060435') { throw 'Candidate is outside the single reviewed acceptance scope.' }
    Assert-PrivateSourceInventory $Policy.milepost 'milepost'
    Assert-PrivateSourceInventory $Policy.safeharbor 'safeharbor'
}

function Assert-PrivateBackendAttestation($Receipt, [DateTimeOffset]$Now) {
    Assert-PrivateKeys $Receipt @('kind','verifiedBy','verifiedAtUtc','evidenceReference','evidenceSha256','milepostSourceCommit','safeharborSourceCommit')
    foreach ($field in @('kind','verifiedBy','evidenceReference','evidenceSha256','milepostSourceCommit','safeharborSourceCommit')) {
        if ($Receipt.$field -isnot [string]) { throw 'Backend attestation fields must be typed strings.' }
    }
    if ($Receipt.kind -cne 'westy-private-backend-readiness' -or
        $Receipt.verifiedBy -cne 'codex:local:01a12151-7a43-7c02-893a-9f87ccbb8705' -or
        $Receipt.evidenceSha256 -isnot [string] -or $Receipt.evidenceSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
        $Receipt.evidenceReference -isnot [string] -or $Receipt.evidenceReference -cne ('sha256:' + $Receipt.evidenceSha256) -or
        $Receipt.milepostSourceCommit -cne '6ff48db4f5baf8e2a2baadb01e78bc820c490f52' -or
        $Receipt.safeharborSourceCommit -cne '4b1ff4fdf7efc4519f140de78f4d2cde6494c6bc') { throw 'Backend attestation identity is invalid.' }
    $verified = ConvertTo-PrivateUtcTimestamp $Receipt.verifiedAtUtc
    if ($verified -gt $Now -or ($Now - $verified).TotalHours -ge 24) { throw 'Backend attestation is future-dated or stale.' }
    # Structure/freshness/source pins only: no live backend or cross-repository CI
    # fetch. Root must actually verify its private evidence before enabling.
}

function Assert-PrivateAcceptancePolicy($Policy, [string]$CandidateSha, [string]$ExpectedMainSha,
    [string]$RunSha, [string]$CurrentMainSha, [string]$EventName, [string]$Ref,
    [string]$Repository, [string]$Confirmation, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow) {
    Assert-PrivateAcceptanceScope $Policy $CandidateSha
    if ($EventName -cne 'workflow_dispatch' -or $Ref -cne 'refs/heads/main' -or
        $Repository -cne 'Seckcey/8west-milepost' -or $Confirmation -cne 'SIGN PRIVATE 8WV-FRANKIE ONLY') {
        throw 'Private acceptance requires the exact manual main invocation.'
    }
    foreach ($sha in @($CandidateSha,$ExpectedMainSha,$RunSha,$CurrentMainSha)) {
        if ($sha -cnotmatch '^[a-f0-9]{40}$') { throw 'Malformed source SHA.' }
    }
    if ($ExpectedMainSha -cne $RunSha -or $CurrentMainSha -cne $RunSha) { throw 'Signing main moved.' }
    if ($Policy.signingAuthorized -isnot [bool] -or !$Policy.signingAuthorized) {
        throw 'Private acceptance signing is DISABLED.'
    }
    Assert-PrivateKeys $Policy.executionApproval @('approvedBy','approvedAtUtc','reference')
    foreach ($value in @($Policy.executionApproval.approvedBy,$Policy.executionApproval.reference)) {
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 512) {
            throw 'Exact execution approval and backend readiness receipts are required.'
        }
    }
    $approved = ConvertTo-PrivateUtcTimestamp $Policy.executionApproval.approvedAtUtc
    $expires = ConvertTo-PrivateUtcTimestamp $Policy.expiresAtUtc
    if ($approved -gt $Now -or $expires -le $Now -or $expires -le $approved -or
        ($expires - $approved).TotalHours -gt 24) { throw 'Execution authorization is expired or outside its 24-hour window.' }
    Assert-PrivateBackendAttestation $Policy.backendReadyReceipt $Now
}

function Assert-PrivateDelta($Policy, [string[]]$RawLines, [string[]]$AncestryLines) {
    Assert-PrivateAcceptanceScope $Policy $Policy.candidateCommit
    $expected = @($Policy.milepost.files | ForEach-Object { ":$($_.oldMode) $($_.newMode) $($_.oldBlob) $($_.newBlob) $($_.status)`t$($_.path)" })
    if ($RawLines.Count -ne 37 -or (Compare-Object $expected $RawLines -CaseSensitive) -or
        (Get-PrivateLinesSha256 $RawLines) -cne (Get-PrivateReviewedSource 'milepost').rawDeltaSha256) {
        throw 'Candidate diff differs from the exact reviewed blobs and modes.'
    }
    if ((Get-PrivateLinesSha256 $AncestryLines) -cne (Get-PrivateReviewedSource 'milepost').ancestrySha256) { throw 'Candidate full ancestry changed.' }
}

function Get-PrivateGit([string]$Root, [string[]]$GitArgs) {
    $result = @(& git -C $Root @GitArgs)
    if ($LASTEXITCODE -ne 0) { throw 'Git provenance check failed.' }
    return $result
}

function Assert-PrivateTakeoverAbsence([string]$SourceRoot, [string[]]$TrackedPaths) {
    if ($TrackedPaths.Count) { throw 'Removed passive takeover source is still tracked.' }
    # TakeoverInput was introduced after the original base, so it has no net
    # base-to-candidate deletion record. Require both files absent in the tree
    # and on disk, including ignored files that a compiler glob could consume.
    foreach ($path in @('agent/WestyDesktop/TakeoverInput.cs','agent/WestyDesktop/UserTakeoverMonitor.cs')) {
        if (Test-Path -LiteralPath (Join-Path $SourceRoot $path)) { throw 'Removed passive takeover source remains on disk.' }
    }
}

function Assert-PrivateCandidateSource($Policy, [string]$SourceRoot, [string]$ArchiveRoot) {
    if ([string](Get-PrivateGit $SourceRoot @('rev-parse','HEAD')) -cne $Policy.candidateCommit -or
        @(Get-PrivateGit $SourceRoot @('status','--porcelain','--untracked-files=all')).Count) { throw 'Candidate checkout changed.' }
    Get-PrivateGit $SourceRoot @('merge-base','--is-ancestor',$Policy.baseCommit,'HEAD') | Out-Null
    $ancestry = @(Get-PrivateGit $SourceRoot @('rev-list','--reverse','--topo-order','--parents',"$($Policy.baseCommit)..HEAD"))
    $delta = @(Get-PrivateGit $SourceRoot @('diff','--raw','--no-abbrev','--no-renames',$Policy.baseCommit,'HEAD'))
    Assert-PrivateDelta $Policy $delta $ancestry
    $takeoverPaths = @(Get-PrivateGit $SourceRoot @('ls-tree','-r','--name-only','HEAD','--',
        'agent/WestyDesktop/TakeoverInput.cs','agent/WestyDesktop/UserTakeoverMonitor.cs'))
    Assert-PrivateTakeoverAbsence $SourceRoot $takeoverPaths
    foreach ($kind in @('full','native')) {
        $name = if ($kind -ceq 'full') { 'private-candidate-full-source.tar' } else { 'private-candidate-source.tar' }
        $archive = Join-Path $ArchiveRoot $name
        # Review archives were produced by Windows Git with autocrlf=true. Pin
        # conversion explicitly so runner defaults cannot change their bytes.
        $gitArguments = @('-c','core.autocrlf=true','-c','core.eol=crlf','archive','--format=tar',"--output=$archive",'HEAD')
        if ($kind -ceq 'native') { $gitArguments += @('agent','tests/repo') }
        Get-PrivateGit $SourceRoot $gitArguments | Out-Null
        $expected = if ($kind -ceq 'full') { (Get-PrivateReviewedSource 'milepost').sourceArchiveSha256 } else { '68f3326e9f56915ed38e6610c83e3a257eaa82cff3c519e40bcfdf280f060435' }
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) { throw 'Canonical source archive does not match review.' }
    }
}

function Invoke-PrivateAcceptanceAdmission([string]$TrustedRoot, [string]$SourceRoot) {
    $mainHead = [string](Get-PrivateGit $TrustedRoot @('rev-parse','HEAD'))
    if ($mainHead -cne $env:GITHUB_SHA -or @(Get-PrivateGit $TrustedRoot @('status','--porcelain','--untracked-files=all')).Count) {
        throw 'Trusted main checkout is not the clean workflow commit.'
    }
    if ([string]::IsNullOrWhiteSpace($env:GH_TOKEN)) { throw 'Read-only GitHub identity is unavailable.' }
    $headers = @{Authorization = "Bearer $env:GH_TOKEN"; Accept = 'application/vnd.github+json'}
    $main = Invoke-RestMethod -Uri 'https://api.github.com/repos/Seckcey/8west-milepost/git/ref/heads/main' -Headers $headers
    $repo = Invoke-RestMethod -Uri 'https://api.github.com/repos/Seckcey/8west-milepost' -Headers $headers
    if ($repo.private -ne $true) { throw 'Acceptance artifacts require the private repository.' }
    $policy = Get-Content -LiteralPath (Join-Path $TrustedRoot 'agent/signing/private-acceptance-allowlist.json') -Raw | ConvertFrom-Json
    Assert-PrivateAcceptancePolicy $policy $env:PRIVATE_CANDIDATE_SHA $env:PRIVATE_MAIN_SHA $env:GITHUB_SHA `
        $main.object.sha $env:GITHUB_EVENT_NAME $env:GITHUB_REF $env:GITHUB_REPOSITORY $env:PRIVATE_CONFIRMATION
    Assert-PrivateCandidateSource $policy $SourceRoot $env:RUNNER_TEMP
    return $policy
}

if ($MyInvocation.InvocationName -ne '.') {
    if (!$MainRoot -or !$CandidateRoot) { throw 'Both pinned checkout paths are required.' }
    $null = Invoke-PrivateAcceptanceAdmission $MainRoot $CandidateRoot
    Write-Host 'Private candidate admission passed; no signing performed by this checker.'
}
