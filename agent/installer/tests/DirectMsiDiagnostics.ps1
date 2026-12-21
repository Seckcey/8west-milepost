# Public values come only from the built artifacts and the pins verified by the release interlock.
function Get-DirectMsiDigests([string]$MsiPath, [string]$CatalogPath, [string]$RepoPath) {
    $publication = Get-Content -LiteralPath $CatalogPath -Raw | ConvertFrom-Json
    $manifest = Get-Content -LiteralPath (Join-Path $RepoPath 'agent/signing/signing-manifest.json') -Raw | ConvertFrom-Json
    $rustDesk = $manifest.artifacts | Where-Object logicalName -ceq 'rustdesk-bundled-installer'
    $named = [ordered]@{
        'built core MSI' = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash
        'built package catalog' = (Get-FileHash -LiteralPath $CatalogPath -Algorithm SHA256).Hash
        'pinned RustDesk installer' = $rustDesk.pinnedSha256
        'MP_PACKAGE_FEATURES.agent_exe_sha256' = $publication.features.agent_exe_sha256
        'MP_PACKAGE_FEATURES.companion_exe_sha256' = $publication.features.companion_exe_sha256
        'MP_PACKAGE_FEATURES.source_inventory_sha256' = $publication.features.source_inventory_sha256
    }
    foreach ($module in $publication.modules) { $named["MP_PACKAGE_MODULES.$($module.name).sha256"] = $module.sha256 }
    $byHash = @{}
    foreach ($entry in $named.GetEnumerator()) {
        if ($entry.Value -notmatch '\A[0-9a-f]{64}\z') { throw "Missing or invalid public SHA-256 for $($entry.Key)." }
        $byHash[$entry.Value] = if ($byHash.ContainsKey($entry.Value)) { "$($byHash[$entry.Value]), $($entry.Key)" } else { $entry.Key }
    }
    return $byHash
}

function Protect-FixtureLine([string]$Text) {
    $safe = [regex]::Replace($Text, [regex]::Escape($fixtureKey), '<ENROLLKEY>', 'IgnoreCase')
    return [regex]::Replace($safe, [regex]::Escape($instruction), '<ENROLLTOKEN>', 'IgnoreCase')
}

function Test-PublicHex([string]$Text, [string]$Location, [Collections.Generic.List[string]]$Problems) {
    $locationText = Protect-FixtureLine $Location
    if ($Text.IndexOf($fixtureKey, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $Problems.Add("Row 13 fixture enrollment key at $locationText | $(Protect-FixtureLine $Text)")
    }
    # Check the whole run. A digest next to extra hex digits is not an exact public digest.
    foreach ($match in [regex]::Matches($Text, '[0-9a-fA-F]{64,}')) {
        if ($match.Value -ieq $fixtureKey) { continue } # Already reported as a credential, even if present in the map.
        if ($publicDigests.ContainsKey($match.Value)) {
            Write-Host "64-hex at $locationText = $($publicDigests[$match.Value])"
        } else {
            $Problems.Add("Row 13 unrecognized 64-hex value at $locationText | $(Protect-FixtureLine $Text)")
        }
    }
}

function Test-RegistryValues($Key, [Collections.Generic.List[string]]$Problems) {
    foreach ($name in $Key.GetValueNames()) {
        $where = "$($Key.Name)\$name"
        Test-PublicHex $name "registry value name $where line 1" $Problems
        $value = $Key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $values = if ($value -is [byte[]]) {
            [Text.Encoding]::ASCII.GetString($value)
            [Text.Encoding]::Unicode.GetString($value)
        } else { @($value) }
        $number = 0
        foreach ($entry in $values) {
            foreach ($line in ([string]$entry -split '\r\n|\n|\r')) {
                $number++
                Test-PublicHex $line "registry $where line $number" $Problems
            }
        }
    }
    foreach ($name in $Key.GetSubKeyNames()) {
        Test-PublicHex $name "registry subkey $($Key.Name)\$name line 1" $Problems
        $child = $Key.OpenSubKey($name)
        try { Test-RegistryValues $child $Problems } finally { $child.Dispose() }
    }
}

function Assert-Log([string]$Path, [string]$Phase) {
    $lines = [IO.File]::ReadAllLines($Path)
    $problems = [Collections.Generic.List[string]]::new()
    $tokenLines = 0
    $commandLines = 0
    $propertyLines = 0
    $prefix = '^\s*(?:MSI \([cs]\) \([^)]+\) \[[^\]]+\]:\s*)?'
    $write = $prefix + 'Executing op:\s*RegAddValue\(Name=EnrollToken,Value=' + [regex]::Escape($instruction) + ',\)\s*$'
    for ($index = 0; $index -lt $lines.Length; $index++) {
        $line = $lines[$index]
        $number = $index + 1
        if ($line -match 'RegAddValue\(Name=ReceiptSource,Value=(?!pending,)' ) {
            $problems.Add("Receipt source leaked in installer log at line $number.")
            continue
        }
        Test-PublicHex $line "line $number" $problems
        if ($Phase -cne 'property') { continue }
        $hasToken = $line.IndexOf($instruction, [StringComparison]::OrdinalIgnoreCase) -ge 0
        if ($hasToken) {
            $tokenLines++
            Write-Host "Row 14 token at line $number | $(Protect-FixtureLine $line)"
            if ($line -notmatch $write) {
                $problems.Add("Row 14 expected only the EnrollToken registry write at line $number | $(Protect-FixtureLine $line)")
            }
        }
        $control = if ($line -match ($prefix + '(?:\*+\s*)?Command\s*Line\s*:')) {
            $commandLines++
            'command line'
        } elseif ($line -match '^\s*Property\([CS]\):\s*ENROLLTOKEN\s*=') {
            $propertyLines++
            'ENROLLTOKEN property dump'
        }
        if ($control) {
            Write-Host "Row 14 $control at line $number | $(Protect-FixtureLine $line)"
            if ($hasToken) { $problems.Add("Row 14 exposed token in $control at line $number | $(Protect-FixtureLine $line)") }
        }
    }
    if ($Phase -ceq 'property') {
        $scope = "in $($lines.Length) verbose MSI log lines"
        if ($tokenLines -ne 1) { $problems.Add("Row 14 expected exactly one token-bearing registry-write line, found $tokenLines $scope.") }
        if (!$commandLines) { $problems.Add("Row 14 missing MSI command line $scope.") }
        if (!$propertyLines) { $problems.Add("Row 14 missing ENROLLTOKEN property dump $scope.") }
    }
    if ($problems.Count) { throw ($problems -join [Environment]::NewLine) }
    Write-Host "PASS row 13 $Phase verbose MSI log ($($lines.Length) lines): no fixture enrollment key; every 64-hex value is identified."
    if ($Phase -ceq 'property') { Write-Host "PASS row 14: one authorized registry write, $commandLines masked command line(s), $propertyLines masked ENROLLTOKEN property dump line(s)." }
}
