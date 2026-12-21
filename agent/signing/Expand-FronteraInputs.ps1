# Fixed names only. The same reviewed native archive feeds both numbered builds.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][string]$WakeTarget,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
. "$PSScriptRoot/../installer/CorePackage.ps1"
$root = Join-Path ([IO.Path]::GetTempPath()) ('mp-reviewed-' + [guid]::NewGuid().ToString('N'))
$files = @('Frontera.exe','BouncyCastle.Cryptography.dll','ui/index.html','ui/main.js','ui/style.css',
           'Frontera.Console.exe','Frontera.Peer.exe','libsodium-LICENSE.txt')
$pins = @{}
$stream = [IO.File]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
try {
    if ($stream.Length -gt 30000000 -or (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $ExpectedSha256) {
        throw 'The protected Frontera archive pin did not match.'
    }
    $stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        if ($zip.Entries.Count -ne $files.Count) { throw 'Expected exactly eight reviewed files.' }
        $null = New-Item -ItemType Directory -Path "$root/ui" -Force
        foreach ($name in $files) {
            $matchesForFile = @($zip.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq $name })
            if ($matchesForFile.Count -ne 1) { throw "Expected one $name." }
            $entry = $matchesForFile[0]
            if (!$entry -or $entry.Length -le 0 -or $entry.Length -gt 16000000) { throw "Missing or invalid $name." }
            $path = Join-Path $root $name
            $inputStream = $entry.Open()
            try {
                $outputStream = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
                try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            if ($Version -ne '1.40.3' -or $name -in $files[0..4]) {
                $pins[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }
Assert-MpVerifier "$root/BouncyCastle.Cryptography.dll"
Assert-MpFleetInputs $Version $WakeTarget $(if ($Version -ne '1.40.3') { $root } else { '' })
return @{ FronteraDirectory=$root; FronteraSha256=$pins; FronteraWakeTarget=$WakeTarget }
