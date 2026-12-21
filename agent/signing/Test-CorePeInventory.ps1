[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path, [switch]$FronteraConsole)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../Test-MilepostMsi.ps1" -MsiPath $Path -FronteraConsole:$FronteraConsole
$Path = (Resolve-Path -LiteralPath $Path).Path
$null = Test-MilepostMsi $Path -FronteraConsole:$FronteraConsole
$root = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('core-pe-' + [guid]::NewGuid().ToString('N')))).FullName
$installer = $db = $null
$firstParty = @('File/EightWestAgentExe','File/WestyDesktopExe','Binary/CompanionUpdateHelper','File/FronteraExe','File/FronteraPeerExe','File/FronteraConsoleExe')
function Write-PeStatus([string]$Entry,[string]$File,[string]$Name) {
    $stream = [IO.File]::OpenRead($File)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            if ($Name -match '\.(exe|dll)$' -or $Entry -in 'Binary/CompanionUpdateHelper','Binary/Wix4UtilCA_X64') {
                throw "A15: executable entry $Entry has no PE header."
            }
            return
        }
        $stream.Position = 60
        $offset = $reader.ReadInt32()
        if ($offset -lt 0 -or $offset -gt $stream.Length-4) { throw "A15: malformed PE offset in $Entry." }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw "A15: invalid PE signature in $Entry." }
    } finally { $reader.Dispose() }
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '(none)' }
    Write-Host "$Entry | $Name | $((Get-Item $File).Length) bytes | $($sig.Status) | $signer"
    if ($Entry -ceq 'File/FronteraDll') { Assert-MpVerifier $File; return }
    if ($Entry -ceq 'File/SharpSnmpLibDll') { Assert-MpSharpSnmpPublisher $File }
    if ($sig.Status -ne 'Valid' -and !($Entry -cin $firstParty -and $sig.Status -eq 'NotSigned')) {
        throw "A15: $Entry has signature status $($sig.Status)."
    }
}
try {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($Path,0)
    $cab = Join-Path $root 'core.cab'
    Write-MpMsiStream $db 'SELECT `Data` FROM `_Streams` WHERE `Name`=''core.cab''' $cab
    & "$env:SystemRoot\System32\expand.exe" '-F:*' $cab $root | Out-Null
    if ($LASTEXITCODE) { throw 'A15: failed to extract cabinet.' }
    foreach ($row in @(Get-MpMsiRows $db 'SELECT `File`,`FileName` FROM `File` ORDER BY `Sequence`')) {
        $id,$name = $row.Values
        $name = ($name -split '\|')[-1]
        # WinTrust chooses its subject interface by extension. Use the actual installed extension.
        $copy = Join-Path $root ("file-$id" + [IO.Path]::GetExtension($name))
        Copy-Item -LiteralPath (Join-Path $root $id) -Destination $copy
        Write-PeStatus "File/$id" $copy $name
    }
    $i = 0
    foreach ($row in @(Get-MpMsiRows $db 'SELECT `Name` FROM `Binary`')) {
        $id = $row.Values[0]
        if ($id -cnotmatch '\A[A-Za-z_][A-Za-z0-9_.]*\z') { throw "A15: invalid Binary table identifier." }
        $file = Join-Path $root ("binary-$i.dll"); $i++
        Write-MpMsiStream $db "SELECT ``Data`` FROM ``Binary`` WHERE ``Name``='$id'" $file
        Write-PeStatus "Binary/$id" $file $id
    }
    Write-Host "Core MSI size: $((Get-Item -LiteralPath $Path).Length) bytes."
} finally {
    foreach ($o in $db,$installer) { if ($o) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } }
    foreach ($file in [IO.Directory]::EnumerateFiles($root)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($root,$false)
}
