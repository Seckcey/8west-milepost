<#
  Writes a CI-only derivative of the current production Product.wxs with one
  Type-19 custom action sequenced immediately after RemoveExistingProducts,
  or a deferred failure after the new registry rows have actually been written.
  The production source is never modified, and the derived MSI is never a
  release artifact; it exists solely to exercise transactional rollback.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputWxs,
    [Parameter(Mandatory)][string]$OutputWxs,
    [switch]$AfterReceiptStaging
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$inputPath = (Resolve-Path -LiteralPath $InputWxs -ErrorAction Stop).Path
$outputPath = [IO.Path]::GetFullPath($OutputWxs)
if ([string]::Equals($inputPath, $outputPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The forced-rollback seam refuses to overwrite Product.wxs.'
}

$document = New-Object Xml.XmlDocument
$document.PreserveWhitespace = $true
$document.Load($inputPath)

$namespace = $document.DocumentElement.NamespaceURI
$manager = New-Object Xml.XmlNamespaceManager($document.NameTable)
$manager.AddNamespace('w', $namespace)
$package = $document.SelectSingleNode('/w:Wix/w:Package', $manager)
$sequence = $document.SelectSingleNode('/w:Wix/w:Package/w:InstallExecuteSequence', $manager)
if ($null -eq $package -or $null -eq $sequence) {
    throw 'Production Product.wxs no longer contains the expected Package/InstallExecuteSequence structure.'
}
if ($null -ne $document.SelectSingleNode("//*[@Id='ForceRollbackAfterRemove']", $manager)) {
    throw 'Production Product.wxs unexpectedly already contains the CI rollback action.'
}

$customAction = $document.CreateElement('CustomAction', $namespace)
$sequenceAction = $document.CreateElement('Custom', $namespace)
if ($AfterReceiptStaging) {
    # A Type-19 error would fire while scheduling and never exercise registry undo.
    # Run the checked start probe while the old service is gone and the new one
    # has not started. It must fail inside the execution script.
    $customAction.SetAttribute('Id', 'ForceRollbackAfterStaging')
    $customAction.SetAttribute('BinaryRef', 'CompanionUpdateHelper')
    $customAction.SetAttribute('ExeCommand', '--confirm-agent-start')
    $customAction.SetAttribute('Execute', 'deferred')
    $customAction.SetAttribute('Impersonate', 'no')
    $customAction.SetAttribute('Return', 'check')
    $sequenceAction.SetAttribute('After', 'StageReceiptSource')
} else {
    $customAction.SetAttribute('Id', 'ForceRollbackAfterRemove')
    $customAction.SetAttribute('Error', 'CI rollback proof: failure after RemoveExistingProducts.')
    $sequenceAction.SetAttribute('After', 'RemoveExistingProducts')
}
[void]$package.InsertBefore($customAction, $sequence)

$sequenceAction.SetAttribute('Action', $customAction.GetAttribute('Id'))
$sequenceAction.SetAttribute('Condition', 'WIX_UPGRADE_DETECTED')
[void]$sequence.AppendChild($sequenceAction)

$outputDirectory = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
# The derived source resides in a temporary folder. Resolve the original upstream notice paths before moving it.
foreach ($file in $document.SelectNodes('//w:File[@Source]', $manager)) {
    $file.SetAttribute('Source', $file.GetAttribute('Source').Replace('$(sys.SOURCEFILEDIR)', ((Split-Path $inputPath) + '\')))
}
$document.Save($outputPath)
Write-Host "Created CI-only forced-rollback Product source: $outputPath"
