param($SignedMsi,$UnsignedMsi,$RepoRoot,$Thumbprint,$FronteraRoot)
BeforeAll {
    . "$RepoRoot/agent/signing/New-PrivateAcceptanceReceipt.ps1"
    $payload = Get-FleetCoreBuildFiles $RepoRoot $FronteraRoot
    $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
}
Describe 'A14 private acceptance of the real core MSI' {
    It 'accepts the test-signed package and all 21 exact packaged hashes' {
        (Get-AuthenticodeSignature -LiteralPath $SignedMsi).SignerCertificate.Thumbprint | Should -BeExactly $Thumbprint
        $files = @(Get-PrivateMsiPayload $SignedMsi $payload $sevenZip (Join-Path $TestDrive 'good'))
        @(Get-PrivatePackagedProof $payload $files).Count | Should -Be 21
    }
    It 'refuses a separately test-signed MSI with an extra <addition>' -ForEach @(
        @{ addition='table'; sql='CREATE TABLE `Unexpected` (`Id` SHORT NOT NULL PRIMARY KEY `Id`)'; reason='*inventory changed*' }
        @{ addition='file'; sql="INSERT INTO ``File`` (``File``,``Component_``,``FileName``,``FileSize``,``Attributes``,``Sequence``) VALUES ('Extra','cmpFronteraHost','extra.txt',1,512,22)"; reason='*inventory changed*' }
    ) {
        $path = Join-Path $TestDrive "$addition.msi"
        Copy-Item -LiteralPath $UnsignedMsi -Destination $path
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db = $installer.OpenDatabase($path,1)
        $view = $db.OpenView($sql)
        try { $view.Execute(); $db.Commit() }
        finally { $view.Close(); foreach ($o in $view,$db,$installer) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } }
        & "$RepoRoot/agent/signing/Invoke-MilepostAuthenticode.ps1" -Mode Test -CertificateThumbprint $Thumbprint -Artifact $path
        (Get-AuthenticodeSignature $path).Status | Should -Be Valid
        { Get-PrivateMsiPayload $path $payload $sevenZip (Join-Path $TestDrive "extract-$addition") } | Should -Throw $reason
    }
}
