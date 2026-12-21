# Run before enabling fleet offers. Read-only, no Win32_Product repair scan.
function Test-FronteraHelperVersion([string]$Version) {
    if ($Version -ceq 'absent') { return $true }
    $parsed = $null
    return $Version -cmatch '\A[0-9]+\.[0-9]+\.[0-9]+(?:\.0)?\z' -and
        [version]::TryParse($Version, [ref]$parsed) -and $parsed -le [version]'0.1.27.0'
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    $installer = New-Object -ComObject WindowsInstaller.Installer
    try {
        $products = @($installer.RelatedProducts('{F53D597C-7D26-49FF-ABFE-8F630B069BDB}'))
        if (!$products.Count) { Write-Output 'No standalone helper.' }
        foreach ($code in $products) {
            $version = $installer.ProductInfo($code, 'VersionString')
            if (!(Test-FronteraHelperVersion $version)) {
                throw 'Hold updates on this PC. The helper is newer than 0.1.27 or its version is unknown.'
            }
            Write-Output "Compatible standalone helper $version."
        }
    } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) }
}
