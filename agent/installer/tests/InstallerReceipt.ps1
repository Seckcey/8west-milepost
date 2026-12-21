# Read only the protected Agent values. Never include registry contents or a
# download path in a failure (the basename may be an enrollment instruction).
function Get-ReceiptRefusalCount([version]$Version) {
    $log = Join-Path $env:ProgramData '8WestIT/Agent/agent.log'
    if (!(Test-Path -LiteralPath $log)) { return 0 }
    $phase = 'phase=installer_receipt version=' + $Version.ToString(3) + ' outcome=signature_refused'
    return @(Select-String -LiteralPath $log -SimpleMatch $phase).Count
}

function Assert-InstallerReceipt([string]$MediaPath, [version]$Version, [int]$UnsignedBefore = -1) {
    $expectedVersion = $Version.ToString(3)
    $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\8WestIT\Agent'
    try {
        foreach ($name in 'InstallSource','ReceiptSource') {
            if ($key.GetValue($name, '<missing>') -cne '') { throw "Expected cleared $name after installation." }
        }
        if ($key.GetValue('InstallCommitVersion') -cne $expectedVersion) { throw 'Missing installation commit marker.' }
        $actual = $key.GetValue('VerifiedInstaller')
    } finally { $key.Close() }
    if ($UnsignedBefore -ge 0) {
        # A pending receipt alone also passes when intake destroyed the source.
        if ((Get-AuthenticodeSignature -LiteralPath $MediaPath).Status -ne 'NotSigned' -or
            $actual -cne 'pending' -or (Get-ReceiptRefusalCount $Version) -ne ($UnsignedBefore + 1)) {
            throw 'Unsigned fixture did not reach and fail signature verification at commit.'
        }
    } else {
        $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $MediaPath).Hash.ToLowerInvariant()
        if ($actual -cne "$expectedVersion/$digest") { throw 'Wrong or absent verified MSI receipt.' }
    }
    Write-Host "PASS $expectedVersion installer receipt and source cleanup."
}
