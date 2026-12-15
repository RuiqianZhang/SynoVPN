param([switch]$Launched)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    try {
        # Encode the entire command so spaces, apostrophes and shell characters
        # in a download directory cannot become executable command text.
        $literalPath = $PSCommandPath.Replace("'", "''")
        $command = "& '$literalPath' -Launched"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $hostPath = Join-Path $PSHOME 'powershell.exe'
        $child = Start-Process -FilePath $hostPath -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) -Wait -PassThru
        exit $child.ExitCode
    } catch {
        Write-Host ('Administrator authorization was canceled or failed: ' + $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
}
try {
$ErrorActionPreference = 'Stop'
$cfg = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'certificate.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$serverCAPath = Join-Path $PSScriptRoot 'SynoVPN-Server-CA.cer'
$clientCAPath = Join-Path $PSScriptRoot 'SynoVPN-Client-CA.cer'
$serverCA = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($serverCAPath)
$clientCA = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($clientCAPath)
Write-Host ('VPN server: ' + $cfg.server)
Write-Host ('Server CA SHA256: ' + $serverCA.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256))
Write-Host ('Device CA SHA256: ' + $clientCA.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256))
$existing = Get-VpnConnection -Name $cfg.name -AllUserConnection -ErrorAction SilentlyContinue
if ($existing -and ($existing.ServerAddress -ne $cfg.server -or $existing.TunnelType -ne 'Ikev2' -or 'MachineCertificate' -notin $existing.AuthenticationMethod)) {
    throw 'An incompatible VPN profile already uses this name.'
}
if ($existing -and $existing.ConnectionStatus -ne 'Disconnected') {
    throw 'Disconnect this VPN before running setup again.'
}
$pfxPath = Join-Path $PSScriptRoot 'SynoVPN-Device.p12'
$importPassword = ConvertTo-SecureString $cfg.certificate_import_password -AsPlainText -Force
$leaves = @((Get-PfxData -FilePath $pfxPath -Password $importPassword).EndEntityCertificates)
if ($leaves.Count -ne 1 -or $leaves[0].Subject -cne ('CN=svpn_' + $cfg.device_id)) {
    throw 'The configuration and device certificate do not match.'
}
$leaf = $leaves[0]
if ((Read-Host 'Trust these CAs and install or update VPN? This replaces older device certificates signed by this Device CA. Type YES') -cne 'YES') { exit 1 }
Import-Certificate -FilePath $serverCAPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $clientCAPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
function Test-DeviceIssuer($certificate) {
    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new($true)
    try {
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
        return ($chain.Build($certificate) -and $chain.ChainElements.Count -eq 2 -and
            $chain.ChainElements[1].Certificate.Thumbprint -eq $clientCA.Thumbprint)
    } finally {
        $chain.Dispose()
    }
}
if ($leaf.NotBefore -gt (Get-Date) -or $leaf.NotAfter -le (Get-Date) -or -not (Test-DeviceIssuer $leaf)) {
    throw 'The device certificate is outside its validity period or does not chain to this Device CA.'
}
$leafPath = Join-Path 'Cert:\LocalMachine\My' $leaf.Thumbprint
$installed = Get-Item -LiteralPath $leafPath -ErrorAction SilentlyContinue
# Imported keys are not marked Exportable. The downloaded P12 can still be copied.
if (-not $installed -or -not $installed.HasPrivateKey) {
    Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation Cert:\LocalMachine\My -Password $importPassword | Out-Null
}
if (-not (Get-Item -LiteralPath $leafPath).HasPrivateKey) { throw 'The device certificate has no installed private key.' }
$vpnParameters = @{
    Name = $cfg.name
    ServerAddress = $cfg.server
    TunnelType = 'Ikev2'
    AuthenticationMethod = 'MachineCertificate'
    MachineCertificateIssuerFilter = $clientCA
    MachineCertificateEKUFilter = '1.3.6.1.5.5.7.3.2'
    EncryptionLevel = 'Required'
    SplitTunneling = $true
    AllUserConnection = $true
}
if ($existing) {
    Set-VpnConnection @vpnParameters -Force | Out-Null
} else {
    Add-VpnConnection @vpnParameters | Out-Null
}
Set-VpnConnectionIPsecConfiguration -ConnectionName $cfg.name -AllUserConnection -AuthenticationTransformConstants SHA256128 -CipherTransformConstants AES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None -Force
& (Join-Path $PSScriptRoot 'update-windows-routes.ps1')
foreach ($certificate in Get-ChildItem Cert:\LocalMachine\My) {
    if ($certificate.Thumbprint -ne $leaf.Thumbprint -and $certificate.Subject -match '^CN=svpn_[A-Za-z0-9_-]+$' -and
        $certificate.Issuer -eq $clientCA.Subject -and (Test-DeviceIssuer $certificate)) {
        Remove-Item -LiteralPath (Join-Path 'Cert:\LocalMachine\My' $certificate.Thumbprint)
    }
}
Write-Host 'Certificate VPN setup complete. Connect from Windows VPN settings.'
Start-Process 'ms-settings:network-vpn'

} catch {
    Write-Host ('VPN setup failed: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
} finally {
    if ($Launched) { [void](Read-Host 'Press Enter to close this window') }
}
