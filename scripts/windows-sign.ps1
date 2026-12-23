# Signs one file with the certificate in WINDOWS_CERTIFICATE (base64 .pfx) and WINDOWS_CERTIFICATE_PASSWORD.
# desktop-build.sh has Tauri call this for each exe, the installer and the uninstaller, only when the secret is set.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($env:WINDOWS_CERTIFICATE), $env:WINDOWS_CERTIFICATE_PASSWORD, $flags)
$r = Set-AuthenticodeSignature -FilePath $Path -Certificate $cert -HashAlgorithm SHA256 -IncludeChain NotRoot -TimestampServer 'http://timestamp.digicert.com'
if ($r.Status -ne 'Valid') { throw "signing ${Path}: $($r.Status) $($r.StatusMessage)" }
