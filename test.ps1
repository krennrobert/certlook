# test.ps1 - tests of certlook.ps1 with a chain made here: pwsh ./test.ps1
# Needs only PowerShell 7.3 or later (no openssl). Windows, macOS, Linux.
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

$ErrorActionPreference = 'Stop'
$CT = Join-Path $PSScriptRoot 'certlook.ps1'
$D = Join-Path ([IO.Path]::GetTempPath()) ("certlook-test." + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $D | Out-Null
Push-Location $D
$script:pass = 0; $script:fail = 0

function Ok([string]$name) { "ok    $name"; $script:pass++ }
function Bad([string]$name, [string]$out) { "FAIL  $name"; if ($out) { ($out -split "`n" | ForEach-Object { "      $_" }) -join "`n" }; $script:fail++ }
function Has([string]$name, [string]$out, [string]$pattern) { if ($out -match $pattern) { Ok $name } else { Bad $name $out } }
function Lacks([string]$name, [string]$out, [string]$pattern) { if ($out -match $pattern) { Bad $name $out } else { Ok $name } }

# Run ARGS... - certlook.ps1 in this process; its output and messages.
function Run {
    $sw = [IO.StringWriter]::new(); $old = [Console]::Error; [Console]::SetError($sw)
    try { $o = & $CT @args | Out-String } finally { [Console]::SetError($old) }
    return ($o + $sw.ToString())
}
function RunIn([string[]]$lines) {
    $sw = [IO.StringWriter]::new(); $old = [Console]::Error; [Console]::SetError($sw)
    try { $o = $lines | & $CT @args | Out-String } finally { [Console]::SetError($old) }
    return ($o + $sw.ToString())
}
function Save-Pem([string]$file, [X509Certificate2[]]$certs) {
    Set-Content -LiteralPath $file -Value (($certs | ForEach-Object { $_.ExportCertificatePem() }) -join "`n") -NoNewline
}

try {
    # A root, an intermediate and a server certificate.
    $now = [DateTimeOffset]::UtcNow.AddMinutes(-5)
    $rk = [RSA]::Create(2048)
    $rr = [CertificateRequest]::new('CN=Test Root CA, O=Test', $rk, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $rr.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $rr.CertificateExtensions.Add([X509KeyUsageExtension]::new('KeyCertSign, CrlSign', $true))
    $rr.CertificateExtensions.Add([X509SubjectKeyIdentifierExtension]::new($rr.PublicKey, $false))
    $root = $rr.CreateSelfSigned($now, $now.AddDays(3650))

    $ik = [RSA]::Create(2048)
    $ir = [CertificateRequest]::new('CN=Test Issuing CA, O=Test', $ik, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $ir.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $ir.CertificateExtensions.Add([X509KeyUsageExtension]::new('KeyCertSign, CrlSign', $true))
    $ir.CertificateExtensions.Add([X509SubjectKeyIdentifierExtension]::new($ir.PublicKey, $false))
    $ir.CertificateExtensions.Add([X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($root, $true, $false))
    $int = [RSACertificateExtensions]::CopyWithPrivateKey($ir.Create($root, $now, $now.AddDays(1825), [byte[]](1, 2, 3, 4)), $ik)

    $sk = [ECDsa]::Create([ECCurve]::CreateFromFriendlyName('nistP256'))
    $sr = [CertificateRequest]::new('CN=server.example.com', $sk, [HashAlgorithmName]::SHA256)
    $san = [SubjectAlternativeNameBuilder]::new(); $san.AddDnsName('server.example.com'); $san.AddDnsName('www.example.com')
    $sr.CertificateExtensions.Add($san.Build())
    $sr.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($false, $false, 0, $false))
    $sr.CertificateExtensions.Add([X509KeyUsageExtension]::new('DigitalSignature, KeyEncipherment', $true))
    $eku = [OidCollection]::new(); [void]$eku.Add([Oid]::new('1.3.6.1.5.5.7.3.1')); [void]$eku.Add([Oid]::new('1.3.6.1.5.5.7.3.2'))
    $sr.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($eku, $false))
    $sr.CertificateExtensions.Add([X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($int, $true, $false))
    $server = $sr.Create($int.SubjectName, [X509SignatureGenerator]::CreateForRSA($ik, [RSASignaturePadding]::Pkcs1), $now, $now.AddDays(397), [byte[]](5, 6, 7, 8))

    Save-Pem root.pem $root; Save-Pem int.pem $int; Save-Pem server.pem $server
    Set-Content server.key $sk.ExportPkcs8PrivateKeyPem() -NoNewline
    Set-Content server.csr $sr.CreateSigningRequestPem() -NoNewline
    # Out of order, as people get them.
    Save-Pem mixed.pem $root, $server, $int
    Set-Content pw 'secret'
    # The trust store: none of the test CAs, unless a test says so.
    $ok = [RSA]::Create(2048)
    $orq = [CertificateRequest]::new('CN=Some Public Root', $ok, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $orq.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    Save-Pem store.pem $orq.CreateSelfSigned($now, $now.AddDays(30))
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'

    $out = Run mixed.pem
    Has 'overview: three certificates' $out 'server\.example\.com'
    Has 'overview: root CA found' $out 'root CA'
    Has 'overview: chain in order' $out ([regex]::Escape('Chain: 2 > 3 > 1 (complete: it ends at a root CA in this source)'))

    # A bundle of CAs: no chain line; the column says who signed each.
    $o2 = [RSA]::Create(2048)
    $o2r = [CertificateRequest]::new('CN=Other Root CA', $o2, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $o2r.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $other = $o2r.CreateSelfSigned($now, $now.AddDays(30))
    Save-Pem bundle.pem $root, $int, $other
    $out = Run bundle.pem
    Has 'bundle: signed by column' $out '(?m)Test Issuing CA .* 1\s*$'
    Lacks 'bundle: no chain line' $out 'Chain:'

    $out = Run show mixed.pem 2
    Has 'details: names' $out 'DNS:server\.example\.com, DNS:www\.example\.com'
    Has 'details: EC key' $out 'EC P-256'
    Has 'details: both usages' $out 'TLS Web Server Authentication, TLS Web Client Authentication'
    Has 'details: signed by the intermediate' $out ([regex]::Escape('certificate 3 (Test Issuing CA)'))
    Has '--text: the full text' (Run show mixed.pem 1 --text) 'Test Root CA'
    Has '--pem: PEM' (Run show mixed.pem 2 --pem) 'BEGIN CERTIFICATE'

    $out = RunIn (Get-Content server.pem) show -
    Has 'stdin: its CA missing' $out 'Test Issuing CA              missing'
    Has 'missing: explained' $out "neither in this source nor in this computer's trust store"
    Save-Pem noroot.pem $int, $server
    $env:CERTLOOK_CAFILE = Join-Path $D 'root.pem'
    $out = Run noroot.pem
    Has 'trust store: in the column' $out 'Test Root CA                 trust store'
    Has 'trust store: the chain complete' $out ([regex]::Escape("complete: 1 is signed by Test Root CA, in this computer's trust store"))
    Has 'trust store: in the details' (Run show noroot.pem 1) ([regex]::Escape("Test Root CA: in this computer's trust store, not in this source"))
    $env:CERTLOOK_CAFILE = Join-Path $D 'pw'
    Has 'no trust store: said so' (Run noroot.pem) 'no trust store was found on this computer'
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'

    Set-Content withkey.pem ((Get-Content -Raw server.pem) + "`n" + (Get-Content -Raw server.key)) -NoNewline
    Has 'key: belongs to the certificate' (Run withkey.pem) 'belongs to certificate 1'
    Has 'CSR' (Run server.csr) 'CSR: CN=server\.example\.com'

    Run save mixed.pem chain.pem | Out-Null
    $c = [X509Certificate2Collection]::new(); $c.ImportFromPemFile((Join-Path $D chain.pem))
    Has 'save .pem: the server first' $c[0].Subject 'server\.example\.com'
    Has 'save .pem: three in it' "$($c.Count)" '^3$'
    Run save mixed.pem noroot2.pem --no-root | Out-Null
    $c = [X509Certificate2Collection]::new(); $c.ImportFromPemFile((Join-Path $D noroot2.pem))
    Has 'save --no-root: two left' "$($c.Count)" '^2$'
    Has 'save .cer: refuses three' (Run save mixed.pem one.cer) 'DER holds one certificate'
    Run save mixed.pem one.cer -n 2 | Out-Null
    Has 'save .cer -n 2: DER' ([X509Certificate2]::new((Join-Path $D one.cer)).Subject) 'server\.example\.com'
    Run save mixed.pem chain.p7b | Out-Null
    Has 'save .p7b: read back' (Run chain.p7b) ([regex]::Escape('Chain: 1 > 2 > 3'))

    Run save mixed.pem server.pfx --key server.key --pass-file pw | Out-Null
    Has 'save .pfx: written' "$(Test-Path server.pfx)" 'True'
    $out = Run server.pfx --pass-file pw
    Has 'read .pfx: the whole chain' $out ([regex]::Escape('Chain: 1 > 2 > 3 (complete: it ends at a root CA in this source)'))
    Has 'read .pfx: the key belongs' $out 'belongs to certificate 1'
    $col = [X509Certificate2Collection]::new(); $col.Import((Join-Path $D server.pfx), 'secret', 'Exportable')
    Has 'save .pfx: .NET reads it' "$(@($col | Where-Object HasPrivateKey).Count)" '^1$'
    Run save server.pfx legacy.p12 --legacy --pass-file pw | Out-Null
    Has 'save --legacy: readable' (Run legacy.p12 --pass-file pw) 'server\.example\.com'
    Run save server.pfx out.key --pass-file pw | Out-Null
    Has 'save .key: from the pfx' (Get-Content -Raw out.key) 'BEGIN PRIVATE KEY'
    Set-Content other.key ([RSA]::Create(2048).ExportPkcs8PrivateKeyPem()) -NoNewline
    Has 'save .pfx: a key of no certificate' (Run save mixed.pem x.pfx --key other.key --pass-file pw) 'belongs to none'
    Has 'save: no overwrite' (Run save mixed.pem chain.pem) 'exists'

    Run split mixed.pem parts | Out-Null
    Has 'split: named by CN' ((Get-ChildItem parts).Name -join ' ') 'Test Issuing CA\.pem'
    Has 'split: three files' "$((Get-ChildItem parts).Count)" '^3$'
    Run split mixed.pem parts-u -u | Out-Null
    Has 'split -u: underscores' ((Get-ChildItem parts-u).Name -join ' ') 'Test_Issuing_CA\.pem'

    [IO.File]::WriteAllBytes((Join-Path $D int.der), $int.RawData)
    Has 'DER input' (Run int.der) 'intermediate'
    $rnd = [byte[]]::new(300); [Random]::new(1).NextBytes($rnd); [IO.File]::WriteAllBytes((Join-Path $D random.bin), $rnd)
    Has 'unknown binary: an error, no password asked' (Run random.bin) 'not a certificate, CSR, key'
    Copy-Item server.pfx noext.bin
    Has 'PKCS#12 found without its extension' (Run noext.bin --pass-file pw) 'belongs to certificate 1'

    # --public: the CCADB list (a small stand-in, with a quoted field holding a comma).
    $fp = ($root.GetCertHashString([HashAlgorithmName]::SHA256))
    @('"CA Owner","Certificate Name","SHA-256 Fingerprint","Revocation Status","Apple Status","Google Chrome Status","Microsoft Status","Mozilla Status"',
      "`"Test, Inc.`",`"Test Root CA`",`"$fp`",`"Not Revoked`",`"Included`",`"Included`",`"Not Included`",`"Included`"",
      '"Other","Other Root CA","0000","Not Revoked","Included","Included","Included","Included"') | Set-Content ccadb.csv
    $env:CERTLOOK_CCADB_FILE = Join-Path $D 'ccadb.csv'
    Has '--public: stores that include it' (Run mixed.pem --public) ([regex]::Escape('Test Root CA: trusted by Apple, Chrome, Mozilla; not by Microsoft (Not Included)'))
    Has '--public: a root not in the list' (Run bundle.pem --public) 'Other Root CA: not in the public root stores'
    $env:CERTLOOK_CAFILE = Join-Path $D 'root.pem'
    Has '--public: the root from the store' (Run int.pem --public) ([regex]::Escape('Test Root CA (the CA of 1, from the trust store): trusted by'))
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
    Lacks '--public: only when asked' (Run mixed.pem) 'Public root stores'
    Remove-Item Env:CERTLOOK_CCADB_FILE

    Has 'missing file: an error' (Run nosuchfile) 'no such file'
    ''
    "$($script:pass) passed, $($script:fail) failed ($(& $CT -V))"
} finally {
    Pop-Location
    Remove-Item -Recurse -Force $D -ErrorAction SilentlyContinue
    Remove-Item Env:CERTLOOK_CAFILE -ErrorAction SilentlyContinue
}
exit [int]($script:fail -gt 0)
