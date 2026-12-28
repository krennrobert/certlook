# test.ps1 - tests of certlook.ps1 with a chain made here: pwsh ./test.ps1
# Needs only PowerShell 7.3 or later (no openssl). Windows, macOS, Linux.
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

$ErrorActionPreference = 'Stop'
$CT = Join-Path $PSScriptRoot 'certlook.ps1'
$NAMES = Join-Path $PSScriptRoot 'test-names.pem'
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
# The intermediate CAs Windows keeps. Remove-KeptCa: also those of the
# computer, where .NET puts them for an administrator.
function Add-KeptCa([X509Certificate2]$c) {
    $s = [X509Store]::new([StoreName]::CertificateAuthority, [StoreLocation]::CurrentUser)
    try { $s.Open([OpenFlags]::ReadWrite); $s.Add([X509Certificate2]::new($c.RawData)) } finally { $s.Dispose() }
}
function Remove-KeptCa([X509Certificate2]$c) {
    foreach ($where in 'LocalMachine', 'CurrentUser') {
        $s = [X509Store]::new([StoreName]::CertificateAuthority, [StoreLocation]$where)
        try { $s.Open([OpenFlags]::ReadWrite); $s.Remove([X509Certificate2]::new($c.RawData)) } catch { } finally { $s.Dispose() }
    }
}

$int = $null; $fake = $null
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
    # Names: UTF-8, a comma, the user and not "Users", two values in one part.
    $out = Run $NAMES
    Has 'names: an umlaut and a comma' $out '  Größe, Server  '
    Has 'names: an Active Directory user' $out '  Jane Doe  '
    Has 'names: two values in one part' $out '  device1  '
    Has 'names: every kind of name' (Run show $NAMES 1) ([regex]::Escape('DNS:names.example.com, URI:sip:names.example.com, email:admin@example.com, IP Address:192.0.2.10, IP Address:2001:db8::1'))
    Has 'names: the user name of Active Directory' (Run show $NAMES 2) 'othername: UPN::jane@example\.com'
    # Fixed times.
    $tr = [CertificateRequest]::new('CN=times.example.com', $sk, [HashAlgorithmName]::SHA256)
    Save-Pem times.pem $tr.CreateSelfSigned([DateTimeOffset]'2026-01-02T03:04:05Z', [DateTimeOffset]'2049-06-07T08:09:10Z')
    Has 'details: exact times, in UTC' (Run show times.pem 1) 'Valid: *2026-01-02 03:04:05 to 2049-06-07 08:09:10 UTC \([0-9]+ days left\)'
    Has 'overview: the date only' (Run times.pem) ' 2049-06-07 +[0-9]+ +times\.example\.com'
    Has 'check: the date only' (Run check times.pem) 'expires on 2049-06-07 \('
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
    # A CA with the right name and another key: not the one that signed it.
    $fk = [RSA]::Create(2048)
    $fr = [CertificateRequest]::new($int.SubjectName, $fk, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1)
    $fr.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $fr.CertificateExtensions.Add([X509SubjectKeyIdentifierExtension]::new($fr.PublicKey, $false))
    $fake = $fr.Create($root, $now, $now.AddDays(1825), [byte[]](4, 3, 2, 1))
    Save-Pem fake.pem $fake
    $env:CERTLOOK_CAFILE = Join-Path $D 'fake.pem'
    Has 'trust store: the name of the CA, another key' (Run server.pem) 'Test Issuing CA              missing'
    Save-Pem twoint.pem $fake, $int
    $env:CERTLOOK_CAFILE = Join-Path $D 'twoint.pem'
    Has 'trust store: the right one of two CAs' (Run server.pem) 'Test Issuing CA              trust store'
    # The same in the source, without the CAs above them.
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
    Save-Pem wrongint.pem $server, $fake
    Has 'source: the name of the CA, another key' (Run wrongint.pem) 'Test Issuing CA              missing'
    Save-Pem bothint.pem $server, $fake, $int
    Has 'source: the right one of two CAs' (Run bothint.pem) '(?m)Test Issuing CA              3\r?$'
    if ($IsWindows) {
        # Windows keeps the CAs it has seen, and finds them for any chain:
        # they are not its trust store.
        $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
        Add-KeptCa $fake
        Has 'Windows store: another key, not in CERTLOOK_CAFILE' (Run server.pem) 'Test Issuing CA              missing'
        Remove-Item Env:CERTLOOK_CAFILE
        Has 'Windows store: the name of the CA, another key' (Run server.pem) 'Test Issuing CA              missing'
        $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
        Add-KeptCa $int
        Has 'Windows store: not used with CERTLOOK_CAFILE' (Run server.pem) 'Test Issuing CA              missing'
        Remove-Item Env:CERTLOOK_CAFILE
        Has 'Windows store: an intermediate CA it has kept' (Run server.pem) 'Test Issuing CA              missing'
        $out = Run check server.pem; $rc = $LASTEXITCODE
        Has 'Windows store: check says incomplete' "$out$rc" '(?s)CRIT  Chain: 1 \(incomplete.*2$'
        # With its root CA trusted, for a moment: only on GitHub's computers.
        if ($env:GITHUB_ACTIONS) {
            $trusted = [X509Store]::new([StoreName]::Root, [StoreLocation]::LocalMachine)
            $trusted.Open([OpenFlags]::ReadWrite); $trusted.Add([X509Certificate2]::new($root.RawData))
            try {
                Has 'Windows store: a root CA it trusts' (Run int.pem) 'Test Root CA                 trust store'
                Has 'Windows store: kept, below a root CA it trusts' (Run server.pem) 'Test Issuing CA              missing'
            } finally { $trusted.Remove([X509Certificate2]::new($root.RawData)); $trusted.Dispose() }
        }
        Remove-KeptCa $fake; Remove-KeptCa $int
    }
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
    Save-Pem cafirst.pem $other, $server, $int, $root
    Run save cafirst.pem cafirst-saved.pem | Out-Null
    $c = [X509Certificate2Collection]::new(); $c.ImportFromPemFile((Join-Path $D cafirst-saved.pem))
    Has 'save: the server before another CA' $c[0].Subject 'server\.example\.com'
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

    # A password that cannot be read: an error, and no file with an open key.
    Has 'save .pfx: no password file' (Run save mixed.pem nopass.pfx --key server.key --pass-file nosuchfile) 'cannot read the password file'
    Set-Content empty '' -NoNewline
    Has 'save .pfx: an empty password file' (Run save mixed.pem nopass.pfx --key server.key --pass-file empty) 'no password in its first line'
    $pwsh = (Get-Process -Id $PID).Path
    $out = $null | & $pwsh -NoProfile -File $CT save mixed.pem nopass.pfx --key server.key 2>&1 | Out-String; $rc = $LASTEXITCODE
    Has 'save .pfx: no terminal to ask on' "$out$rc" '(?s)a PKCS#12 password is needed: --pass-file FILE.*1$'
    $out = $null | & $pwsh -NoProfile -File $CT check server.pfx 2>&1 | Out-String; $rc = $LASTEXITCODE
    Has 'check .pfx: no terminal to ask on' "$out$rc" '(?s)a PKCS#12 password is needed: --pass-file FILE.*3$'
    Has 'save .pfx: none of them wrote a file' "$(Test-Path nopass.pfx)" 'False'
    if (-not $IsWindows) {
        $all = (Get-Item server.pfx, out.key).UnixFileMode
        Has 'permissions: .key and .pfx' ($all -join ';') '^UserWrite, UserRead;UserWrite, UserRead$'
    }

    # Arguments: none is dropped silently, and no raw PowerShell error.
    Has 'show: one N too many' (Run show mixed.pem 1 2) 'one SOURCE and one N'
    Has 'show: no source' (Run show) 'Usage:'
    Has 'split: no source' (Run split) 'certlook: split needs SOURCE'
    $out = Run check; $rc = $LASTEXITCODE
    Has 'check: no source' "$out$rc" '(?s)certlook: check needs a SOURCE.*3$'
    Has 'check: --days without a number' (Run check mixed.pem --days) 'certlook: check: --days takes a number of days'
    Has 'save: -n without a number' (Run save mixed.pem x.pem -n) 'certlook: save: -n needs a value'
    Has 'save: a directory that is not there' (Run save mixed.pem nodir/x.pem) 'certlook: nodir/x\.pem: no such directory'
    Run split nosuchfile newdir | Out-Null
    Has 'split: no directory without a source' "$(Test-Path newdir)" 'False'

    Run split mixed.pem parts | Out-Null
    # .NET has a current folder of its own, which is not PowerShell's.
    Has 'split: the same again, from a folder of PowerShell' (Run split mixed.pem parts) 'Test Issuing CA\.pem: the same certificate is there already'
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

    # check: the exit status says it (0 OK, 1 warning, 2 critical, 3 unknown).
    Save-Pem good.pem $server, $int, $root
    $out = Run check good.pem --name www.example.com; $rc = $LASTEXITCODE
    Has 'check: all OK' "$out$rc" '== OK\s*0$'
    $out = Run check good.pem --days 500; $rc = $LASTEXITCODE
    Has 'check: expires within --days' "$out$rc" '(?s)expires on .* in \d+ days.*== WARNING: 1 warning\(s\)\s*1$'
    $out = Run check mixed.pem; $rc = $LASTEXITCODE
    Has 'check: not in chain order' "$out$rc" '(?s)not in chain order \(2 > 3 > 1\).*1$'
    $out = Run check good.pem --name other.example.com; $rc = $LASTEXITCODE
    Has 'check: a wrong name' "$out$rc" '(?s)other\.example\.com is not a name of certificate 1 \(server\.example\.com, www\.example\.com\).*2$'
    $out = Run check server.pem; $rc = $LASTEXITCODE
    Has 'check: an incomplete chain' "$out$rc" '(?s)CRIT  Chain: 1 \(incomplete.*2$'
    Save-Pem extra.pem $server, $int, $other
    $env:CERTLOOK_CAFILE = Join-Path $D 'root.pem'
    $out = Run check extra.pem; $rc = $LASTEXITCODE
    Has 'check: a certificate of no chain' "$out$rc" '(?s)certificate 3 \(Other Root CA\) is not in the chain of certificate 1.*1$'
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
    Has 'check: the server after another CA' (Run check cafirst.pem --name server.example.com) 'server\.example\.com is one of the names of certificate 2'
    $out = Run check times.pem; $rc = $LASTEXITCODE
    Has 'check: self-signed' "$out$rc" '(?s)WARN  Chain: 1 \(self-signed: no CA signed it\).*1$'
    Has 'details: self-signed, no root CA' (Run show times.pem 1) 'Signed by: *itself \(self-signed\)'
    Has 'name: an IPv6 address, written short' (Run check $NAMES --name 2001:db8::1) '2001:db8::1 is one of the names of certificate 1'
    $out = Run check nosuchfile; $rc = $LASTEXITCODE
    Has 'check: unknown' "$out$rc" '(?s)no such file.*3$'

    # A wildcard, and the URL of the issuing CA (for --complete), served here.
    $listener = [System.Net.HttpListener]::new()
    for ($try = 0; $try -lt 5; $try++) {
        $wp = Get-Random -Minimum 20000 -Maximum 40000
        $listener.Prefixes.Clear(); $listener.Prefixes.Add("http://localhost:$wp/")
        try { $listener.Start(); break } catch { }
    }
    $ar = [CertificateRequest]::new('CN=wild.example.net', $sk, [HashAlgorithmName]::SHA256)
    $san = [SubjectAlternativeNameBuilder]::new(); $san.AddDnsName('*.example.net'); $san.AddIpAddress([System.Net.IPAddress]::Loopback)
    $ar.CertificateExtensions.Add($san.Build())
    $ar.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($false, $false, 0, $false))
    $ar.CertificateExtensions.Add([X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($int, $true, $false))
    $ar.CertificateExtensions.Add([X509AuthorityInformationAccessExtension]::new([string[]]@(), [string[]]@('ldap://ca.example.com/CN=Test', "http://localhost:$wp/int.der"), $false))    # ldap first: as a Microsoft CA
    $aia = $ar.Create($int.SubjectName, [X509SignatureGenerator]::CreateForRSA($ik, [RSASignaturePadding]::Pkcs1), $now, $now.AddDays(397), [byte[]](9, 9, 9, 9))
    Save-Pem aia.pem $aia
    Has 'name: a wildcard' (Run check aia.pem --name a.example.net) 'a\.example\.net is one of the names'
    Has 'name: a wildcard is one label' (Run check aia.pem --name a.b.example.net) 'a\.b\.example\.net is not a name'
    Has 'name: an IP address' (Run check aia.pem --name 127.0.0.1) '127\.0\.0\.1 is one of the names'

    $web = [powershell]::Create().AddScript({
        param($l, [byte[]]$b)
        while ($l.IsListening) {
            try { $ctx = $l.GetContext() } catch { break }
            $ctx.Response.OutputStream.Write($b, 0, $b.Length); $ctx.Response.Close()
        }
    }).AddArgument($listener).AddArgument($int.RawData)
    $null = $web.BeginInvoke()
    $env:CERTLOOK_CAFILE = Join-Path $D 'root.pem'
    $out = Run aia.pem --complete
    Has '--complete: the CA downloaded' $out ([regex]::Escape("Downloaded (--complete): 2 (Test Issuing CA) from http://localhost:$wp/int.der"))
    Has '--complete: the chain complete' $out ([regex]::Escape('Chain: 1 > 2 (complete'))
    Run save aia.pem aia-full.pem --complete | Out-Null
    Has '--complete: save writes it' (Run aia-full.pem) '(?m)Test Issuing CA .* 2\s*$'
    Has '--complete: only when asked' (Run aia.pem) ([regex]::Escape("can be downloaded from http://localhost:$wp/int.der (--complete does it)"))
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
    $listener.Stop(); $listener.Close(); $web.Dispose()

    # A TLS server: its name, and what it sends.
    $tl = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $tl.Start()
    $tp = $tl.LocalEndpoint.Port
    $sc = [X509Certificate2]::new(([ECDsaCertificateExtensions]::CopyWithPrivateKey($server, $sk)).Export('Pfx'))
    $extra = [X509Certificate2Collection]::new(); [void]$extra.Add($int)
    $sctx = [System.Net.Security.SslStreamCertificateContext]::Create($sc, $extra, $true)
    $tls = [powershell]::Create().AddScript({
        param($tl, $sctx)
        while ($true) {
            try { $c = $tl.AcceptTcpClient() } catch { break }
            try {
                $s = [System.Net.Security.SslStream]::new($c.GetStream())
                $o = [System.Net.Security.SslServerAuthenticationOptions]::new(); $o.ServerCertificateContext = $sctx
                $s.AuthenticateAsServer($o); $s.Dispose()
            } catch { }
            $c.Dispose()
        }
    }).AddArgument($tl).AddArgument($sctx)
    $null = $tls.BeginInvoke()
    $env:CERTLOOK_CAFILE = Join-Path $D 'root.pem'
    $out = Run "127.0.0.1:$tp"
    Has 'server: its chain' $out ([regex]::Escape('Chain: 1 > 2 (complete'))
    Has 'server: the name checked' $out ([regex]::Escape('Name: 127.0.0.1 is not a name of certificate 1'))
    $out = Run check "127.0.0.1:$tp" --name server.example.com; $rc = $LASTEXITCODE
    Has 'check server: --name' "$out$rc" '(?s)server\.example\.com is one of the names.*== OK\s*0$'
    $env:CERTLOOK_CAFILE = Join-Path $D 'store.pem'
    $tl.Stop(); $tls.Dispose()

    # The Windows certificate store as a source.
    if ($IsWindows) {
        Has 'cert: a whole store' (Run 'cert:\LocalMachine\Root') 'root CA'
        $tp = (Get-ChildItem cert:\LocalMachine\Root | Select-Object -First 1).Thumbprint
        Has 'cert: one certificate' (Run "cert:\LocalMachine\Root\$tp") '(?m)^\s+1\s+root CA'
        Remove-KeptCa $int      # .NET put it there for the TLS server above
        $left = @(Get-ChildItem cert:\CurrentUser\CA, cert:\LocalMachine\CA | Where-Object Thumbprint -In $int.Thumbprint, $fake.Thumbprint)
        if ($left.Count -eq 0) { Ok 'Windows store: no test CA left in it' } else { Bad 'Windows store: no test CA left in it' ($left | Out-String) }
        Has 'cert: not there' (Run 'cert:\LocalMachine\My\0000') 'not in the certificate store'
    } else {
        Has 'cert: only on Windows' (Run 'cert:\LocalMachine\Root') 'the certificate store is only on Windows'
    }

    $out = Run -h
    if ($out -match '(?s)Usage:.*check  OK' -and $out -notmatch 'Examples:') { Ok '-h: short' } else { Bad '-h: short' $out }
    Has '--help: all of it' (Run save --help) 'Examples:'

    Has 'missing file: an error' (Run nosuchfile) 'no such file'
    ''
    "$($script:pass) passed, $($script:fail) failed ($(& $CT -V))"
} finally {
    # .NET keeps the intermediate CA of the TLS server in the Windows store.
    if ($IsWindows) { foreach ($c in $int, $fake) { if ($c) { Remove-KeptCa $c } } }
    Pop-Location
    Remove-Item -Recurse -Force $D -ErrorAction SilentlyContinue
    Remove-Item Env:CERTLOOK_CAFILE -ErrorAction SilentlyContinue
}
exit [int]($script:fail -gt 0)
