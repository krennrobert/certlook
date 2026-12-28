<#
certlook.ps1 - show certificates, and save them in another format.
The PowerShell version of certlook: the same commands, no openssl needed.
Needs PowerShell 7.3 or later (Windows, macOS, Linux).

  certlook.ps1 -h        a short help
  certlook.ps1 --help    all of it (Get-Help is not used: the same text as
                         certlook --help)

https://github.com/krennrobert/certlook - MIT License, see LICENSE.
#>
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$VERSION = '0.3.0'

if ($PSVersionTable.PSVersion -lt [version]'7.3') {
    [Console]::Error.WriteLine("certlook: needs PowerShell 7.3 or later (this is $($PSVersionTable.PSVersion)); install it from https://aka.ms/powershell")
    exit 1
}

Add-Type -AssemblyName System.Security.Cryptography.Pkcs

# Show-ShortUsage - the usage lines of the help, and a line per command.
function Show-ShortUsage {
    $lines = (Show-Usage) -split "`r?`n"
    $a = [array]::IndexOf($lines, 'Usage:'); $b = [array]::IndexOf($lines, '', $a)
    $head = $lines[0..1] + $lines[$a..($b - 1)]
    return (($head -join "`n") + "`n" + @'

  show   one line per certificate, and how they chain ("show" can be left out)
  save   writes the certificates or the key in the format of OUT's extension
  split  one PEM file per certificate, named after its common name
  check  OK, WARN or CRIT per finding, and an exit status for monitoring

SOURCE: a file (PEM, DER, PKCS#7, PKCS#12, a CSR or a key), - for standard
input, HOST:PORT of a TLS server, or cert:\... of the Windows store.

More: certlook.ps1 --help, https://github.com/krennrobert/certlook
'@)
}
function Show-Usage {
@'
certlook - look at certificates, and save them in another format

Usage:
  certlook.ps1 [show] SOURCE [N|all] [--text | --pem] [--public]
                    [--complete]
  certlook.ps1 save SOURCE OUT [-n N[,N...]] [--no-root] [--key FILE]
                    [-f FORMAT] [--legacy] [--force] [--complete]
  certlook.ps1 split SOURCE [DIR] [-u]
  certlook.ps1 check SOURCE [--days N] [--name NAME]

SOURCE:
  FILE        PEM, DER, PKCS#7 (.p7b), PKCS#12 (.pfx, .p12), a CSR or a key
  -           standard input
  HOST:PORT   what a TLS server presents (an https:// URL works too)
  cert:\...   Windows: a certificate of the certificate store, with the
              chain Windows builds (cert:\LocalMachine\My\THUMBPRINT),
              or all of a store (cert:\LocalMachine\Root)

show: one line per certificate, and how they chain ("show" can be left out)
  N           the details of certificate N (1,3 or all for several)
  --text      the full text from .NET: all fields and extensions
  --pem       the certificates as PEM
  --public    whether Apple, Chrome, Microsoft and Mozilla include each root
              CA in their root stores (the CCADB list, downloaded weekly)
  --complete  download a missing CA from the URL its certificate names

save: writes OUT in the format of its extension, or of -f pem|der|p7b|pfx|key
  .pem .crt   the certificates, the server or client certificate first
  .cer .der   one certificate in DER (choose it with -n)
  .p7b .p7c   the certificates in PKCS#7
  .pfx .p12   PKCS#12: the certificate the key belongs to, its chain, the key
  .key        the private key alone, unencrypted
  -n N,...    only these certificates (the numbers show gives)
  --no-root   leave out the root CA, as most servers want their chain
  --key FILE  the private key, when it is not in SOURCE
  --legacy    PKCS#12 with 3DES and SHA-1, for older Windows and appliances
  --force     replace OUT if it exists
  --complete  download a missing CA first, as show --complete does

split: one PEM file per certificate in DIR, named after its common name (CN)
  -u          underscores for the spaces (Example_Root_CA.pem)

check: OK, NOTE, WARN or CRIT per certificate, chain and name, for scripts
and monitoring; exit status 0 OK, 1 warning, 2 critical, 3 cannot read SOURCE
  --days N    warn when a certificate expires within N days (default 30)
  --name NAME the host name or address the server or client certificate
              must have (a server: the HOST of HOST:PORT unless given)

All commands:
  --pass-file FILE  the PKCS#12 password from the first line of FILE
                    (otherwise it is asked for; never on the command line)
  -h                a short help
  --help            this text
  -V, --version     the version

A CA that is not in SOURCE is looked for in this computer's trust store
(CERTLOOK_CAFILE: a PEM file of CA certificates to use instead).

Examples:
  certlook.ps1 server.pfx                    what it holds, how it chains
  certlook.ps1 sip.example.com:5061          what a SIP server presents
  certlook.ps1 save server.pfx server.crt --no-root   certificate and chain
  certlook.ps1 save server.pfx server.key    ... and its private key
  certlook.ps1 check sip.example.com:5061    for monitoring: the exit status
  certlook.ps1 cert:\LocalMachine\My\THUMBPRINT   a certificate of Windows
  More at https://github.com/krennrobert/certlook
'@
}

class CertlookExit : Exception { [int]$Code; CertlookExit([int]$c) : base('exit') { $this.Code = $c } }
$script:DieStatus = 1        # check: 3
function Stop-Certlook([string]$msg) { [Console]::Error.WriteLine("certlook: $msg"); throw [CertlookExit]::new($script:DieStatus) }
# Get-Value COMMAND ARGS K - the value after option K.
function Get-Value([string]$cmd, [string[]]$a, [int]$k) {
    if ($k + 1 -ge $a.Count -or -not $a[$k + 1]) { Stop-Certlook "$($cmd): $($a[$k]) needs a value (certlook.ps1 -h)" }
    return $a[$k + 1]
}
function Write-Note([string]$msg) { [Console]::Error.WriteLine("certlook: $msg") }

$script:PassFile = ''
$script:Certs = [System.Collections.Generic.List[X509Certificate2]]::new()
$script:CsrDer = $null       # a CSR read (DER)
$script:Key = $null          # a private key read (RSA, ECDsa, ...)
$script:KeyEnc = $false      # an encrypted private key was there
$script:Public = $false
$script:IsMac = $IsMacOS
$script:IsWin = $IsWindows

###############################################################################
# Reading
###############################################################################

function Read-Password([string]$prompt, [switch]$Twice) {
    if ($script:PassFile) {
        try { $l = @(Get-Content -LiteralPath $script:PassFile -TotalCount 1) } catch { Stop-Certlook "$($script:PassFile): cannot read the password file" }
        $p = if ($l.Count) { ([string]$l[0]).TrimEnd("`r", "`n") } else { '' }
        if ($Twice -and -not $p) { Stop-Certlook "$($script:PassFile): no password in its first line" }
        return $p
    }
    # Without a terminal, Read-Host would end PowerShell here, with status 0.
    if ($Host.Name -eq 'ConsoleHost' -and [Console]::IsInputRedirected) { Stop-Certlook 'a PKCS#12 password is needed: --pass-file FILE' }
    $p = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString $prompt)).Password
    if ($Twice) {
        $q = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Again')).Password
        if ($p -ne $q) { Stop-Certlook 'the two passwords differ' }
    }
    return $p
}

function Add-Cert([byte[]]$der) {
    try { $script:Certs.Add([X509Certificate2]::new($der)); return $true } catch { return $false }
}

function Read-Key([string]$pem) {
    foreach ($t in [RSA], [ECDsa], [DSA]) {
        $k = $t::Create()
        try { $k.ImportFromPem($pem); return $k } catch { $k.Dispose() }
    }
    return $null
}

function Read-KeyDer([byte[]]$der) {
    foreach ($t in [RSA], [ECDsa]) {
        $k = $t::Create(); $n = 0
        try { $k.ImportPkcs8PrivateKey($der, [ref]$n); return $k } catch { }
        try {
            if ($t -eq [RSA]) { $k.ImportRSAPrivateKey($der, [ref]$n) } else { $k.ImportECPrivateKey($der, [ref]$n) }
            return $k
        } catch { $k.Dispose() }
    }
    return $null
}

# Read-Pem TEXT - every PEM block: certificates, PKCS#7, a CSR, a key.
function Read-Pem([string]$text) {
    $n = 0
    $rx = [regex]'(?s)-----BEGIN ([A-Z0-9 #]+)-----(.*?)-----END \1-----'
    foreach ($m in $rx.Matches($text)) {
        $label = $m.Groups[1].Value; $n++
        $body = $m.Groups[2].Value
        $b64 = ($body -split "`n" | Where-Object { $_ -notmatch ':' }) -join '' -replace '\s', ''
        switch -Regex ($label) {
            'CERTIFICATE REQUEST$' { $script:CsrDer = [Convert]::FromBase64String($b64); break }
            '^ENCRYPTED PRIVATE KEY$' { $script:KeyEnc = $true; break }
            'PRIVATE KEY$' {
                if ($body -match 'Proc-Type: 4,ENCRYPTED') { $script:KeyEnc = $true }
                else { $k = Read-Key $m.Value; if ($k) { $script:Key = $k } else { Write-Note 'a private key that .NET cannot read is left out' } }
                break
            }
            '^PKCS7$' { Read-P7 ([Convert]::FromBase64String($b64)) | Out-Null; break }
            'CERTIFICATE$' {
                if (-not (Add-Cert ([Convert]::FromBase64String($b64)))) { Write-Note 'a certificate that .NET cannot read is left out' }
                break
            }
        }
    }
    return ($n -gt 0)
}

function Same-Name([byte[]]$a, [byte[]]$b) { return [Linq.Enumerable]::SequenceEqual($a, $b) }

# Get-ChainOrder CERTS [FIRST] - FIRST (else a certificate that signs none
# of the others), then its chain upwards, then the rest: PKCS#7 and PKCS#12
# hold an unordered set, which Windows and .NET hand back in varying order.
function Get-ChainOrder($certs, $first) {
    $rest = [System.Collections.Generic.List[X509Certificate2]]::new(); foreach ($c in $certs) { $rest.Add($c) }
    $order = [System.Collections.Generic.List[X509Certificate2]]::new()
    $cur = $first
    if (-not $cur) {
        $cur = $rest | Where-Object {
            $me = $_
            -not ($rest | Where-Object { $_ -ne $me -and (Same-Name $_.IssuerName.RawData $me.SubjectName.RawData) })
        } | Select-Object -First 1
    }
    while ($cur) {
        $order.Add($cur); [void]$rest.Remove($cur)
        if (Same-Name $cur.SubjectName.RawData $cur.IssuerName.RawData) { break }
        $iss = $cur.IssuerName.RawData
        $cur = $rest | Where-Object { Same-Name $_.SubjectName.RawData $iss } | Select-Object -First 1
    }
    $order.AddRange($rest)
    return , $order
}

function Read-P7([byte[]]$der) {
    try {
        $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode($der)
        foreach ($c in (Get-ChainOrder $cms.Certificates $null)) { $script:Certs.Add($c) }
        return $true
    } catch { return $false }
}

function Read-P12([byte[]]$bytes, [string]$name) {
    $pw = Read-Password "Password of $name"
    $flags = [X509KeyStorageFlags]::Exportable
    if (-not $script:IsMac) { $flags = $flags -bor [X509KeyStorageFlags]::EphemeralKeySet }
    $col = [X509Certificate2Collection]::new()
    try { $col.Import($bytes, $pw, $flags) } catch { Stop-Certlook "$($name): cannot open the PKCS#12 file (wrong password?)" }
    # The certificate of the key first, then its chain upwards, then the
    # rest (the order openssl gives).
    foreach ($c in (Get-ChainOrder $col ($col | Where-Object HasPrivateKey | Select-Object -First 1))) {
        if ($c.HasPrivateKey -and -not $script:Key) {
            $k = [RSACertificateExtensions]::GetRSAPrivateKey($c); if (-not $k) { $k = [ECDsaCertificateExtensions]::GetECDsaPrivateKey($c) }; if (-not $k) { $k = [DSACertificateExtensions]::GetDSAPrivateKey($c) }
            if ($k) {
                # A copy in memory, so that it can be exported (PKCS#8).
                try {
                    $p8 = $k.ExportPkcs8PrivateKey()
                    $script:Key = Read-KeyDer $p8
                } catch {
                    $tmp = 'certlook'
                    $enc = $k.ExportEncryptedPkcs8PrivateKey($tmp, [PbeParameters]::new([PbeEncryptionAlgorithm]::Aes256Cbc, [HashAlgorithmName]::SHA256, 1))
                    $t = $k.GetType()::Create(); $n = 0; $t.ImportEncryptedPkcs8PrivateKey($tmp, $enc, [ref]$n); $script:Key = $t
                }
            }
        }
        # Without the key: the certificate alone.
        $script:Certs.Add([X509Certificate2]::new($c.RawData))
    }
}

function Read-Remote([string]$hostname, [int]$port) {
    $script:RemoteHost = $hostname
    $script:Remote = [System.Collections.Generic.List[X509Certificate2]]::new()
    $tcp = [System.Net.Sockets.TcpClient]::new()
    try {
        if (-not $tcp.ConnectAsync($hostname, $port).Wait(15000)) { throw 'timeout' }
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($s, $cert, $chain, $err)
            if ($cert) { $script:Remote.Add([X509Certificate2]::new($cert.GetRawCertData())) }
            # What the server sent besides its own certificate.
            if ($chain) { foreach ($c in $chain.ChainPolicy.ExtraStore) { $script:Remote.Add([X509Certificate2]::new($c.RawData)) } }
            return $true
        }
        $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $cb)
        $ssl.ReadTimeout = 15000; $ssl.WriteTimeout = 15000
        $ssl.AuthenticateAsClient($hostname)
        $ssl.Dispose()
    } catch {
        if ($script:Remote.Count -eq 0) { Stop-Certlook "$($hostname):$($port): no certificate (no TLS on that port, or not reachable)" }
    } finally { $tcp.Dispose() }
    $seen = @{}
    foreach ($c in $script:Remote) { if (-not $seen[$c.Thumbprint]) { $seen[$c.Thumbprint] = 1; $script:Certs.Add($c) } }
    if ($script:Certs.Count -eq 0) { Stop-Certlook "$($hostname):$($port): no certificate (no TLS on that port, or not reachable)" }
}

function Import-Source([string]$src) {
    if ($src -match '^cert:') {
        if (-not $script:IsWin) { Stop-Certlook "$($src): the certificate store is only on Windows" }
        $item = Get-Item -LiteralPath $src -ErrorAction SilentlyContinue
        if (-not $item) { Stop-Certlook "$($src): not in the certificate store" }
        if ($item -is [X509Certificate2]) { Read-StoreCert $item $src; return }
        foreach ($c in (Get-ChildItem -LiteralPath $src)) { if ($c -is [X509Certificate2]) { Add-Cert $c.RawData | Out-Null } }
        if ($script:Certs.Count -eq 0) { Stop-Certlook "$($src): no certificates there" }
        return
    }
    if ($src -match '^https://([^/:]+)(:(\d+))?') {
        $p = 443; if ($Matches[3]) { $p = [int]$Matches[3] }
        Read-Remote $Matches[1] $p; return
    }
    if ($src -eq '-') {
        # Text (PEM) only: PowerShell hands standard input over as lines.
        $bytes = [Text.Encoding]::UTF8.GetBytes((@($script:InputEnum) -join "`n"))
        $name = 'stdin'
    } elseif (Test-Path -LiteralPath $src -PathType Leaf) {
        $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $src).ProviderPath); $name = Split-Path -Leaf $src
    } elseif ($src -match '^[A-Za-z0-9._-]+:\d+$') {
        $i = $src.LastIndexOf(':'); Read-Remote $src.Substring(0, $i) ([int]$src.Substring($i + 1)); return
    } else { Stop-Certlook "$($src): no such file (or HOST:PORT)" }

    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if ($src -match '\.(pfx|p12)$') { Read-P12 $bytes $name }
    elseif ($text.Contains('-----BEGIN ')) { Read-Pem $text | Out-Null }
    else {
        try { $type = [X509Certificate2]::GetCertContentType($bytes) } catch { $type = 'Unknown' }
        if ($type -eq 'Pkcs12' -or $type -eq 'Pfx') { Read-P12 $bytes $name }
        elseif ($type -eq 'Cert') { Add-Cert $bytes | Out-Null }
        elseif ($type -eq 'Pkcs7' -or $type -eq 'SerializedStore') { if (-not (Read-P7 $bytes)) { Stop-Certlook "$($src): cannot read the PKCS#7 file" } }
        else {
            try { [CertificateRequest]::LoadSigningRequest($bytes, [HashAlgorithmName]::SHA256, [CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions) | Out-Null; $script:CsrDer = $bytes }
            catch {
                $k = Read-KeyDer $bytes
                if ($k) { $script:Key = $k } else { Stop-Certlook "$($src): not a certificate, CSR, key, PKCS#7 or PKCS#12 file" }
            }
        }
    }
    if ($script:Certs.Count -eq 0 -and -not $script:CsrDer -and -not $script:Key -and -not $script:KeyEnc) {
        Stop-Certlook "$($src): no certificate, CSR or key found"
    }
}

###############################################################################
# Fields
###############################################################################

# Get-FullPath PATH - for .NET, whose current folder is not PowerShell's.
function Get-FullPath([string]$path) { return [IO.Path]::GetFullPath($path, (Get-Location).ProviderPath) }
function C([int]$i) { return $script:Certs[$i - 1] }
# Get-Cn NAME - the common name in it (the first one: an Active Directory
# user also has CN=Users), or all of NAME when it has none.
function Get-Cn([X500DistinguishedName]$dn) {
    foreach ($rdn in $dn.EnumerateRelativeDistinguishedNames()) {
        # A part can hold several values (CN=device1+serialNumber=1234).
        $set = [System.Formats.Asn1.AsnReader]::new($rdn.RawData, [System.Formats.Asn1.AsnEncodingRules]::BER).ReadSetOf($true)
        while ($set.HasData) {
            $v = $set.ReadSequence()
            if ($v.ReadObjectIdentifier() -ne '2.5.4.3') { continue }
            try { $cn = $v.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]$v.PeekTag().TagValue) } catch { continue }
            if ($cn) { return $cn }
        }
    }
    return $dn.Name
}
function Subject([int]$i) { return (C $i).SubjectName.Name }
function Issuer([int]$i) { return (C $i).IssuerName.Name }
function SubjectCn([int]$i) { return Get-Cn (C $i).SubjectName }
function IssuerCn([int]$i) { return Get-Cn (C $i).IssuerName }
function Get-Fp([X509Certificate2]$c, [string]$alg) {
    $h = $c.GetCertHash([HashAlgorithmName]::new($alg))
    return ($h | ForEach-Object { $_.ToString('X2') }) -join ':'
}
function Get-Ext([X509Certificate2]$c, [string]$oid) {
    foreach ($e in $c.Extensions) { if ($e.Oid.Value -eq $oid) { return $e } }
    return $null
}

# Get-KeyInfo PUBLICKEY - "RSA 2048", "EC P-256", ...
function Get-KeyInfo([PublicKey]$pk) {
    switch ($pk.Oid.Value) {
        '1.2.840.113549.1.1.1' { return "RSA $($pk.GetRSAPublicKey().KeySize)" }
        '1.2.840.10045.2.1' {
            $ec = $pk.GetECDsaPublicKey()
            try { $p = $ec.ExportExplicitParameters($false); $bits = $p.Q.X.Length * 8 } catch { $bits = $ec.KeySize }
            $named = $null
            try { $c = $ec.ExportParameters($false).Curve; if ($c.IsNamed) { $named = $c.Oid } } catch { }
            if (-not $named) { return "EC $bits bit (explicit curve parameters)" }
            switch ($named.Value) {
                '1.2.840.10045.3.1.7' { return 'EC P-256' }
                '1.3.132.0.34' { return 'EC P-384' }
                '1.3.132.0.35' { return 'EC P-521' }
            }
            $n = $named.FriendlyName; if (-not $n) { $n = $named.Value }
            return "EC $n"
        }
        default { $n = $pk.Oid.FriendlyName; if (-not $n) { $n = $pk.Oid.Value }; return $n }
    }
}

function Test-Ca([int]$i) {
    $e = Get-Ext (C $i) '2.5.29.19'
    return [bool]($e -and ([X509BasicConstraintsExtension]$e).CertificateAuthority)
}
function Test-Root([int]$i) {
    $c = C $i
    return [Linq.Enumerable]::SequenceEqual([byte[]]$c.SubjectName.RawData, [byte[]]$c.IssuerName.RawData)
}
function Get-Kind([int]$i) {
    if (Test-Ca $i) { if (Test-Root $i) { return 'root CA' } else { return 'intermediate' } }
    return 'end entity'
}

function Get-KeyId([X509Certificate2]$c, [string]$which) {
    if ($which -eq 'ski') {
        $e = Get-Ext $c '2.5.29.14'; if ($e) { return ([X509SubjectKeyIdentifierExtension]$e).SubjectKeyIdentifier }
    } else {
        $e = Get-Ext $c '2.5.29.35'
        if ($e) {
            $a = [X509AuthorityKeyIdentifierExtension]::new($e, $e.Critical)
            if ($null -ne $a.KeyIdentifier) { return ([BitConverter]::ToString($a.KeyIdentifier.Value.ToArray())) -replace '-', '' }
        }
    }
    return ''
}

# Test-Signature ISSUER CERT - $true/$false when the signature could be
# checked, $null when not (an algorithm .NET cannot check here).
function Test-Signature([X509Certificate2]$by, [X509Certificate2]$c) {
    try {
        $r = [System.Formats.Asn1.AsnReader]::new($c.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER)
        $seq = $r.ReadSequence()
        $tbs = $seq.ReadEncodedValue().ToArray()
        $alg = $seq.ReadSequence(); $oid = $alg.ReadObjectIdentifier()
        $n = 0; $sig = $seq.ReadBitString([ref]$n)
    } catch { return $null }
    $h = @{
        '1.2.840.113549.1.1.5' = 'SHA1'; '1.2.840.113549.1.1.11' = 'SHA256'; '1.2.840.113549.1.1.12' = 'SHA384'; '1.2.840.113549.1.1.13' = 'SHA512'
        '1.2.840.10045.4.1' = 'SHA1'; '1.2.840.10045.4.3.2' = 'SHA256'; '1.2.840.10045.4.3.3' = 'SHA384'; '1.2.840.10045.4.3.4' = 'SHA512'
    }
    try {
        if ($oid -like '1.2.840.113549.1.1.*') {
            $k = $by.PublicKey.GetRSAPublicKey(); if (-not $k) { return $false }
            if ($oid -eq '1.2.840.113549.1.1.10') {
                foreach ($a in 'SHA256', 'SHA384', 'SHA512') { if ($k.VerifyData($tbs, $sig, [HashAlgorithmName]::new($a), [RSASignaturePadding]::Pss)) { return $true } }
                return $false
            }
            if (-not $h[$oid]) { return $null }
            return $k.VerifyData($tbs, $sig, [HashAlgorithmName]::new($h[$oid]), [RSASignaturePadding]::Pkcs1)
        }
        if ($oid -like '1.2.840.10045.4.*') {
            $k = $by.PublicKey.GetECDsaPublicKey(); if (-not $k -or -not $h[$oid]) { return $false }
            return $k.VerifyData($tbs, $sig, [HashAlgorithmName]::new($h[$oid]), [DSASignatureFormat]::Rfc3279DerSequence)
        }
    } catch { return $false }
    return $null
}

# Test-SignedBy ISSUER CERT - ISSUER signed CERT. The signature is checked;
# where .NET cannot (Ed25519, ...): the name and key identifiers.
function Test-SignedBy([X509Certificate2]$by, [X509Certificate2]$c) {
    if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$by.SubjectName.RawData, [byte[]]$c.IssuerName.RawData)) { return $false }
    $v = Test-Signature $by $c
    if ($null -ne $v) { return $v }
    $a = Get-KeyId $c 'aki'; $k = Get-KeyId $by 'ski'
    return (-not $a -or -not $k -or $a -eq $k)
}
function Test-Signs([int]$j, [int]$i) { return (Test-SignedBy (C $j) (C $i)) }

$script:Parent = @{}
function Set-ChainLinks {
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        $script:Parent[$i] = 0
        if (Test-Root $i) { continue }
        for ($j = 1; $j -le $script:Certs.Count; $j++) {
            if ($j -ne $i -and (Test-Signs $j $i)) { $script:Parent[$i] = $j; break }
        }
    }
}

# Get-ChainOf N - N and the certificates above it in this source.
function Get-ChainOf([int]$l) {
    $out = @($l); $i = $l
    while ($script:Parent[$i] -gt 0 -and $out -notcontains $script:Parent[$i]) { $i = $script:Parent[$i]; $out += $i }
    return , $out
}
# Get-Starts - the certificates that signed none of the others, where the
# chains start; a server or client certificate before a CA.
function Get-Starts {
    $s = @(); $cas = @()
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        if ($script:Parent.Values -contains $i) { continue }
        if (Test-Ca $i) { $cas += $i } else { $s += $i }
    }
    return , @($s + $cas)
}
# Get-Leaf - the server or client certificate (the first one); else 0.
function Get-Leaf {
    $s = Get-Starts
    if ($s.Count -gt 0 -and -not (Test-Ca $s[0])) { return $s[0] }
    return 0
}

# Get-Chains - one line per chain: "1 > 2 > 3" from the certificate to the top.
function Get-Chains {
    $out = @()
    foreach ($start in (Get-Starts)) {
        $c = Get-ChainOf $start; $i = $c[-1]
        $by = "$i is signed by $(IssuerCn $i)"
        $by = if (Test-Root $i) {
            if ($i -eq $start -and -not (Test-Ca $i)) { 'self-signed: no CA signed it' } else { 'complete: it ends at a root CA in this source' }
        }
        elseif (Test-InStore $i) { "complete: $by, in this computer's trust store" }
        elseif (-not (Test-HaveStore)) { "incomplete: $by, which is not in this source" }
        else { "incomplete: $by, which is neither in this source nor in this computer's trust store" }
        $out += "$($c -join ' > ') ($by)"
    }
    return , $out
}

# Get-Ordered [N...] - the certificate numbers in chain order.
function Get-Ordered([int[]]$want) {
    if (-not $want -or $want.Count -eq 0) { $want = 1..$script:Certs.Count }
    $out = [System.Collections.Generic.List[int]]::new()
    foreach ($start in (Get-Starts)) {
        foreach ($v in (Get-ChainOf $start)) { if ($want -contains $v -and -not $out.Contains($v)) { $out.Add($v) } }
    }
    foreach ($v in $want) { if (-not $out.Contains($v)) { $out.Add($v) } }
    return , $out.ToArray()
}

###############################################################################
# This computer's trust store
###############################################################################

# The trust store: CERTLOOK_CAFILE (a PEM file), else the system's (Windows
# certificate store, macOS Keychain, the CA certificates of Linux).
$script:StoreFile = $null
$script:StoreDone = $false
function Test-HaveStore {
    if (-not $script:StoreDone) {
        $script:StoreDone = $true
        if ($null -ne $env:CERTLOOK_CAFILE) {
            $col = [X509Certificate2Collection]::new()
            try { $col.ImportFromPemFile((Get-FullPath $env:CERTLOOK_CAFILE)) } catch { }
            if ($col.Count -gt 0) { $script:StoreFile = $col } else { $script:StoreFile = 'none' }
        }
    }
    return ($script:StoreFile -ne 'none')
}
function Get-StoreWhere {
    if ($null -ne $env:CERTLOOK_CAFILE) { return $env:CERTLOOK_CAFILE }
    if ($script:IsWin) { return 'the Windows certificate store' }
    if ($script:IsMac) { return 'the macOS Keychain' }
    return 'the system''s CA certificates'
}

# Test-Trusted ELEMENT - the CA in this element of an X509Chain is one the
# computer trusts: a root CA of its trust store. Windows and .NET also find
# intermediate CAs they have kept from earlier: a server that does not send
# its own would look complete here, and fail elsewhere. (On Linux, an
# intermediate CA in the system's CA file counts, as for certlook.)
function Test-Trusted($e) {
    $c = $e.Certificate
    if (Same-Name $c.SubjectName.RawData $c.IssuerName.RawData) {
        return -not ($e.ChainElementStatus | Where-Object { $_.Status -band [X509ChainStatusFlags]::UntrustedRoot })
    }
    if (-not $IsLinux) { return $false }
    $s = [X509Store]::new([StoreName]::CertificateAuthority, [StoreLocation]::LocalMachine)
    try { $s.Open([OpenFlags]::ReadOnly); return $s.Certificates.Contains($c) } catch { return $false } finally { $s.Dispose() }
}

# Get-StoreChain CERT - the certificates above it that the trust store gives
# (empty when its issuer is not there). Nothing is downloaded.
$script:StoreChain = @{}
function Get-StoreChain([X509Certificate2]$c) {
    if ($script:StoreChain.ContainsKey($c.Thumbprint)) { return , $script:StoreChain[$c.Thumbprint] }
    $r = @()
    if (Test-HaveStore) {
        $cur = $c
        if ($script:StoreFile -is [X509Certificate2Collection]) {
            # Only that file: X509Chain on Windows also takes the CAs Windows
            # has kept from earlier.
            while ($r.Count -lt 10 -and -not (Test-SignedBy $cur $cur)) {
                $up = $null
                foreach ($s in $script:StoreFile) { if (Test-SignedBy $s $cur) { $up = $s; break } }
                if (-not $up) { break }
                $r += $up; $cur = $up
            }
        } else {
            $ch = [X509Chain]::new()
            $p = $ch.ChainPolicy
            $p.RevocationMode = [X509RevocationMode]::NoCheck
            $p.DisableCertificateDownloads = $true
            $p.VerificationFlags = [X509VerificationFlags]::AllFlags
            try { [void]$ch.Build($c) } catch { }
            for ($k = 1; $k -lt $ch.ChainElements.Count; $k++) {
                # Windows can give a CA with the right name and another key.
                $up = $ch.ChainElements[$k].Certificate
                if (-not (Test-SignedBy $up $cur)) { break }
                if ($k -eq 1 -and -not (Test-Trusted $ch.ChainElements[$k])) { break }
                $r += $up; $cur = $up
            }
            $ch.Dispose()
        }
    }
    $script:StoreChain[$c.Thumbprint] = $r
    return , $r
}
function Test-InStore([int]$i) { return ((Get-StoreChain (C $i)).Count -gt 0) }

function Get-IssuerUrl([X509Certificate2]$c) {
    $e = Get-Ext $c '1.3.6.1.5.5.7.1.1'
    if ($e) {
        $a = [X509AuthorityInformationAccessExtension]::new($e.RawData, $e.Critical)
        # An http URL first: a Microsoft CA often gives an ldap one before it.
        $all = @($a.EnumerateCAIssuersUris())
        foreach ($u in $all) { if ($u -match '^https?://') { return $u } }
        if ($all) { return $all[0] }
    }
    return ''
}

# Get-Up N - the "Signed by" column: itself, a number, "trust store" or
# "missing".
function Get-Up([int]$i) {
    if (Test-Root $i) { return 'itself' }
    if ($script:Parent[$i] -gt 0) { return "$($script:Parent[$i])" }
    if (Test-InStore $i) { return 'trust store' }
    return 'missing'
}

###############################################################################
# The public root stores (--public): the CCADB list
###############################################################################

$CCADB_URL = if ($env:CERTLOOK_CCADB_URL) { $env:CERTLOOK_CCADB_URL } else { 'https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5' }
$CCADB_DAYS = 7

function Get-CcadbFile {
    if ($env:CERTLOOK_CCADB_FILE) {
        if (-not (Test-Path -LiteralPath $env:CERTLOOK_CCADB_FILE)) { Write-Note "cannot read CERTLOOK_CCADB_FILE $($env:CERTLOOK_CCADB_FILE)"; return $null }
        return $env:CERTLOOK_CCADB_FILE
    }
    $base = if ($script:IsWin) { $env:LOCALAPPDATA } elseif ($env:XDG_CACHE_HOME) { $env:XDG_CACHE_HOME } else { Join-Path $HOME '.cache' }
    $dir = Join-Path $base 'certlook'; $f = Join-Path $dir 'ccadb.csv'
    $fresh = (Test-Path $f) -and ((Get-Item $f).LastWriteTime -gt (Get-Date).AddDays(-$CCADB_DAYS)) -and ((Get-Item $f).Length -gt 0)
    if (-not $fresh) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Note "downloading the list of the public root stores (CCADB, $(($CCADB_URL -split '/ccadb/')[0]))"
        try {
            Invoke-WebRequest -Uri $CCADB_URL -OutFile "$f.tmp" -TimeoutSec 120 -UseBasicParsing | Out-Null
            $h = @(Get-Content -LiteralPath "$f.tmp" -TotalCount 1)
            if ($h.Count -eq 0 -or $h[0] -notmatch 'SHA-256 Fingerprint') { throw 'not the list' }
            Move-Item -Force "$f.tmp" $f
        } catch {
            Remove-Item -Force -ErrorAction SilentlyContinue "$f.tmp"
            if (Test-Path $f) { Write-Note "the download failed: using the copy of $((Get-Item $f).LastWriteTime.ToString('yyyy-MM-dd'))" }
            else { Write-Note "the download of the CCADB list failed ($CCADB_URL); CERTLOOK_CCADB_URL or CERTLOOK_CCADB_FILE"; return $null }
        }
    }
    return $f
}

function Write-PublicLine([string]$file, [string]$fp, [string]$name) {
    $hdr = @(Get-Content -LiteralPath $file -TotalCount 1)[0]
    $hit = Select-String -LiteralPath $file -SimpleMatch -Pattern $fp | Select-Object -First 1
    $row = $null
    if ($hit) {
        $row = @(($hdr, $hit.Line) | ConvertFrom-Csv) | Where-Object {
            (($_.'SHA-256 Fingerprint' -replace '[^0-9A-Fa-f]', '').ToUpper()) -eq $fp
        } | Select-Object -First 1
    }
    if (-not $row) { "   $($name): not in the public root stores (not in the CCADB list)"; return }
    $in = @(); $out = @()
    $stores = $row.PSObject.Properties | Where-Object Name -match '^(Apple|Chrome|Google Chrome|Microsoft|Mozilla) Status$'
    foreach ($p in ($stores | Sort-Object { $_.Name -replace '^Google ', '' })) {
        $s = $p.Name -replace ' Status$', '' -replace '^Google ', ''
        if ($p.Value -eq 'Included') { $in += $s } else { $out += $(if ($p.Value) { "$s ($($p.Value))" } else { $s }) }
    }
    if ($in) { "   $($name): trusted by $($in -join ', ')$(if ($out) { '; not by ' + ($out -join ', ') })" }
    else { "   $($name): in none of the public root stores$(if ($out) { ' (' + ($out -join ', ') + ')' })" }
}

function Show-Public {
    $f = Get-CcadbFile; if (-not $f) { return }
    $h = @(Get-Content -LiteralPath $f -TotalCount 1)
    if ($h.Count -eq 0 -or $h[0] -notmatch 'SHA-256 Fingerprint') { Write-Note "$f has no column 'SHA-256 Fingerprint': not the CCADB list"; return }
    " Public root stores (CCADB list of $((Get-Item $f).LastWriteTime.ToString('yyyy-MM-dd'))):"
    $any = $false
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        if (Test-Root $i) {
            Write-PublicLine $f ((Get-Fp (C $i) 'SHA256') -replace ':', '') "$i $(SubjectCn $i)"; $any = $true
        } elseif ($script:Parent[$i] -eq 0) {
            $up = Get-StoreChain (C $i)
            if ($up.Count -gt 0) {
                $top = $up[$up.Count - 1]
                Write-PublicLine $f ((Get-Fp $top 'SHA256') -replace ':', '') "$(Get-Cn $top.SubjectName) (the CA of $i, from the trust store)"; $any = $true
            }
        }
    }
    if (-not $any) { "   no root CA to look up (the source and this computer's trust store have none for it)" }
    ''
}

###############################################################################
# Checking: the name, the chain as sent, --complete
###############################################################################

$script:RemoteHost = ''      # the host name, when SOURCE is a TLS server
$script:Added = @{}          # Added[i]: where certificate i came from (--complete, the Windows store)
$script:Complete = $false

function Get-Sans([int]$i) {
    $r = @()
    $e = Get-Ext (C $i) '2.5.29.17'
    if ($e) {
        $san = [X509SubjectAlternativeNameExtension]::new($e.RawData, $e.Critical)
        foreach ($d in $san.EnumerateDnsNames()) { $r += "DNS:$d" }
        foreach ($a in $san.EnumerateIPAddresses()) { $r += "IP:$a" }
    }
    return , $r
}
# Get-NameMatch N NAME - 'san' when NAME is one of its names (a wildcard
# covers one label), 'cn' when only the CN has it and there are no SANs.
function Get-NameMatch([int]$i, [string]$name) {
    $want = $name.TrimEnd('.').ToLower()
    $ip = $null; $isIp = [System.Net.IPAddress]::TryParse($want, [ref]$ip)
    $list = Get-Sans $i
    foreach ($s in $list) {
        if ($s.StartsWith('IP:')) {
            if ($isIp -and [System.Net.IPAddress]::Parse($s.Substring(3)).Equals($ip)) { return 'san' }
        } elseif (-not $isIp) {
            $h = $s.Substring(4).ToLower()
            if ($h -eq $want) { return 'san' }
            if ($h.StartsWith('*.') -and $want.Contains('.') -and $want.Substring($want.IndexOf('.') + 1) -eq $h.Substring(2)) { return 'san' }
        }
    }
    if ($list.Count -eq 0 -and (SubjectCn $i).ToLower() -eq $want) { return 'cn' }
    return ''
}
function Get-NameFinding([string]$name) {
    $l = Get-Leaf
    if (-not $l) { return "CRIT name $($name): there is no server or client certificate to check it in" }
    switch (Get-NameMatch $l $name) {
        'san' { return "OK   name $name is one of the names of certificate $l" }
        'cn' { return "WARN name $name is only in the CN of certificate $l, which has no SAN: most clients look only at the SANs" }
        default {
            $names = (Get-Sans $l | ForEach-Object { $_ -replace '^[A-Z]*:', '' }) -join ', '
            if (-not $names) { $names = 'no SAN' }
            return "CRIT name $name is not a name of certificate $l ($names)"
        }
    }
}
# Get-SentFindings - the order and content of the certificates, as a
# server sends them (or a file holds them).
function Get-SentFindings {
    $l = Get-Leaf
    if (-not $l -or $script:Added.Count -gt 0) { return }
    $c = Get-ChainOf $l
    $want = 1..$c.Count
    if (($c -join ' ') -ne ($want -join ' ')) {
        if ($script:RemoteHost) { "WARN sent not in chain order ($($c -join ' > ')): clients expect the server certificate first, then each CA in turn" }
        else { "WARN sent not in chain order ($($c -join ' > ')): save writes them in chain order" }
    }
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        if ($c -notcontains $i) { "WARN sent certificate $i ($(SubjectCn $i)) is not in the chain of certificate $l" }
    }
    $top = $c[-1]
    if ($script:RemoteHost -and (Test-Root $top) -and $top -ne $l) {
        "NOTE sent the server sends the root CA ($top): clients do not need it, they have their own"
    }
}
# Get-Findings DAYS NAME - every finding: OK, NOTE, WARN or CRIT, what it
# is about (cert, chain, name, sent), and the text.
function Get-Findings([int]$days, [string]$name) {
    $now = [DateTime]::UtcNow
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        $what = "certificate $i ($(SubjectCn $i))"
        $end = (C $i).NotAfter.ToUniversalTime(); $d = $end.ToString('yyyy-MM-dd')
        $left = [math]::Truncate(($end - $now).TotalDays)
        if ($end -le $now) { "CRIT cert $($what): expired on $d" }
        elseif ($left -lt $days) { "WARN cert $($what): expires on $d, in $left days" }
        else { "OK   cert $($what): expires on $d ($left days)" }
        $start = (C $i).NotBefore.ToUniversalTime()
        if ($start -gt $now) { "CRIT cert $($what): not valid before $($start.ToString('yyyy-MM-dd'))" }
    }
    foreach ($c in (Get-Chains)) {
        if ($c -match '\(incomplete: ') { "CRIT chain $c" } elseif ($c -match '\(self-signed: ') { "WARN chain $c" } else { "OK   chain $c" }
    }
    if (-not $name) { $name = $script:RemoteHost }
    if ($name) { Get-NameFinding $name }
    Get-SentFindings
}

# Complete-Chain - download the missing CA of each chain from the URL its
# certificate names ("CA Issuers"); at most 5 CAs up.
function Complete-Chain {
    $seen = @{}
    $hc = [System.Net.Http.HttpClient]::new(); $hc.Timeout = [TimeSpan]::FromSeconds(15)
    for ($round = 0; $round -lt 5; $round++) {
        $n0 = $script:Certs.Count
        for ($i = 1; $i -le $n0; $i++) {
            if ((Get-Up $i) -ne 'missing') { continue }
            $u = "$(Get-IssuerUrl (C $i))"
            if ($u -notmatch '^https?://' -or $seen.ContainsKey($u)) { continue }
            $seen[$u] = 1
            try { $b = $hc.GetByteArrayAsync($u).GetAwaiter().GetResult() }
            catch { Write-Note "the CA of $i could not be downloaded from $u"; continue }
            $k = $script:Certs.Count
            $text = [Text.Encoding]::ASCII.GetString($b)
            try { $type = [X509Certificate2]::GetCertContentType($b) } catch { $type = 'Unknown' }
            if ($text.Contains('-----BEGIN ')) { Read-Pem $text | Out-Null }
            elseif ($type -eq 'Cert') { Add-Cert $b | Out-Null }
            elseif ($type -eq 'Pkcs7') { Read-P7 $b | Out-Null }
            if ($script:Certs.Count -eq $k) { Write-Note "$($u): no certificate in what it gave"; continue }
            for ($j = $k + 1; $j -le $script:Certs.Count; $j++) { $script:Added[$j] = "fetched $j ($(SubjectCn $j)) from $u" }
        }
        if ($script:Certs.Count -eq $n0) { break }
        Set-ChainLinks
    }
    $hc.Dispose()
}

# Read-StoreCert - a certificate of the Windows certificate store, the
# chain Windows builds for it, and its private key when it can be exported.
function Read-StoreCert([X509Certificate2]$c, [string]$src) {
    $script:Certs.Add([X509Certificate2]::new($c.RawData))
    $ch = [X509Chain]::new()
    $ch.ChainPolicy.RevocationMode = [X509RevocationMode]::NoCheck
    $ch.ChainPolicy.VerificationFlags = [X509VerificationFlags]::AllFlags
    try { [void]$ch.Build($c) } catch { }
    for ($k = 1; $k -lt $ch.ChainElements.Count; $k++) {
        $script:Certs.Add([X509Certificate2]::new($ch.ChainElements[$k].Certificate.RawData))
        $n = $script:Certs.Count
        $script:Added[$n] = "store $n ($(SubjectCn $n)): the chain Windows builds, from its certificate store"
    }
    $ch.Dispose()
    if ($c.HasPrivateKey) {
        $key = $null
        try {
            $key = [RSACertificateExtensions]::GetRSAPrivateKey($c)
            if (-not $key) { $key = [ECDsaCertificateExtensions]::GetECDsaPrivateKey($c) }
            if ($key) { [void]$key.ExportPkcs8PrivateKey(); $script:Key = $key }
        } catch { Write-Note "$($src): its private key cannot be exported, it is left out" }
    }
}

function Invoke-Check([string[]]$a) {
    $script:DieStatus = 3
    $src = $null; $days = 30; $name = ''
    for ($k = 0; $k -lt $a.Count; $k++) {
        switch -CaseSensitive ($a[$k]) {
            '--days' { $k++; if ($k -ge $a.Count -or $a[$k] -notmatch '^\d{1,9}$') { Stop-Certlook 'check: --days takes a number of days' }; $days = [int]$a[$k]; continue }
            '--name' { $k++; if ($k -ge $a.Count -or -not $a[$k]) { Stop-Certlook 'check: --name takes a host name or address' }; $name = $a[$k]; continue }
            '--pass-file' { $script:PassFile = Get-Value 'check' $a $k; $k++; continue }
            '-h' { Show-ShortUsage; throw [CertlookExit]::new(0) }
            '--help' { Show-Usage; throw [CertlookExit]::new(0) }
            { $_ -like '-?*' } { Stop-Certlook "check: unknown option $_" }
            default { if ($null -ne $src) { Stop-Certlook 'check: one SOURCE' }; $src = $_ }
        }
    }
    if ($null -eq $src) { Stop-Certlook 'check needs a SOURCE (certlook.ps1 -h)' }
    Import-Source $src
    if ($script:Certs.Count -eq 0) { Stop-Certlook "$($src): no certificate to check" }
    Set-ChainLinks
    $crit = 0; $warn = 0
    foreach ($f in (Get-Findings $days $name)) {
        $null = $f -match '^(\S+)\s+(\S+)\s+(.*)$'
        $lvl = $Matches[1]; $tag = $Matches[2]; $text = $Matches[3]
        if ($tag -eq 'chain') { $text = "Chain: $text" }
        '{0,-5} {1}' -f $lvl, $text
        if ($lvl -eq 'CRIT') { $crit++ } elseif ($lvl -eq 'WARN') { $warn++ }
    }
    if ($crit) { "== CRITICAL: $crit critical, $warn warning(s)"; throw [CertlookExit]::new(2) }
    elseif ($warn) { "== WARNING: $warn warning(s)"; throw [CertlookExit]::new(1) }
    else { '== OK' }
}

###############################################################################
# show
###############################################################################

function Get-Spki($k) { return [Convert]::ToBase64String($k.ExportSubjectPublicKeyInfo()) }
function Get-KeyMatches {
    $h = Get-Spki $script:Key; $r = @()
    for ($i = 1; $i -le $script:Certs.Count; $i++) { if ([Convert]::ToBase64String((C $i).PublicKey.ExportSubjectPublicKeyInfo()) -eq $h) { $r += $i } }
    return , $r
}

function Row([string]$k, [string]$v) { '  {0,-12} {1}' -f "$($k):", $v }
function Trunc([string]$s, [int]$n) { if ($s.Length -gt $n) { return $s.Substring(0, $n - 1) + '~' } return $s }

$EKU = @{
    '1.3.6.1.5.5.7.3.1' = 'TLS Web Server Authentication'; '1.3.6.1.5.5.7.3.2' = 'TLS Web Client Authentication'
    '1.3.6.1.5.5.7.3.3' = 'Code Signing'; '1.3.6.1.5.5.7.3.4' = 'E-mail Protection'
    '1.3.6.1.5.5.7.3.8' = 'Time Stamping'; '1.3.6.1.5.5.7.3.9' = 'OCSP Signing'
    '1.3.6.1.4.1.311.20.2.2' = 'Microsoft Smartcard Login'; '2.5.29.37.0' = 'Any Extended Key Usage'
}
# Get-Upn OTHERNAME - the user name of an Active Directory user, or nothing.
function Get-Upn([ReadOnlyMemory[byte]]$der) {
    $ctx = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
    $o = [System.Formats.Asn1.AsnReader]::new($der, [System.Formats.Asn1.AsnEncodingRules]::BER).ReadSequence($ctx)
    if ($o.ReadObjectIdentifier() -eq '1.3.6.1.4.1.311.20.2.3') {
        return $o.ReadSequence($ctx).ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::UTF8String)
    }
}
# Get-Names EXTENSION - every subject alternative name, as openssl writes
# them; of kinds .NET does not read, the kind.
function Get-Names($ext) {
    $r = @()
    $seq = [System.Formats.Asn1.AsnReader]::new($ext.RawData, [System.Formats.Asn1.AsnEncodingRules]::BER).ReadSequence()
    while ($seq.HasData) {
        $tag = $seq.PeekTag(); $n = $tag.TagValue
        if ($n -in 1, 2, 6) {
            $r += @{ 1 = 'email:'; 2 = 'DNS:'; 6 = 'URI:' }[$n] + $seq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::IA5String, $tag)
        } elseif ($n -eq 7) {
            $r += "IP Address:$([System.Net.IPAddress]::new($seq.ReadOctetString($tag)))"
        } elseif ($n -eq 0 -and ($o = $seq.PeekEncodedValue()) -and ($u = Get-Upn $o)) {
            [void]$seq.ReadEncodedValue(); $r += "othername: UPN::$u"
        } else {
            [void]$seq.ReadEncodedValue()
            $r += @{ 0 = 'othername'; 3 = 'X400Name'; 4 = 'DirName'; 5 = 'EdiPartyName'; 8 = 'Registered ID' }[$n] + ':<not shown>'
        }
    }
    return ($r -join ', ')
}
function Get-Usage($ext) {
    $u = ([X509KeyUsageExtension]$ext).KeyUsages.ToString()
    return ((($u -split ', ') | ForEach-Object { $_ -creplace '(?<=[a-z])(?=[A-Z])', ' ' }) -join ', ')
}

function Show-Overview {
    $n = $script:Certs.Count
    if ($n -gt 0) {
        ' {0,2}  {1,-12} {2,-10} {3,6}  {4,-34} {5,-28} {6}' -f '#', 'Type', 'Expires', 'Days', 'Subject', 'Issuer', 'Signed by'
        $ups = @()
        for ($i = 1; $i -le $n; $i++) {
            $c = C $i; $end = $c.NotAfter.ToUniversalTime()
            $days = [math]::Truncate(($end - [DateTime]::UtcNow).TotalDays)
            if ($end -le [DateTime]::UtcNow) { $days = 'EXPIRED' }
            $up = Get-Up $i; $ups += $up
            ' {0,2}  {1,-12} {2,-10} {3,6}  {4,-34} {5,-28} {6}' -f $i, (Get-Kind $i), $end.ToString('yyyy-MM-dd'), $days, (Trunc (SubjectCn $i) 34), (Trunc (IssuerCn $i) 28), $up
        }
        # One chain: where it starts and ends. A server: whether the name is
        # in its certificate, and what it sends that it should not.
        $c = Get-Chains
        $chain = if ($n -gt 1 -and $c.Count -eq 1) { $c[0] } else { '' }
        $notes = @()
        if ($script:RemoteHost) { $notes += Get-NameFinding $script:RemoteHost }
        $notes += @(Get-SentFindings)
        for ($i = 1; $i -le $n; $i++) { if ($script:Added.ContainsKey($i)) { $notes += "OK $($script:Added[$i])" } }
        if ($chain -or $notes) { '' }
        if ($chain) { " Chain: $chain" }
        foreach ($f in $notes) {
            $null = $f -match '^(\S+)\s+(\S+)\s+(.*)$'
            switch ($Matches[2]) {
                'name' { " Name: $($Matches[3])" }
                'fetched' { " Downloaded (--complete): $($Matches[3])" }
                'store' { " Added: $($Matches[3])" }
                default { " Note: $($Matches[3])" }
            }
        }
        if ($ups -contains 'trust store' -or $ups -contains 'missing') {
            ''
            if ($ups -contains 'trust store') { " trust store: its CA is not in this source, but in this computer's trust store ($(Get-StoreWhere))." }
            if ($ups -contains 'missing') {
                if (Test-HaveStore) { ' missing: its CA is neither in this source nor in this computer''s trust store: the chain is incomplete.' }
                else { ' missing: its CA is not in this source, and no trust store was found on this computer (set CERTLOOK_CAFILE to a PEM file of CA certificates).' }
                for ($i = 1; $i -le $n; $i++) {
                    if ($ups[$i - 1] -ne 'missing') { continue }
                    $u = Get-IssuerUrl (C $i)
                    if ($u) { "   The CA of $i ($(IssuerCn $i)) can be downloaded from $u$(if ($u -match '^https?://') { ' (--complete does it)' })" }
                }
            }
        }
        ''
    }
    Show-Extras
    if ($script:Public) { Show-Public }
    if ($n -gt 0) { ' Details: certlook show SOURCE N    Everything: certlook show SOURCE N --text' }
}

function Show-Extras {
    if ($script:CsrDer) {
        $req = [CertificateRequest]::LoadSigningRequest($script:CsrDer, [HashAlgorithmName]::SHA256, [CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions)
        " CSR: $($req.SubjectName.Name), $(Get-KeyInfo $req.PublicKey)"
        foreach ($e in $req.CertificateExtensions) { if ($e.Oid.Value -eq '2.5.29.17') { "      $(Get-Names $e)" } }
    }
    if ($script:Key) {
        $m = Get-KeyMatches
        $pk = [PublicKey]::CreateFromSubjectPublicKeyInfo($script:Key.ExportSubjectPublicKeyInfo(), [ref]0)
        $s = " Private key (not shown): $(Get-KeyInfo $pk), "
        $s += if ($m.Count) { "belongs to certificate $($m -join ', ')" } else { 'belongs to none of the certificates' }
        if ($script:CsrDer) {
            $req = [CertificateRequest]::LoadSigningRequest($script:CsrDer, [HashAlgorithmName]::SHA256, [CertificateRequestLoadOptions]::UnsafeLoadCertificateExtensions)
            $s += if ([Convert]::ToBase64String($req.PublicKey.ExportSubjectPublicKeyInfo()) -eq (Get-Spki $script:Key)) { ' and to the CSR' } else { '; not to the CSR' }
        }
        $s
    }
    if ($script:KeyEnc) { ' Private key (not shown): encrypted' }
}

function Show-One([int]$i) {
    $c = C $i; $now = [DateTime]::UtcNow
    $s = $c.NotBefore.ToUniversalTime(); $e = $c.NotAfter.ToUniversalTime()
    $state = if ($e -le $now) { 'EXPIRED' } elseif ($s -gt $now) { 'not valid yet' } else { "$([math]::Truncate(($e - $now).TotalDays)) days left" }
    "== Certificate $i of $($script:Certs.Count)"
    Row 'Subject' (Subject $i)
    Row 'Issuer' (Issuer $i)
    Row 'Type' (Get-Kind $i)
    $f = 'yyyy-MM-dd HH:mm:ss'; $inv = [Globalization.CultureInfo]::InvariantCulture    # ":" in every language
    Row 'Valid' "$($s.ToString($f, $inv)) to $($e.ToString($f, $inv)) UTC ($state)"
    $x = Get-Ext $c '2.5.29.17'; if ($x) { Row 'Names' (Get-Names $x) }
    Row 'Key' (Get-KeyInfo $c.PublicKey)
    $sa = $c.SignatureAlgorithm.FriendlyName; if (-not $sa) { $sa = $c.SignatureAlgorithm.Value }
    Row 'Signature' $sa
    $x = Get-Ext $c '2.5.29.15'; if ($x) { Row 'Key usage' (Get-Usage $x) }
    $x = Get-Ext $c '2.5.29.37'
    if ($x) {
        $u = foreach ($o in ([X509EnhancedKeyUsageExtension]$x).EnhancedKeyUsages) { if ($EKU[$o.Value]) { $EKU[$o.Value] } elseif ($o.FriendlyName) { $o.FriendlyName } else { $o.Value } }
        Row 'Ext. usage' ($u -join ', ')
    }
    Row 'Serial' $c.SerialNumber
    Row 'SHA-256' (Get-Fp $c 'SHA256')
    Row 'SHA-1' (Get-Fp $c 'SHA1')
    $p = $script:Parent[$i]
    if (Test-Root $i) { Row 'Signed by' "itself ($(if (Test-Ca $i) { 'root CA' } else { 'self-signed' }))" }
    elseif ($p -gt 0) { Row 'Signed by' "certificate $p ($(SubjectCn $p))" }
    elseif (Test-InStore $i) { Row 'Signed by' "$(IssuerCn $i): in this computer's trust store, not in this source ($(Get-StoreWhere))" }
    elseif (-not (Test-HaveStore)) { Row 'Signed by' "$(IssuerCn $i): missing, not in this source (no trust store found on this computer)" }
    else { Row 'Signed by' "$(IssuerCn $i): missing, neither in this source nor in this computer's trust store" }
    $u = Get-IssuerUrl $c; if ($u) { Row 'Issuer URL' $u }
    ''
}

function Get-Selection([string]$sel) {
    $n = $script:Certs.Count
    if ($sel -eq 'all') { return , @(1..$n) }
    $r = @()
    foreach ($t in ($sel -split '[,\s]+' | Where-Object { $_ })) {
        if ($t -notmatch '^\d+$' -or [int]$t -lt 1 -or [int]$t -gt $n) { Stop-Certlook "no certificate $t (there are $n)" }
        $r += [int]$t
    }
    return , $r
}

function Invoke-Show([string[]]$a) {
    $src = $null; $sel = $null; $mode = 'summary'
    for ($k = 0; $k -lt $a.Count; $k++) {
        switch -CaseSensitive ($a[$k]) {
            '--text' { $mode = 'text'; continue }
            '--pem' { $mode = 'pem'; continue }
            '--public' { $script:Public = $true; continue }
            '--complete' { $script:Complete = $true; continue }
            '--pass-file' { $script:PassFile = Get-Value 'show' $a $k; $k++; continue }
            '-h' { Show-ShortUsage; throw [CertlookExit]::new(0) }
            '--help' { Show-Usage; throw [CertlookExit]::new(0) }
            { $_ -like '-?*' } { Stop-Certlook "show: unknown option $_" }
            default {
                if ($null -eq $src) { $src = $_ } elseif ($null -eq $sel) { $sel = $_ }
                else { Stop-Certlook 'show: one SOURCE and one N (1,3 for several)' }
            }
        }
    }
    if ($null -eq $src) { [Console]::Error.WriteLine((Show-ShortUsage)); throw [CertlookExit]::new(2) }
    Import-Source $src
    Set-ChainLinks
    if ($script:Complete) { Complete-Chain }
    if (-not $sel -and $mode -eq 'summary') { Show-Overview; return }
    if (-not $sel) { $sel = 'all' }
    foreach ($i in (Get-Selection $sel)) {
        switch ($mode) {
            'text' {
                "== Certificate $i of $($script:Certs.Count)"
                (C $i).ToString($true)
                foreach ($e in (C $i).Extensions) {
                    $nm = $e.Oid.FriendlyName; if (-not $nm) { $nm = $e.Oid.Value }
                    "[$nm$(if ($e.Critical) { ', critical' })]"
                    '  ' + ($e.Format($true).TrimEnd() -replace "`r?`n", "`n  ")
                }
                ''
            }
            'pem' { "# $($i): $(SubjectCn $i)"; (C $i).ExportCertificatePem() }
            default { Show-One $i }
        }
    }
    if ($mode -eq 'summary') { Show-Extras }
}

###############################################################################
# save, split
###############################################################################

function Write-Bytes([string]$path, [byte[]]$b, [switch]$Private) {
    $full = Get-FullPath $path
    try {
        if ($Private -and -not $script:IsWin) {
            [IO.File]::WriteAllBytes($full, [byte[]]@())
            [IO.File]::SetUnixFileMode($full, [IO.UnixFileMode]'UserRead, UserWrite')
        }
        [IO.File]::WriteAllBytes($full, $b)
    } catch { Stop-Certlook "cannot write $path" }
}
function Write-Text([string]$path, [string]$t, [switch]$Private) {
    Write-Bytes $path ([Text.Encoding]::ASCII.GetBytes($t)) -Private:$Private
}

function New-Pfx([X509Certificate2[]]$list, $key, [string]$pw, [bool]$legacy, [string]$name) {
    $pbe = if ($legacy) { [PbeParameters]::new([PbeEncryptionAlgorithm]::TripleDes3KeyPkcs12, [HashAlgorithmName]::SHA1, 2048) }
           else { [PbeParameters]::new([PbeEncryptionAlgorithm]::Aes256Cbc, [HashAlgorithmName]::SHA256, 2048) }
    $id = [System.Security.Cryptography.Pkcs.Pkcs9LocalKeyId]::new($list[0].GetCertHash())
    $w = [System.Formats.Asn1.AsnWriter]::new([System.Formats.Asn1.AsnEncodingRules]::DER)
    $w.WriteCharacterString([System.Formats.Asn1.UniversalTagNumber]::BMPString, $name)
    $fn = [System.Security.Cryptography.Pkcs.Pkcs9AttributeObject]::new('1.2.840.113549.1.9.20', $w.Encode())
    $certs = [System.Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
    $first = $true
    foreach ($c in $list) {
        $bag = $certs.AddCertificate($c)
        if ($first) { [void]$bag.Attributes.Add($id); [void]$bag.Attributes.Add($fn); $first = $false }
    }
    $keys = [System.Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
    $kb = $keys.AddShroudedKey($key, $pw, $pbe); [void]$kb.Attributes.Add($id); [void]$kb.Attributes.Add($fn)
    $b = [System.Security.Cryptography.Pkcs.Pkcs12Builder]::new()
    $b.AddSafeContentsEncrypted($certs, $pw, $pbe)
    $b.AddSafeContentsUnencrypted($keys)
    $b.SealWithMac($pw, $(if ($legacy) { [HashAlgorithmName]::SHA1 } else { [HashAlgorithmName]::SHA256 }), 2048)
    Write-Output -NoEnumerate $b.Encode()
}

function Invoke-Save([string[]]$a) {
    $src = $null; $out = $null; $sel = ''; $fmt = ''; $noroot = $false; $keyf = ''; $legacy = $false; $force = $false
    for ($k = 0; $k -lt $a.Count; $k++) {
        switch -CaseSensitive ($a[$k]) {
            '-n' { $sel = Get-Value 'save' $a $k; $k++; continue }
            '-f' { $fmt = (Get-Value 'save' $a $k).ToLower(); $k++; continue }
            '--key' { $keyf = Get-Value 'save' $a $k; $k++; continue }
            '--no-root' { $noroot = $true; continue }
            '--legacy' { $legacy = $true; continue }
            '--force' { $force = $true; continue }
            '--complete' { $script:Complete = $true; continue }
            '--pass-file' { $script:PassFile = Get-Value 'save' $a $k; $k++; continue }
            '-h' { Show-ShortUsage; throw [CertlookExit]::new(0) }
            '--help' { Show-Usage; throw [CertlookExit]::new(0) }
            { $_ -like '-?*' } { Stop-Certlook "save: unknown option $_" }
            default { if ($null -eq $src) { $src = $_ } elseif ($null -eq $out) { $out = $_ } else { Stop-Certlook 'save: one SOURCE and one OUT' } }
        }
    }
    if (-not $src -or -not $out) { Stop-Certlook 'save needs SOURCE and OUT (certlook.ps1 -h)' }
    if (-not $fmt) {
        switch -Regex ($out.ToLower()) {
            '\.(pem|crt)$' { $fmt = 'pem'; break }
            '\.(cer|der)$' { $fmt = 'der'; break }
            '\.(p7b|p7c)$' { $fmt = 'p7b'; break }
            '\.(pfx|p12)$' { $fmt = 'pfx'; break }
            '\.key$' { $fmt = 'key'; break }
            default { Stop-Certlook "$($out): name the format with its extension or -f pem|der|p7b|pfx|key" }
        }
    }
    if ($fmt -notin 'pem', 'der', 'p7b', 'pfx', 'key') { Stop-Certlook "unknown format $fmt (pem, der, p7b, pfx, key)" }
    if (-not (Test-Path -PathType Container -LiteralPath (Split-Path (Get-FullPath $out)))) { Stop-Certlook "$($out): no such directory" }
    if (Test-Path -PathType Container -LiteralPath $out) { Stop-Certlook "$($out): is a directory" }
    if ((Test-Path -LiteralPath $out) -and -not $force) { Stop-Certlook "$out exists (--force to replace it)" }
    Import-Source $src
    if ($keyf) {
        if (-not (Test-Path -LiteralPath $keyf)) { Stop-Certlook "$($keyf): no such file" }
        $k = Read-Key (Get-Content -Raw -LiteralPath $keyf)
        if (-not $k) { Stop-Certlook "$($keyf): not a readable private key" }
        $script:Key = $k
    }
    Set-ChainLinks
    if ($script:Complete) {
        $n0 = $script:Certs.Count; Complete-Chain
        if ($script:Certs.Count -gt $n0) { Write-Note "downloaded $($script:Certs.Count - $n0) CA certificate(s) to complete the chain (--complete)" }
    }

    if ($fmt -eq 'key') {
        if (-not $script:Key) { Stop-Certlook "no unencrypted private key in $src" }
        Write-Text $out ($script:Key.ExportPkcs8PrivateKeyPem() + "`n") -Private
        Write-Note "saved $($out): the private key, unencrypted$(if (-not $script:IsWin) { ' (only you can read it)' })"
        return
    }
    if ($script:Certs.Count -eq 0 -and $script:CsrDer -and ($fmt -eq 'pem' -or $fmt -eq 'der')) {
        if ($fmt -eq 'der') { Write-Bytes $out $script:CsrDer } else { Write-Text $out ([string]::new([PemEncoding]::Write('CERTIFICATE REQUEST', $script:CsrDer)) + "`n") }
        Write-Note "saved $($out): the CSR"; return
    }
    if ($script:Certs.Count -eq 0) { Stop-Certlook "no certificate in $src" }
    $want = @()
    if ($fmt -eq 'pfx' -and -not $sel -and $script:Key) {
        # The chain of the certificate the key belongs to.
        $m = Get-KeyMatches; if ($m.Count -eq 0) { Stop-Certlook 'the private key belongs to none of the certificates' }
        $n = $m[0]; $want = @($n)
        while ($script:Parent[$n] -gt 0 -and $want -notcontains $script:Parent[$n]) { $n = $script:Parent[$n]; $want += $n }
    } elseif ($sel) { $want = Get-Selection $sel }
    $list = @()
    foreach ($n in (Get-Ordered $want)) {
        if ($noroot -and (Test-Root $n)) { continue }
        $list += $n
    }
    if ($list.Count -eq 0) { Stop-Certlook 'no certificate left to save' }
    $certs = [X509Certificate2[]]@($list | ForEach-Object { C $_ })
    $what = "$($list.Count) certificate(s): $((($list | ForEach-Object { SubjectCn $_ }) -join '; '))"

    switch ($fmt) {
        'pem' { Write-Text $out ((($certs | ForEach-Object { $_.ExportCertificatePem() }) -join "`n") + "`n") }
        'der' {
            if ($list.Count -ne 1) { Stop-Certlook 'DER holds one certificate: choose it with -n N (or save as .pem or .p7b)' }
            Write-Bytes $out $certs[0].RawData
        }
        'p7b' {
            $col = [X509Certificate2Collection]::new(); $col.AddRange($certs)
            Write-Bytes $out $col.Export([X509ContentType]::Pkcs7)
        }
        'pfx' {
            if (-not $script:Key) { Stop-Certlook 'PKCS#12 needs the private key: --key FILE' }
            if ([Convert]::ToBase64String($certs[0].PublicKey.ExportSubjectPublicKeyInfo()) -ne (Get-Spki $script:Key)) {
                Stop-Certlook "the private key does not belong to certificate $($list[0])"
            }
            $pw = Read-Password "Password for $(Split-Path -Leaf $out)" -Twice
            [byte[]]$pfx = New-Pfx $certs $script:Key $pw $legacy (SubjectCn $list[0])
            Write-Bytes $out $pfx -Private
            $what += ', with the private key'
        }
    }
    Write-Note "saved $out ($fmt): $what"
}

function Invoke-Split([string[]]$a) {
    $src = $null; $dir = $null; $under = $false; $sep = ' '
    for ($k = 0; $k -lt $a.Count; $k++) {
        switch -CaseSensitive ($a[$k]) {
            '--pass-file' { $script:PassFile = Get-Value 'split' $a $k; $k++; continue }
            { $_ -in '-u', '--underscores' } { $under = $true; $sep = '_'; continue }
            '-h' { Show-ShortUsage; throw [CertlookExit]::new(0) }
            '--help' { Show-Usage; throw [CertlookExit]::new(0) }
            { $_ -like '-?*' } { Stop-Certlook "split: unknown option $_" }
            default { if ($null -eq $src) { $src = $_ } elseif ($null -eq $dir) { $dir = $_ } else { Stop-Certlook 'split: one SOURCE and one DIR' } }
        }
    }
    if (-not $src) { Stop-Certlook 'split needs SOURCE (certlook.ps1 -h)' }
    if (-not $dir) { $dir = '.' }
    Import-Source $src
    if ($script:Certs.Count -eq 0) { Stop-Certlook "no certificate in $src" }
    try { New-Item -ItemType Directory -Force -Path $dir | Out-Null } catch { Stop-Certlook "cannot make $dir" }
    for ($i = 1; $i -le $script:Certs.Count; $i++) {
        $name = (SubjectCn $i) -replace '[/\\:*?"<>|]', '_'
        if ($under) { $name = $name -replace ' ', '_' }
        $f = Join-Path $dir "$name.pem"
        if (Test-Path -LiteralPath $f) {
            $old = [X509Certificate2Collection]::new(); try { $old.ImportFromPemFile((Get-FullPath $f)) } catch { }
            if ($old.Count -gt 0 -and $old[0].Thumbprint -eq (C $i).Thumbprint) { Write-Note "$($f): the same certificate is there already"; continue }
            $f = Join-Path $dir "$name$sep$(((Get-Fp (C $i) 'SHA256') -replace ':', '').Substring(0, 8)).pem"
        }
        Write-Text $f ((C $i).ExportCertificatePem() + "`n")
        $f
    }
}

###############################################################################

# Arguments: as given; PowerShell hands "2,3" over as an array.
$argv = @(foreach ($x in $args) { if ($x -is [array]) { ($x -join ',') } else { "$x" } })
$script:InputEnum = $input      # read only for the source "-"

$rc = 0
try {
    $cmd = if ($argv.Count) { $argv[0] } else { '' }
    $rest = @(if ($argv.Count -gt 1) { $argv[1..($argv.Count - 1)] })
    switch -CaseSensitive ($cmd) {
        '' { [Console]::Error.WriteLine((Show-ShortUsage)); $rc = 2; break }
        '-h' { Show-ShortUsage; break }
        '--help' { Show-Usage; break }
        { $_ -in '-V', '--version' } { "certlook $VERSION (PowerShell $($PSVersionTable.PSVersion), .NET $([Environment]::Version))"; break }
        'show' { Invoke-Show $rest; break }
        'save' { Invoke-Save $rest; break }
        'check' { Invoke-Check $rest; break }
        'split' { Invoke-Split $rest; break }
        default { Invoke-Show $argv }
    }
} catch [CertlookExit] {
    $rc = $_.Exception.Code
} catch {
    # Not foreseen: a line like the others, and for check the status 3.
    [Console]::Error.WriteLine("certlook: $($_.Exception.GetBaseException().Message)")
    $rc = $script:DieStatus
}
exit $rc
