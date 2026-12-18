BeforeAll {
    $source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../csa_lab/powershell/Start-CSASimple.ps1')
    $transport = [regex]::Match($source, "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@")
    if (-not $transport.Success) { throw 'Quick Run transport fixture could not locate the production C#.' }
    if (-not ('CSASimpleTransport' -as [type])) { Add-Type -TypeDefinition $transport.Groups[1].Value }

    # Public synthetic EC certificate with fixed UTC validity. The private key is absent.
    $der = [Convert]::FromBase64String('MIIBOzCB4qADAgECAgIWSjAKBggqhkjOPQQDAjAnMSUwIwYDVQQDDBxDU0EgU3ludGhldGljIFRMUyBSZWdyZXNzaW9uMB4XDTI1MDEwMTAwMDAwMFoXDTI1MDIwMTAwMDAwMFowJzElMCMGA1UEAwwcQ1NBIFN5bnRoZXRpYyBUTFMgUmVncmVzc2lvbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABE0EY+JDcmNxyB3PUYftutl1P/poyCD3VuqAfqNkPE7t/iwKmzn9AEYG2ajyjMPojgQdnYTOyNb5KGrS6X/yKaswCgYIKoZIzj0EAwIDSAAwRQIhAOEcuJx0U81vZikYE+rIiPliFhg1oRk1a+yd9RiB4i35AiBhWiGVDgCsHLJjZBNFohI2PdsKScQI+hNRKe1LD+jGQA==')
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $pin = 'sha256:' + [BitConverter]::ToString($hasher.ComputeHash($der)).Replace('-', '').ToLowerInvariant() }
    finally { $hasher.Dispose() }
}
AfterAll {
    if ($cert) { $cert.Dispose() }
}

Describe 'Quick Run transport trust and UTC validity' {
    It 'distinguishes not-yet-valid, current, and expired with the same correct pin' {
        $start = $cert.NotBefore.ToUniversalTime()
        $end = $cert.NotAfter.ToUniversalTime()
        [CSASimpleTransport]::CertificateFailure($cert, $pin, $start.AddSeconds(-1)) | Should -Be 'TLS_CERTIFICATE_NOT_YET_VALID'
        [CSASimpleTransport]::CertificateFailure($cert, $pin, $start) | Should -Be ''
        [CSASimpleTransport]::CertificateFailure($cert, $pin, $end) | Should -Be ''
        [CSASimpleTransport]::CertificateFailure($cert, $pin, $end.AddSeconds(1)) | Should -Be 'TLS_CERTIFICATE_EXPIRED'
    }

    It 'rejects the wrong pin even when the certificate is within its validity window' {
        [CSASimpleTransport]::CertificateFailure($cert, ('sha256:' + ('0' * 64)), $cert.NotBefore.ToUniversalTime()) |
            Should -Be 'TLS_PIN_MISMATCH'
    }

    It 'rejects a modified file before process launch' {
        $file = Join-Path $TestDrive 'modified.exe'
        [IO.File]::WriteAllText($file, 'Synthetic changed package')
        [CSASimpleTransport]::Run($file, ('sha256:' + ('0' * 64))) | Should -Not -Be 0
        [CSASimpleTransport]::Reason | Should -Be 'PACKAGE_HASH_MISMATCH'
        [CSASimpleTransport]::Stage | Should -Be 'PACKAGE_INTEGRITY'
    }
}
