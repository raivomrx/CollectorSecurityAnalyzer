param(
    [string]$ExportPath,
    [switch]$NoSubmit
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$packageRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$utf8 = [Text.UTF8Encoding]::new($false, $true)

function ConvertFrom-CSAJsonText {
    param([string]$Text)
    if ($Text.Length -gt 0 -and $Text[0] -eq [char]0xfeff) { $Text = $Text.Substring(1) }
    try {
        $document = ConvertFrom-Json -InputObject $Text -ErrorAction Stop
        if ($document -isnot [pscustomobject]) { throw 'Expected a JSON object.' }
        return $document
    } catch { throw 'CSA-COL-INVALID-JSON: Collector JSON could not be parsed.' }
}

function Read-CSAJsonUtf8 {
    param([string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    try { $jsonText = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) }
    catch [Text.DecoderFallbackException] { throw 'CSA-COL-INVALID-UTF8: Collector JSON is not valid UTF-8.' }
    ConvertFrom-CSAJsonText $jsonText
}

function Read-CSAResponseUtf8 {
    param([IO.Stream]$Stream)
    $reader = [IO.StreamReader]::new($Stream, [Text.UTF8Encoding]::new($false, $true), $false)
    try { return $reader.ReadToEnd() }
    catch [Text.DecoderFallbackException] { throw 'CSA-COL-INVALID-UTF8: Lab response is not valid UTF-8.' }
    finally { $reader.Dispose() }
}

function Get-CSASha256Bytes {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return "sha256:" + ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-CSASha256File {
    param([Parameter(Mandatory = $true)][string]$Path)
    Invoke-CSAFileLockRetry {
        $stream = [System.IO.File]::OpenRead($Path)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return "sha256:" + ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLowerInvariant()
        } finally {
            $sha.Dispose()
            $stream.Dispose()
        }
    }
}

function Invoke-CSAFileLockRetry {
    param([Parameter(Mandatory = $true)][scriptblock]$Operation)
    $delays = @(250, 500, 1000, 2000, 2000, 2000, 2000, 2000)
    for ($attempt = 0; ; $attempt++) {
        try { return (& $Operation) } catch {
            $cause = $_.Exception
            while ($null -ne $cause.InnerException) { $cause = $cause.InnerException }
            $nativeCode = $cause.HResult -band 0xffff
            if ($cause -isnot [System.IO.IOException] -or $nativeCode -notin @(32, 33)) { throw }
            if ($attempt -eq $delays.Count) {
                throw "CSA-COL-FILELOCK / TRANSIENT_FILE_LOCK: A Collector file remained locked after bounded retries. Endpoint security may still be scanning it. Retry the Collector shortly."
            }
            if ($attempt -eq 0) {
                Write-Host "TRANSIENT_FILE_LOCK: Endpoint security may be scanning a Collector file. Waiting..."
            }
            Start-Sleep -Milliseconds $delays[$attempt]
        }
    }
}

function ConvertTo-CSAOrderedObject {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $ordered = [ordered]@{}
        foreach ($key in @($Value.Keys | ForEach-Object { [string]$_ } | Sort-Object)) {
            $ordered[$key] = ConvertTo-CSAOrderedObject $Value[$key]
        }
        return $ordered
    }
    if ($Value -is [pscustomobject]) {
        $ordered = [ordered]@{}
        foreach ($property in @($Value.PSObject.Properties | Sort-Object Name)) {
            $ordered[$property.Name] = ConvertTo-CSAOrderedObject $property.Value
        }
        return $ordered
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @($Value | ForEach-Object { ConvertTo-CSAOrderedObject $_ })
        return ,$items
    }
    return $Value
}

function ConvertTo-CSACanonicalJson {
    param($Value)
    $normalized = ConvertTo-CSAOrderedObject $Value
    return (ConvertTo-Json -InputObject $normalized -Depth 24 -Compress)
}

function Write-CSACanonicalJson {
    param([string]$Path, $Value)
    [System.IO.File]::WriteAllText($Path, (ConvertTo-CSACanonicalJson $Value), $utf8)
}

function Resolve-CSAPackagePath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    if ([System.IO.Path]::IsPathRooted($RelativePath)) {
        throw "Trusted package contains an unsafe path."
    }
    foreach ($part in $RelativePath.Replace("\", "/").Split('/')) {
        if ([string]::IsNullOrWhiteSpace($part) -or $part -in @('.', '..') -or
            $part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
            $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])($|\.)') {
            throw "Trusted package contains an unsafe path."
        }
    }
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $packageRoot $RelativePath))
    if (-not $candidate.StartsWith($packageRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Trusted package path escapes the package root."
    }
    return $candidate
}

function Test-CSATrustedPackage {
    $manifestPath = Join-Path $packageRoot "trusted-manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Trusted package manifest is missing."
    }
    $manifest = Invoke-CSAFileLockRetry { Read-CSAJsonUtf8 $manifestPath }
    if ([string]$manifest.schemaVersion -ne '5.0' -or $null -eq $manifest.files -or $manifest.files -isnot [array]) {
        throw "Trusted package manifest is invalid."
    }
    $declared = @{}
    foreach ($file in @($manifest.files)) {
        if ($file -isnot [pscustomobject] -or $file.path -isnot [string] -or
            $file.sha256 -isnot [string] -or $file.sha256 -notmatch '\Asha256:[0-9a-f]{64}\z' -or
            ($file.size -isnot [int] -and $file.size -isnot [long]) -or [long]$file.size -lt 0) {
            throw "Trusted package file entry is invalid."
        }
        $relative = [string]$file.path
        if ($relative -eq 'trusted-manifest.json') { throw "Trusted package manifest cannot declare itself." }
        if ($declared.ContainsKey($relative)) { throw "Trusted package contains a duplicate path." }
        $declared[$relative] = Resolve-CSAPackagePath $relative
    }
    # Reject all malformed declarations before opening any declared file.
    foreach ($file in @($manifest.files)) {
        $path = $declared[[string]$file.path]
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Trusted package file is missing." }
        if ((Get-Item -LiteralPath $path).Length -ne [long]$file.size) { throw "Trusted package file size mismatch." }
        if ((Get-CSASha256File $path) -ne [string]$file.sha256) { throw "Trusted package digest mismatch." }
    }
    $actual = @(
        Get-ChildItem -LiteralPath $packageRoot -Recurse -File |
            Where-Object { $_.Name -ne "trusted-manifest.json" } |
            ForEach-Object { $_.FullName.Substring($packageRoot.Length + 1).Replace("\", "/") }
    )
    if (@($actual | Where-Object { -not $declared.ContainsKey($_) }).Count -gt 0 -or $actual.Count -ne $declared.Count) {
        throw "Trusted package contains an undeclared file."
    }
    Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1') -ErrorAction Stop
    $requiredSigner = ''
    if ($manifest.PSObject.Properties.Name -contains 'scriptSigning') {
        $requiredSigner = [string]$manifest.scriptSigning.thumbprint
        if ($requiredSigner -notmatch '\A[0-9A-Fa-f]{40}\z') { throw 'Trusted script signing metadata is invalid.' }
    }
    foreach ($file in @($manifest.files)) {
        if ([IO.Path]::GetExtension([string]$file.path) -in @('.ps1','.psm1')) {
            $guard = Invoke-CSAFileLockRetry { [IO.File]::Open($declared[[string]$file.path], [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read) }
            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $declared[[string]$file.path] -ErrorAction Stop
                $signatureClaimed = [IO.File]::ReadAllText($declared[[string]$file.path]) -match '(?m)^# SIG # Begin signature block\s*$'
            }
            finally { $guard.Dispose() }
            if ([string]$signature.Status -eq 'NotSigned' -and -not $requiredSigner -and -not $signatureClaimed) { continue }
            if ([string]$signature.Status -ne 'Valid' -or ($requiredSigner -and $signature.SignerCertificate.Thumbprint -ne $requiredSigner)) {
                throw 'CSA-COL-SIGNATURE: A Collector script signature is invalid or its required signer could not be verified.'
            }
        }
    }
    return $manifest
}

function Get-CSAPrivilegeContext {
    # Called only after trusted-package verification; both transports use General.
    Invoke-CSAFileLockRetry { Import-Module (Resolve-CSAPackagePath "collector/modules/General.psm1") -Force }
    Invoke-CSAFileLockRetry { Import-Module (Resolve-CSAPackagePath "collector/modules/Privacy.psm1") -Force }
    return Get-CSAExecutionTokenContext -PrivacyMode Standard
}

function New-CSATemporaryDirectory {
    param([Parameter(Mandatory = $true)][string]$SubmissionId)
    $root = Join-Path $env:TEMP "CSA"
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $path = Join-Path $root $SubmissionId
    if (Test-Path -LiteralPath $path) { throw "Unique Collector temporary directory already exists." }
    [System.IO.Directory]::CreateDirectory($path) | Out-Null
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & "$env:SystemRoot\System32\icacls.exe" `
        $path `
        /inheritance:r `
        /grant:r `
        "*$($currentSid):(OI)(CI)F" `
        "*S-1-5-18:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        throw "Unable to apply restrictive permissions to Collector temporary data."
    }
    return $path
}

function Test-CSASensitiveData {
    param($Value)
    $json = ConvertTo-CSACanonicalJson $Value
    $patterns = @(
        '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
        '(?i)"(password|passwd|cookie|accessToken|refreshToken|privateKey|recoveryKey|ntlmResponse|kerberosTicket)"\s*:'
    )
    foreach ($pattern in $patterns) {
        if ($json -match $pattern) { throw "Sensitive-data policy rejected the collected evidence." }
    }
}

function New-CSAArchive {
    param([string]$SourceDirectory, [string]$OutputPath)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $sourceItem = Get-Item -LiteralPath $SourceDirectory -ErrorAction Stop
    if (-not $sourceItem.PSIsContainer) {
        throw "Archive source must be a directory."
    }
    $sourceRoot = [System.IO.Path]::GetFullPath($sourceItem.FullName)
    $sourcePrefix = $sourceRoot + [System.IO.Path]::DirectorySeparatorChar
    $stream = [System.IO.File]::Open($OutputPath, [System.IO.FileMode]::CreateNew)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($file in @(Get-ChildItem -LiteralPath $sourceRoot -Recurse -File | Sort-Object FullName)) {
                $fullPath = [System.IO.Path]::GetFullPath($file.FullName)
                if (-not $fullPath.StartsWith($sourcePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    throw "Archive input escapes the source directory."
                }
                $name = $fullPath.Substring($sourcePrefix.Length).Replace("\", "/")
                if (
                    [string]::IsNullOrWhiteSpace($name) -or
                    $name.StartsWith("/") -or
                    $name -match '(^|/)\.\.(/|$)'
                ) {
                    throw "Archive entry path is unsafe."
                }
                $entry = $archive.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
                $input = [System.IO.File]::OpenRead($file.FullName)
                $output = $entry.Open()
                try { $input.CopyTo($output) } finally { $output.Dispose(); $input.Dispose() }
            }
        } finally {
            $archive.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function New-CSAEvidencePackage {
    param(
        $Configuration,
        $TrustedManifest,
        $Evidence,
        [string]$StagingDirectory,
        [string]$SubmissionId,
        [string]$Nonce
    )
    Test-CSASensitiveData $evidence
    Test-CSASensitiveData @($evidence.capabilityResults)
    $collectionLog = [ordered]@{
        schemaVersion = "5.0"
        events = @(
            [ordered]@{ event = "COLLECTION_STARTED"; timestamp = [string]$evidence.collectionStartedAt },
            [ordered]@{ event = "COLLECTION_COMPLETED"; timestamp = [string]$evidence.collectionCompletedAt }
        )
        errorCount = @($evidence.errors).Count
        endpointChangesPerformed = @()
        activeValidationPerformed = $false
    }
    $payload = Join-Path $StagingDirectory "payload"
    [System.IO.Directory]::CreateDirectory((Join-Path $payload "signatures")) | Out-Null
    Write-CSACanonicalJson (Join-Path $payload "evidence.json") $evidence
    Write-CSACanonicalJson (Join-Path $payload "capability-results.json") @($evidence.capabilityResults)
    Write-CSACanonicalJson (Join-Path $payload "collection-log.json") $collectionLog
    $files = @()
    foreach ($name in @("evidence.json", "capability-results.json", "collection-log.json")) {
        $path = Join-Path $payload $name
        $files += [ordered]@{ path = $name; sha256 = Get-CSASha256File $path; size = (Get-Item $path).Length }
    }
    $binding = [ordered]@{
        assessmentId = [string]$Configuration.assessmentId
        files = $files
        nonce = $Nonce
        sessionId = [string]$Configuration.sessionId
        submissionId = $SubmissionId
    }
    $packageDigest = Get-CSASha256Bytes ([Text.Encoding]::UTF8.GetBytes((ConvertTo-CSACanonicalJson $binding)))
    $integrity = [ordered]@{ binding = $binding; packageDigest = $packageDigest; schemaVersion = "5.0" }
    $integrityPath = Join-Path $payload "integrity.json"
    Write-CSACanonicalJson $integrityPath $integrity
    $signed = [ordered]@{
        nonce = $Nonce
        packageDigest = $packageDigest
        sessionId = [string]$Configuration.sessionId
        submissionId = $SubmissionId
    }
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = [Text.Encoding]::UTF8.GetBytes([string]$Configuration.enrollmentToken)
        $signatureBytes = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes((ConvertTo-CSACanonicalJson $signed)))
    } finally {
        $hmac.Dispose()
    }
    $signature = [ordered]@{
        algorithm = "HMAC-SHA256"
        keyId = ([string]$Configuration.enrollmentToken).Split(".")[0]
        signature = [Convert]::ToBase64String($signatureBytes)
        signed = $signed
    }
    $signaturePath = Join-Path $payload "signatures\submission.sig"
    Write-CSACanonicalJson $signaturePath $signature
    $machineGuid = $null
    try {
        $machineGuid = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop
    } catch {
        # Keep the existing hostname-derived identity on restricted systems.
    }
    $deviceId = Get-CSAPrivacyDeviceId -Hostname $env:COMPUTERNAME -Context $Configuration.privacyContext -MachineGuid $machineGuid
    $manifest = [ordered]@{
        assessmentId = [string]$Configuration.assessmentId
        collectionProfile = [string]$Configuration.collectionProfile
        collectionProfileDigest = [string]$Configuration.collectionProfileDigest
        collectorBuildDigest = [string]$TrustedManifest.collectorBuildDigest
        collectorBuildCommit = [string]$TrustedManifest.collectorBuildCommit
        collectorVersion = [string]$evidence.collectorVersion
        completedAt = [string]$evidence.collectionCompletedAt
        deviceId = $deviceId
        files = $files
        integrityDigest = Get-CSASha256File $integrityPath
        packageDigest = $packageDigest
        privilegeContext = [string]$evidence.privilegeContext.executionMode
        schemaVersion = "5.0"
        sessionId = [string]$Configuration.sessionId
        signatureDigest = Get-CSASha256File $signaturePath
        startedAt = [string]$evidence.collectionStartedAt
        submissionId = $SubmissionId
    }
    Write-CSACanonicalJson (Join-Path $payload "manifest.json") $manifest
    $archivePath = Join-Path $StagingDirectory "$SubmissionId.csa.zip"
    New-CSAArchive $payload $archivePath
    return [ordered]@{ path = $archivePath; digest = $packageDigest; manifest = $manifest; nonce = $Nonce }
}

function Invoke-CSAPinnedRequest {
    param(
        [string]$Uri,
        [string]$Method,
        [string]$ContentType,
        [byte[]]$Body,
        [hashtable]$Headers,
        [string]$Fingerprint
    )
    $target = [Uri]$Uri
    if ($target.Scheme -ne "https") { throw "SERVER_IDENTITY_VALIDATION_FAILED" }
    $expected = $Fingerprint.ToLowerInvariant()
    $previousProtocol = [System.Net.ServicePointManager]::SecurityProtocol
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    try {
        $validationCallback = {
            param($Sender, $Certificate, $Chain, $Errors)
            if ($null -eq $Certificate) { return $false }
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $actual = "sha256:" + (
                    [BitConverter]::ToString(
                        $sha.ComputeHash($Certificate.GetRawCertData())
                    )
                ).Replace("-", "").ToLowerInvariant()
                $now = [DateTime]::Now
                return (
                    $actual -eq $expected -and
                    $now -ge $Certificate.NotBefore -and
                    $now -le $Certificate.NotAfter
                )
            } catch {
                return $false
            } finally {
                $sha.Dispose()
            }
        }.GetNewClosure()
        $request = [System.Net.HttpWebRequest]::Create($target)
        $request.ServerCertificateValidationCallback = $validationCallback
        $request.Method = $Method
        $request.ContentType = $ContentType
        $request.Timeout = 60000
        $request.ReadWriteTimeout = 60000
        foreach ($name in $Headers.Keys) { $request.Headers[$name] = [string]$Headers[$name] }
        $request.ContentLength = $Body.Length
        $stream = $request.GetRequestStream()
        try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Dispose() }
        $response = $request.GetResponse()
        try {
            return Read-CSAResponseUtf8 ($response.GetResponseStream())
        } finally {
            $response.Dispose()
        }
    } catch {
        $webResponse = $null
        $exceptionCursor = $_.Exception
        while ($null -ne $exceptionCursor -and $null -eq $webResponse) {
            if ($exceptionCursor.PSObject.Properties.Name -contains "Response") {
                $webResponse = $exceptionCursor.Response
            }
            $exceptionCursor = $exceptionCursor.InnerException
        }
        if ($null -ne $webResponse) {
            try {
                $errorText = Read-CSAResponseUtf8 ($webResponse.GetResponseStream())
                $errorObject = ConvertFrom-CSAJsonText $errorText
                throw "CONSOLE_REJECTED $([string]$errorObject.error): $([string]$errorObject.message)"
            } finally {
                $webResponse.Dispose()
            }
        }
        if ($_.Exception.Message -match '(?i)trust|certificate|secure channel') {
            throw "SERVER_IDENTITY_VALIDATION_FAILED"
        }
        throw
    } finally {
        [System.Net.ServicePointManager]::SecurityProtocol = $previousProtocol
    }
}

function Protect-CSAOfflinePackage {
    param($Configuration, $Package, [string]$OutputPath)
    $publicKeyPath = Resolve-CSAPackagePath ([string]$Configuration.offlinePublicKey)
    $keyMaterial = New-Object byte[] 64
    $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($keyMaterial)
        $rng.GetBytes($iv)
    } finally {
        $rng.Dispose()
    }
    $aesKey = New-Object byte[] 32
    $hmacKey = New-Object byte[] 32
    [Array]::Copy($keyMaterial, 0, $aesKey, 0, 32)
    [Array]::Copy($keyMaterial, 32, $hmacKey, 0, 32)
    $inner = [ordered]@{
        archive = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes([string]$Package.path))
        enrollmentToken = [string]$Configuration.enrollmentToken
        nonce = [string]$Package.nonce
    }
    $plainBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-CSACanonicalJson $inner))
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $aesKey
        $aes.IV = $iv
        $encryptor = $aes.CreateEncryptor()
        try { $ciphertext = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length) }
        finally { $encryptor.Dispose() }
    } finally {
        $aes.Dispose()
    }
    $associated = [ordered]@{
        assessmentId = [string]$Configuration.assessmentId
        packageDigest = [string]$Package.digest
        sessionId = [string]$Configuration.sessionId
        submissionId = [string]$Package.manifest.submissionId
    }
    $associatedBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-CSACanonicalJson $associated))
    $macInput = New-Object byte[] ($associatedBytes.Length + $iv.Length + $ciphertext.Length)
    [Array]::Copy($associatedBytes, 0, $macInput, 0, $associatedBytes.Length)
    [Array]::Copy($iv, 0, $macInput, $associatedBytes.Length, $iv.Length)
    [Array]::Copy($ciphertext, 0, $macInput, $associatedBytes.Length + $iv.Length, $ciphertext.Length)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = $hmacKey
        $mac = $hmac.ComputeHash($macInput)
    } finally {
        $hmac.Dispose()
    }
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(3072)
    try {
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString([IO.File]::ReadAllText($publicKeyPath, $utf8))
        $wrappedKey = $rsa.Encrypt($keyMaterial, $true)
    } finally {
        $rsa.Dispose()
    }
    $envelope = [ordered]@{
        algorithm = "RSA-OAEP-SHA1+A256CBC-HS256"
        associatedData = $associated
        ciphertext = [Convert]::ToBase64String($ciphertext)
        iv = [Convert]::ToBase64String($iv)
        mac = [Convert]::ToBase64String($mac)
        schemaVersion = "5.0"
        wrappedKey = [Convert]::ToBase64String($wrappedKey)
    }
    $resolved = [System.IO.Path]::GetFullPath($OutputPath)
    if ([System.IO.Path]::GetExtension($resolved) -eq "") {
        [System.IO.Directory]::CreateDirectory($resolved) | Out-Null
        $resolved = Join-Path $resolved "$($Package.manifest.submissionId).csa"
    } else {
        [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($resolved)) | Out-Null
    }
    if (Test-Path -LiteralPath $resolved) { throw "Offline export target already exists." }
    Write-CSACanonicalJson $resolved $envelope
    Write-Host "Encrypted offline submission created: $resolved"
}

$temporaryDirectory = $null
$cleanupConfirmed = $false
$terminalError = $null
try {
    $phaseTimer = [Diagnostics.Stopwatch]::StartNew()
    $trustedManifest = Test-CSATrustedPackage
    Write-Host "CSA phase verify staged package: $($phaseTimer.ElapsedMilliseconds) ms"
    $configPath = Resolve-CSAPackagePath "session-config.json"
    $configuration = Invoke-CSAFileLockRetry { Read-CSAJsonUtf8 $configPath }
    if ([string]$configuration.collectorMode -ne "STANDARD_USER_COLLECTION") {
        throw "Collector package mode is not STANDARD_USER_COLLECTION."
    }
    if ([bool]$configuration.activeValidation) { throw "Active validation is forbidden in standard collection." }
    if ([Uri]$configuration.serverUrl -and ([Uri]$configuration.serverUrl).Scheme -ne "https") {
        throw "SERVER_IDENTITY_VALIDATION_FAILED"
    }
    if ((Get-Date).ToUniversalTime() -ge ([DateTimeOffset]::Parse([string]$configuration.expiresAt)).UtcDateTime) {
        throw "Collector package has expired."
    }
    $privilege = Get-CSAPrivilegeContext
    if ([bool]$privilege.isElevated -or [string]$privilege.executionMode -in @("ELEVATED_ADMINISTRATOR", "SYSTEM")) {
        throw "STANDARD_USER_COLLECTION refuses an elevated or SYSTEM process."
    }
    if ([string]$privilege.integrityLevel -ne "MEDIUM") {
        throw "STANDARD_USER_COLLECTION requires a medium-integrity process."
    }
    Write-Host "Assessment: session-bound CSA assessment"
    Write-Host "Assessment mode: Standard Privileges Assessment"
    Write-Host "Administrator rights required: NO"
    Write-Host "Active security testing: NO"
    Write-Host "Data destination: session-bound CSA Lab server (TLS pin enforced)"
    $submissionId = "SUB-" + [guid]::NewGuid().ToString("N")
    $temporaryDirectory = New-CSATemporaryDirectory $submissionId
    $evidencePath = Join-Path $temporaryDirectory "collector-evidence.json"
    $privacyContext = @{ assessmentId = [string]$configuration.privacyContext.assessmentId; key = [string]$configuration.privacyContext.key }
    $phaseTimer.Restart()
    & (Resolve-CSAPackagePath "collector\Collect-CSAWindowsEvidence.ps1") `
        -OutputPath $evidencePath `
        -PrivacyMode Standard `
        -CollectionMode STANDARD_USER_COLLECTION `
        -CapabilityRegistryPath (Resolve-CSAPackagePath "collector\collection-capabilities.json") `
        -CollectionProfilePath (Resolve-CSAPackagePath "collector\profiles\windows-standard-v1.json") `
        -CollectorBuildDigest ([string]$trustedManifest.collectorBuildDigest) `
        -CollectorBuildCommit ([string]$trustedManifest.collectorBuildCommit) `
        -PrivacyContext $privacyContext `
        -PrivacyPolicyPath (Resolve-CSAPackagePath ([string]$configuration.privacyPolicy))
    $evidence = Invoke-CSAFileLockRetry { Read-CSAJsonUtf8 $evidencePath }
    if ([bool]$evidence.privilegeContext.isElevated) {
        throw "Collected evidence unexpectedly reports an elevated context."
    }
    Write-Host "Collection completed"
    Write-Host "CSA phase collect: $($phaseTimer.ElapsedMilliseconds) ms"
    $phaseTimer.Restart()
    $nonce = $null
    $authorizationHeaders = @{ Authorization = "CSA-Enrollment $($configuration.enrollmentToken)" }
    $trustedEnvelopeProperty = $configuration.PSObject.Properties['trustedEnvelopeId']
    if ($null -ne $trustedEnvelopeProperty) {
        if ([string]$configuration.trustedEnvelopeId -notmatch '\A[A-Za-z0-9_-]{16,128}\z' -or
            [string]$configuration.trustedEnvelopeNonce -notmatch '\A[A-Za-z0-9_-]{16,128}\z') { throw 'CSA-TRUST-SESSION' }
        if ($env:CSA_EXECUTION_TRANSPORT -in @('EXE','QUICK_RUN_PROCESS_BYPASS','POWERSHELL_STANDARD_POLICY','STANDARD_POLICY')) {
            $authorizationHeaders['X-CSA-Execution-Transport'] = $env:CSA_EXECUTION_TRANSPORT
        }
        $authorizationHeaders['X-CSA-Envelope'] = [string]$configuration.trustedEnvelopeId
        $authorizationHeaders['X-CSA-Envelope-Nonce'] = [string]$configuration.trustedEnvelopeNonce
    }
    if (-not $NoSubmit) {
        $nonceBody = [Text.Encoding]::UTF8.GetBytes((ConvertTo-CSACanonicalJson ([ordered]@{ submissionId = $submissionId })))
        $nonceResponse = Invoke-CSAPinnedRequest `
            -Uri "$($configuration.serverUrl)/api/v1/nonce" `
            -Method "POST" `
            -ContentType "application/json" `
            -Body $nonceBody `
            -Headers $authorizationHeaders `
            -Fingerprint ([string]$configuration.serverCertificateFingerprint)
        $nonce = [string]((ConvertFrom-CSAJsonText $nonceResponse).nonce)
    } else {
        $nonce = if ($null -ne $trustedEnvelopeProperty) { "trusted:" + [string]$configuration.trustedEnvelopeNonce }
                 else { "offline:" + [guid]::NewGuid().ToString("N") }
    }
    if ([string]::IsNullOrWhiteSpace($nonce)) { throw "Submission nonce was not issued." }
    $package = New-CSAEvidencePackage $configuration $trustedManifest $evidence $temporaryDirectory $submissionId $nonce
    if ($NoSubmit) {
        if ([string]::IsNullOrWhiteSpace($ExportPath)) { throw "Offline export path is required with -NoSubmit." }
        Protect-CSAOfflinePackage $configuration $package $ExportPath
    } else {
        $archiveBytes = [System.IO.File]::ReadAllBytes([string]$package.path)
        $receiptText = Invoke-CSAPinnedRequest `
            -Uri "$($configuration.serverUrl)/api/v1/submissions/$submissionId" `
            -Method "POST" `
            -ContentType "application/vnd.csa.submission+zip" `
            -Body $archiveBytes `
            -Headers @{
                Authorization = "CSA-Enrollment $($configuration.enrollmentToken)"
                "X-CSA-Nonce" = $nonce
            } `
            -Fingerprint ([string]$configuration.serverCertificateFingerprint)
        $receipt = ConvertFrom-CSAJsonText $receiptText
        if (
            [string]$receipt.submissionId -ne $submissionId -or
            [string]$receipt.packageDigest -ne [string]$package.digest -or
            [string]$receipt.validationStatus -ne "ACCEPTED"
        ) {
            throw "Server receipt binding is invalid."
        }
        Write-Host "Submission accepted"
        Write-Host "CSA phase submit: $($phaseTimer.ElapsedMilliseconds) ms"
        Write-Host "Receipt ID: $($receipt.serverReceiptId)"
    }
} catch [Management.Automation.PSSecurityException] {
    $terminalError = 'COLLECTOR_POLICY_BLOCKED: Windows policy blocked the Collector. Contact the assessor for an approved transport.'
} catch {
    $terminalError = [string]$_.Exception.Message
} finally {
    if ($null -ne $temporaryDirectory -and (Test-Path -LiteralPath $temporaryDirectory)) {
        Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
        $cleanupConfirmed = -not (Test-Path -LiteralPath $temporaryDirectory)
    } else {
        $cleanupConfirmed = $true
    }
    Write-Host "Local temporary data removed: $(if ($cleanupConfirmed) { 'YES' } else { 'NO' })"
}
if ($null -ne $terminalError) {
    [Console]::Error.WriteLine("CSA Collector failed: $terminalError")
    if ($terminalError.StartsWith('COLLECTOR_PRIVACY_TRANSFORM_FAILED:')) { exit 12 }
    if ($terminalError.StartsWith('COLLECTOR_POLICY_BLOCKED:')) { exit 13 }
    exit 1
}
