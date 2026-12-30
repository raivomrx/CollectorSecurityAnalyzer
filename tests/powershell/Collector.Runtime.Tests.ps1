BeforeAll {
    $collectorRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\collector\windows")).Path
    $moduleRoot = Join-Path $collectorRoot "modules"
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $collectorRoot "evidence-manifest.json") | ConvertFrom-Json
    Import-Module (Join-Path $moduleRoot "General.psm1") -Force

    function Resolve-TestModuleResult {
        param([string]$Module, $Result)

        $manifestModule = @($manifest.modules | Where-Object { $_.module -eq $Module })[0]
        Resolve-CSAModuleEvidence -Result $Result -ManifestModule $manifestModule
    }
}

Describe "CSA Windows Collector runtime evidence contracts" {
    Context "Defender" {
        It "decodes the production Security Center signature status for every antivirus provider" {
            Import-Module (Join-Path $moduleRoot "SecurityCenter.psm1") -Force
            InModuleScope SecurityCenter { Initialize-CSASecurityCenter }
            [CSA.SecurityCenterAntivirus]::SignatureName(0) | Should -Be "OUT_OF_DATE"
            [CSA.SecurityCenterAntivirus]::SignatureName(1) | Should -Be "UP_TO_DATE"
            [CSA.SecurityCenterAntivirus]::SignatureName(2) | Should -Be "UNKNOWN"
            [CSA.SecurityCenterAntivirus]::SignatureName(-1) | Should -Be "UNKNOWN"
        }

        It "preserves missing properties and explicit false separately" {
            Import-Module (Join-Path $moduleRoot "Defender.psm1") -Force
            Mock Get-CSARegisteredAntivirusProducts { @() } -ModuleName Defender
            Mock Get-MpComputerStatus { [pscustomobject]@{
                AMServiceEnabled = $true; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true
                IoavProtectionEnabled = $false
            } } -ModuleName Defender
            Mock Get-MpPreference { [pscustomobject]@{ EnableNetworkProtection = 2 } } -ModuleName Defender
            $settings = (Get-CSADefenderEvidence).Settings
            $behavior = $settings | Where-Object settingId -eq "DEFENDER_BEHAVIOR_MONITORING_ENABLED"
            $ioav = $settings | Where-Object settingId -eq "DEFENDER_IOAV_PROTECTION_ENABLED"
            $network = $settings | Where-Object settingId -eq "DEFENDER_NETWORK_PROTECTION_ENABLED"
            $behavior.effectiveValue | Should -BeNullOrEmpty
            $behavior.collectionStatus | Should -Be "PARTIAL"
            $ioav.effectiveValue | Should -BeFalse
            $ioav.collectionStatus | Should -Be "SUCCESS"
            $network.effectiveValue | Should -BeNullOrEmpty
        }
        It "collects all canonical settings and suppresses exclusion details" {
            Import-Module (Join-Path $moduleRoot "Defender.psm1") -Force
            Mock Get-CSARegisteredAntivirusProducts {
                [ordered]@{ name = "Microsoft Defender Antivirus"; state = "ON"; signatureStatus = "UP_TO_DATE" }
            } -ModuleName Defender
            Mock Get-MpComputerStatus {
                [pscustomobject]@{
                    AMServiceEnabled = $true; AntivirusEnabled = $true
                    AMRunningMode = "Normal"
                    AMProductVersion = "4.18.26080.5"
                    AMEngineVersion = "1.1.26080.2"
                    RealTimeProtectionEnabled = $true; BehaviorMonitorEnabled = $true
                    IoavProtectionEnabled = $true; IsTamperProtected = $true
                    AntivirusSignatureVersion = "1.2.3.4"
                    AntivirusSignatureLastUpdated = (Get-Date).AddDays(-2)
                    FullScanEndTime = (Get-Date).AddDays(-4)
                    QuickScanEndTime = (Get-Date).AddHours(-3)
                }
            } -ModuleName Defender
            Mock Get-MpPreference {
                [pscustomobject]@{
                    DisableScriptScanning = $false; EnableNetworkProtection = 1
                    EnableControlledFolderAccess = 1; MAPSReporting = 2
                    SubmitSamplesConsent = 1; PUAProtection = 1
                    ExclusionPath = @("C:\Sensitive\Client"); ExclusionExtension = @("tmp")
                    ExclusionProcess = @("tool.exe")
                }
            } -ModuleName Defender

            $result = Resolve-TestModuleResult "Defender" (Get-CSADefenderEvidence -PrivacyMode Strict)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 22
            $result.ExpectedEvidenceCount | Should -Be 22
            $result.CollectedEvidenceCount | Should -Be 22
            ($result.Settings | ConvertTo-Json -Depth 8) | Should -Not -Match 'Sensitive|Client'
            @($result.Settings | Where-Object { $_.settingId -eq "DEFENDER_SIGNATURE_AGE_DAYS" }).Count | Should -Be 1
            @($result.Settings | Where-Object { $_.settingId -eq "DEFENDER_PRODUCT_VERSION" -and $_.effectiveValue -eq "4.18.26080.5" }).Count | Should -Be 1
            @($result.Settings | Where-Object { $_.settingId -eq "DEFENDER_ENGINE_VERSION" -and $_.effectiveValue -eq "1.1.26080.2" }).Count | Should -Be 1
            @($result.Settings | Where-Object { $_.settingId -eq "DEFENDER_EXCLUSION_COUNT" }).Count | Should -Be 1
            @($result.Settings | Where-Object { $_.settingId -eq "ANTIVIRUS_REGISTERED_PRODUCTS" -and $_.collectionStatus -eq "SUCCESS" }).Count | Should -Be 1
        }

        It "retains Security Center AV evidence when Defender cmdlets are denied" {
            Import-Module (Join-Path $moduleRoot "Defender.psm1") -Force
            Mock Get-CSARegisteredAntivirusProducts {
                [ordered]@{ name = "Test Third-Party AV"; state = "ON"; signatureStatus = "UP_TO_DATE" }
            } -ModuleName Defender
            Mock Get-MpComputerStatus { throw [System.UnauthorizedAccessException]::new("Access denied") } -ModuleName Defender
            Mock Get-MpPreference { throw [System.UnauthorizedAccessException]::new("Access denied") } -ModuleName Defender

            $result = Get-CSADefenderEvidence
            $result.Status | Should -Be "PARTIAL"
            @($result.Settings | Where-Object { $_.settingId -eq "ANTIVIRUS_REGISTERED_PRODUCTS" -and $_.collectionStatus -eq "SUCCESS" }).Count | Should -Be 1
            @($result.Settings | Where-Object { $_.settingId -eq "DEFENDER_ENABLED" }).Count | Should -Be 0
        }
    }

    It "retains successful uninstall scopes following a registry error" {
        $inventoryErrors = New-Object System.Collections.Generic.List[object]
        $items = @(Get-CSAInstalledSoftware -CollectionErrors $inventoryErrors -RegistryReader {
            param($path)
            if ($path -like "*WOW6432Node*") { throw [System.UnauthorizedAccessException]::new("Synthetic denied scope") }
            [pscustomobject]@{ DisplayName = "Synthetic software"; DisplayVersion = "1.2.3" }
        })
        $items.Count | Should -Be 2
        $inventoryErrors.Count | Should -Be 1
        $inventoryErrors[0].errorCode | Should -Be "CSA-COLLECT-SOFTWARE"
        $inventoryErrors[0].status | Should -Be "ACCESS_DENIED"
    }

    Context "Firewall" {
        BeforeAll {
            Get-Module Firewall -All | Remove-Module -Force -ErrorAction SilentlyContinue
            Import-Module (Join-Path $moduleRoot "Firewall.psm1") -Force
        }

        BeforeEach {
            Mock Get-Service { [pscustomobject]@{ StartType = "Automatic" } } -ModuleName Firewall
            Mock Get-NetConnectionProfile { @([pscustomobject]@{ NetworkCategory = "Private" }) } -ModuleName Firewall
        }

        It "uses three runtime profiles and 40 evidence units" {
            Mock Get-NetFirewallProfile { @(
                [pscustomobject]@{ Name="Domain"; Enabled=$true; DefaultInboundAction="Block"; DefaultOutboundAction="Allow"; NotifyOnListen=$true; AllowInboundRules=$true; AllowLocalFirewallRules=$true; AllowLocalIPsecRules=$true; LogAllowed=$true; LogBlocked=$true; LogIgnored=$false; LogFileName="C:\Windows\pfirewall.log"; LogMaxSizeKilobytes=4096 },
                [pscustomobject]@{ Name="Private"; Enabled=$true; DefaultInboundAction="Block"; DefaultOutboundAction="Allow"; NotifyOnListen=$true; AllowInboundRules=$true; AllowLocalFirewallRules=$true; AllowLocalIPsecRules=$true; LogAllowed=$true; LogBlocked=$true; LogIgnored=$false; LogFileName="C:\Windows\pfirewall.log"; LogMaxSizeKilobytes=4096 },
                [pscustomobject]@{ Name="Public"; Enabled=$false; DefaultInboundAction="Block"; DefaultOutboundAction="Allow"; NotifyOnListen=$true; AllowInboundRules=$true; AllowLocalFirewallRules=$true; AllowLocalIPsecRules=$true; LogAllowed=$true; LogBlocked=$true; LogIgnored=$false; LogFileName="C:\Windows\pfirewall.log"; LogMaxSizeKilobytes=4096 }
            ) } -ModuleName Firewall

            $result = Resolve-TestModuleResult "Firewall" (Get-CSAFirewallEvidence -PrivacyMode Strict)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 40
            $result.ExpectedEvidenceCount | Should -Be 40
            $result.CollectedEvidenceCount | Should -Be 40
            @($result.Settings | Where-Object { $_.settingId -eq "WINDOWS_FIREWALL_PUBLIC_ENABLED" -and $_.effectiveValue -eq $false }).Count | Should -Be 1
        }

        It "marks a missing standard profile as PARTIAL" {
            Mock Get-NetFirewallProfile { @(
                [pscustomobject]@{ Name="Domain"; Enabled=$true; DefaultInboundAction="Block"; DefaultOutboundAction="Allow"; NotifyOnListen=$true; AllowInboundRules=$true; AllowLocalFirewallRules=$true; AllowLocalIPsecRules=$true; LogAllowed=$true; LogBlocked=$true; LogIgnored=$false; LogFileName="x"; LogMaxSizeKilobytes=4096 },
                [pscustomobject]@{ Name="Private"; Enabled=$true; DefaultInboundAction="Block"; DefaultOutboundAction="Allow"; NotifyOnListen=$true; AllowInboundRules=$true; AllowLocalFirewallRules=$true; AllowLocalIPsecRules=$true; LogAllowed=$true; LogBlocked=$true; LogIgnored=$false; LogFileName="x"; LogMaxSizeKilobytes=4096 }
            ) } -ModuleName Firewall

            $result = Resolve-TestModuleResult "Firewall" (Get-CSAFirewallEvidence)
            $result.Status | Should -Be "PARTIAL"
            $result.ExpectedEvidenceCount | Should -Be 40
            $result.CollectedEvidenceCount | Should -Be 28
        }
    }

    Context "Updates" {
        It "returns all 20 settings without a false PARTIAL result" {
            Import-Module (Join-Path $moduleRoot "Updates.psm1") -Force
            Mock New-Object {
                [pscustomobject]@{ Results = [pscustomobject]@{
                    LastSearchSuccessDate = (Get-Date).AddDays(-1)
                    LastInstallationSuccessDate = (Get-Date).AddDays(-2)
                } }
            } -ModuleName Updates -ParameterFilter { $ComObject -eq "Microsoft.Update.AutoUpdate" }
            Mock Test-Path { $false } -ModuleName Updates
            Mock Get-Service { [pscustomobject]@{ StartType = "Manual" } } -ModuleName Updates
            Mock Get-CSARegistryValue { $DefaultValue } -ModuleName Updates

            $result = Resolve-TestModuleResult "Updates" (Get-CSAUpdatesEvidence)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 20
            $result.ExpectedEvidenceCount | Should -Be 16
            $result.CollectedEvidenceCount | Should -Be 16
        }
    }

    Context "Device Guard" {
        BeforeAll {
            Get-Module DeviceGuard -All | Remove-Module -Force -ErrorAction SilentlyContinue
            Import-Module (Join-Path $moduleRoot "DeviceGuard.psm1") -Force
        }

        BeforeEach {
            Mock Get-CimInstance {
                if ($ClassName -eq "Win32_Tpm") {
                    return [pscustomobject]@{ SpecVersion = "2.0" }
                }
                [pscustomobject]@{
                    SecurityServicesConfigured = @(1,2,3)
                    SecurityServicesRunning = @(1,2,3)
                    VirtualizationBasedSecurityStatus = 2
                }
            } -ModuleName DeviceGuard
        }

        It "collects all 12 declared settings" {
            Mock Confirm-SecureBootUEFI { $true } -ModuleName DeviceGuard
            Mock Get-Tpm { [pscustomobject]@{ TpmPresent=$true; TpmReady=$true; TpmEnabled=$true; TpmActivated=$true } } -ModuleName DeviceGuard

            $result = Resolve-TestModuleResult "DeviceGuard" (Get-CSADeviceGuardEvidence)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 12
            $result.ExpectedEvidenceCount | Should -Be 12
            $result.CollectedMandatoryEvidenceCount | Should -Be 5
        }

        It "normalizes TPM present and ready as reliable success" {
            $tpm = { [pscustomobject]@{
                TpmPresent=$true; TpmReady=$true
                TpmEnabled=$true; TpmActivated=$true
            } }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            $ready = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_READY"
            })[0]
            $ready.collectionStatus | Should -Be "SUCCESS"
            $ready.effectiveValue | Should -BeTrue
        }

        It "preserves TPM present but not ready as reliable false" {
            $tpm = { [pscustomobject]@{
                TpmPresent=$true; TpmReady=$false
                TpmEnabled=$true; TpmActivated=$true
            } }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            $present = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_PRESENT"
            })[0]
            $ready = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_READY"
            })[0]
            $present.effectiveValue | Should -BeTrue
            $ready.collectionStatus | Should -Be "SUCCESS"
            $ready.effectiveValue | Should -BeFalse
        }

        It "preserves a reliable absent TPM result" {
            $tpm = { [pscustomobject]@{
                TpmPresent=$false; TpmReady=$false
                TpmEnabled=$false; TpmActivated=$false
            } }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            $present = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_PRESENT"
            })[0]
            $present.collectionStatus | Should -Be "SUCCESS"
            $present.effectiveValue | Should -BeFalse
        }

        It "does not turn TPM provider access denied into false" {
            $tpm = {
                throw (New-Object System.UnauthorizedAccessException "denied")
            }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            $ready = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_READY"
            })[0]
            $ready.collectionStatus | Should -Be "ACCESS_DENIED"
            $null -eq $ready.effectiveValue | Should -BeTrue
        }

        It "marks incomplete TPM provider output as partial" {
            $tpm = { [pscustomobject]@{
                TpmPresent=$true; TpmReady=$true
                TpmEnabled=$null; TpmActivated=$null
            } }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_READY"
            })[0].collectionStatus | Should -Be "SUCCESS"
            @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_ENABLED"
            })[0].collectionStatus | Should -Be "PARTIAL"
        }

        It "marks malformed TPM provider output as partial" {
            $tpm = { [pscustomobject]@{
                TpmPresent="maybe"; TpmReady="unknown"
                TpmEnabled=2; TpmActivated=@()
            } }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm
            @($result.Settings | Where-Object {
                $_.settingId -like "TPM_*" -and
                $_.settingId -ne "TPM_SPEC_VERSION"
            } | Where-Object {
                $_.collectionStatus -eq "PARTIAL"
            }).Count | Should -Be 4
        }

        It "uses tpmtool when medium-integrity Get-Tpm returns all false" {
            $tpm = { [pscustomobject]@{
                TpmPresent=$false; TpmReady=$false
                TpmEnabled=$false; TpmActivated=$false
            } }
            $fallback = {
                @("TPM Present: True", "TPM Ready for Storage: True")
            }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider { $true } `
                -TpmProvider $tpm `
                -TpmFallbackProvider $fallback
            $ready = @($result.Settings | Where-Object {
                $_.settingId -eq "TPM_READY"
            })[0]
            $ready.collectionStatus | Should -Be "SUCCESS"
            $ready.effectiveValue | Should -BeTrue
            $ready.provider | Should -Be "tpmtool.exe"
        }

        It "does not use registry to override unsupported Secure Boot" {
            $secureBoot = { throw "Secure Boot is not supported" }
            $result = Get-CSADeviceGuardEvidence `
                -SecureBootProvider $secureBoot `
                -SecureBootRegistryProvider { $true } `
                -TpmProvider { [pscustomobject]@{
                    TpmPresent=$true; TpmReady=$true
                    TpmEnabled=$true; TpmActivated=$true
                } }
            $setting = @($result.Settings | Where-Object {
                $_.settingId -eq "SECURE_BOOT_ENABLED"
            })[0]
            $setting.collectionStatus | Should -Be "NOT_SUPPORTED"
            $null -eq $setting.effectiveValue | Should -BeTrue
        }
    }

    Context "Remote Access" {
        It "collects all 15 settings and resolves the canonical alias once" {
            Import-Module (Join-Path $moduleRoot "RemoteAccess.psm1") -Force
            Mock Get-CSARegistryValue { $DefaultValue } -ModuleName RemoteAccess
            Mock Get-Service { [pscustomobject]@{ StartType = "Disabled" } } -ModuleName RemoteAccess
            Mock Test-Path { $false } -ModuleName RemoteAccess
            Mock Get-ItemProperty { @() } -ModuleName RemoteAccess

            $result = Resolve-TestModuleResult "RemoteAccess" (Get-CSARemoteAccessEvidence)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 15
            $result.ExpectedEvidenceCount | Should -Be 14
            $result.CollectedEvidenceCount | Should -Be 13
        }
    }

    Context "BitLocker" {
        BeforeAll {
            Get-Module BitLocker -All | Remove-Module -Force -ErrorAction SilentlyContinue
            Import-Module (Join-Path $moduleRoot "BitLocker.psm1") -Force
        }

        It "counts one operating-system volume as eight canonical units" {
            $provider = { @([pscustomobject]@{ MountPoint="C:"; VolumeType="OperatingSystem"; ProtectionStatus="On"; EncryptionPercentage=100; EncryptionMethod="XtsAes256"; LockStatus="Unlocked"; AutoUnlockEnabled=$false; KeyProtector=@([pscustomobject]@{KeyProtectorType="Tpm"}) }) }
            $result = Resolve-TestModuleResult "BitLocker" (Get-CSABitLockerEvidence -VolumeProvider $provider -BitLockerSupported $true)
            $result.Status | Should -Be "SUCCESS"
            $result.Settings.Count | Should -Be 9
            $result.ExpectedEvidenceCount | Should -Be 8
            $result.CollectedEvidenceCount | Should -Be 8
        }

        It "preserves explicitly disabled OS protection through JSON evidence" {
            $provider = { @([pscustomobject]@{ MountPoint="C:"; VolumeType="OperatingSystem"; ProtectionStatus="Off"; EncryptionPercentage=0; EncryptionMethod="None"; LockStatus="Unlocked"; AutoUnlockEnabled=$false; KeyProtector=@() }) }
            $result = Get-CSABitLockerEvidence -VolumeProvider $provider -BitLockerSupported $true
            $roundtrip = $result | ConvertTo-Json -Depth 15 | ConvertFrom-Json
            $setting = @($roundtrip.Settings | Where-Object settingId -eq "BITLOCKER_OS_PROTECTION")[0]
            $setting.collectionStatus | Should -Be "SUCCESS"
            $setting.effectiveValue | Should -BeFalse
            $setting.metadata.protectionEnabled | Should -BeFalse
        }

        It "does not coerce an unknown native status to disabled" {
            $provider = { @([pscustomobject]@{ MountPoint="C:"; VolumeType="OperatingSystem"; ProtectionStatus="Unknown"; EncryptionPercentage=$null; EncryptionMethod=""; LockStatus="Unknown"; AutoUnlockEnabled=$false; KeyProtector=@() }) }
            $result = Get-CSABitLockerEvidence -VolumeProvider $provider -BitLockerSupported $true
            $setting = @($result.Settings | Where-Object settingId -eq "BITLOCKER_OS_PROTECTION")[0]
            $setting.collectionStatus | Should -Be "PARTIAL"
            ($null -eq $setting.effectiveValue) | Should -BeTrue
            ($null -eq $setting.metadata.protectionEnabled) | Should -BeTrue
        }

        It "preserves Shell protection-off indication after access denial" {
            $primary = { throw (New-Object System.UnauthorizedAccessException "denied") }
            $shell = { @(ConvertFrom-CSAShellBitLockerValue -RawValue 2) }
            $result = Get-CSABitLockerEvidence -VolumeProvider $primary -BitLockerSupported $true -ShellProvider $shell
            $setting = @($result.Settings | Where-Object settingId -eq "BITLOCKER_OS_PROTECTION")[0]
            $setting.collectionStatus | Should -Be "PARTIAL"
            $setting.effectiveValue | Should -BeNullOrEmpty
            $setting.metadata.rawEvidence.value | Should -Be 2
            $setting.metadata.fallbacksAttempted[0].status | Should -Be "ACCESS_DENIED"
        }

        It "expands cardinality for an OS and a data volume" {
            $provider = { @(
                [pscustomobject]@{ MountPoint="C:"; VolumeType="OperatingSystem"; ProtectionStatus="On"; EncryptionPercentage=100; EncryptionMethod="XtsAes256"; LockStatus="Unlocked"; AutoUnlockEnabled=$false; KeyProtector=@() },
                [pscustomobject]@{ MountPoint="D:"; VolumeType="FixedData"; ProtectionStatus="Off"; EncryptionPercentage=0; EncryptionMethod="None"; LockStatus="Unlocked"; AutoUnlockEnabled=$false; KeyProtector=@() }
            ) }
            $result = Resolve-TestModuleResult "BitLocker" (Get-CSABitLockerEvidence -VolumeProvider $provider -BitLockerSupported $true)
            $result.Settings.Count | Should -Be 17
            $result.ExpectedEvidenceCount | Should -Be 16
            $result.CollectedEvidenceCount | Should -Be 16
        }

        It "retains unknown OS protection when no provider enumerates volumes" {
            $result = Resolve-TestModuleResult "BitLocker" (Get-CSABitLockerEvidence -VolumeProvider { @() } -BitLockerSupported $true)
            $result.Status | Should -Be "NOT_AVAILABLE"
            $result.ExpectedEvidenceCount | Should -Be 8
            $result.CollectedEvidenceCount | Should -Be 0
            $result.Settings[0].effectiveValue | Should -BeNullOrEmpty
            $result.Settings[0].metadata.fallbacksAttempted.Count | Should -BeGreaterThan 0
        }

        It "preserves NOT_SUPPORTED" {
            $result = Resolve-TestModuleResult "BitLocker" (Get-CSABitLockerEvidence -BitLockerSupported $false)
            $result.Status | Should -Be "NOT_SUPPORTED"
        }

        It "preserves ACCESS_DENIED" {
            $provider = { throw (New-Object System.UnauthorizedAccessException "denied") }
            $result = Resolve-TestModuleResult "BitLocker" (Get-CSABitLockerEvidence -VolumeProvider $provider -BitLockerSupported $true)
            $result.Status | Should -Be "ACCESS_DENIED"
        }

        It "uses WMI after the primary provider is denied" {
            $primary = {
                throw (New-Object System.UnauthorizedAccessException "denied")
            }
            $wmi = { @([pscustomobject]@{
                MountPoint="C:"; VolumeType="OperatingSystem"
                ProtectionStatus="On"; ProtectionEnabled=$true
                EncryptionPercentage=100
                EncryptionState="FULLY_ENCRYPTED"
                EncryptionMethod="XtsAes256"; LockStatus="UNKNOWN"
                AutoUnlockEnabled=$false; KeyProtector=@()
            }) }
            $result = Get-CSABitLockerEvidence `
                -VolumeProvider $primary `
                -BitLockerSupported $true `
                -WmiProvider $wmi
            $setting = @($result.Settings | Where-Object {
                $_.settingId -eq "BITLOCKER_OS_PROTECTION"
            })[0]
            $result.Status | Should -Be "SUCCESS"
            $setting.effectiveValue | Should -BeTrue
            $setting.provider | Should -Be "WIN32_ENCRYPTABLE_VOLUME"
            $setting.confidence | Should -Be 90
        }

        It "keeps a registry-only indicator partial" {
            $result = Get-CSABitLockerEvidence `
                -VolumeProvider { @() } `
                -BitLockerSupported $true `
                -RegistryProvider { $true }
            $setting = @($result.Settings | Where-Object {
                $_.settingId -eq "BITLOCKER_OS_PROTECTION"
            })[0]
            $result.Status | Should -Be "PARTIAL"
            $setting.collectionStatus | Should -Be "PARTIAL"
            $setting.configuredValue | Should -BeTrue
            $null -eq $setting.effectiveValue | Should -BeTrue
        }

        It "maps the Shell BitLocker property conservatively" {
            (ConvertFrom-CSAShellBitLockerValue -RawValue 1).RawEvidence.shellProtectionIndication | Should -Be ON
            (ConvertFrom-CSAShellBitLockerValue -RawValue 2).RawEvidence.shellProtectionIndication | Should -Be OFF
            (ConvertFrom-CSAShellBitLockerValue -RawValue 3).CollectionStatus | Should -Be "PARTIAL"
            (ConvertFrom-CSAShellBitLockerValue -RawValue 5).EncryptionState | Should -Be "UNKNOWN"
            $unknown = ConvertFrom-CSAShellBitLockerValue -RawValue 99
            $unknown.CollectionStatus | Should -Be "PARTIAL"
            $null -eq $unknown.ProtectionEnabled | Should -BeTrue
        }

        It "uses Shell property after manage-bde returns no evidence" {
            $shell = { @(ConvertFrom-CSAShellBitLockerValue -RawValue 1) }
            $result = Get-CSABitLockerEvidence `
                -VolumeProvider { @() } `
                -BitLockerSupported $true `
                -WmiProvider { @() } `
                -ManageBdeProvider { @() } `
                -ShellProvider $shell
            $setting = @($result.Settings | Where-Object {
                $_.settingId -eq "BITLOCKER_OS_PROTECTION"
            })[0]
            $setting.provider | Should -Be "SHELL_VOLUME_BITLOCKER_PROPERTY"
            $setting.confidence | Should -Be 75
            $setting.effectiveValue | Should -BeNullOrEmpty
        }

        It "does not infer complete conversion from a localized percentage alone" {
            $result = @(ConvertFrom-CSAManageBdeOutput `
                -Lines @("Verschlüsselt (Prozent): 100%") `
                -ProtectionExitCode 0)[0]
            $result.ProtectionEnabled | Should -BeNullOrEmpty
            $result.EncryptionState | Should -Be UNKNOWN
            $result.VerifiedStatus | Should -BeFalse
            $result.EncryptionPercentage | Should -Be 100
        }
    }

    Context "Software inventory" {
        BeforeAll {
            Get-Module General -All | Remove-Module -Force -ErrorAction SilentlyContinue
            Import-Module (Join-Path $moduleRoot "General.psm1") -Force
        }

        It "merges machine 64-bit, machine 32-bit and current-user roots" {
            $reader = {
                param($Path)
                @([pscustomobject]@{
                    DisplayName = "App $Path"
                    DisplayVersion = "1.0"
                    Publisher = "Vendor"
                    InstallDate = "20260801"
                    InstallLocation = "C:\\Program Files\\App"
                    PSPath = $Path
                })
            }
            $items = @(Get-CSAInstalledSoftware -RegistryReader $reader)
            $items.Count | Should -Be 3
            @($items.source) | Should -Contain "HKLM_UNINSTALL"
            @($items.source) | Should -Contain "HKLM_WOW6432_UNINSTALL"
            @($items.source) | Should -Contain "HKCU_UNINSTALL"
        }

        It "skips uninstall keys that do not expose DisplayName" {
            $reader = {
                param($Path)
                @(
                    [pscustomobject]@{ SystemComponent = 1; PSPath = $Path },
                    [pscustomobject]@{
                        DisplayName = "Visible App"
                        DisplayVersion = "1.0"
                        PSPath = $Path
                    }
                )
            }
            $items = @(Get-CSAInstalledSoftware -RegistryReader $reader)
            $items.Count | Should -Be 3
            $names = @($items.displayName | Select-Object -Unique)
            $names | Should -HaveCount 1
            $names[0] | Should -Be "Visible App"
        }
    }

    Context "Network" {
        BeforeAll {
            Get-Module Network -All | Remove-Module -Force -ErrorAction SilentlyContinue
            Import-Module (Join-Path $moduleRoot "Network.psm1") -Force
        }

        It "serializes active profile names and categories as strings" {
            Mock Get-NetConnectionProfile {
                @([pscustomobject]@{
                    Name = "HomeLab"
                    InterfaceAlias = "Ethernet"
                    InterfaceIndex = 12
                    NetworkCategory = "Public"
                    IPv4Connectivity = "Internet"
                    IPv6Connectivity = "NoTraffic"
                })
            } -ModuleName Network
            Mock Get-CimInstance { @() } -ModuleName Network

            $result = Get-CSANetworkEvidence -PrivacyMode Standard
            $category = @($result.Settings | Where-Object { $_.settingId -eq "ACTIVE_NETWORK_CATEGORY" })[0]
            $profile = @($result.Settings | Where-Object { $_.settingId -eq "ACTIVE_NETWORK_PROFILE" })[0]

            ($category.effectiveValue -is [string[]]) | Should -BeTrue
            ($profile.effectiveValue -is [string[]]) | Should -BeTrue
            (ConvertTo-Json -InputObject $category.effectiveValue -Compress) | Should -Be '["Public"]'
            (ConvertTo-Json -InputObject $profile.effectiveValue -Compress) | Should -Be '["HomeLab"]'
        }
    }
}
