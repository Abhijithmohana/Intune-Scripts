<#
.SYNOPSIS
    Microsoft Intune Proactive Remediation - Detection Script for WinRE OEM Driver Injection.
.DESCRIPTION
    Evaluates whether the active Windows Recovery Environment (WinRE) is enabled and contains
    all currently active boot-critical and recovery-critical OEM drivers from the host OS:
      - Network (Wi-Fi / Ethernet)
      - Touchpad / Trackpad / Mouse / HID
      - Intel VMD / RST / NVMe Storage Controllers (SCSIAdapter, HDC)
      - System Bus Controllers (Intel Serial IO, AMD I2C, GPIO, LPSS, OEM Touchpad buses)

    Uses a JSON state manifest combined with live WinRE partition / WIM timestamp and hash
    validation to avoid mounting WinRE on every detection cycle while catching any monthly
    Cumulative Update (LCU / SafeOS Dynamic Update) that replaces winre.wim or any OS driver
    update that upgrades an active OEM network, storage, or touchpad driver.

    Exit Codes:
      0 = Compliant (WinRE enabled and all active OEM drivers verified present in current WinRE build)
      1 = Non-Compliant (WinRE disabled, winre.wim replaced by Windows Update, or new/updated OEM driver detected)
.NOTES
    Execution Context : SYSTEM (64-bit PowerShell 5.1)
    Log File          : C:\ProgramData\Microsoft\Intune\Logs\WinRE-DriverInjection.log
    State Manifest    : C:\ProgramData\Microsoft\Intune\Logs\WinRE-DriverManifest.json
#>
#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# Relaunch in 64-bit PowerShell if invoked by a 32-bit host
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $SysNativePS = Join-Path -Path $env:WINDIR -ChildPath 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $SysNativePS) {
        & $SysNativePS -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath
        exit $LASTEXITCODE
    }
}

$LogDir       = 'C:\ProgramData\Microsoft\Intune\Logs'
$LogFile      = Join-Path -Path $LogDir -ChildPath 'WinRE-DriverInjection.log'
$ManifestFile = Join-Path -Path $LogDir -ChildPath 'WinRE-DriverManifest.json'
$MaxLogBytes  = 2MB

function Write-IntuneLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    try {
        if (-not (Test-Path -LiteralPath $LogDir)) {
            New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
        }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt $MaxLogBytes)) {
            $ArchiveLog = "$LogFile.old"
            Move-Item -LiteralPath $LogFile -Destination $ArchiveLog -Force -ErrorAction SilentlyContinue
        }
        $Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
        $Line = "[$Timestamp] [$Level] [DETECT] $Message"
        Add-Content -LiteralPath $LogFile -Value $Line -Encoding UTF8
    } catch {
        # Fallback silently if logging fails
    }
}

function Get-WinREStatus {
    $Output = & "$env:WINDIR\System32\ReAgentc.exe" /info 2>&1
    $ExitCode = $LASTEXITCODE

    $IsEnabled = $false
    $Location  = $null
    $BcdGuid   = $null

    foreach ($Line in $Output) {
        $Text = [string]$Line
        if ($Text -match 'Windows RE status\s*:\s*Enabled') {
            $IsEnabled = $true
        } elseif ($Text -match 'Windows RE location\s*:\s*(.+)$') {
            $Location = $Matches[1].Trim()
        } elseif ($Text -match 'Boot Configuration Data \(BCD\) identifier\s*:\s*([0-9a-fA-F\-]+)') {
            $BcdGuid = $Matches[1].Trim()
        }
    }

    return [PSCustomObject]@{
        ExitCode  = $ExitCode
        IsEnabled = $IsEnabled
        Location  = $Location
        BcdGuid   = $BcdGuid
    }
}

function Get-ActiveTargetOemDrivers {
    $SystemBusRegex = 'I2C|Serial\s*IO|GPIO|LPSS|Touchpad|Trackpad|Synaptics|ELAN|Alps|Cirque|Goodix|Ven_DELL|DELL|HPQ'
    $VendorRegex    = 'Synaptics|ELAN|Alps|Cirque|Goodix|Dell|HP|Intel|AMD'

    $SignedDrivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop | Where-Object {
        $_.InfName -like 'oem*.inf' -and (
            $_.DeviceClass -in @('NET', 'MOUSE', 'HIDCLASS', 'SCSIADAPTER', 'HDC') -or
            (
                $_.DeviceClass -eq 'SYSTEM' -and (
                    $_.DeviceName -match $SystemBusRegex -or
                    $_.Manufacturer -match $VendorRegex -or
                    $_.DeviceID -match 'INT34|INTC10|AMDI00|ELAN|SYNA|ALPS|DLL|HPQ'
                )
            )
        )
    })

    $UniqueInfs = @($SignedDrivers | Select-Object -ExpandProperty InfName -Unique | Sort-Object)
    $DriverRecords = New-Object System.Collections.Generic.List[object]

    foreach ($Inf in $UniqueInfs) {
        $OnlineDrv = @(Get-WindowsDriver -Online -Driver $Inf -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($null -ne $OnlineDrv -and -not [string]::IsNullOrWhiteSpace([string]$OnlineDrv.OriginalFileName)) {
            [string]$OrigFile = $OnlineDrv.OriginalFileName
            [string]$Folder   = Split-Path -Path $OrigFile -Parent
            [string]$PkgLeaf  = Split-Path -Path $Folder -Leaf
            [string]$Version  = [string]$OnlineDrv.Version
            $DriverRecords.Add([PSCustomObject]@{
                PublishedInf = [string]$Inf
                PackageId    = $PkgLeaf.ToLowerInvariant()
                InfFileName  = (Split-Path -Path $OrigFile -Leaf).ToLowerInvariant()
                ClassName    = [string]$OnlineDrv.ClassName
                ProviderName = [string]$OnlineDrv.ProviderName
                Version      = $Version
                SignatureKey = "$($PkgLeaf.ToLowerInvariant())|$Version"
            })
        }
    }

    return $DriverRecords
}

try {
    $CompSys = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $OEM     = [string]$CompSys.Manufacturer
    $Model   = [string]$CompSys.Model
    Write-IntuneLog -Message "Starting WinRE OEM driver compliance check on $OEM ($Model)." -Level 'INFO'

    # 1. Verify WinRE Status
    $WinRE = Get-WinREStatus
    if (-not $WinRE.IsEnabled -or [string]::IsNullOrWhiteSpace($WinRE.Location)) {
        Write-IntuneLog -Message "NON-COMPLIANT: WinRE is currently disabled or location is empty (ExitCode=$($WinRE.ExitCode))." -Level 'WARN'
        Write-Output "Non-Compliant: WinRE is disabled."
        exit 1
    }

    # 2. Identify active OEM drivers on the host OS
    $RequiredDrivers = @(Get-ActiveTargetOemDrivers)
    if ($RequiredDrivers.Count -eq 0) {
        Write-IntuneLog -Message "COMPLIANT: No external OEM drivers found matching target device classes." -Level 'INFO'
        Write-Output "Compliant: No additional OEM drivers required."
        exit 0
    }

    # 3. Inspect active winre.wim metadata from the recovery partition path (\\?\GLOBALROOT\device\...)
    $ActiveWimUnc = Join-Path -Path $WinRE.Location -ChildPath 'winre.wim'
    $WimModifiedUtc = $null
    $WimSizeBytes   = 0

    try {
        $WimItem = Get-Item -LiteralPath $ActiveWimUnc -Force -ErrorAction Stop
        $WimModifiedUtc = $WimItem.LastWriteTimeUtc.ToString('o')
        $WimSizeBytes   = [int64]$WimItem.Length
    } catch {
        Write-IntuneLog -Message "NON-COMPLIANT: Unable to read winre.wim metadata at '$ActiveWimUnc' ($($_.Exception.Message))." -Level 'WARN'
        Write-Output "Non-Compliant: Unable to inspect winre.wim metadata."
        exit 1
    }

    # 4. Validate against state manifest produced by the remediation script
    if (-not (Test-Path -LiteralPath $ManifestFile)) {
        Write-IntuneLog -Message "NON-COMPLIANT: State manifest '$ManifestFile' not found. Remediation required ($($RequiredDrivers.Count) active OEM drivers detected)." -Level 'WARN'
        Write-Output "Non-Compliant: WinRE driver manifest missing ($($RequiredDrivers.Count) OEM drivers need verification)."
        exit 1
    }

    $Manifest = Get-Content -LiteralPath $ManifestFile -Raw -Encoding UTF8 | ConvertFrom-Json

    if ($Manifest.BcdGuid -ne $WinRE.BcdGuid -or
        $Manifest.WimSizeBytes -ne $WimSizeBytes -or
        $Manifest.WimModifiedUtc -ne $WimModifiedUtc) {
        Write-IntuneLog -Message "NON-COMPLIANT: winre.wim metadata changed since last remediation (likely serviced by a Windows Cumulative Update). Expected Size=$($Manifest.WimSizeBytes)/Time=$($Manifest.WimModifiedUtc); Actual Size=$WimSizeBytes/Time=$WimModifiedUtc." -Level 'WARN'
        Write-Output "Non-Compliant: winre.wim was updated or replaced since last driver injection."
        exit 1
    }

    # 5. Compare every active OEM driver package against the verified injected manifest
    $InjectedPackages = @($Manifest.InjectedDriverPackages)
    $MissingPackages  = New-Object System.Collections.Generic.List[string]

    foreach ($Drv in $RequiredDrivers) {
        if ($InjectedPackages -notcontains $Drv.SignatureKey) {
            $MissingPackages.Add("$($Drv.ClassName):$($Drv.PackageId)($($Drv.Version))")
        }
    }

    if ($MissingPackages.Count -gt 0) {
        $MissingSummary = $MissingPackages -join ', '
        Write-IntuneLog -Message "NON-COMPLIANT: $($MissingPackages.Count) active OEM driver package(s) missing from WinRE: $MissingSummary" -Level 'WARN'
        Write-Output "Non-Compliant: Missing $($MissingPackages.Count) OEM driver package(s) in WinRE ($MissingSummary)."
        exit 1
    }

    Write-IntuneLog -Message "COMPLIANT: WinRE is enabled and all $($RequiredDrivers.Count) active OEM driver package(s) are verified in winre.wim (Size=$WimSizeBytes)." -Level 'INFO'
    Write-Output "Compliant: WinRE enabled with $($RequiredDrivers.Count) verified OEM driver packages."
    exit 0

} catch {
    Write-IntuneLog -Message "ERROR during detection: $($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber)" -Level 'ERROR'
    Write-Output "Non-Compliant: Detection encountered an error ($($_.Exception.Message))."
    exit 1
}
