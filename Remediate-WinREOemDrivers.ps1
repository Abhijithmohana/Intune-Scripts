<#
.SYNOPSIS
    Microsoft Intune Proactive Remediation - Remediation Script for WinRE OEM Driver Injection.
.DESCRIPTION
    Silently injects active OEM boot-critical and recovery-critical drivers from the running Windows 11 OS
    into the active Windows Recovery Environment (WinRE) image (winre.wim):
      - Network / Wi-Fi / Ethernet (NET)
      - Touchpad / Trackpad / Mouse / HID (MOUSE, HIDCLASS)
      - Intel VMD / RST / NVMe Storage Controllers (SCSIADAPTER, HDC)
      - System Bus Controllers (Intel Serial IO, AMD I2C, GPIO, LPSS, Dell/HP Touchpad System Bus)

    Enterprise safety features:
      - Runs 100% silently under SYSTEM in 64-bit Windows PowerShell 5.1.
      - Inspects mounted WinRE drivers via Get-WindowsDriver -Path before calling DISM /Add-Driver so
        already-present packages are skipped and only missing/updated packages are injected.
      - Commits changes ONLY when driver injection succeeds; safely discards (/discard) on failure.
      - Never deletes the mount directory if WinRE is still mounted (prevents wiping the live WIM tree).
      - Writes structured logs and a state manifest under C:\ProgramData\Microsoft\Intune\Logs\.

    Exit Codes:
      0 = Remediation succeeded (all target OEM drivers present/injected, WinRE committed and enabled)
      1 = Remediation failed (logged with full diagnostic detail)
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
$WorkRoot     = 'C:\Windows\Temp\IntuneWinREDriverSync'
$StageDir     = Join-Path -Path $WorkRoot -ChildPath 'StagedDrivers'
$MountDir     = Join-Path -Path $WorkRoot -ChildPath 'Mount'
$FallbackWim  = Join-Path -Path $env:WINDIR -ChildPath 'System32\Recovery\Winre.wim'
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
        $Line = "[$Timestamp] [$Level] [REMEDIATE] $Message"
        Add-Content -LiteralPath $LogFile -Value $Line -Encoding UTF8
    } catch {
        # Suppress logging exceptions so they do not mask remediation logic
    }
}

function Get-WinREStatus {
    $Output   = & "$env:WINDIR\System32\ReAgentc.exe" /info 2>&1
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
        RawOutput = ($Output -join ' | ')
    }
}

function Test-IsWimMountedAt {
    param([Parameter(Mandatory = $true)][string]$TargetMountPath)
    $MountedImages = @(Get-WindowsImage -Mounted -ErrorAction SilentlyContinue)
    foreach ($Img in $MountedImages) {
        if ([string]::Equals($Img.Path.TrimEnd('\'), $TargetMountPath.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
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

    $UniqueInfs    = @($SignedDrivers | Select-Object -ExpandProperty InfName -Unique | Sort-Object)
    $DriverRecords = New-Object System.Collections.Generic.List[object]
    $SeenPackages  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($Inf in $UniqueInfs) {
        $OnlineDrv = @(Get-WindowsDriver -Online -Driver $Inf -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($null -eq $OnlineDrv -or [string]::IsNullOrWhiteSpace([string]$OnlineDrv.OriginalFileName)) {
            Write-IntuneLog -Message "Skipping $Inf because OriginalFileName was not resolved in online DriverStore." -Level 'WARN'
            continue
        }

        [string]$OrigFile = $OnlineDrv.OriginalFileName
        [string]$SrcDir   = Split-Path -Path $OrigFile -Parent
        [string]$PkgLeaf  = Split-Path -Path $SrcDir -Leaf
        [string]$Version  = [string]$OnlineDrv.Version

        if (-not (Test-Path -LiteralPath $SrcDir)) {
            Write-IntuneLog -Message "DriverStore source folder missing for $Inf at '$SrcDir'; skipping." -Level 'WARN'
            continue
        }

        if ($SeenPackages.Add($PkgLeaf)) {
            $DriverRecords.Add([PSCustomObject]@{
                PublishedInf = [string]$Inf
                SourceFolder = $SrcDir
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

$IsMounted = $false

try {
    $CompSys = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $OEM     = [string]$CompSys.Manufacturer
    $Model   = [string]$CompSys.Model
    Write-IntuneLog -Message "=== Starting WinRE OEM Driver Remediation on $OEM ($Model) ===" -Level 'INFO'

    # 1. Clear stale/orphaned mount points if any exist from an interrupted run
    if (Test-Path -LiteralPath $MountDir) {
        if (Test-IsWimMountedAt -TargetMountPath $MountDir) {
            Write-IntuneLog -Message "Found pre-existing mounted WinRE at '$MountDir'. Discarding stale mount..." -Level 'WARN'
            & "$env:WINDIR\System32\ReAgentc.exe" /unmountre /path $MountDir /discard 2>&1 | Out-Null
            & "$env:WINDIR\System32\dism.exe" /Cleanup-Mountpoints 2>&1 | Out-Null
        }
        if (-not (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
            Remove-Item -LiteralPath $MountDir -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            throw "Cannot safely clear stale mount directory '$MountDir' because an image remains mounted."
        }
    }

    # 2. Verify and enable WinRE if currently disabled
    $WinRE = Get-WinREStatus
    if (-not $WinRE.IsEnabled) {
        Write-IntuneLog -Message "WinRE is disabled. Checking for fallback winre.wim at '$FallbackWim' and enabling WinRE..." -Level 'WARN'
        & "$env:WINDIR\System32\cmd.exe" /c "if exist `"$FallbackWim`" attrib -h -a -s `"$FallbackWim`"" | Out-Null
        $EnableOut  = & "$env:WINDIR\System32\ReAgentc.exe" /enable 2>&1
        $EnableCode = $LASTEXITCODE
        Write-IntuneLog -Message "ReAgentc /enable exited with code $EnableCode ($($EnableOut -join ' '))." -Level 'INFO'

        $WinRE = Get-WinREStatus
        if (-not $WinRE.IsEnabled) {
            throw "Failed to enable WinRE (ExitCode=$EnableCode). Raw status: $($WinRE.RawOutput)"
        }
    }
    Write-IntuneLog -Message "WinRE verified Enabled at '$($WinRE.Location)' (BCD GUID: $($WinRE.BcdGuid))." -Level 'INFO'

    # 3. Detect active OEM drivers
    $ActiveDrivers = @(Get-ActiveTargetOemDrivers)
    Write-IntuneLog -Message "Detected $($ActiveDrivers.Count) deduplicated active OEM driver package(s) on host OS." -Level 'INFO'

    if ($ActiveDrivers.Count -eq 0) {
        Write-IntuneLog -Message "No third-party OEM drivers matched target classes. Exiting with code 0." -Level 'INFO'
        Write-Output "Remediation complete: No OEM drivers required injection."
        exit 0
    }

    # 4. Prepare working directories
    if (Test-Path -LiteralPath $StageDir) {
        Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -Path $StageDir -ItemType Directory -Force | Out-Null
    New-Item -Path $MountDir -ItemType Directory -Force | Out-Null

    # 5. Mount active WinRE image
    Write-IntuneLog -Message "Mounting active WinRE image to '$MountDir'..." -Level 'INFO'
    $MountOut  = & "$env:WINDIR\System32\ReAgentc.exe" /mountre /path $MountDir 2>&1
    $MountCode = $LASTEXITCODE

    if ($MountCode -ne 0 -or -not (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
        throw "ReAgentc /mountre failed with exit code $MountCode. Output: $($MountOut -join ' ')"
    }
    $IsMounted = $true
    Write-IntuneLog -Message "Successfully mounted WinRE image to '$MountDir'." -Level 'INFO'

    # 6. Compare against drivers already inside mounted WinRE to stage only missing or updated drivers
    $ExistingWinREDrivers = @(Get-WindowsDriver -Path $MountDir -ErrorAction SilentlyContinue)
    $ExistingSignatures   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($WDrv in $ExistingWinREDrivers) {
        if (-not [string]::IsNullOrWhiteSpace([string]$WDrv.OriginalFileName)) {
            $WPkgLeaf = (Split-Path -Path (Split-Path -Path ([string]$WDrv.OriginalFileName) -Parent) -Leaf).ToLowerInvariant()
            $WVer     = [string]$WDrv.Version
            [void]$ExistingSignatures.Add("$WPkgLeaf|$WVer")
        }
    }

    $DriversToStage = New-Object System.Collections.Generic.List[object]
    foreach ($Drv in $ActiveDrivers) {
        if ($ExistingSignatures.Contains($Drv.SignatureKey)) {
            Write-IntuneLog -Message "Already present in WinRE: [$($Drv.ClassName)] $($Drv.ProviderName) ($($Drv.PackageId), v$($Drv.Version))." -Level 'INFO'
        } else {
            $DriversToStage.Add($Drv)
        }
    }

    # 7. Stage and inject only the missing/updated OEM driver packages
    if ($DriversToStage.Count -gt 0) {
        $StagedCount = 0
        foreach ($Drv in $DriversToStage) {
            $DestDir = Join-Path -Path $StageDir -ChildPath $Drv.PackageId
            if (-not (Test-Path -LiteralPath $DestDir)) {
                Copy-Item -LiteralPath $Drv.SourceFolder -Destination $DestDir -Recurse -Force -ErrorAction Stop
                $StagedCount++
                Write-IntuneLog -Message "Staged [$($Drv.ClassName)] $($Drv.ProviderName) ($($Drv.PublishedInf) -> $($Drv.PackageId), v$($Drv.Version))." -Level 'INFO'
            }
        }

        Write-IntuneLog -Message "Injecting $StagedCount staged driver package(s) into mounted WinRE via DISM..." -Level 'INFO'
        $DismOut  = & "$env:WINDIR\System32\dism.exe" /Image:$MountDir /Add-Driver /Driver:$StageDir /Recurse /Quiet 2>&1
        $DismCode = $LASTEXITCODE

        # DISM /Add-Driver returns 0 on full success, or 2 / 50 when some sub-INFs in a multi-INF folder are not applicable
        if ($DismCode -ne 0) {
            Write-IntuneLog -Message "DISM /Add-Driver returned non-zero code $DismCode. Verifying if target packages were added. Output: $($DismOut -join ' ')" -Level 'WARN'
        }

        # Verify every required driver package now exists inside the mounted WinRE image
        $PostWinREDrivers = @(Get-WindowsDriver -Path $MountDir -ErrorAction Stop)
        $PostSignatures   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($PDrv in $PostWinREDrivers) {
            if (-not [string]::IsNullOrWhiteSpace([string]$PDrv.OriginalFileName)) {
                $PPkgLeaf = (Split-Path -Path (Split-Path -Path ([string]$PDrv.OriginalFileName) -Parent) -Leaf).ToLowerInvariant()
                $PVer     = [string]$PDrv.Version
                [void]$PostSignatures.Add("$PPkgLeaf|$PVer")
            }
        }

        $FailedVerify = New-Object System.Collections.Generic.List[string]
        foreach ($Drv in $ActiveDrivers) {
            if (-not $PostSignatures.Contains($Drv.SignatureKey)) {
                $FailedVerify.Add("$($Drv.PackageId)|$($Drv.Version)")
            }
        }

        if ($FailedVerify.Count -gt 0) {
            throw "Driver injection verification failed for $($FailedVerify.Count) package(s): $($FailedVerify -join ', '). DismExitCode=$DismCode."
        }

        Write-IntuneLog -Message "Verified all $($ActiveDrivers.Count) target OEM driver package(s) inside mounted WinRE. Committing image..." -Level 'INFO'
        $CommitOut  = & "$env:WINDIR\System32\ReAgentc.exe" /unmountre /path $MountDir /commit 2>&1
        $CommitCode = $LASTEXITCODE

        if ($CommitCode -ne 0 -or (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
            throw "ReAgentc /unmountre /commit failed with exit code $CommitCode. Output: $($CommitOut -join ' ')"
        }
        $IsMounted = $false
        Write-IntuneLog -Message "Successfully committed and unmounted WinRE image." -Level 'INFO'
    } else {
        Write-IntuneLog -Message "All $($ActiveDrivers.Count) active OEM driver package(s) were already inside WinRE. Discarding mount without unnecessary WIM rewrite..." -Level 'INFO'
        $DiscardOut  = & "$env:WINDIR\System32\ReAgentc.exe" /unmountre /path $MountDir /discard 2>&1
        $DiscardCode = $LASTEXITCODE

        if ($DiscardCode -ne 0 -or (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
            throw "ReAgentc /unmountre /discard failed with exit code $DiscardCode. Output: $($DiscardOut -join ' ')"
        }
        $IsMounted = $false
    }

    # 8. Post-operation WinRE validation and State Manifest generation
    $FinalWinRE = Get-WinREStatus
    if (-not $FinalWinRE.IsEnabled -or [string]::IsNullOrWhiteSpace($FinalWinRE.Location)) {
        throw "Post-remediation validation failed: WinRE is not enabled after unmount ($($FinalWinRE.RawOutput))."
    }

    $ActiveWimUnc = Join-Path -Path $FinalWinRE.Location -ChildPath 'winre.wim'
    $WimItem      = Get-Item -LiteralPath $ActiveWimUnc -Force -ErrorAction Stop

    $ManifestObj = [PSCustomObject]@{
        LastRemediatedUtc      = (Get-Date).ToUniversalTime().ToString('o')
        Manufacturer           = $OEM
        Model                  = $Model
        BcdGuid                = $FinalWinRE.BcdGuid
        WinRELocation          = $FinalWinRE.Location
        WimSizeBytes           = [int64]$WimItem.Length
        WimModifiedUtc         = $WimItem.LastWriteTimeUtc.ToString('o')
        InjectedDriverPackages = @($ActiveDrivers | Select-Object -ExpandProperty SignatureKey)
    }

    $ManifestObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ManifestFile -Encoding UTF8 -Force
    Write-IntuneLog -Message "Updated state manifest '$ManifestFile' (WimSize=$($WimItem.Length), Packages=$($ActiveDrivers.Count))." -Level 'INFO'
    Write-IntuneLog -Message "=== WinRE OEM Driver Remediation Succeeded ===" -Level 'INFO'
    Write-Output "Remediation succeeded: $($ActiveDrivers.Count) OEM driver packages verified in WinRE ($OEM - $Model)."
    exit 0

} catch {
    Write-IntuneLog -Message "Remediation FAILED: $($_.Exception.Message) (Line $($_.InvocationInfo.ScriptLineNumber))" -Level 'ERROR'

    if ($IsMounted -or (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
        Write-IntuneLog -Message "Attempting safe rollback (/unmountre /discard) on '$MountDir'..." -Level 'WARN'
        $RollbackOut  = & "$env:WINDIR\System32\ReAgentc.exe" /unmountre /path $MountDir /discard 2>&1
        $RollbackCode = $LASTEXITCODE
        Write-IntuneLog -Message "Rollback /unmountre /discard exited with code $RollbackCode ($($RollbackOut -join ' '))." -Level 'WARN'
    }

    Write-Output "Remediation failed: $($_.Exception.Message)"
    exit 1

} finally {
    # 9. Safe cleanup: NEVER delete $MountDir if an image is still mounted there
    if (Test-Path -LiteralPath $StageDir) {
        Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $MountDir) {
        if (-not (Test-IsWimMountedAt -TargetMountPath $MountDir)) {
            Remove-Item -LiteralPath $MountDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-IntuneLog -Message "Cleaned up temporary staging and mount directories." -Level 'INFO'
        } else {
            Write-IntuneLog -Message "CRITICAL SAFETY GUARD: Skipped deleting '$MountDir' because a WIM image is still mounted." -Level 'ERROR'
        }
    }
}
