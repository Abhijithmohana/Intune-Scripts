<#
.SYNOPSIS
Detects low free space on the Windows system drive.

.DESCRIPTION
The device is considered low on space when either the absolute free-space
threshold or percentage threshold is breached.

.NOTES
Exit 0 = healthy. Exit 1 = cleanup required. Exit 2 = detection error.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$MinimumFreeGB = 15
$MinimumFreePercent = 10
# -------------------------------------------------------

try {
    $systemDrive = $env:SystemDrive
    $escapedDrive = $systemDrive.Replace("'", "''")
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$escapedDrive'"

    if ($null -eq $disk -or [double]$disk.Size -le 0) {
        throw "Unable to read the system drive '$systemDrive'."
    }

    $freeGB = [math]::Round(([double]$disk.FreeSpace / 1GB), 2)
    $freePercent = [math]::Round((([double]$disk.FreeSpace / [double]$disk.Size) * 100), 2)
    $isLow = ($freeGB -lt $MinimumFreeGB) -or ($freePercent -lt $MinimumFreePercent)

    if ($isLow) {
        Write-Output "Low disk: $systemDrive has $freeGB GB free ($freePercent%). Thresholds: $MinimumFreeGB GB and $MinimumFreePercent%."
        exit 1
    }

    Write-Output "Healthy disk: $systemDrive has $freeGB GB free ($freePercent%)."
    exit 0
}
catch {
    Write-Output "Disk detection error: $($_.Exception.Message)"
    exit 2
}
