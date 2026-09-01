<#
.SYNOPSIS
Detects common Windows pending-reboot indicators.

.DESCRIPTION
Use this as a detection-only Intune Remediations package. It intentionally does
not reboot the device. Communicate and schedule restarts through your normal
change-management and user-notification process.

.NOTES
Exit 0 = no common reboot indicators. Exit 1 = reboot pending. Exit 2 = detection error.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

try {
    $reasons = New-Object System.Collections.Generic.List[string]

    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons.Add('Component Based Servicing')
    }

    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons.Add('Windows Update')
    }

    $sessionManagerPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $sessionManager = Get-ItemProperty -LiteralPath $sessionManagerPath -ErrorAction Stop
    if ($sessionManager.PSObject.Properties.Name -contains 'PendingFileRenameOperations') {
        $pendingRename = $sessionManager.PendingFileRenameOperations
        if ($null -ne $pendingRename -and @($pendingRename).Count -gt 0) {
            $reasons.Add('Pending file rename operations')
        }
    }

    $activeComputerNamePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName'
    $pendingComputerNamePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
    $activeComputerName = (Get-ItemProperty -LiteralPath $activeComputerNamePath -ErrorAction Stop).ComputerName
    $pendingComputerName = (Get-ItemProperty -LiteralPath $pendingComputerNamePath -ErrorAction Stop).ComputerName
    if ($activeComputerName -ne $pendingComputerName) {
        $reasons.Add('Computer rename')
    }

    $updateExeVolatilePath = 'HKLM:\SOFTWARE\Microsoft\Updates'
    if (Test-Path -LiteralPath $updateExeVolatilePath) {
        $updates = Get-ItemProperty -LiteralPath $updateExeVolatilePath -ErrorAction SilentlyContinue
        if ($null -ne $updates -and $updates.PSObject.Properties.Name -contains 'UpdateExeVolatile') {
            if ([int]$updates.UpdateExeVolatile -ne 0) {
                $reasons.Add('UpdateExeVolatile')
            }
        }
    }

    if ($reasons.Count -gt 0) {
        Write-Output "Pending reboot detected: $($reasons -join '; ')."
        exit 1
    }

    Write-Output 'No common pending-reboot indicators were detected.'
    exit 0
}
catch {
    Write-Output "Pending-reboot detection error: $($_.Exception.Message)"
    exit 2
}
