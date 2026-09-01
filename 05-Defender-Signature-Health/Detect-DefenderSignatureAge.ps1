<#
.SYNOPSIS
Detects stale Microsoft Defender Antivirus security intelligence.

.DESCRIPTION
The script evaluates signature age only when Microsoft Defender Antivirus is active.
If another antivirus product is primary, the script returns Not applicable.

.NOTES
Exit 0 = healthy or not applicable. Exit 1 = update required. Exit 2 = detection error.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$MaximumSignatureAgeDays = 2
# -------------------------------------------------------

try {
    if ($null -eq (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        Write-Output 'Not applicable: Microsoft Defender Antivirus cmdlets are unavailable.'
        exit 0
    }

    $status = Get-MpComputerStatus -ErrorAction Stop

    if (-not $status.AMServiceEnabled -or -not $status.AntivirusEnabled) {
        Write-Output 'Not applicable: Microsoft Defender Antivirus is not the active antivirus engine.'
        exit 0
    }

    if ($null -eq $status.AntivirusSignatureLastUpdated) {
        Write-Output 'Issue: Defender signature update time is unavailable.'
        exit 1
    }

    $age = (New-TimeSpan -Start $status.AntivirusSignatureLastUpdated -End (Get-Date)).TotalDays
    $ageRounded = [math]::Round($age, 2)

    if ($age -gt $MaximumSignatureAgeDays) {
        Write-Output "Issue: Defender signatures are $ageRounded days old; maximum is $MaximumSignatureAgeDays days."
        exit 1
    }

    Write-Output "Healthy: Defender signatures are $ageRounded days old."
    exit 0
}
catch {
    Write-Output "Defender detection error: $($_.Exception.Message)"
    exit 2
}
