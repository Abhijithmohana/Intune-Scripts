<#
.SYNOPSIS
Updates Microsoft Defender Antivirus security intelligence and verifies the result.

.DESCRIPTION
The script runs only when Microsoft Defender Antivirus is active. It uses the
configured Defender update source and does not modify antivirus policy.

.NOTES
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$MaximumSignatureAgeDays = 2
$VerificationDelaySeconds = 10
# -------------------------------------------------------

try {
    if ($null -eq (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) -or
        $null -eq (Get-Command -Name Update-MpSignature -ErrorAction SilentlyContinue)) {
        Write-Output 'Not applicable: Microsoft Defender Antivirus cmdlets are unavailable.'
        exit 0
    }

    $before = Get-MpComputerStatus -ErrorAction Stop
    if (-not $before.AMServiceEnabled -or -not $before.AntivirusEnabled) {
        Write-Output 'Not applicable: Microsoft Defender Antivirus is not the active antivirus engine.'
        exit 0
    }

    Update-MpSignature -ErrorAction Stop
    Start-Sleep -Seconds $VerificationDelaySeconds

    $after = Get-MpComputerStatus -ErrorAction Stop
    if ($null -eq $after.AntivirusSignatureLastUpdated) {
        Write-Output 'Remediation incomplete: Defender signature update time is unavailable.'
        exit 1
    }

    $age = (New-TimeSpan -Start $after.AntivirusSignatureLastUpdated -End (Get-Date)).TotalDays
    $ageRounded = [math]::Round($age, 2)

    if ($age -le $MaximumSignatureAgeDays) {
        Write-Output "Remediated: Defender signatures are now $ageRounded days old."
        exit 0
    }

    Write-Output "Remediation incomplete: Defender signatures remain $ageRounded days old."
    exit 1
}
catch {
    Write-Output "Defender remediation error: $($_.Exception.Message)"
    exit 1
}
