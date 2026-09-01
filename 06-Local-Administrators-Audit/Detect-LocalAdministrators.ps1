<#
.SYNOPSIS
Flags members of the local Administrators group that do not match approved SID patterns.

.DESCRIPTION
Audit only. This script does not remove accounts. Customize the approved SID patterns
for your tenant, help-desk groups, LAPS-managed account, and deployment tooling before use.
Run in 64-bit PowerShell because the LocalAccounts module is unavailable in 32-bit
PowerShell on a 64-bit Windows system.

.NOTES
Exit 0 = only approved members found. Exit 1 = unexpected members found.
Exit 2 = detection error. Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
# Wildcards are supported. The default permits the built-in local Administrator
# account even when renamed because its SID ends in -500.
$ApprovedSidPatterns = @(
    'S-1-5-21-*-500'
    # Add exact or wildcard SID entries used by your organization, for example:
    # 'S-1-12-1-123456789-123456789-123456789-123456789'
)
# -------------------------------------------------------

try {
    $administratorsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $members = @(Get-LocalGroupMember -SID $administratorsSid -ErrorAction Stop)

    $unexpected = New-Object System.Collections.Generic.List[string]
    foreach ($member in $members) {
        $memberSid = [string]$member.SID
        $approved = $false

        foreach ($pattern in $ApprovedSidPatterns) {
            if ($memberSid -like $pattern) {
                $approved = $true
                break
            }
        }

        if (-not $approved) {
            $unexpected.Add("$($member.Name) [$memberSid]")
        }
    }

    if ($unexpected.Count -gt 0) {
        $summary = $unexpected -join '; '
        if ($summary.Length -gt 1800) {
            $summary = $summary.Substring(0, 1800) + '...'
        }

        Write-Output "Unexpected local administrators: $summary"
        exit 1
    }

    Write-Output "Compliant: $($members.Count) local Administrators member(s), all matching approved SID patterns."
    exit 0
}
catch {
    Write-Output "Local Administrators audit error: $($_.Exception.Message)"
    exit 2
}
