<#
.SYNOPSIS
Creates or updates a machine registry value.

.DESCRIPTION
This is a reusable Intune Remediations template. Keep its configuration aligned
with Detect-RegistryValue.ps1.

.NOTES
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$RegistryPath = 'HKLM:\SOFTWARE\Contoso\EndpointHealth'
$ValueName = 'Managed'
$DesiredValue = 1
$PropertyType = 'DWord' # String, ExpandString, Binary, DWord, MultiString, or QWord.
# -------------------------------------------------------

function Test-RegistryValueEqual {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $ActualValue,

        [Parameter(Mandatory = $false)]
        $DesiredValue
    )

    $actualItems = @($ActualValue)
    $desiredItems = @($DesiredValue)

    if ($actualItems.Count -ne $desiredItems.Count) {
        return $false
    }

    for ($index = 0; $index -lt $actualItems.Count; $index++) {
        if ([string]$actualItems[$index] -ne [string]$desiredItems[$index]) {
            return $false
        }
    }

    return $true
}

try {
    if (-not (Test-Path -LiteralPath $RegistryPath)) {
        $null = New-Item -Path $RegistryPath -Force -ErrorAction Stop
    }

    $null = New-ItemProperty -LiteralPath $RegistryPath `
        -Name $ValueName `
        -Value $DesiredValue `
        -PropertyType $PropertyType `
        -Force `
        -ErrorAction Stop

    $verifiedValue = Get-ItemPropertyValue -LiteralPath $RegistryPath -Name $ValueName -ErrorAction Stop
    $registryKey = Get-Item -LiteralPath $RegistryPath -ErrorAction Stop
    $verifiedPropertyType = [string]$registryKey.GetValueKind($ValueName)

    $valueIsCorrect = Test-RegistryValueEqual -ActualValue $verifiedValue -DesiredValue $DesiredValue
    $typeIsCorrect = $verifiedPropertyType -eq $PropertyType

    if ($valueIsCorrect -and $typeIsCorrect) {
        Write-Output "Remediated: '$RegistryPath\$ValueName' has the expected value and type '$PropertyType'."
        exit 0
    }

    Write-Output "Remediation incomplete: '$RegistryPath\$ValueName' value or type did not verify."
    exit 1
}
catch {
    Write-Output "Remediation error for '$RegistryPath\$ValueName': $($_.Exception.Message)"
    exit 1
}
