<#
.SYNOPSIS
Detects whether a machine registry value matches an expected value.

.DESCRIPTION
This is a reusable Intune Remediations template. Replace the example path, name,
and expected value before deployment.

.NOTES
Exit 0 = compliant. Exit 1 = remediation required. Exit 2 = detection error.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$RegistryPath = 'HKLM:\SOFTWARE\Contoso\EndpointHealth'
$ValueName = 'Managed'
$ExpectedValue = 1
$ExpectedPropertyType = 'DWord' # String, ExpandString, Binary, DWord, MultiString, or QWord.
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
        Write-Output "Issue: registry path '$RegistryPath' does not exist."
        exit 1
    }

    $item = Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
    if ($item.PSObject.Properties.Name -notcontains $ValueName) {
        Write-Output "Issue: registry value '$ValueName' does not exist at '$RegistryPath'."
        exit 1
    }

    $actualValue = Get-ItemPropertyValue -LiteralPath $RegistryPath -Name $ValueName -ErrorAction Stop
    $registryKey = Get-Item -LiteralPath $RegistryPath -ErrorAction Stop
    $actualPropertyType = [string]$registryKey.GetValueKind($ValueName)

    if (-not (Test-RegistryValueEqual -ActualValue $actualValue -DesiredValue $ExpectedValue)) {
        Write-Output "Issue: '$RegistryPath\$ValueName' value differs from the expected value."
        exit 1
    }

    if ($actualPropertyType -ne $ExpectedPropertyType) {
        Write-Output "Issue: '$RegistryPath\$ValueName' type is '$actualPropertyType'; expected '$ExpectedPropertyType'."
        exit 1
    }

    Write-Output "Compliant: '$RegistryPath\$ValueName' has the expected value and type '$ExpectedPropertyType'."
    exit 0
}
catch {
    Write-Output "Detection error for '$RegistryPath\$ValueName': $($_.Exception.Message)"
    exit 2
}
