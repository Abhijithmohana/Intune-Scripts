<#
.SYNOPSIS
Safely removes old files from Windows and user temporary folders when disk space is low.

.DESCRIPTION
Only files older than the configured age are removed. Browser caches, Downloads,
Recycle Bin contents, Windows Update cache, and user documents are deliberately excluded.
Keep the free-space thresholds aligned with Detect-LowDiskSpace.ps1.

.NOTES
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# -------------------- Configuration --------------------
$MinimumFreeGB = 15
$MinimumFreePercent = 10
$MinimumFileAgeDays = 14
# -------------------------------------------------------

function Get-SystemDiskState {
    [CmdletBinding()]
    param()

    $systemDrive = $env:SystemDrive
    $escapedDrive = $systemDrive.Replace("'", "''")
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$escapedDrive'"

    if ($null -eq $disk -or [double]$disk.Size -le 0) {
        throw "Unable to read the system drive '$systemDrive'."
    }

    [pscustomobject]@{
        Drive       = $systemDrive
        FreeBytes   = [double]$disk.FreeSpace
        FreeGB      = [math]::Round(([double]$disk.FreeSpace / 1GB), 2)
        FreePercent = [math]::Round((([double]$disk.FreeSpace / [double]$disk.Size) * 100), 2)
    }
}

function Remove-OldTemporaryFiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [datetime]$Cutoff
    )

    [double]$removedBytes = 0

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $removedBytes
    }

    $files = Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $Cutoff }

    foreach ($file in $files) {
        try {
            $length = [double]$file.Length
            Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
            $removedBytes += $length
        }
        catch {
            # Locked or protected temp files are skipped intentionally.
        }
    }

    # Remove empty directories, deepest paths first. Failures are harmless.
    Get-ChildItem -LiteralPath $Path -Directory -Recurse -Force -ErrorAction SilentlyContinue |
        Sort-Object -Property @{ Expression = { $_.FullName.Length }; Descending = $true } |
        ForEach-Object {
            try {
                if ((Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction Stop | Measure-Object).Count -eq 0) {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                }
            }
            catch {
                # Ignore directories that are in use or protected.
            }
        }

    return $removedBytes
}

try {
    $cutoff = (Get-Date).AddDays(-$MinimumFileAgeDays)

    $candidatePaths = New-Object System.Collections.Generic.List[string]
    $candidatePaths.Add((Join-Path -Path $env:windir -ChildPath 'Temp'))

    if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) {
        $candidatePaths.Add($env:TEMP)
    }

    $profiles = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { -not $_.Special -and -not [string]::IsNullOrWhiteSpace($_.LocalPath) }

    foreach ($profile in $profiles) {
        $candidatePaths.Add((Join-Path -Path $profile.LocalPath -ChildPath 'AppData\Local\Temp'))
    }

    [double]$removedBytes = 0
    foreach ($path in ($candidatePaths | Select-Object -Unique)) {
        $removedBytes += Remove-OldTemporaryFiles -Path $path -Cutoff $cutoff
    }

    $after = Get-SystemDiskState
    $removedGB = [math]::Round(($removedBytes / 1GB), 2)
    $isStillLow = ($after.FreeGB -lt $MinimumFreeGB) -or ($after.FreePercent -lt $MinimumFreePercent)

    if ($isStillLow) {
        Write-Output "Cleanup removed about $removedGB GB. $($after.Drive) still has only $($after.FreeGB) GB free ($($after.FreePercent)%)."
        exit 1
    }

    Write-Output "Cleanup removed about $removedGB GB. $($after.Drive) now has $($after.FreeGB) GB free ($($after.FreePercent)%)."
    exit 0
}
catch {
    Write-Output "Disk cleanup error: $($_.Exception.Message)"
    exit 1
}
