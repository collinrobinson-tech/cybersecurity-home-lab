<#
.SYNOPSIS
    Read-only Windows hardening snapshot for the home lab.

.DESCRIPTION
    Collects local security policy, firewall, BitLocker, and audit-policy
    settings. The script does not change configuration. Run it from an
    elevated PowerShell session on a lab VM you own.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\windows_hardening_check.ps1
#>

[CmdletBinding()]
param()

function Write-Check {
    param(
        [string]$Area,
        [string]$Setting,
        [string]$Value
    )
    [pscustomobject]@{
        Area    = $Area
        Setting = $Setting
        Value   = $Value
    }
}

$results = @()

try {
    $exportPath = Join-Path $env:TEMP "lab-secpol.inf"
    secedit /export /cfg $exportPath | Out-Null
    $policy = Get-Content -Path $exportPath -ErrorAction Stop

    $wanted = @(
        "PasswordComplexity",
        "MinimumPasswordLength",
        "LockoutBadCount",
        "ResetLockoutCount",
        "LockoutDuration",
        "EnableGuestAccount"
    )
    foreach ($name in $wanted) {
        $line = $policy | Where-Object { $_ -match "^$name\s*=" } | Select-Object -First 1
        $value = if ($line) { ($line -split "=", 2)[1].Trim() } else { "not found" }
        $results += Write-Check -Area "Local Security Policy" -Setting $name -Value $value
    }
}
catch {
    $results += Write-Check -Area "Local Security Policy" -Setting "secedit export" -Value $_.Exception.Message
}

try {
    Get-NetFirewallProfile | ForEach-Object {
        $results += Write-Check -Area "Firewall" -Setting "$($_.Name) Enabled" -Value "$($_.Enabled)"
        $results += Write-Check -Area "Firewall" -Setting "$($_.Name) DefaultInboundAction" -Value "$($_.DefaultInboundAction)"
    }
}
catch {
    $results += Write-Check -Area "Firewall" -Setting "Get-NetFirewallProfile" -Value $_.Exception.Message
}

try {
    $bitlocker = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $results += Write-Check -Area "BitLocker" -Setting "ProtectionStatus" -Value "$($bitlocker.ProtectionStatus)"
    $results += Write-Check -Area "BitLocker" -Setting "VolumeStatus" -Value "$($bitlocker.VolumeStatus)"
    $results += Write-Check -Area "BitLocker" -Setting "EncryptionMethod" -Value "$($bitlocker.EncryptionMethod)"
}
catch {
    $results += Write-Check -Area "BitLocker" -Setting "Get-BitLockerVolume" -Value $_.Exception.Message
}

try {
    $audit = auditpol /get /category:* 
    $interesting = $audit | Where-Object {
        $_ -match "Logon|Account Lockout|Account Logon|User Account Management|Security Group Management"
    }
    foreach ($line in $interesting) {
        $results += Write-Check -Area "Audit Policy" -Setting "auditpol" -Value ($line.Trim())
    }
}
catch {
    $results += Write-Check -Area "Audit Policy" -Setting "auditpol" -Value $_.Exception.Message
}

$results | Format-Table -AutoSize
Write-Host ""
Write-Host "This output is a snapshot for your lab notes. Copy relevant rows into the Lab 02 findings template."
Write-Host "The script does not store results and does not claim a baseline is complete."
