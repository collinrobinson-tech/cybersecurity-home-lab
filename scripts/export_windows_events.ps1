<#
.SYNOPSIS
    Export selected Windows Security events to JSON for the lab parser.

.DESCRIPTION
    Reads Event IDs 4624, 4625, and 4740 from the local Security log and
    writes a JSON file the Python parser can read. Run on a lab VM you own.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\export_windows_events.ps1 -OutFile .\win-security.json
#>

[CmdletBinding()]
param(
    [string]$OutFile = ".\windows-security-export.json",
    [int]$MaxEvents = 500
)

$ids = @(4624, 4625, 4740)
$events = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $ids } -MaxEvents $MaxEvents |
    ForEach-Object {
        $xml = [xml]$_.ToXml()
        $data = @{}
        foreach ($node in $xml.Event.EventData.Data) {
            $data[$node.Name] = $node.'#text'
        }
        [pscustomobject]@{
            EventID        = $_.Id
            TimeCreated    = $_.TimeCreated.ToUniversalTime().ToString("o")
            TargetUserName = $data["TargetUserName"]
            IpAddress      = $data["IpAddress"]
            Computer       = $_.MachineName
            LogonType      = $data["LogonType"]
        }
    }

$events | ConvertTo-Json -Depth 4 | Set-Content -Path $OutFile -Encoding utf8
Write-Host "Wrote $($events.Count) events to $OutFile"
