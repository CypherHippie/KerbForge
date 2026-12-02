[CmdletBinding()]
param(
    [string]$OutputPath = ".\\kerbforge-events.json",
    [int]$Hours = 24,
    [int]$MaxEventsPerLog = 5000
)
$ErrorActionPreference = "Stop"
if ($Hours -lt 1 -or $Hours -gt 720) { throw "Hours must be 1..720" }
if ($MaxEventsPerLog -lt 1 -or $MaxEventsPerLog -gt 20000) { throw "MaxEventsPerLog must be 1..20000" }
$start = (Get-Date).AddHours(-$Hours)
$logs = @("Security", "Directory Service", "Microsoft-Windows-RPC/Operational")
$results = [System.Collections.Generic.List[object]]::new()
foreach ($log in $logs) {
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName=$log; StartTime=$start } -MaxEvents $MaxEventsPerLog -ErrorAction Stop
        foreach ($event in $events) {
            $xml = [xml]$event.ToXml()
            $eventData = @{}
            if ($xml.Event.EventData -and $xml.Event.EventData.Data) {
                foreach ($node in $xml.Event.EventData.Data) {
                    $key = [string]$node.Name
                    if (-not $key) { $key = "Data$($eventData.Count)" }
                    $eventData[$key] = [string]$node.'#text'
                }
            }
            $results.Add([pscustomobject]@{
                TimeCreated = $event.TimeCreated.ToUniversalTime().ToString("o")
                EventId = $event.Id
                Provider = $event.ProviderName
                Channel = $log
                Computer = $event.MachineName
                RecordId = $event.RecordId
                EventData = $eventData
                Message = $event.Message
            })
        }
    } catch {
        Write-Warning "Could not read log '$log': $($_.Exception.Message)"
    }
}
$results | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "Exported $($results.Count) actual events to $OutputPath"
Write-Host "Review access rights and protect the output; Security logs may contain sensitive account and host data."
