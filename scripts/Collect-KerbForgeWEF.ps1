[CmdletBinding()]
param(
    [string]$OutputPath = ".\kerbforge-wef.jsonl",
    [string]$CheckpointPath = ".\kerbforge-wef.checkpoint",
    [int]$PollSeconds = 2,
    [switch]$ReplayExisting
)
$ErrorActionPreference = "Stop"
if ($PollSeconds -lt 1 -or $PollSeconds -gt 60) { throw "PollSeconds must be 1..60" }
$logName = "ForwardedEvents"

# WEF prerequisites: configure a source-initiated or collector-initiated
# subscription with GPO/wecutil, and forward Security + Directory Service
# channels from the lab DCs. This script reads the collector's local
# ForwardedEvents channel; it does not remotely authenticate to source hosts.

$lastRecordId = 0L
if (Test-Path $CheckpointPath) {
    $stored = Get-Content -Path $CheckpointPath -Raw -ErrorAction Stop
    if ($stored.Trim()) { $lastRecordId = [long]$stored.Trim() }
} elseif (-not $ReplayExisting) {
    try {
        $latest = Get-WinEvent -LogName $logName -MaxEvents 1 -ErrorAction Stop
        if ($latest) { $lastRecordId = [long]$latest.RecordId }
    } catch {
        Write-Warning "ForwardedEvents is empty or unavailable; starting at record 0."
    }
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
Write-Host "Following $logName from record ID $lastRecordId. Ctrl+C to stop."
Write-Host "Appending JSONL to $OutputPath"

while ($true) {
    try {
        $xpath = "*[System[EventRecordID > $lastRecordId]]"
        $batch = @(Get-WinEvent -LogName $logName -FilterXPath $xpath -ErrorAction SilentlyContinue | Sort-Object RecordId)
        foreach ($event in $batch) {
            $xml = [xml]$event.ToXml()
            $eventData = [ordered]@{}
            if ($xml.Event.EventData -and $xml.Event.EventData.Data) {
                foreach ($node in $xml.Event.EventData.Data) {
                    $key = [string]$node.Name
                    if (-not $key) { $key = "Data$($eventData.Count)" }
                    $eventData[$key] = [string]$node.'#text'
                }
            }
            $record = [ordered]@{
                TimeCreated = $event.TimeCreated.ToUniversalTime().ToString("o")
                EventId = $event.Id
                Provider = $event.ProviderName
                Channel = [string]$event.LogName
                Computer = [string]$event.MachineName
                RecordId = [long]$event.RecordId
                EventData = $eventData
                Message = $event.Message
            }
            ($record | ConvertTo-Json -Depth 8 -Compress) | Add-Content -Path $OutputPath -Encoding UTF8
            if ([long]$event.RecordId -gt $lastRecordId) { $lastRecordId = [long]$event.RecordId }
        }
        if ($batch.Count -gt 0) { Set-Content -Path $CheckpointPath -Value $lastRecordId -NoNewline }
    } catch {
        Write-Warning "WEF read failed: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $PollSeconds
}
