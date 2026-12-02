<#
.SYNOPSIS
  Collects local OS/build and AD DS role evidence for KerbForge.
.DESCRIPTION
  Run locally on the domain controller in an elevated PowerShell session.
  Read-only: queries OS registry/CIM, NTDS service and installed hotfixes.
  It does not change system or directory configuration.
.EXAMPLE
  .\Collect-KerbForgeInventory.ps1 -OutputPath .\dc01-inventory.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\kerbforge-windows-inventory.json"
)

$ErrorActionPreference = "Stop"
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$ntds = Get-Service -Name NTDS -ErrorAction SilentlyContinue
$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 100 | ForEach-Object {
    [ordered]@{
        HotFixID = $_.HotFixID
        InstalledOn = if ($_.InstalledOn) { $_.InstalledOn.ToString("o") } else { $null }
        Description = $_.Description
    }
})

$productName = if ($cv.ProductName) { [string]$cv.ProductName } else { [string]$os.Caption }
$ubr = if ($null -ne $cv.UBR) { [int]$cv.UBR } else { 0 }
$isDc = ($null -ne $ntds)
$roleState = if ($ntds) { [string]$ntds.Status } else { "NotInstalled" }

$result = [ordered]@{
    ComputerName = $env:COMPUTERNAME
    Caption = [string]$os.Caption
    ProductName = $productName
    Version = [string]$os.Version
    BuildNumber = [string]$os.BuildNumber
    UBR = $ubr
    DisplayVersion = [string]$cv.DisplayVersion
    IsDomainController = $isDc
    NtdsServiceState = $roleState
    CollectedAtUtc = [DateTime]::UtcNow.ToString("o")
    InstalledHotfixes = $hotfixes
}

$json = $result | ConvertTo-Json -Depth 6
$json | Set-Content -Path $OutputPath -Encoding UTF8
Write-Output $json
Write-Host "Inventory saved to $OutputPath" -ForegroundColor Green
