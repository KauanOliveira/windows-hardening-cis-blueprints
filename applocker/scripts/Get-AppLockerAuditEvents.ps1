<#
.SYNOPSIS
    Summarizes AppLocker Audit (8003) and Block (8004) events to speed up exception tuning.
.DESCRIPTION
    Queries the Microsoft-Windows-AppLocker/EXE and DLL event log, parses XML payloads to extract
    FilePath and FQBN (Publisher signature), and aggregates occurrences for Audit-to-Enforce triage.
.EXAMPLE
    .\Get-AppLockerAuditEvents.ps1 -Hours 48
.EXAMPLE
    .\Get-AppLockerAuditEvents.ps1 -Hours 24 -ExportCsv ".\applocker-triage.csv"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [Parameter(Mandatory = $false)]
    [string]$ExportCsv
)

$logName = "Microsoft-Windows-AppLocker/EXE and DLL"
$startTime = (Get-Date).AddHours(-$Hours)

try {
    $events = Get-WinEvent -FilterHashtable @{
        LogName   = $logName
        Id        = @(8003, 8004)
        StartTime = $startTime
    } -ErrorAction Stop
}
catch {
    if ($_.Exception.Message -match "No events were found|Nenhum evento foi encontrado") {
        Write-Host "[INFO] No AppLocker 8003/8004 events found in the last $Hours hour(s)." -ForegroundColor Yellow
        return
    }
    Write-Error "Failed to query '$logName': $_"
    return
}

$parsed = foreach ($evt in $events) {
    [xml]$xmlData = $evt.ToXml()
    $data = $xmlData.Event.UserData.RuleAndFileData

    [PSCustomObject]@{
        EventId  = $evt.Id
        Action   = if ($evt.Id -eq 8003) { "WouldBlock (Audit)" } else { "Blocked (Enforce)" }
        FilePath = $data.FilePath
        FQBN     = if ([string]::IsNullOrWhiteSpace($data.Fqbn)) { "UNSIGNED" } else { $data.Fqbn }
        RuleName = $data.RuleName
    }
}

$summary = $parsed |
    Group-Object -Property EventId, Action, FilePath, FQBN |
    ForEach-Object {
        $sample = $_.Group[0]
        [PSCustomObject]@{
            Hits     = $_.Count
            EventId  = $sample.EventId
            Action   = $sample.Action
            FilePath = $sample.FilePath
            FQBN     = $sample.FQBN
        }
    } |
    Sort-Object -Property Hits -Descending

if ($ExportCsv) {
    $summary | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
    Write-Host "[OK] Report exported to '$ExportCsv'." -ForegroundColor Green
}

$summary | Format-Table -AutoSize
