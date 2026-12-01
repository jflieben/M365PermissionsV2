function Start-M365Scan {
    <#
    .SYNOPSIS
        Starts a permission scan across selected Microsoft 365 services.
    .PARAMETER ScanTypes
        Which services to scan: SharePoint, Entra, Teams, Exchange, OneDrive, PowerBI,
        PowerAutomate, Azure, AzureDevOps and/or Purview. Default: SharePoint, Entra, Exchange.
    .PARAMETER Wait
        Block until the scan finishes, showing a progress bar.
    .EXAMPLE
        Start-M365Scan
    .EXAMPLE
        Start-M365Scan -ScanTypes SharePoint, Entra
    .EXAMPLE
        Start-M365Scan -ScanTypes Entra, Teams -Wait
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('SharePoint', 'Entra', 'Teams', 'Exchange', 'OneDrive', 'PowerBI', 'PowerAutomate', 'Azure', 'AzureDevOps', 'Purview')]
        [string[]]$ScanTypes = @('SharePoint', 'Entra', 'Exchange'),

        # Block until the scan finishes, showing a progress bar instead of returning immediately.
        [switch]$Wait
    )

    $engine = Get-M365Engine
    $result = $engine.StartScanDetailedAsync([System.Collections.Generic.List[string]]$ScanTypes).GetAwaiter().GetResult()
    $scanId = $result.ScanId
    Write-Host "Scan started (ID: $scanId)." -ForegroundColor Cyan
    foreach ($warning in $result.Warnings) { Write-Warning $warning }

    if (-not $Wait) {
        Write-Host "Use Get-M365ScanStatus to monitor progress." -ForegroundColor Cyan
        return $scanId
    }

    try {
        while ($true) {
            Start-Sleep -Seconds 2
            $progress = $engine.GetScanProgress()
            if ($null -eq $progress) { continue }

            $status = $progress.OverallStatus.ToString()
            $percent = [math]::Min(100, [int]$progress.OverallPercent)
            $eta = $progress.EstimatedTimeRemaining
            Write-Progress -Activity "M365 Scan #$scanId" -Status "$status - $percent%$(if ($eta) { " ($eta)" })" -PercentComplete $percent

            if ($status -notin @('Running', 'Pending')) { break }
        }
    }
    finally {
        Write-Progress -Activity "M365 Scan #$scanId" -Completed
    }

    $final = $engine.GetScanProgress()
    $finalStatus = if ($final) { $final.OverallStatus.ToString() } else { 'Unknown' }
    $color = if ($finalStatus -eq 'Completed') { 'Green' } elseif ($finalStatus -eq 'CompletedWithErrors') { 'Yellow' } else { 'Red' }
    Write-Host "Scan #$scanId finished: $finalStatus" -ForegroundColor $color
    if ($finalStatus -in @('Completed', 'CompletedWithErrors')) {
        $risk = $engine.GetRiskSummary($scanId, $null)
        $levels = foreach ($level in 'Critical', 'High', 'Medium', 'Low', 'Info') { "$([int]$risk[$level]) $level" }
        Write-Host "Findings: $($levels -join ', '). Details: Get-M365RiskSummary, Get-M365Permissions -RiskLevel Critical, High" -ForegroundColor Cyan
        Write-M365CloudTip "Not in this scan: files and folders with unique permissions, escalation paths, and what changed since last time. The Cloud Edition reads those on a schedule; demo: https://demo.m365permissions.com/demo"
    }
    return $scanId
}
