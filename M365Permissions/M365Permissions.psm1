# M365Permissions — Module entry point
# Initializes the .NET engine and auto-opens the GUI in interactive sessions.

$script:Engine = $null
$script:ModuleRoot = $PSScriptRoot
$script:GuiRoot = Join-Path $PSScriptRoot 'gui' 'static'

function Get-M365Engine {
    if ($null -eq $script:Engine) {
        $dbFolder = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'JSolveBV' 'M365Permissions'
        if (-not (Test-Path $dbFolder)) { New-Item -ItemType Directory -Path $dbFolder -Force | Out-Null }
        $dbPath = Join-Path $dbFolder 'data.db'
        $script:Engine = [M365Permissions.Engine.Engine]::new($dbPath)
    }
    return $script:Engine
}

# One-line Cloud Edition note on the host, never on the output stream. Off with Set-M365Config -CloudTips $false.
function Write-M365CloudTip {
    param([string]$Text)
    try { if (-not (Get-M365Engine).GetConfig().CloudTips) { return } } catch { return }
    Write-Host $Text -ForegroundColor DarkGray
}

# Dot-source all public functions
$publicPath = Join-Path $PSScriptRoot 'public'
if (Test-Path $publicPath) {
    Get-ChildItem -Path $publicPath -Filter '*.ps1' -Recurse | ForEach-Object {
        . $_.FullName
    }
}

# Auto-start GUI on module import in interactive sessions (skip if M365_NO_AUTOSTART is set)
if ([Environment]::UserInteractive -and -not [Environment]::GetCommandLineArgs().Contains('-NonInteractive') -and -not $env:M365_NO_AUTOSTART) {
    try {
        $engine = Get-M365Engine
        $port = ($engine.GetConfig()).GuiPort
        $engine.StartServer($port, $script:GuiRoot, $true)
        Write-Host "M365Permissions GUI started at http://localhost:$port" -ForegroundColor Cyan
        Write-M365CloudTip "Scheduled scans, files and folders, escalation paths and a risk queue are in the Cloud Edition. Demo on a fictional company: https://demo.m365permissions.com/demo"
    }
    catch {
        Write-Warning "Failed to auto-start GUI: $_"
    }
}

# Shared cleanup logic
function script:Cleanup-Engine {
    if ($null -ne $script:Engine) {
        try {
            $null = $script:Engine.StopServerAsync().GetAwaiter().GetResult()
        } catch { }
        try {
            $script:Engine.Dispose()
        } catch { }
        $script:Engine = $null
    }
}

# Cleanup on module removal (Remove-Module)
$MyInvocation.MyCommand.ScriptBlock.Module.OnRemove = {
    script:Cleanup-Engine
}

# Cleanup on PowerShell process exit (closing the window)
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action {
    script:Cleanup-Engine
} | Out-Null
