# Install the background engine as a logon Scheduled Task so limiting
# survives closing the GUI (and starts at every logon).
#
# Run from an ELEVATED PowerShell (Capture via WinDivert needs admin):
#   powershell -ExecutionPolicy Bypass -File install-autostart.ps1
#
# Manage:
#   Get-ScheduledTask NetRedirectServe
#   Stop-ScheduledTask NetRedirectServe    # background engine stops
#   .\uninstall-autostart.ps1              # remove the task
#
# This uses pythonw.exe (no console window) running `main.py --serve`.
# The task runs with highest privileges; if the capture still fails,
# check Event Viewer / run `python main.py --serve` in a terminal first.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$python = (Get-Command python -ErrorAction Stop).Source
$pythonw = $python -replace "python\.exe$", "pythonw.exe"
if (-not (Test-Path $pythonw)) { $pythonw = $python }

$action = New-ScheduledTaskAction -Execute $pythonw `
    -Argument "`"main.py`" --serve" -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" `
    -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit 0

Register-ScheduledTask -TaskName "NetRedirectServe" -Action $action `
    -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "NetRedirectServe"
Write-Host "Installed and started scheduled task 'NetRedirectServe' (background engine, logon autostart)."
Write-Host "  check:  Get-ScheduledTask NetRedirectServe"
Write-Host "  stop:   Stop-ScheduledTask NetRedirectServe"
Write-Host "  remove: .\uninstall-autostart.ps1"
