# Remove the NetRedirect background-engine scheduled task.
$ErrorActionPreference = "Continue"
Stop-ScheduledTask -TaskName "NetRedirectServe" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "NetRedirectServe" -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Removed scheduled task 'NetRedirectServe' (background engine stopped; rules untouched)."
