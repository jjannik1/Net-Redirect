# Build a standalone BandwidthLimiter.exe with PyInstaller:
#   powershell -ExecutionPolicy Bypass -File build_exe.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
python -m pip install -r requirements.txt pyinstaller
# WinDivert.dll/.sys ship with pydivert; PyInstaller picks the dll up via
# the package, but add the whole pydivert data dir explicitly to be safe.
$pydivertDir = python -c "import pydivert,os;print(os.path.dirname(pydivert.__file__))"
pyinstaller --noconfirm --windowed --name BandwidthLimiter `
    --add-data "$pydivertDir;pydivert" `
    --collect-all pydivert main.py
Write-Host "Done: dist\BandwidthLimiter\BandwidthLimiter.exe (run as Administrator for capture)"
