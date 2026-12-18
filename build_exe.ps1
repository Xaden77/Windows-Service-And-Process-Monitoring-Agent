# build_exe.ps1
#
# Builds dist\ProcessMonitorAgent.exe - a single-file Windows app of the GUI.
#
# Run from the project folder with your virtual environment active:
#     powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
#
# What it does:
#   1. installs/updates PyInstaller
#   2. runs the full test suite and stops if anything fails
#   3. packages gui.py with:
#        --onefile     one .exe file
#        --windowed    no console window behind the app
#        --uac-admin   Windows asks for administrator rights on start (full visibility)
#        --add-data    default rules.json + demo baseline (copied next to the .exe on first run)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "`n[1/3] Installing PyInstaller..." -ForegroundColor Cyan
python -m pip install --upgrade pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install pyinstaller failed." }

Write-Host "`n[2/3] Running tests..." -ForegroundColor Cyan
python -m unittest discover -s tests
if ($LASTEXITCODE -ne 0) { throw "Tests failed - not building the .exe." }

Write-Host "`n[3/3] Building the .exe..." -ForegroundColor Cyan
python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin `
    --name ProcessMonitorAgent `
    --add-data "config\rules.json;config" `
    --add-data "config\service_baseline_demo.json;config" `
    --hidden-import wmi `
    gui.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }

$exe = Join-Path $PSScriptRoot "dist\ProcessMonitorAgent.exe"
$size = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Host "`nBuilt: $exe ($size MB)" -ForegroundColor Green
Write-Host "Copy it into its own folder (e.g. C:\Tools\ProcessMonitorAgent\) before running:"
Write-Host "it creates config\ and logs\ next to itself on first start."