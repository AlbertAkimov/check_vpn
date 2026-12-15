$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
if (Test-Path build) { Remove-Item -Recurse -Force build }
New-Item -ItemType Directory -Force -Path build\classes, dist | Out-Null
$sources = Get-ChildItem -Recurse -Filter *.java src | ForEach-Object { $_.FullName }
javac --release 17 -encoding UTF-8 -d build\classes @sources
jar cfe dist\check-vpn.jar check.vpn.GuardMain -C build\classes .
java -jar dist\check-vpn.jar --self-check
Write-Output "Собрано: dist\check-vpn.jar"
