param(
    [string]$OpenSuiteJar = "",
    [string]$OutputName = "opensuite-mcp.jar"
)

$ErrorActionPreference = "Stop"

if (-not $OpenSuiteJar) {
    $found = Get-ChildItem -Path "D:\Program Files\OpenSuite\app" -Filter "opensuite*.jar" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($found) {
        $OpenSuiteJar = $found.FullName
    } else {
        throw "Could not auto-detect opensuite*.jar. Pass -OpenSuiteJar 'C:\path\to\opensuite.jar'"
    }
}

Write-Host "Using Open Suite JAR: $OpenSuiteJar"

$outDir = Join-Path $PSScriptRoot "build"
$distDir = Join-Path $PSScriptRoot "dist"
if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $outDir, $distDir | Out-Null

$sources = Get-ChildItem -Path (Join-Path $PSScriptRoot "src") -Filter "*.java" -Recurse | ForEach-Object { $_.FullName }

Write-Host "Compiling $($sources.Count) Java files..."
& javac -cp $OpenSuiteJar -d $outDir @sources
if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

$jarPath = Join-Path $distDir $OutputName
Write-Host "Packaging $jarPath..."
& jar cf $jarPath -C $outDir .
if ($LASTEXITCODE -ne 0) { throw "jar failed with exit code $LASTEXITCODE" }

Write-Host "Build succeeded: $jarPath"
