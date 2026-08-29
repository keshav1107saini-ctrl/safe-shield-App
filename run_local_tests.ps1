# SafeShield Phase 1 Local Verification Script
# Compiles core Java files and executes the unit test suite without Android SDK dependencies

$ErrorActionPreference = "Stop"

Write-Host "Starting SafeShield local verification..." -ForegroundColor Cyan

# Define directories
$srcDir = "app\src\main\java"
$testDir = "app\src\test\java"
$outDir = "out_test"

# Ensure output directory is clean
if (Test-Path $outDir) {
    Remove-Item -Recurse -Force $outDir
}
New-Item -ItemType Directory -Path $outDir | Out-Null

try {
    # 1. Collect all core logic files (exclude Android UI/DB/Service/Permission-analyzer files since they depend on the Android SDK)
    $sourceFiles = Get-ChildItem -Path $srcDir -Recurse -Filter "*.java" | Where-Object {
        $_.FullName -notlike "*\ui\*" -and $_.FullName -notlike "*\db\*" -and $_.FullName -notlike "*\service\*" -and $_.FullName -notlike "*AppPermissionAnalyzer.java"
    } | ForEach-Object { $_.FullName }

    # 2. Collect all test files
    $testFiles = Get-ChildItem -Path $testDir -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }

    # Combine file lists
    $allFiles = $sourceFiles + $testFiles

    Write-Host "Compiling $($allFiles.Count) Java classes..." -ForegroundColor Yellow
    
    # Run javac compiling into the out directory
    & javac -d $outDir $allFiles

    Write-Host "Compilation successful!" -ForegroundColor Green
    Write-Host "Running SafeShield Test Suite..." -ForegroundColor Yellow

    # Run LocalTestRunner
    & java -cp $outDir com.example.safeshield.LocalTestRunner

    Write-Host "Verification completed successfully." -ForegroundColor Green

} catch {
    Write-Error "Verification failed during compile or execution step."
    exit 1
} finally {
    # Clean up build artifacts
    if (Test-Path $outDir) {
        Remove-Item -Recurse -Force $outDir | Out-Null
    }
}
