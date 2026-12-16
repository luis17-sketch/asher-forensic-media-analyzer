# Compila Asher.exe con PyInstaller. Por defecto deja el resultado en dist\.
# Uso:
#   .\build_exe.ps1
#   .\build_exe.ps1 -Destination C:\ruta\de\salida   # copia adicional
#   .\build_exe.ps1 -SkipTests
param(
    [string]$Destination = "",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$python = Join-Path $root ".venv\Scripts\python.exe"
$pyinstaller = Join-Path $root ".venv\Scripts\pyinstaller.exe"

if (-not (Test-Path $python)) {
    throw "No se encontró $python. Crea el entorno con: py -3.13 -m venv .venv"
}
$venvCheck = & $python -c "import sys; print(sys.executable)" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "El entorno .venv no es válido en este equipo. Elimine .venv y recreelo con: py -3.14 -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller"
}
Write-Host "==> Validando el entorno virtual..." -ForegroundColor Cyan
if (-not (Test-Path $pyinstaller)) {
    throw "PyInstaller no está instalado. Ejecuta: .\.venv\Scripts\python.exe -m pip install pyinstaller"
}
if (-not (Test-Path (Join-Path $root "bin\exiftool.exe"))) {
    throw "Falta bin\exiftool.exe. Descarga ExifTool y colócalo en bin\ antes de compilar."
}

Write-Host "==> Compilando Asher.exe (onefile, sin consola)..." -ForegroundColor Cyan
& $pyinstaller --noconfirm --clean Asher.spec
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller terminó con código $LASTEXITCODE."
}

$exe = Join-Path $root "dist\Asher.exe"
if (-not (Test-Path $exe)) {
    throw "No se generó $exe."
}

if (-not $SkipTests) {
    Write-Host "==> Ejecutando auto-test profundo del ejecutable..." -ForegroundColor Cyan
    $report = Join-Path $env:TEMP "asher_selftest_final.json"
    Remove-Item $report -ErrorAction SilentlyContinue
    $process = Start-Process -FilePath $exe -ArgumentList "--selftest", "--deep", $report -Wait -PassThru
    if (Test-Path $report) {
        $result = Get-Content $report -Raw | ConvertFrom-Json
        if (-not $result.ok) {
            throw "El auto-test falló: $($result.errors -join '; ')"
        }
        Write-Host ("    OK · frozen={0} · ExifTool={1} · PDF xhtml2pdf={2} B" -f `
            $result.frozen, $result.exiftool.version, $result.flujo_completo.xhtml_pdf_bytes) -ForegroundColor Green
    } else {
        throw "El auto-test no generó el informe JSON (código $($process.ExitCode))."
    }
}

if ($Destination) {
    $target = Join-Path $Destination "Asher.exe"
    Copy-Item $exe $target -Force
    $size = [math]::Round((Get-Item $target).Length / 1MB, 2)
    Write-Host "==> Ejecutable copiado a $target ($size MB)" -ForegroundColor Green
} else {
    Write-Host "==> Ejecutable listo en $exe" -ForegroundColor Green
}
