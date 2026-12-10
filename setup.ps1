param(
    [switch]$Dev
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

function Find-Python310Plus {
    $candidates = @(
        @{ Exe = "py"; Args = @("-3.11") },
        @{ Exe = "py"; Args = @("-3") },
        @{ Exe = "python"; Args = @() },
        @{ Exe = "python3"; Args = @() }
    )
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) {
            continue
        }
        try {
            $ver = & $c.Exe @($c.Args + @("-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")) 2>$null
            if ($LASTEXITCODE -eq 0 -and $ver) {
                $parts = $ver.Trim().Split(".")
                if ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10) {
                    return $c
                }
            }
        } catch {
            continue
        }
    }
    return $null
}

$py = Find-Python310Plus
if (-not $py) {
    Write-Error "Python 3.10+ is required. Install Python 3.11 from https://www.python.org/ and re-run setup.ps1."
    exit 1
}

$venvPy = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    Write-Host "Creating virtual environment in .venv..."
    & $py.Exe @($py.Args + @("-m", "venv", ".venv"))
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "Upgrading pip and installing dependencies from requirements.txt..."
& $venvPy -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $venvPy -m pip install -r (Join-Path $Root "requirements.txt")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Dev) {
    Write-Host "Installing dev/packaging dependency (pyinstaller)..."
    & $venvPy -m pip install pyinstaller
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "Verifying core imports..."
$env:PYTHONPATH = $Root
& $venvPy -c "import proton.session.pgp_verify, proton.keyring.os_keyring, cryptography, keyring, fastapi, segno, webview; print('All core modules imported OK.')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Setup complete! Launch ProtonWG Studio with:"
Write-Host "  .\.venv\Scripts\python.exe .\app.py"
Write-Host "Or in browser mode:"
Write-Host "  .\.venv\Scripts\python.exe .\app.py --web"
