<#
.SYNOPSIS
    Build and check ConfigSentry from a clean checkout, then write sample reports.

.DESCRIPTION
    Steps, in this order; the script stops at the first one that fails and exits with code 1:

      1. create the virtual environment in .venv (skipped when it exists)
      2. install the pinned requirements and ConfigSentry itself
      3. ruff check, ruff format --check, mypy
      4. the test suite with coverage (fails under 85 %)
      5. scan tests\fixtures and write reports\fixtures.{txt,json,sarif,xml,html}

    Step 2 downloads packages from PyPI. Nothing else uses the network.
    Step 5 scans deliberately insecure fixtures, so the scan exits with 1 ("findings at or above
    the threshold"). That is the expected result here; exit codes 2 and 3 are failures.

.PARAMETER Python
    The Python interpreter used to create the virtual environment (3.11 or 3.12).
    Default: the "py" launcher with -3.12, else "python" from the PATH.

.EXAMPLE
    powershell -File scripts\run_all.ps1
#>
param(
    [string]$Python = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$venvPython = Join-Path $root ".venv\Scripts\python.exe"
$started = Get-Date

function Invoke-Step {
    param(
        [string]$Name,
        [scriptblock]$Command,
        [int[]]$Allowed = @(0)
    )
    Write-Host ""
    Write-Host "== $Name"
    $global:LASTEXITCODE = 0
    & $Command
    $code = $LASTEXITCODE
    if ($Allowed -notcontains $code) {
        Write-Host "FAILED: $Name (exit code $code)"
        exit 1
    }
    Write-Host "ok: $Name (exit code $code)"
}

if (-not (Test-Path -LiteralPath $venvPython)) {
    Invoke-Step "create the virtual environment" {
        if ($Python -ne "") {
            & $Python -m venv .venv
        }
        elseif (Get-Command py -ErrorAction SilentlyContinue) {
            & py -3.12 -m venv .venv
        }
        else {
            & python -m venv .venv
        }
    }
}
else {
    Write-Host "== virtual environment found in .venv"
}

Invoke-Step "upgrade pip" { & $venvPython -m pip install --disable-pip-version-check --quiet --upgrade pip }
Invoke-Step "install the pinned requirements" { & $venvPython -m pip install --disable-pip-version-check --quiet -r requirements-dev.txt }
Invoke-Step "install ConfigSentry" { & $venvPython -m pip install --disable-pip-version-check --quiet --no-deps -e . }

Invoke-Step "ruff check" { & $venvPython -m ruff check . }
Invoke-Step "ruff format --check" { & $venvPython -m ruff format --check . }
Invoke-Step "mypy" { & $venvPython -m mypy }

Invoke-Step "tests with coverage" {
    & $venvPython -m pytest -q -p no:cacheprovider --cov=configsentry --cov-report=term --cov-fail-under=85
}

Invoke-Step "same result with worker processes" { & $venvPython "scripts\compare_jobs.py" "tests\fixtures" --jobs 2 }

New-Item -ItemType Directory -Force -Path (Join-Path $root "reports") | Out-Null
$formats = [ordered]@{ table = "txt"; json = "json"; sarif = "sarif"; junit = "xml"; html = "html" }
foreach ($format in $formats.Keys) {
    $target = Join-Path "reports" ("fixtures." + $formats[$format])
    Invoke-Step "sample report: $format -> $target" {
        & $venvPython -m configsentry scan "tests\fixtures" --format $format --output $target
    } -Allowed @(0, 1)
    if (-not (Test-Path -LiteralPath $target) -or (Get-Item -LiteralPath $target).Length -eq 0) {
        Write-Host "FAILED: $target was not written"
        exit 1
    }
}

$seconds = [int]((Get-Date) - $started).TotalSeconds
Write-Host ""
Write-Host "ALL STEPS PASSED in $seconds s. Sample reports are in the reports folder."
exit 0
