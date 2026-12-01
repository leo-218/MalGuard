[CmdletBinding()]
param(
    [string]$MainPython,
    [string]$EmberPython,
    [switch]$SkipInstall
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Invoke-Checked {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Command failed: $Executable $($Arguments -join ' ')" }
}

function Ensure-Environment {
    param([string]$Name, [string]$BasePython, [string]$Version)
    $environmentRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot $Name))
    if (-not $environmentRoot.StartsWith($projectRoot + [IO.Path]::DirectorySeparatorChar)) {
        throw 'Environment path escaped the project.'
    }
    $pythonPath = Join-Path $environmentRoot 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $pythonPath)) {
        if (Test-Path -LiteralPath $environmentRoot) {
            throw "$Name exists but has no Python. Rename it as a backup before rerunning; no files were deleted."
        }
        if (-not $BasePython) {
            $launcher = Get-Command py -ErrorAction Stop
            $BasePython = (& $launcher.Source "-$Version" -c 'import sys; print(sys.executable)' | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) { throw "Install Python $Version x64 or supply its executable path." }
        }
        Invoke-Checked -Executable $BasePython -Arguments @('-c', "import sys,struct; assert sys.version_info[:2] == tuple(map(int,'$Version'.split('.'))) and struct.calcsize('P') == 8")
        Invoke-Checked -Executable $BasePython -Arguments @('-m', 'venv', $environmentRoot)
    }
    Invoke-Checked -Executable $pythonPath -Arguments @('-c', "import sys,struct; assert sys.version_info[:2] == tuple(map(int,'$Version'.split('.'))) and struct.calcsize('P') == 8, 'Wrong Python version: preserve/rename this venv and recreate it'")
    return $pythonPath
}

Push-Location -LiteralPath $projectRoot
try {
    $main = Ensure-Environment -Name '.venv' -BasePython $MainPython -Version '3.11'
    $ember = Ensure-Environment -Name '.venv-ember' -BasePython $EmberPython -Version '3.7'
    if (-not $SkipInstall) {
        Invoke-Checked -Executable $main -Arguments @('-m', 'pip', 'install', '-r', 'requirements.txt')
        Invoke-Checked -Executable $ember -Arguments @('-m', 'pip', 'install', 'pip==24.0')
        Invoke-Checked -Executable $ember -Arguments @('-m', 'pip', 'install', '-r', 'requirements-ember.txt')
    }
    Invoke-Checked -Executable $main -Arguments @('-m', 'pip', 'check')
    Invoke-Checked -Executable $ember -Arguments @('-m', 'pip', 'check')
    if (-not (Test-Path -LiteralPath 'models\ember_model.txt') -or
        -not (Test-Path -LiteralPath 'models\ember_model.meta.json')) {
        if (Test-Path -LiteralPath 'models\ember_model.joblib') {
            Invoke-Checked -Executable $ember -Arguments @('-B', 'scripts\export_model.py')
        } else {
            throw 'No trained model found. Put the native model + manifest in models, or run scripts/run.ps1 train after installing the EMBER dataset.'
        }
    }
    Invoke-Checked -Executable $main -Arguments @('-B', 'scripts\doctor.py')
    Write-Host 'Ready. Start with: .\scripts\run.ps1 web'
} finally { Pop-Location }
