[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [ValidateSet('web','scan','doctor','test','train','evaluate','export')]
    [string]$Command = 'web',
    [string]$File,
    [string]$Manifest
)
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
# Resolve input relative to the caller, before changing working directory.
if ($File) { $File = [IO.Path]::GetFullPath($File) }
if ($Manifest) { $Manifest = [IO.Path]::GetFullPath($Manifest) }
$main = Join-Path $projectRoot '.venv\Scripts\python.exe'
$ember = Join-Path $projectRoot '.venv-ember\Scripts\python.exe'
$python = if ($Command -in @('train','export')) { $ember } else { $main }
if (-not (Test-Path -LiteralPath $python)) { throw 'Environment missing. Run scripts/setup.ps1 first.' }
$arguments = switch ($Command) {
    'web' { @('-B','-m','web.app') }
    'scan' { if (-not $File) { throw 'Use scan -File PATH' }; @('-B','main.py',$File) }
    'doctor' { if ($File) { @('-B','scripts\doctor.py','--sample',$File) } else { @('-B','scripts\doctor.py') } }
    'test' { @('-B','-m','pytest','-q','-p','no:cacheprovider') }
    'train' { @('-B','-m','training.train_ember') }
    'evaluate' { if (-not $Manifest) { throw 'Use evaluate -Manifest manifest.csv' }; @('-B','-m','training.evaluate_hybrid',$Manifest) }
    'export' { @('-B','scripts\export_model.py') }
}
Push-Location -LiteralPath $projectRoot
try {
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command exited with code $LASTEXITCODE" }
} finally { Pop-Location }
