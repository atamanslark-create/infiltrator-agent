param(
    [Parameter(Mandatory=$true)][string]$Server,
    [Parameter(Mandatory=$true)][string]$Code
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Откройте PowerShell от имени администратора'
}
$executable = Join-Path $PSScriptRoot 'infiltrator-agent.exe'
$process = Start-Process -FilePath $executable -ArgumentList @('install', '--server', $Server, '--code', $Code) -WindowStyle Hidden -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "Ошибка установки: $($process.ExitCode)" }
