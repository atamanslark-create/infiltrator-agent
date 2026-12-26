$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $project
try {
    $python = (Get-Command python).Source
    $basePrefix = & $python -c 'import sys; print(sys.base_prefix)'
    if ($LASTEXITCODE -ne 0) { throw 'Failed to detect the base Python environment' }

    $arguments = @(
        '-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir', '--noconsole',
        '--name', 'infiltrator-agent', '--paths', 'src'
    )
    # Conda хранит sqlite3, SSL, compression и другие runtime DLL отдельно от python.exe.
    $runtimeBin = Join-Path $basePrefix 'Library\bin'
    if (Test-Path -LiteralPath $runtimeBin) {
        $arguments += @('--paths', $runtimeBin)
        $runtimeDlls = @('sqlite3.dll', 'libmpdec-4.dll', 'zstd.dll', 'liblzma.dll', 'LIBBZ2.dll', 'libexpat.dll', 'ffi.dll')
        foreach ($name in $runtimeDlls) {
            $dll = Join-Path $runtimeBin $name
            if (Test-Path -LiteralPath $dll) {
                $arguments += @('--add-binary', "$dll;.")
            }
        }
    }
    $arguments += @(
        '--hidden-import', 'win32timezone', '--hidden-import', 'win32serviceutil',
        '--hidden-import', 'servicemanager', '--hidden-import', 'pystray._win32',
        '--exclude-module', 'PIL.AvifImagePlugin', '--exclude-module', 'PIL._avif',
        '--exclude-module', 'PIL._imagingft', 'packaging/agent_entry.py'
    )
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Agent build failed' }

    & 'dist/infiltrator-agent/infiltrator-agent.exe' self-test
    if ($LASTEXITCODE -ne 0) { throw 'Built agent self-test failed' }
    Compress-Archive -Path 'dist/infiltrator-agent/*' -DestinationPath 'dist/agent-release.zip' -Force
} finally {
    Pop-Location
}
