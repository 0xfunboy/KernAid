#requires -Version 7.2
# Single-use, private answer DVD. The reversible Windows answer format must
# never be published. Keep this only for the fresh KernAid-LAB installation.
[CmdletBinding()]
param([switch]$RC21,[switch]$RC24)
$ErrorActionPreference = 'Stop'
# Only the host artifacts change. The guest identity remains pinned by
# the service, network and Windows Update trials.
if ($RC21 -and $RC24) { throw 'Select exactly one installation.' }
$revision = if ($RC24) { 'RC24' } elseif ($RC21) { 'RC21' } else { 'RC10' }
$lab = if ($RC24) { 'D:\ailab\TestData\KernAid\Banco' } else { "D:\ailab\KernAid-$revision-Lab" }
$root = Join-Path $lab 'Setup'
$credFile = Join-Path $root 'AiAgent.dpapi.xml'
$disc = Join-Path $root "KernAid-$revision-Setup.iso"
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($dir in @($lab,$root)) {
    $entry = Get-Item -LiteralPath $dir -Force
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected linked lab path' }
    $acl = Get-Acl -LiteralPath $dir
    $sids = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
        ForEach-Object { $_.IdentityReference.Value })
    if ($sids.Count -ne 3 -or ($sids | Where-Object {$_ -notin @('S-1-5-18','S-1-5-32-544',$owner)})) {
        throw 'A restricted private lab directory is required'
    }
}
foreach ($p in @($disc,$credFile)) {
    if (Test-Path -LiteralPath $p) { throw 'Existing private setup artifact, refusing to overwrite' }
}
$env:TEMP = $env:TMP = $root
$python = 'C:\Users\funboy\AppData\Roaming\StabilityMatrix\Assets\Python\cpython-3.13.12-windows-x86_64-none\python.exe'
$builder = Join-Path $PSScriptRoot 'answer.py'
$secret = [Security.SecureString]::new()
$buffer = [byte[]]::new(80)
$token = $null
try {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!%+.-_')
    $all = $sets -join ''
    for ($i=0; $i -lt 32; $i++) {
        $pool = if ($i -lt 4) { $sets[$i] } else { $all }
        $ch = $pool[[Security.Cryptography.RandomNumberGenerator]::GetInt32($pool.Length)]
        $secret.AppendChar($ch)
        $buffer[2*$i] = [byte]$ch
    }
    $secret.MakeReadOnly()
    [Text.Encoding]::Unicode.GetBytes('Password').CopyTo($buffer,64)
    $token = [Convert]::ToBase64String($buffer)
    $cred = [pscredential]::new('KERNAID-RC10\AiAgent',$secret)
    $cred | Export-Clixml -LiteralPath $credFile -NoClobber
    $check = Import-Clixml -LiteralPath $credFile
    if ($check.UserName -cne $cred.UserName -or $check.Password.Length -ne 32) { throw 'Credential check failed' }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($check.Password)
    try {
        for ($i=0;$i -lt 32;$i++) {
            if ([Runtime.InteropServices.Marshal]::ReadInt16($ptr,2*$i) -ne $buffer[2*$i]) {
                throw 'DPAPI roundtrip failed'
            }
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        $check.Password.Dispose()
    }
    $start = [Diagnostics.ProcessStartInfo]::new($python)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.WorkingDirectory = $root
    $start.Environment['PYTHONPATH'] = 'D:\ailab\TestData\KernAid\Linux\python'
    foreach ($arg in @('-B','-S',$builder)) { $start.ArgumentList.Add($arg) }
    if ($RC21) { $start.ArgumentList.Add('--rc21') }
    if ($RC24) { $start.ArgumentList.Add('--rc24') }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.Write($token)
        $process.StandardInput.Close()
        if (!$process.WaitForExit(150000)) { $process.Kill(); throw 'Assembly timeout' }
        $sha = $process.StandardOutput.ReadToEnd().Trim()
        if ($process.ExitCode -ne 0 -or $sha -notmatch '^[0-9a-f]{64}$' -or
            $sha -ne (Get-FileHash -LiteralPath $disc).Hash) {
            throw 'Private media verification failed. Do not mount.'
        }
    } finally {
        $process.Dispose()
    }
    [pscustomobject]@{Setup=$disc; SHA256=$sha; DPAPI=$credFile; Machine='KERNAID-RC10'; User='AiAgent'; AutoLogon=$false}
} finally {
    [Array]::Clear($buffer,0,$buffer.Length)
    $secret.Dispose()
    $token = $null
}
