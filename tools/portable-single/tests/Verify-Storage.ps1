#requires -Version 7.2
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$parent='D:\ailab\TestData\KernAid-0.2.0\Roadmap\KernAid-Signing'
for($p=Get-Item -LiteralPath $parent;$p;$p=$p.Parent){
    if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link.'}
}
$dir=Join-Path $parent ('StorageTest-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir|Out-Null
$oldTmp=$env:TMP
$oldTemp=$env:TEMP
try{
    $env:TMP=$env:TEMP=$dir
    $compiler="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $compiler /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Single.StorageTests /r:System.Security.dll /r:System.IO.Compression.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll "/out:$dir\StorageTests.exe" "$PSScriptRoot\StorageTests.cs" "$PSScriptRoot\..\Launcher.cs" "$PSScriptRoot\..\Storage.cs"
    if($LASTEXITCODE -ne 0){throw 'Fixture compilation failed.'}
    & "$dir\StorageTests.exe"
    if($LASTEXITCODE -ne 0){throw 'Packaging fixtures failed.'}
}finally{
    $env:TMP=$oldTmp
    $env:TEMP=$oldTemp
}
