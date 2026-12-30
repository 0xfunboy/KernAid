#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateRange(24,99)][int]$Revision)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\LabHost.ps1"
$kit="$road\Repair-$Revision"
$iso="$road\KernAid-Repair-$Revision.iso"
$builder="$root\TestData\KernAid-0.2.0\LabDisc.cs"
Assert-LabPath $road
Assert-LabPath $builder
if((Get-FileHash -LiteralPath $builder).Hash -cne 'D535D6BBE7F98C45CBAF510741E1E92841615CDA7855657E8331A351360F1B1D' -or
  (Test-Path -LiteralPath $kit) -or (Test-Path -LiteralPath $iso)){throw 'Expected fresh lab revision and original ISO builder.'}
$build="$kit\build"
$media="$kit\media"
$session=[guid]::NewGuid().ToString('N')
$oldTemp=$env:Temp
$oldTmp=$env:TMP
try{
    New-Item -ItemType Directory -Path $build,$media | Out-Null
    $env:Temp=$env:TMP=$build
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $argsCsc=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    . "$PSScriptRoot\FunctionalCompiler.ps1"
    $binary=New-FunctionalLabBinary -Build $build -Media $media -Session $session
    $sources=$binary.Sources
    $sources|Select-Object Path,Hash|ConvertTo-Json|Out-File -LiteralPath "$kit\sources.json" -NoClobber
    $src=[IO.File]::ReadAllText($builder).Replace('image.VolumeName="KERNAID_QA";','image.VolumeName="KERNAID_FIX";')
    if(!$src.Contains('image.VolumeName="KERNAID_FIX";')){throw 'Wrong label.'}
    [IO.File]::WriteAllText("$build\Disc.cs",$src)
    & $csc @argsCsc /target:exe /r:Microsoft.CSharp.dll "/out:$build\Disc.exe" "$build\Disc.cs"
    if($LASTEXITCODE -or @(Get-ChildItem -LiteralPath $media -Force).Count -ne 1){throw 'Builder or media error.'}
    & "$build\Disc.exe" $media $iso $build | Out-Host
    if($LASTEXITCODE -or (Get-FileHash -LiteralPath "$media\Funzioni.exe").Hash -cne $binary.Hash){throw 'Image creation failed.'}
    $meta=[pscustomobject]@{Session=$session;Revision=$Revision;Path=$iso;Iso=(Get-FileHash -LiteralPath $iso).Hash
        Service='PrintSearch-Functional';AppHash=(Get-FileHash -LiteralPath "$media\Funzioni.exe").Hash}
    $meta|ConvertTo-Json|Out-File -LiteralPath "$kit\media.json" -NoClobber
    $meta
}finally{$env:Temp=$oldTemp;$env:TMP=$oldTmp}
