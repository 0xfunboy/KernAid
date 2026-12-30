#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateRange(24,99)][int]$Revision,[switch]$AudioPreflight,[switch]$Audio,
    [switch]$PrintPreflight,[switch]$Print,[switch]$LinkPreflight,[switch]$Link,
    [switch]$PrintSearchPreflight,[switch]$PrintSearch,[switch]$WithFunctional)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(@($AudioPreflight,$Audio,$PrintPreflight,$Print,$LinkPreflight,$Link,$PrintSearchPreflight,$PrintSearch | Where-Object {$_}).Count -gt 1){throw 'Select one dedicated trial.'}
if($WithFunctional -and !$PrintSearch){throw 'WithFunctional requires the dedicated PrintSearch trial.'}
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
    $fw="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
    $csc="$fw\csc.exe"
    $argsCsc=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    if($AudioPreflight){$argsCsc+='/define:KERNAID_AUDIO_PREFLIGHT'}
    if($Audio){$argsCsc+='/define:KERNAID_AUDIO_LAB'}
    if($PrintPreflight){$argsCsc+='/define:KERNAID_PRINT_PREFLIGHT'}
    if($Print){$argsCsc+='/define:KERNAID_PRINT_LAB'}
    if($LinkPreflight){$argsCsc+='/define:KERNAID_LINK_PREFLIGHT'}
    if($Link){$argsCsc+='/define:KERNAID_LINK_LAB'}
    if($PrintSearchPreflight){$argsCsc+='/define:KERNAID_PRINT_SEARCH_PREFLIGHT'}
    if($PrintSearch){$argsCsc+='/define:KERNAID_PRINT_SEARCH_LAB'}
    $pin=''
    if($WithFunctional){
        . "$PSScriptRoot\FunctionalCompiler.ps1"
        $binary=New-FunctionalLabBinary -Build $build -Media $media -Session $session -Paired
        if($binary.Hash -cnotmatch '\A[0-9A-F]{64}\z'){throw 'Invalid companion hash.'}
        $argsCsc+='/define:KERNAID_WITH_FUNCTIONAL'
        $pin="internal const string FunctionalHash=""$($binary.Hash)"";"
    }
    $refs=@('/r:System.Management.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',
        '/r:System.Security.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\apps\portable-windows").FullName
    $manifest=[IO.File]::ReadAllText("$app\KernAid.manifest").Replace('KernAid.Agent','KernAid.IndexLab').Replace('asInvoker','requireAdministrator')
    if(!$manifest.Contains('level="requireAdministrator"')){throw 'Wrong test manifest.'}
    [IO.File]::WriteAllText("$build\Index.manifest",$manifest)
    [IO.File]::WriteAllText("$build\TrialBuild.cs","namespace KernAid.Maintenance { internal static class TrialBuild { internal const string Session=""$session""; $pin} }")
    $files=@("$PSScriptRoot\native\IndexLab.cs","$build\TrialBuild.cs")
    if($Link){$files+="$PSScriptRoot\native\LinkLab.cs"}
    if($PrintSearch -or $PrintSearchPreflight){$files+="$PSScriptRoot\native\PrintSearchLab.cs"}
    $files+=Get-ChildItem -LiteralPath "$app\maintenance" -File -Filter '*.cs' | Where-Object Name -ne 'ConsoleWindow.cs' | ForEach-Object FullName
    $sources=Get-FileHash -LiteralPath $files
    if($WithFunctional){$sources+=$binary.Sources}
    & $csc @argsCsc /target:winexe /main:KernAid.Maintenance.IndexLab "/out:$media\IndiceLab.exe" "/win32manifest:$build\Index.manifest" @refs @files
    if($LASTEXITCODE){throw 'Test compilation failed.'}
    foreach($part in $sources){if((Get-FileHash -LiteralPath $part.Path).Hash -cne $part.Hash){throw 'Source changed.'}}
    $sources|Select-Object Path,Hash|ConvertTo-Json|Out-File -LiteralPath "$kit\sources.json" -NoClobber
    $src=[IO.File]::ReadAllText($builder).Replace('image.VolumeName="KERNAID_QA";','image.VolumeName="KERNAID_FIX";')
    if(!$src.Contains('image.VolumeName="KERNAID_FIX";')){throw 'Wrong label.'}
    [IO.File]::WriteAllText("$build\Disc.cs",$src)
    & $csc @argsCsc /target:exe /r:Microsoft.CSharp.dll "/out:$build\Disc.exe" "$build\Disc.cs"
    if($LASTEXITCODE){throw 'Builder compilation failed.'}
    $indexHash=(Get-FileHash -LiteralPath "$media\IndiceLab.exe").Hash
    function Assert-IndexMedia {
        $entries=@(Get-ChildItem -LiteralPath $media -Force)
        if($WithFunctional){
            if($entries.Count -ne 2 -or 'IndiceLab.exe' -cnotin $entries.Name -or 'Funzioni.exe' -cnotin $entries.Name -or
                @($entries | Where-Object {$_.PSIsContainer -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count -or
                (Get-FileHash -LiteralPath "$media\Funzioni.exe").Hash -cne $binary.Hash){throw 'Unexpected paired media.'}
        }elseif($entries.Count -ne 1){throw 'Unexpected single-tool media.'}
        if((Get-FileHash -LiteralPath "$media\IndiceLab.exe").Hash -cne $indexHash){throw 'IndexLab changed.'}
    }
    Assert-IndexMedia
    & "$build\Disc.exe" $media $iso $build | Out-Host
    if($LASTEXITCODE){throw 'Image creation failed.'}
    Assert-IndexMedia
    $meta=[pscustomobject]@{Session=$session;Revision=$Revision;Path=$iso;Iso=(Get-FileHash -LiteralPath $iso).Hash
        Service=$(if($PrintSearchPreflight){'Spooler+WSearch-ReadOnly'}elseif($PrintSearch){'Spooler+WSearch'}
            elseif($LinkPreflight){'Link-ReadOnly'}elseif($Link){'Link'}elseif($AudioPreflight){'Audiosrv-ReadOnly'}elseif($Audio){'Audiosrv'}elseif($PrintPreflight){'Spooler-ReadOnly'}elseif($Print){'Spooler'}else{'WSearch'});AppHash=(Get-FileHash -LiteralPath "$media\IndiceLab.exe").Hash}
    if($WithFunctional){$meta | Add-Member -NotePropertyName FunctionalHash -NotePropertyValue $binary.Hash}
    $meta|ConvertTo-Json|Out-File -LiteralPath "$kit\media.json" -NoClobber
    $meta
}finally{$env:Temp=$oldTemp;$env:TMP=$oldTmp}
