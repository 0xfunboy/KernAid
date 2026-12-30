#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision)
$ErrorActionPreference='Stop'
$root='D:\ailab\TestData\KernAid-0.2.0'
$road=Join-Path $root 'Roadmap'
$tag=$Revision.ToString('00')
$out=Join-Path $road "Control-$tag"
$iso=Join-Path $road "KernAid-Control-$tag.iso"
if((Test-Path -LiteralPath $out) -or (Test-Path -LiteralPath $iso)){throw 'Use an unused revision.'}
$source=Join-Path $root 'LabDisc.cs'
if((Get-FileHash -LiteralPath $source).Hash -ne 'D535D6BBE7F98C45CBAF510741E1E92841615CDA7855657E8331A351360F1B1D'){throw 'Lab DVD builder source changed.'}
$folder=Get-Item -LiteralPath $road
while($null -ne $folder) {
    if($folder.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in workspace.'}
    $folder=$folder.Parent
}
$media=Join-Path $out 'media'
$build=Join-Path $out 'build'
New-Item -ItemType Directory -Path $media,$build | Out-Null
$previousTemp=$env:TEMP
$previousTmp=$env:TMP
try {
    $env:TEMP=$env:TMP=$build
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $options=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    $refs=@('/r:System.Management.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.Security.dll')
    $files=@("$PSScriptRoot\Protocol.cs","$PSScriptRoot\GuestController.cs","$PSScriptRoot\LabTests.cs")
    foreach($name in 'ProtocolTests','LabTestsTests','WorkerTests'){
        & $csc @options /target:exe "/main:KernAid.Lab.$name" "/out:$build\$name.exe" @refs @files "$PSScriptRoot\tests\$name.cs"
        if($LASTEXITCODE){throw "Compilation failed for $name"}
        & "$build\$name.exe"
        if($LASTEXITCODE){throw "Test failed for $name"}
    }
    & "$PSScriptRoot\tests\Kvp.Tests.ps1"
    & "$PSScriptRoot\tests\LabHost.Tests.ps1"
    & "$PSScriptRoot\tests\Verify-LabReport.Tests.ps1"
    & $csc @options /target:winexe /main:KernAid.Lab.GuestController "/out:$media\AvviaLab.exe" @refs @files
    if($LASTEXITCODE){throw 'Controller compilation failed.'}
    $builder=[IO.File]::ReadAllText($source).Replace('image.VolumeName="KERNAID_QA";','image.VolumeName="KERNAID_CTRL";')
    if(!$builder.Contains('image.VolumeName="KERNAID_CTRL";')){throw 'Wrong volume name.'}
    [IO.File]::WriteAllText("$build\Disc.cs",$builder)
    & $csc @options /target:exe /r:Microsoft.CSharp.dll "/out:$build\Disc.exe" "$build\Disc.cs"
    if($LASTEXITCODE){throw 'Builder compilation failed.'}
    $entries=@(Get-ChildItem -LiteralPath $media -Force)
    if($entries.Count -ne 1 -or $entries[0].Name -cne 'AvviaLab.exe'){throw 'Unexpected media contents.'}
    & "$build\Disc.exe" $media $iso $build
    if($LASTEXITCODE){throw 'Disc creation failed.'}
    Get-FileHash -LiteralPath "$media\AvviaLab.exe",$iso
} finally {
    $env:TEMP=$previousTemp
    $env:TMP=$previousTmp
}
