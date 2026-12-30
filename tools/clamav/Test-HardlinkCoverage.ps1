#requires -Version 7.2
[CmdletBinding()]
param([switch]$BaselineOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# Both builds use the same physical fixtures and a temporary copy of the
# same signed definitions. Neither command accepts a scan path or an update.
$road='D:\ailab\TestData\KernAid-0.2.0\Roadmap'
$lab="$road\AV61"
$seed='D:\ailab\KernAid-Windows-P59\Antivirus'
$original="$road\KernAid-Signing\P59-S1\apps\portable-windows"
$candidate=[IO.Path]::GetFullPath("$PSScriptRoot\..\..\apps\portable-windows")
$work=Join-Path $lab ('Links-'+[guid]::NewGuid().ToString('N'))

function Assert-PlainDirectory([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($item){
        if(!($item.Attributes -band [IO.FileAttributes]::Directory) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'Unexpected path or directory link.'
        }
        $item=$item.Parent
    }
}
function New-PrivateFolder([string]$Path) {
    if(Test-Path -LiteralPath $Path){throw 'Expected fresh test path.'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl',
        'ContainerInherit,ObjectInherit','None','Allow'))
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path),$acl)
    Assert-PlainDirectory $Path
    if(!(Get-Acl -LiteralPath $Path).AreAccessRulesProtected -or (Get-ChildItem -LiteralPath $Path -Force)){
        throw 'Expected an empty private folder.'
    }
}
foreach($dir in $road,$original,$candidate,$seed){Assert-PlainDirectory $dir}
if([IO.DriveInfo]::new('D:\').DriveFormat -ne 'NTFS'){throw 'NTFS required.'}
if(!(Test-Path -LiteralPath $lab)){New-PrivateFolder $lab}
Assert-PlainDirectory $lab
New-PrivateFolder $work
$scratch="$work\Scratch"
$bundle="$work\Antivirus"
$tree="$work\Data"
New-Item -ItemType Directory -Path $bundle,$scratch,$tree | Out-Null
$originalTmp=$env:TMP
$originalTemp=$env:TEMP
try {
    $env:TMP=$env:TEMP=$scratch
    foreach($part in 'Engine','Definitions'){
        Assert-PlainDirectory "$seed\$part"
        if(Get-ChildItem -LiteralPath "$seed\$part" -Recurse -Force -Attributes ReparsePoint){
            throw 'Unexpected link in antivirus component.'
        }
        Copy-Item -LiteralPath "$seed\$part" -Destination $bundle -Recurse
    }
    $component=@(Get-ChildItem -LiteralPath $bundle -File -Recurse -Force | Sort-Object FullName)
    $componentHashes=@($component | Get-FileHash -Algorithm SHA256 | Select-Object -ExpandProperty Hash)
    if(!$componentHashes.Count){throw 'Missing antivirus component.'}

    $fixtures=[Collections.Generic.List[string]]::new()
    function New-LinkGroup([string[]]$Names,[string]$Text='Harmless synthetic lab document.') {
        $first=$null
        foreach($name in $Names){
            $path="$tree\$name"
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path)) | Out-Null
            if($first){
                New-Item -ItemType HardLink -Path $path -Target $first | Out-Null
            }else{
                $Text | Out-File -LiteralPath $path -Encoding utf8 -NoClobber
                $first=$path
            }
            $fixtures.Add($path)
        }
    }
    New-LinkGroup @('Pair\A.txt','Pair\B.txt')
    New-LinkGroup @('Unicode\A.txt','Unicode\Città\B α.txt')
    New-LinkGroup @('Ext\A.txt','Ext\B.log')
    New-LinkGroup @('Twins\A.txt','Twins\B.txt')
    New-LinkGroup @('Twins\C.txt','Twins\D.txt')
    New-LinkGroup @('Sensitive\A.txt','Sensitive\password.txt')
    New-LinkGroup @('Ancestor\A.txt','Ancestor\password\B.txt')
    New-LinkGroup @('Scope\A.txt','Scope-extra\B.txt')
    New-LinkGroup @('Mixed\A.txt','Mixed\B.txt')
    # Same bytes as A/B but a distinct NTFS identity. Do not deduplicate it.
    New-LinkGroup @('Mixed\C.txt')
    New-Item -ItemType Junction -Path "$tree\Mixed\Loop" -Target "$tree\Mixed" | Out-Null
    foreach($n in 16,17){New-LinkGroup @(1..$n | ForEach-Object {"N$n\Part$_.txt"})}
    foreach($n in 1..100){New-LinkGroup @("Batch\$n-A.txt","Batch\$n-B.txt") "Synthetic lab document number $n."}
    function Get-FixtureHashes {
        foreach($file in $fixtures){
            $item=Get-Item -LiteralPath $file
            $expectedLink=$file -cne "$tree\Mixed\C.txt"
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.LinkType -eq 'HardLink') -ne $expectedLink){
                throw 'Unexpected NTFS fixture topology.'
            }
            (Get-FileHash -LiteralPath $file).Hash
        }
    }
    $before=@(Get-FixtureHashes)
    $probe="$work\Probe.cs"
    @'
using System;
using System.IO;
using System.Threading;
using System.Web.Script.Serialization;
using KernAid.Portable;

internal sealed class Probe
{
    static int Main(string[] args)
    {
        string work=AppDomain.CurrentDomain.BaseDirectory;
        if(args.Length!=1 || !work.StartsWith(@"D:\ailab\TestData\KernAid-0.2.0\Roadmap\AV61\Links-",StringComparison.Ordinal) ||
           Array.IndexOf(new[]{"Pair","Unicode","Ext","Twins","Sensitive","Ancestor","Scope","Mixed","N16","N17","Batch","Single"},args[0])<0)
            return 2;
        string selected=Path.Combine(work,"Data",args[0]=="Single"?@"Pair\A.txt":args[0]);
        bool leaked=false;
        var r=args[0]=="Single" ? ClamScanner.Scan(selected,false,CancellationToken.None) :
            ClamScanner.ScanFolder(selected,false,CancellationToken.None,s=>{if(s.Contains(work))leaked=true;});
        if(leaked || r.Summary.Contains(work) || r.LocalFindings!="" || r.Updated)return 3;
#if P63
        int linked=r.HardlinkScanned,duplicates=r.HardlinkDuplicates;
        int identities=r.HardlinkIdentities;
        bool limited=r.HardlinkIdentitiesLimited;
#else
        int linked=0,duplicates=0,identities=0;
        bool limited=false;
#endif
        Console.WriteLine(new JavaScriptSerializer().Serialize(new {
            Case=args[0],r.Status,r.Scanned,r.Skipped,r.Empty,r.Detected,r.Partial,r.DailyVersion,r.ElapsedSeconds,
            HardlinkScanned=linked,HardlinkDuplicates=duplicates,HardlinkIdentities=identities,
            HardlinkIdentitiesLimited=limited,Links=r.Count(ClamSkip.Links),
            Sensitive=r.Count(ClamSkip.Sensitive),Access=r.Count(ClamSkip.Access),EngineError=r.Count(ClamSkip.EngineError)
        }));
        return 0;
    }
}
'@ | Out-File -LiteralPath $probe -Encoding utf8 -NoClobber

    # Each record distinguishes file names, scanned contents, duplicates and
    # exclusions. An exclusion cannot stand in for a benign engine verdict.
    $matrix=@(
        @{Case='Pair';Names=2;Allowed=2}
        @{Case='Unicode';Names=2;Allowed=2}
        @{Case='Ext';Names=2;Allowed=2}
        @{Case='Twins';Names=4;Allowed=4}
        @{Case='Sensitive';Names=2;Allowed=0}
        @{Case='Ancestor';Names=2;Allowed=0}
        @{Case='Scope';Names=1;Allowed=0}
        @{Case='Mixed';Names=4;Allowed=2}
        @{Case='N16';Names=16;Allowed=16}
        @{Case='N17';Names=17;Allowed=0}
        @{Case='Batch';Names=200;Allowed=200}
        @{Case='Single';Names=1;Allowed=0}
    )
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $builds=if($BaselineOnly){'P59'}else{'P63','P59'}
    foreach($build in $builds){
        $src=if($build -eq 'P59'){$original}else{$candidate}
        $files=@("$src\ClamScanner.cs","$src\ClamSweep.cs","$src\ClamPins.cs","$src\tests\ClamTests.cs",$probe)
        $hashes=@(Get-FileHash -LiteralPath $files)
        $exe="$work\$build.exe"
        & $csc /nologo /define:KERNAID_DIAGNOSIS_ONLY /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /r:System.Web.Extensions.dll "/define:$build" "/out:$exe" @files
        if($LASTEXITCODE){throw "Probe build failed for $build."}
        $results=@()
        $failures=@()
        foreach($test in $matrix){
            $case=$test.Case
            $reply=@(& $exe $case)
            if($LASTEXITCODE -ne 0 -or $reply.Count -ne 1){throw "Invalid probe result for $build $case."}
            $r=$reply[0] | ConvertFrom-Json
            $linked=if($build -eq 'P63'){$test.Allowed}else{0}
            $plain=[int]($case -eq 'Mixed')
            $excluded=$test.Names-$linked-$plain
            $status=if($case -eq 'Single'){'unavailable'}elseif($excluded){'incomplete'}else{'clean'}
            $minimum=if(!$linked){0}elseif($case -eq 'Batch'){100}elseif($case -eq 'Twins'){2}else{1}
            if($r.Case -cne $case -or $r.Status -cne $status -or $r.Partial -ne [bool]$excluded -or
                $r.Empty -or $r.Detected -or $r.Skipped -ne $excluded -or ($r.Links+$r.Sensitive) -ne $excluded -or
                $r.HardlinkIdentities -ne $minimum -or $r.HardlinkIdentitiesLimited -or
                ($case -eq 'Ext' -and $r.HardlinkDuplicates -ne 0) -or
                $r.HardlinkScanned -lt $minimum -or $r.HardlinkDuplicates -lt 0 -or
                ($r.HardlinkScanned+$r.HardlinkDuplicates) -ne $linked -or $r.Scanned -ne ($plain+$r.HardlinkScanned) -or
                ($case -ne 'Single' -and $r.DailyVersion -le 0)){
                $failures+=$case
            }
            $results+=$r
            Write-Host "$build $case $($r.Status) scanned=$($r.Scanned) ids=$($r.HardlinkIdentities) duplicate=$($r.HardlinkDuplicates) excluded=$($r.Skipped) links=$($r.Links) sensitive=$($r.Sensitive) access=$($r.Access) engine=$($r.EngineError)"
            if(Get-ChildItem -LiteralPath $scratch -Filter 'KernAid-AV-*'){throw 'Leftover engine workspace.'}
        }
        $after=@(Get-FixtureHashes)
        if(($before -join ',') -cne ($after -join ',') -or
           ($componentHashes -join ',') -cne (($component | Get-FileHash -Algorithm SHA256).Hash -join ',') -or
           ($hashes.Hash -join ',') -cne ((Get-FileHash -LiteralPath $files).Hash -join ',')){
            throw 'Unexpected fixture, component or source change.'
        }
        $out="$work\$build-results.json"
        [ordered]@{
            build=$build;utc=[datetime]::UtcNow.ToString('o')
            sources=@($hashes | ForEach-Object {[ordered]@{name=[IO.Path]::GetFileName($_.Path);sha256=$_.Hash}})
            before=$before;after=$after;componentSha256=$componentHashes;results=$results;failed=$failures
        } | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $out -NoClobber -Encoding utf8
        $out
        if($failures.Count){throw "Unexpected coverage for $build on $($failures -join ', ')."}
    }
} finally {
    $env:TEMP=$originalTemp
    $env:TMP=$originalTmp
}
