#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Lab,
    [switch]$UpdateCheck
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Only new directories underneath the private, disposable build tree. No
# installed application, customer file, VM, real malware or EICAR is needed.
if([IO.Path]::GetFullPath($Lab) -cne $Lab -or $Lab -notmatch '^D:\\ailab\\TestData\\KernAid-0\.2\.0\\Roadmap\\AV[0-9]+$'){
    throw 'Expected the isolated ClamAV packaging lab'
}
function Assert-TestFolder([string]$Path) {
    $dir=Get-Item -LiteralPath $Path
    while($null -ne $dir){
        if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in test directory'}
        $dir=$dir.Parent
    }
}
Assert-TestFolder "$Lab\Antivirus"
$bundle="$Lab\Antivirus"
if(Get-ChildItem -LiteralPath $bundle -Recurse -Force -Attributes ReparsePoint){throw 'Unexpected link in source'}
$src=(Get-Item -LiteralPath "$PSScriptRoot\..\..\apps\portable-windows").FullName
$csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$work=Join-Path $Lab ('Checks-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $work){throw 'Use fresh lab path'}
$out="$work\Results.json"
$originalTmp=$env:TMP
$originalTemp=$env:TEMP
try{
    New-Item -ItemType Directory -Path $work,"$work\Antivirus","$work\Antivirus\Definitions","$work\Spazio temporaneo" | Out-Null
    $env:TMP=$env:TEMP="$work\Spazio temporaneo"
    $probe="$work\ClamChecks.exe"
    @'
using System;
using System.Threading;
using KernAid.Portable;

internal sealed class ClamChecks
{
    static int Main(string[] args)
    {
        ClamTests.Run();
        if(args[1]=="folder" || args[1]=="cancel"){
            using(var cancel=new CancellationTokenSource()){
                var totals=ClamScanner.ScanFolder(args[0],false,cancel.Token,s=>{
                    if(args[1]=="cancel" && s.Contains("File analizzati"))cancel.Cancel();
                    if(s.Contains(args[0]))throw new InvalidOperationException();
                });
                Console.WriteLine(totals.Status+" "+totals.Scanned+" "+totals.Skipped+" "+totals.Empty);
                return totals.Status==args[2] && totals.Summary.IndexOf(args[0],StringComparison.Ordinal)<0 &&
                    !totals.Updated && totals.Detected==0 && totals.LocalFindings=="" ? 0 : 1;
            }
        }
        var result=ClamScanner.Scan(args[0],args[1]=="update",CancellationToken.None);
        Console.WriteLine(result.Status+" "+result.Updated+" "+result.AgeHours);
        return (result.Status==args[2] && result.Updated==(args[1]=="update"))?0:1;
    }
}
'@ | Out-File -LiteralPath "$work\ClamChecks.cs" -Encoding utf8 -NoClobber
    $parts=@("$src\ClamScanner.cs","$src\ClamSweep.cs","$src\ClamPins.cs","$src\tests\ClamTests.cs","$work\ClamChecks.cs")
    $sources=Get-FileHash -LiteralPath $parts
    & $csc /nologo /define:KERNAID_DIAGNOSIS_ONLY /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ "/out:$probe" @parts
    if($LASTEXITCODE){throw 'Test compilation failed'}
    Copy-Item -LiteralPath "$bundle\Engine" -Destination "$work\Antivirus" -Recurse
    $cache="$work\Antivirus\Definitions"
    foreach($type in 'main','daily','bytecode'){
        if($UpdateCheck -and $type -eq 'bytecode'){continue}
        $slots=@(Get-ChildItem -LiteralPath "$bundle\Definitions" -Directory | Where-Object Name -Match ("^$type-[0-9]+$"))
        if($slots.Count -ne 1){throw 'Test the original seed before client updates'}
        Copy-Item -LiteralPath $slots[0].FullName -Destination $cache -Recurse
    }
    $sample="$work\Documento sintetico.txt"
    'Documento sintetico per verifica di sola lettura. Nessun dato di clienti.' |
        Out-File -LiteralPath $sample -Encoding utf8 -NoClobber
    $before=(Get-FileHash -LiteralPath $sample).Hash
    $proof=[ordered]@{
        utc=[DateTime]::UtcNow.ToString('o')
        checks=[ordered]@{}
        beforeSha256=$before
        sources=@($sources | ForEach-Object {[pscustomobject]@{name=[IO.Path]::GetFileName($_.Path);sha256=$_.Hash}})
    }
    function Confirm-Verdict([string]$Name,[string]$Mode,[string]$Expected) {
        $reply=@(& $probe $sample $Mode $Expected)
        if($LASTEXITCODE -ne 0 -or $reply.Count -lt 2){throw "Check failed $Name"}
        if((Get-FileHash -LiteralPath $sample).Hash -cne $before){throw 'Original changed'}
        if(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'KernAid-AV-*'){throw 'Leftover work directory'}
        $proof.checks[$Name]=$reply[-1]
    }
    if($UpdateCheck){
        Confirm-Verdict 'missingBytecodeOffline' 'local' 'unavailable'
        Confirm-Verdict 'freshclamWithMissingBytecode' 'update' 'clean'
    }
    Confirm-Verdict 'offlineClean' 'local' 'clean'
    # This small archive exceeds the engine's nesting limit without
    # containing any malicious content or large embedded payload.
    $nested="$work\Documenti annidati.zip"
    [byte[]]$data=[IO.File]::ReadAllBytes($sample)
    foreach($n in 0..18){
        $memory=[IO.MemoryStream]::new()
        try{
            $archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
            try{
                $entry=if($n -eq 0){'Documento.txt'}else{"Test$n.zip"}
                $stream=$archive.CreateEntry($entry).Open()
                try{$stream.Write($data,0,$data.Length)}finally{$stream.Dispose()}
            }finally{$archive.Dispose()}
            $data=$memory.ToArray()
        }finally{$memory.Dispose()}
    }
    $target=[IO.File]::Open($nested,'CreateNew','Write','None')
    try{$target.Write($data,0,$data.Length)}finally{$target.Dispose()}
    $proof.beforeArchiveSha256=(Get-FileHash -LiteralPath $nested).Hash
    $reply=@(& $probe $nested 'local' 'incomplete')
    if($LASTEXITCODE -ne 0 -or $reply.Count -lt 2){throw 'Unexpected archive verdict'}
    $proof.afterArchiveSha256=(Get-FileHash -LiteralPath $nested).Hash
    if($proof.beforeArchiveSha256 -cne $proof.afterArchiveSha256){throw 'Archive changed'}
    $proof.checks.archiveLimit=$reply[-1]
    # One verified process per sweep. A loop and a cloud-like offline
    # placeholder must not be followed or counted as clean.
    $tree="$work\Documenti"
    New-Item -ItemType Directory -Path "$tree\Città" -ErrorAction Stop|Out-Null
    Copy-Item -LiteralPath $sample -Destination "$tree\A.txt"
    Copy-Item -LiteralPath $sample -Destination "$tree\Città\B α.txt"
    Copy-Item -LiteralPath $sample -Destination "$tree\Città\C.txt"
    function Confirm-Sweep([string]$Name,[string]$Mode,[string]$Expected) {
        $reply=@(& $probe $tree $Mode $Expected.Split(' ')[0])
        if($LASTEXITCODE -ne 0 -or $reply.Count -lt 2 -or $reply[-1] -cne $Expected){throw "Check failed $Name $($reply[-1])"}
        foreach($file in "$tree\A.txt","$tree\Città\B α.txt","$tree\Città\C.txt"){
            if((Get-FileHash -LiteralPath $file).Hash -cne $before){throw 'Sweep sample changed'}
        }
        if(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'KernAid-AV-*'){throw 'Leftover work directory'}
        $proof.checks[$Name]=$reply[-1]
    }
    Confirm-Sweep 'unicodeTree' 'folder' 'clean 3 0 0'
    Confirm-Sweep 'cancelDuringScan' 'cancel' 'cancelled 0 0 0'
    New-Item -ItemType Junction -Path "$tree\Città\anello" -Target $tree|Out-Null
    New-Item -ItemType File -Path "$tree\vuoto.txt"|Out-Null
    Copy-Item -LiteralPath $sample -Destination "$tree\password.txt"
    Copy-Item -LiteralPath $sample -Destination "$tree\offline.txt"
    [IO.File]::SetAttributes("$tree\offline.txt",[IO.FileAttributes]::Offline)
    $large=[IO.File]::Open("$tree\grande.dat",'CreateNew','Write','None')
    try{$large.SetLength(67108865)}finally{$large.Dispose()}
    Confirm-Sweep 'excludedAndEmpty' 'folder' 'incomplete 3 4 1'
    # Build negative cases only in the disposable copy. The original bundle
    # remains unchanged. Opening these paths never follows a link.
    $signs=@(Get-ChildItem -LiteralPath $cache -Recurse -File -Filter 'bytecode-*.cvd.sign')
    $engine=Get-Item -LiteralPath "$work\Antivirus\Engine\clamscan.exe.bin"
    if($signs.Count -ne 1 -or $signs[0].FullName -notmatch '^D:\\ailab\\TestData\\.+\\bytecode-\d+\\bytecode-\d+\.cvd\.sign$'){throw 'Check bytecode slot'}
    Assert-TestFolder $signs[0].Directory.FullName
    Assert-TestFolder $engine.Directory.FullName
    foreach($item in @($signs[0],$engine)){
        if(!$item.FullName.StartsWith($work+'\') -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected test path'}
    }
    $bad=$signs[0].FullName
    $handle=[IO.File]::Open($bad,'Open','Write','None')
    try{$handle.WriteByte(0);$handle.Flush($true)}finally{$handle.Dispose()}
    Confirm-Verdict 'tamperedDetachedSignature' 'local' 'unavailable'
    [IO.File]::AppendAllText($engine.FullName,'x')
    Confirm-Verdict 'tamperedScanner' 'local' 'unavailable'
    $proof.afterSha256=(Get-FileHash -LiteralPath $sample).Hash
    $proof|ConvertTo-Json -Depth 5|Out-File -LiteralPath $out -NoClobber -Encoding utf8
    $out
}finally{
    $env:TEMP=$originalTemp
    $env:TMP=$originalTmp
}
