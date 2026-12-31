#requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Only a new private fixture in the ClamAV packaging lab. No application,
# updater, network, production definitions, user files or external samples.
$lab='D:\ailab\TestData\KernAid\WinPE\tmp'
$engine='D:\ailab\TestData\KernAid\Windows\Antivirus\Engine'
$src=(Get-Item -LiteralPath "$PSScriptRoot\..\..\apps\portable-windows").FullName
foreach($path in $lab,$engine,$src){
    $dir=Get-Item -LiteralPath $path
    while($null -ne $dir){
        if(!($dir.Attributes -band [IO.FileAttributes]::Directory) -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'Expected an isolated lab with no directory links'
        }
        $dir=$dir.Parent
    }
}
$work=Join-Path $lab ('Positive-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $work){throw 'Use a fresh fixture directory'}
$access=[Security.AccessControl.DirectorySecurity]::new()
$access.SetAccessRuleProtection($true,$false)
$access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl',
    'ContainerInherit,ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($work),$access)
if(!(Get-Acl -LiteralPath $work).AreAccessRulesProtected -or (Get-ChildItem -LiteralPath $work -Force)){
    throw 'Expected an empty private folder'
}

$originalTmp=$env:TMP
$originalTemp=$env:TEMP
try {
    $temp=New-Item -ItemType Directory -Path "$work\Scratch"
    $env:TMP=$env:TEMP=$temp.FullName
    $docs=@("$work\Match.txt","$work\Control.txt")
    foreach($path in $docs){
        "Harmless synthetic lab document $([guid]::NewGuid().ToString('N'))." |
            Out-File -LiteralPath $path -Encoding ascii -NoClobber
    }
    $before=@((Get-FileHash -LiteralPath $docs -Algorithm SHA256).Hash)
    $size=(Get-Item -LiteralPath $docs[0]).Length
    if($before[0] -ceq $before[1] -or $size -ne (Get-Item -LiteralPath $docs[1]).Length){
        throw 'Expected two distinct documents of equal size'
    }
    # One exact-size SHA-256 entry in a private, standalone HSB file.
    # https://docs.clamav.net/manual/Signatures/HashSignatures.html
    $db="$work\Lab.hsb"
    "$($before[0].ToLowerInvariant()):$($size):KernAid.Test.Harmless" |
        Out-File -LiteralPath $db -Encoding ascii -NoClobber
    $dbHash=(Get-FileHash -LiteralPath $db).Hash
    $fixture="$work\Fixture.cs"
    @'
using System;
using System.IO;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

namespace KernAid.Portable
{
    // This class is compiled only into the isolated, single-purpose probe.
    // Reuse the production pin checks, sandbox and verdict accounting verbatim.
    internal static partial class ClamScanner
    {
        const string Lab=@"D:\ailab\TestData\KernAid\WinPE\tmp";

        static void CheckDocument(string dir,string root,bool positive)
        {
            string path=Path.Combine(root,positive?"Match.txt":"Control.txt");
            string db=Path.Combine(root,"Lab.hsb");
            int expected=positive?1:0;
            using(Paths.Read(path,1024))
            using(Paths.Read(db,1024)){
                var args=Options+"--tempdir=scratch --stdout --database=\""+db+"\" \""+path+"\"";
                var raw=Run(dir,"clamscan",args,null,CancellationToken.None);
                Require(raw.Code==expected && String.IsNullOrWhiteSpace(raw.Error));
                string prefix=path+": ";
                string first=new StringReader(raw.Text).ReadLine();
                Require(first!=null && first.StartsWith(prefix,StringComparison.Ordinal));
                string detail=first.Substring(prefix.Length);
                Require(positive ? Regex.IsMatch(detail,@"\AKernAid\.Test\.Harmless(?:\.UNOFFICIAL)? FOUND\z") : detail=="OK");
                Require(Regex.IsMatch(raw.Text,@"(?m)^Known viruses: 1\r?$") &&
                    Regex.IsMatch(raw.Text,@"(?m)^Engine version: "+Regex.Escape(Version)+@"\r?$") &&
                    Regex.IsMatch(raw.Text,@"(?m)^Scanned files: 1\r?$") &&
                    Regex.IsMatch(raw.Text,@"(?m)^Infected files: "+Number(expected)+@"\r?$"));
                // A one-entry database cannot qualify as a production sweep.
                Require(!ValidSweepSummary(raw.Text.Substring(first.Length),1,expected));
                var result=new ClamResult {Roots=1};
                int alerts=0;
                Require(AccountVerdict(result,path,detail,ref alerts));
                Require(result.Scanned==1 && result.Detected==expected && result.Skipped==0 && alerts==expected);
                string local=positive ? path+Environment.NewLine+"Firma ClamAV · "+
                    detail.Substring(0,detail.Length-" FOUND".Length)+Environment.NewLine : "";
                Require(result.LocalFindings==local && !Counters(result,true).Contains(path) &&
                    !Counters(result,true).Contains("KernAid.Test.Harmless"));
                string status=SweepStatus(result,true,false);
                Require(status==(positive?"detected":"clean") && !result.Partial);
                Console.WriteLine(Version+" "+raw.Code+" "+detail+" "+status);
            }
        }

        static int Main()
        {
            try { RunFixture();return 0; }
            catch(Exception e){Console.Error.WriteLine("Isolated ClamAV check failed: "+e.GetType().Name);return 1;}
        }

        static void RunFixture()
        {
            string root=Path.GetDirectoryName(typeof(ClamScanner).Assembly.Location);
            Require(Regex.IsMatch(root,@"\A"+Regex.Escape(Lab)+@"\\Positive-[0-9a-f]{32}\z") &&
                Path.GetTempPath().TrimEnd('\\')==Path.Combine(root,"Scratch"));
            using(var identity=WindowsIdentity.GetCurrent())
                Require(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
            string engine=@"D:\ailab\TestData\KernAid\Windows\Antivirus\Engine";
            using(var paths=new Paths())
            using(var sandbox=new Sandbox()){
                paths.Retain(engine);
                sandbox.Begin();
                sandbox.Stage(engine,CancellationToken.None);
                CheckDocument(sandbox.Folder,root,true);
                CheckDocument(sandbox.Folder,root,false);
            }
        }
    }
}
'@ | Out-File -LiteralPath $fixture -Encoding utf8 -NoClobber
    $parts=@("$src\ClamScanner.cs","$src\ClamSweep.cs","$src\ClamPins.cs",$fixture)
    $sources=Get-FileHash -LiteralPath $parts
    $probe="$work\PositiveCheck.exe"
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $csc /nologo /define:KERNAID_DIAGNOSIS_ONLY /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ "/out:$probe" @parts
    if($LASTEXITCODE){throw 'Positive check compilation failed'}
    $observed=@(& $probe)
    if($LASTEXITCODE -ne 0 -or $observed.Count -ne 2){throw 'Unexpected laboratory probe result'}
    $after=@((Get-FileHash -LiteralPath $docs -Algorithm SHA256).Hash)
    if($before[0] -cne $after[0] -or $before[1] -cne $after[1] -or (Get-FileHash -LiteralPath $db).Hash -cne $dbHash){
        throw 'A laboratory input changed during the scan'
    }
    if(Get-ChildItem -LiteralPath $temp.FullName -Force){throw 'Temporary workspace was not cleared'}
    $out="$work\Results.json"
    [ordered]@{
        utc=[DateTime]::UtcNow.ToString('o')
        scope='Isolated engine and AccountVerdict, one private signature, no production definitions'
        positive=$observed[0]
        control=$observed[1]
        equalSizeBytes=$size
        beforeSha256=$before
        afterSha256=$after
        unchangedSignatureSha256=$dbHash
        probeSha256=(Get-FileHash -LiteralPath $probe).Hash
        sources=@($sources | ForEach-Object {[ordered]@{name=[IO.Path]::GetFileName($_.Path);sha256=$_.Hash}})
    } | ConvertTo-Json -Depth 5 | Out-File -LiteralPath $out -NoClobber -Encoding utf8
    $observed
    $out
} finally {
    $env:TEMP=$originalTemp
    $env:TMP=$originalTmp
}
