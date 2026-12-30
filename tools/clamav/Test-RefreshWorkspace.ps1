#requires -Version 7.2
[CmdletBinding()]
param([switch]$P61Regression)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# This test only exercises Sandbox. It never invokes a scanner or updater.
# Keep rejected workspaces as evidence, including the synthetic links.
$road='D:\ailab\TestData\KernAid-0.2.0\Roadmap'
$lab="$road\AV63"
$work="$lab\Refresh-$([guid]::NewGuid().ToString('N'))"
$src=if($P61Regression){"$road\KernAid-Signing\P61-S1\apps\portable-windows"}
    else{[IO.Path]::GetFullPath("$PSScriptRoot\..\..\apps\portable-windows")}
function Assert-PlainDirectory([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($item){
        if(!($item.Attributes -band [IO.FileAttributes]::Directory) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'Unexpected directory or link.'
        }
        $item=$item.Parent
    }
}
function New-PrivateFolder([string]$Path) {
    if(Test-Path -LiteralPath $Path){throw 'Use a fresh lab directory.'}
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
Assert-PlainDirectory $road
Assert-PlainDirectory $src
if([IO.DriveInfo]::new('D:\').DriveFormat -ne 'NTFS'){throw 'NTFS required.'}
if(!(Test-Path -LiteralPath $lab)){New-PrivateFolder $lab}
Assert-PlainDirectory $lab
New-PrivateFolder $work
$scratch="$work\Scratch"
New-Item -ItemType Directory -Path $scratch | Out-Null
$originalTmp=$env:TMP
$originalTemp=$env:TEMP
try {
    $env:TMP=$env:TEMP=$scratch
    $fixture="$work\WorkspaceProbe.cs"
    @'
using System;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    internal static partial class ClamScanner
    {
        static void CheckEmptyWorkspace(string scratch,string folder)
        {
            Require(Path.GetDirectoryName(folder)==scratch &&
                Regex.IsMatch(Path.GetFileName(folder),@"\AKernAid-AV-[0-9a-f]{32}\z") &&
                Directory.GetAccessControl(folder).AreAccessRulesProtected &&
                Directory.EnumerateFileSystemEntries(folder).Count()==3);
            foreach(var name in new[]{"certs","db","scratch"}){
                string path=Path.Combine(folder,name);
                Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0 &&
                    !Directory.EnumerateFileSystemEntries(path).Any());
            }
        }
        static int Main(string[] args)
        {
            try {
                string work=Path.GetDirectoryName(typeof(ClamScanner).Assembly.Location);
                string scratch=Path.Combine(work,"Scratch");
                Require(args.Length==1 && (args[0]=="Restart" || args[0]=="Dispose") &&
                    Regex.IsMatch(work,@"\AD:\\ailab\\TestData\\KernAid-0\.2\.0\\Roadmap\\AV63\\Refresh-[0-9a-f]{32}\z") &&
                    Path.GetTempPath().TrimEnd('\\')==scratch);
                using(var user=WindowsIdentity.GetCurrent())
                    Require(!new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator));
                var area=new Sandbox();
                area.Begin();
                string first=area.Folder;
                CheckEmptyWorkspace(scratch,first);
                // Keep the real workspace pins alive while PowerShell creates
                // the one synthetic fixture. No paths or commands are read.
                Console.WriteLine(Path.GetFileName(first));
                Console.Out.Flush();
                Require(Console.ReadLine()=="ready");
                try {
                    if(args[0]=="Restart")area.Restart();
                    else area.Dispose();
                } catch(Exception e) {
                    if(!(e is IOException || e is InvalidDataException || e is UnauthorizedAccessException))throw;
                    Console.WriteLine("refused "+e.GetType().Name+" "+e.HResult.ToString("X8"));
                    return 0;
                }
                Require(!Directory.Exists(first));
                if(args[0]=="Restart"){
                    string second=area.Folder;
                    Require(second!=first);
                    CheckEmptyWorkspace(scratch,second);
                    string path=Path.Combine(second,"db","daily.cvd");
                    using(var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                        stream.WriteByte(42);
                    Require(File.ReadAllBytes(path).SequenceEqual(new byte[]{42}));
                    area.Dispose();
                    Require(!Directory.Exists(second));
                }
                Console.WriteLine("clean");
                return 0;
            } catch(Exception e) {Console.Error.WriteLine(e.GetType().Name);return 1;}
        }
    }
}
'@ | Out-File -LiteralPath $fixture -Encoding utf8 -NoClobber
    $files=@("$src\ClamScanner.cs","$src\ClamSweep.cs","$src\ClamPins.cs",$fixture)
    $hashes=@(Get-FileHash -LiteralPath $files)
    $probe="$work\WorkspaceProbe.exe"
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $csc /nologo /define:KERNAID_DIAGNOSIS_ONLY /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ "/out:$probe" @files
    if($LASTEXITCODE){throw 'Probe compilation failed.'}
    function Invoke-WorkspaceCase([string]$Name,[string]$Action) {
        $start=[Diagnostics.ProcessStartInfo]::new($probe,$Action)
        $start.UseShellExecute=$false
        $start.CreateNoWindow=$true
        $start.WorkingDirectory=$work
        $start.RedirectStandardInput=$start.RedirectStandardOutput=$start.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($start)
        try {
            $ready=$process.StandardOutput.ReadLineAsync()
            if(!$ready.Wait(15000) -or $ready.Result -cnotmatch '\AKernAid-AV-[0-9a-f]{32}\z'){
                throw 'Invalid workspace handshake.'
            }
            $area="$scratch\$($ready.Result)"
            Assert-PlainDirectory "$area\db"
            $tmp="$area\db\tmp.7696b406bf"
            $outside="$work\$Name-$Action"
            $file="$tmp\daily.cvd"
            $sentinel="$outside\daily.cvd"
            New-Item -ItemType Directory -Path $outside | Out-Null
            'Harmless synthetic marker. No definitions or customer data.' |
                Out-File -LiteralPath $sentinel -Encoding ascii -NoClobber
            $before=(Get-FileHash -LiteralPath $sentinel).Hash
            if($Name -eq 'Junction'){
                New-Item -ItemType Junction -Path $tmp -Target $outside | Out-Null
            }else{
                New-Item -ItemType Directory -Path $tmp | Out-Null
                if($Name -eq 'Hardlink'){
                    New-Item -ItemType HardLink -Path $file -Target $sentinel | Out-Null
                }else{
                    if($Name -eq 'Nested'){
                        New-Item -ItemType Directory -Path "$tmp\extra" | Out-Null
                        $file="$tmp\extra\daily.cvd"
                    }
                    [IO.File]::Copy($sentinel,$file,$false)
                }
            }
            $process.StandardInput.WriteLine('ready')
            $process.StandardInput.Close()
            if(!$process.WaitForExit(20000) -or $process.ExitCode -ne 0 -or $process.StandardError.ReadToEnd()){
                throw "Probe failed for $Name $Action."
            }
            $result=$process.StandardOutput.ReadToEnd().Trim()
            $after=(Get-FileHash -LiteralPath $sentinel).Hash
            if($before -cne $after){throw 'External marker changed.'}
            $refused=$P61Regression -or $Name -ne 'Valid'
            if($refused){
                if($result -cnotmatch '\Arefused [A-Za-z]+ [A-F0-9]{8}\z'){throw "Expected refusal for $Name $Action."}
                if($P61Regression -and $result -cne 'refused IOException 80070091'){throw 'Unexpected baseline failure.'}
                if($Name -eq 'Junction'){
                    $junction=Get-Item -LiteralPath $tmp -Force
                    if($junction.LinkType -ne 'Junction' -or $junction.LinkTarget -cne $outside){throw 'Junction changed.'}
                }else{
                    Assert-PlainDirectory ([IO.Path]::GetDirectoryName($file))
                    if((Get-FileHash -LiteralPath $file).Hash -cne $before){throw 'Refused input changed.'}
                    if($Name -eq 'Hardlink' -and (Get-Item -LiteralPath $file).LinkType -ne 'HardLink'){
                        throw 'Expected the original linked marker.'
                    }
                }
            }elseif($result -cne 'clean' -or (Test-Path -LiteralPath $area)){
                throw "Expected $Action to clear the private workspace."
            }
            Write-Host "$Name $Action $result"
            [ordered]@{fixture=$Name;action=$Action;result=$result;before=$before;after=$after}
        } finally {
            $process.StandardInput.Close()
            $process.Dispose()
        }
    }
    $results=@(
        Invoke-WorkspaceCase Valid Restart
        if(!$P61Regression){
            Invoke-WorkspaceCase Valid Dispose
            foreach($name in 'Junction','Hardlink','Nested'){
                Invoke-WorkspaceCase $name Restart
                Invoke-WorkspaceCase $name Dispose
            }
        }
    )
    $preserved=if($P61Regression){1}else{6}
    if(@(Get-ChildItem -LiteralPath $scratch -Force).Count -ne $preserved){throw 'Unexpected workspace residue.'}
    if(($hashes.Hash -join ',') -cne ((Get-FileHash -LiteralPath $files).Hash -join ',')){throw 'Source changed during test.'}
    $out="$work\Results.json"
    [ordered]@{
        utc=[DateTime]::UtcNow.ToString('o')
        baselineP61=[bool]$P61Regression
        cases=$results
        intentionallyRetained=$preserved
        sources=@($hashes | ForEach-Object {[ordered]@{name=[IO.Path]::GetFileName($_.Path);sha256=$_.Hash}})
        probeSha256=(Get-FileHash -LiteralPath $probe).Hash
    } | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $out -NoClobber -Encoding utf8
    $out
} finally {
    $env:TEMP=$originalTemp
    $env:TMP=$originalTmp
}
