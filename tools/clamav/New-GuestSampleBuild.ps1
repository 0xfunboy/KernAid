#requires -Version 7.2
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

# One extra build from the signed P65 source snapshot. It is never a release.
# No private package, credential, existing executable, or test database is copied.
$road='D:\ailab\TestData\KernAid-0.2.0\Roadmap'
$sign="$road\KernAid-Signing"
$tools="$sign\Tools"
$snapshot="$sign\P65-S1"
$source="$snapshot\apps\portable-windows"
$original="$snapshot\target\portable-windows-maintenance"
$lab="$road\AV65"
$work="$lab\LabBuild-$([guid]::NewGuid().ToString('N'))"
$appcopy="$work\apps\portable-windows"
$output="$work\target\portable-windows-maintenance"
$utf8=[Text.UTF8Encoding]::new($false,$true)
function Assert-PlainDirectory([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($item){
        if(!($item.Attributes -band [IO.FileAttributes]::Directory) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'Unexpected directory or link.'
        }
        $item=$item.Parent
    }
}
function Get-BuildDigest([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    if($item.PSIsContainer -or $item.LinkType -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Expected an ordinary single file.'
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}
function Replace-Once([string]$Body,[string]$Old,[string]$New) {
    $index=$Body.IndexOf($Old,[StringComparison]::Ordinal)
    if($index -lt 0 -or $index -ne $Body.LastIndexOf($Old,[StringComparison]::Ordinal)){
        throw "Unexpected source revision. Missing or ambiguous anchor: $Old"
    }
    return $Body.Replace($Old,$New)
}
foreach($path in $lab,$source,"$source\maintenance",$original){Assert-PlainDirectory $path}
$pair=@('KernAid.exe','KernAid.Maintenance.exe')
$release=[ordered]@{}
foreach($name in $pair){
    $release[$name]=Get-BuildDigest "$original\$name"
    $signature=Get-AuthenticodeSignature -LiteralPath "$original\$name"
    if($signature.Status -ne 'Valid' -or !$signature.TimeStamperCertificate -or
        [IO.File]::ReadAllText("$original\$name.sha256").Trim() -cne ($release[$name].ToLowerInvariant()+'  '+$name)){
        throw 'Wait for the complete signed P65-S1 snapshot.'
    }
}
if(Test-Path -LiteralPath $work){throw 'Use a fresh build directory.'}
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl',
    'ContainerInherit,ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($work),$acl)
Assert-PlainDirectory $work
if(!(Get-Acl -LiteralPath $work).AreAccessRulesProtected -or (Get-ChildItem -LiteralPath $work -Force)){
    throw 'Expected a fresh private workspace.'
}
New-Item -ItemType Directory -Path "$appcopy\maintenance","$work\Temp" | Out-Null
$files=@('build.ps1','verify-package.ps1','artifact-signing.ps1','winrt-references.ps1','KernAid.manifest',
    'Window.xaml','LEGGIMI.txt','maintenance\Maintenance.xaml','maintenance\PROVA.txt')
$files+=@(Get-ChildItem -LiteralPath $source -File -Filter '*.cs' | ForEach-Object {$_.Name})
$files+=@(Get-ChildItem -LiteralPath "$source\maintenance" -File -Filter '*.cs' | ForEach-Object {"maintenance\$($_.Name)"})
$inputs=[ordered]@{}
foreach($name in $files){
    $inputs[$name]=Get-BuildDigest "$source\$name"
    [IO.File]::Copy("$source\$name","$appcopy\$name",$false)
    if((Get-BuildDigest "$appcopy\$name") -cne $inputs[$name]){throw 'Source copy mismatch.'}
}

# Add exactly one full-file SHA-256 signature for the harmless 53-byte marker
# created independently by GuestSamples.cs. Keep official database loading,
# detached signatures, candidate observation, backup and restoration unchanged.
$guard=@'
        static string P65Folder(string selected,bool all)
        {
            Require(!all && String.Equals(typeof(ClamScanner).Assembly.Location,@"E:\Banco\KernAid.exe",StringComparison.OrdinalIgnoreCase));
            var disc=new DriveInfo(@"E:\");
            Require(disc.DriveType==DriveType.CDRom && disc.IsReady && disc.VolumeLabel=="KERNAID_QA");
            string home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string exact=Path.Combine(home,"Downloads","KernAidProva65");
            Require(String.Equals(Environment.UserName,"AiAgent",StringComparison.OrdinalIgnoreCase) &&
                String.Equals(home,@"C:\Users\AiAgent",StringComparison.OrdinalIgnoreCase) &&
                (String.Equals(selected,exact,StringComparison.OrdinalIgnoreCase) ||
                 String.Equals(selected,exact+"\\",StringComparison.OrdinalIgnoreCase)));
            using(var query=new System.Management.ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct")){
                query.Options.Timeout=TimeSpan.FromSeconds(6);
                int n=0;
                using(var rows=query.Get())foreach(System.Management.ManagementObject row in rows)using(row)
                    Require(++n==1 && String.Equals(row["UUID"] as string,"06946421-77db-4b33-9942-639e7ffd9aeb",StringComparison.OrdinalIgnoreCase));
                Require(n==1);
            }
            return exact;
        }

        static FileStream P65Signature(string work,string selected)
        {
            Require(P65Folder(selected,false)==selected);
            string db=Path.Combine(work,"db");
            var expected=Directory.EnumerateFileSystemEntries(db).Take(7).Select(Path.GetFileName).ToArray();
            Require(expected.Length==6 && Names.Length==3);
            foreach(string name in Names)
                Require(expected.Contains(name+".cvd") &&
                    expected.Count(file=>Regex.IsMatch(file,@"\A"+name+@"-[1-9][0-9]{0,7}\.cvd\.sign\z"))==1);
            const string line="38983356a0188641f029ffcaf4da304a68d5ce32d74b313450193cea4306bd48:53:KernAid.Test.Harmless\n";
            string path=Path.Combine(db,"KernAid65.hsb");
            byte[] data=Encoding.ASCII.GetBytes(line);
            using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                output.Write(data,0,data.Length);
                output.Flush(true);
            }
            var pin=Paths.Read(path,1024);
            try {
                Require(Hash(pin)=="2744AD410F77AF95257B414827AF2CFA75B7F0609EA9F00C05EA63C0DB8A8631");
                return pin;
            } catch {pin.Dispose();throw;}
        }

'@
$sweep=[IO.File]::ReadAllText("$appcopy\ClamSweep.cs",$utf8)
$entry='        static ClamResult Sweep(bool fixedVolumes,string folder,bool allowUpdate,CancellationToken cancel,Action<string> progress)'
$sweep=Replace-Once $sweep $entry ($guard+[Environment]::NewLine+$entry)
$sweep=Replace-Once $sweep 'var roots=new List<string>();' 'folder=P65Folder(folder,fixedVolumes); var roots=new List<string>();'
$sweep=Replace-Once $sweep 'note=Prepare(sandbox,paths,allowUpdate,cancel,r);' 'paths.Retain(folder); note=Prepare(sandbox,paths,false,cancel,r);'
$engine='using(var engine=new SweepEngine(sandbox.Folder,cancel,r,progress,total)){'
$sweep=Replace-Once $sweep $engine ('using(var sample=P65Signature(sandbox.Folder,folder))'+[Environment]::NewLine+'                    '+$engine)
$sweep=Replace-Once $sweep 'Options+Limits+"--database=db --tempdir=scratch --stdout "' 'Options+Limits.Replace("--official-db-only=yes","--official-db-only=no")+"--database=db --tempdir=scratch --stdout "'
$sweep=Replace-Once $sweep 'return !signature.EndsWith(".UNOFFICIAL",StringComparison.OrdinalIgnoreCase);' 'return signature=="KernAid.Test.Harmless.UNOFFICIAL" || !signature.EndsWith(".UNOFFICIAL",StringComparison.OrdinalIgnoreCase);'
$sweep=Replace-Once $sweep 'EligibleFinding(detail)){' 'EligibleFinding(detail) && (detail!="KernAid.Test.Harmless.UNOFFICIAL FOUND" || path==Path.Combine(selectedRoot,"Campione65.txt"))){'
[IO.File]::WriteAllText("$appcopy\ClamSweep.cs",$sweep,$utf8)
$window=[IO.File]::ReadAllText("$appcopy\Window.xaml",$utf8)
$window=Replace-Once $window 'Title="KernAid  ·  Assistente Windows"' 'Title="KernAid LAB P65  ·  Campione innocuo  ·  Solo collaudo"'
$window=Replace-Once $window 'Text="KernAid" Foreground="#FFFFFF" FontSize="24"' 'Text="KernAid LAB" Foreground="#FFFFFF" FontSize="22"'
[IO.File]::WriteAllText("$appcopy\Window.xaml",$window,$utf8)

$diff=@()
foreach($name in $files){
    $new=Get-BuildDigest "$appcopy\$name"
    if($new -cne $inputs[$name]){
        if($name -cnotin 'ClamSweep.cs','Window.xaml'){throw 'Unexpected change to the candidate.'}
        $diff+=[ordered]@{file=$name;original=$inputs[$name];lab=$new}
    }
}
if($diff.Count -ne 2){throw 'Unexpected source diff.'}
$diffHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes(($diff|ConvertTo-Json -Compress))))
$prior=@{}
foreach($name in 'PATH','DOTNET_ROOT','AZURE_CORE_COLLECT_TELEMETRY','TEMP','TMP'){
    $prior[$name]=[Environment]::GetEnvironmentVariable($name,'Process')
}
try {
    $env:PATH="$tools\AzureCLI\bin;$tools\Dotnet;$env:PATH"
    $env:DOTNET_ROOT="$tools\Dotnet"
    $env:AZURE_CORE_COLLECT_TELEMETRY='no'
    $env:TEMP=$env:TMP="$work\Temp"
    & "$appcopy\build.ps1" -MaintenanceCandidate -ArtifactSigningProfile "$sign\publisher.json" -ArtifactSigningDlib "$tools\ArtifactSigning\bin\x64\Azure.CodeSigning.Dlib.dll" | Out-Host
} finally {
    foreach($name in $prior.Keys){[Environment]::SetEnvironmentVariable($name,$prior[$name],'Process')}
}
foreach($name in $files){
    if((Get-BuildDigest "$source\$name") -cne $inputs[$name]){throw 'Original source snapshot changed.'}
}
$built=[ordered]@{}
foreach($name in $pair){
    if((Get-BuildDigest "$original\$name") -cne $release[$name]){throw 'Signed source package changed.'}
    $built[$name]=Get-BuildDigest "$output\$name"
}
if((Test-Path -LiteralPath "$output\Gemrouter.private") -or $built['KernAid.exe'] -ceq $release['KernAid.exe']){
    throw 'Invalid lab output.'
}
[ordered]@{
    label='LAB P65 only';utc=[DateTime]::UtcNow.ToString('o')
    diffSha256=$diffHash;changes=$diff;original=$release;lab=$built
} | ConvertTo-Json -Depth 6 | Out-File -LiteralPath "$work\Diff.json" -NoClobber -Encoding utf8
Write-Host "LAB P65 SHA-256 $($built['KernAid.exe'])"
Write-Host "Diff SHA-256 $diffHash  $work\Diff.json"
Write-Output $output
