#requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Check','Sign')][string]$Mode='Check')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or ![Environment]::Is64BitProcess){throw 'Use PowerShell x64.'}
$repo=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..").FullName
$src="$repo\apps\portable-windows"
$single="$repo\tools\portable-single"
$sign='D:\ailab\TestData\KernAid-0.2.0\Roadmap\KernAid-Signing'
$policy="$sign\publisher.json"
$launchers='D:\ailab\KernAid\Windows'
$current='D:\ailab\TestData\KernAid\Windows'
$expected='0.3.0.97'
if($Mode -eq 'Check'){
    $tmp='D:\ailab\TestData\KernAid\Laboratorio\tmp'
    $zip="$current\KernAid-Windows-P97-SENZA-CHIAVE.zip"
    $oldBinary="$launchers\Senza-chiave\KernAid.exe"
    $referenceVersion=$expected
    $referencePin='A53DFF1239BDC68125376FD12A439741078FC9125ADA90B0E26985AE3E37697F'
}else{
    # Historical signing inputs are distinct from the installed P97 reference.
    $controlRoot='D:\ailab\KernAid-RC16-Lab\Controlled'
    $keyDir='D:\ailab\KernAid-RC16-Lab\Controller'
    $tmp='D:\ailab\KernAid-RC16-Lab\tmp'
    $old='D:\ailab\KernAid-Windows-P96'
    $zip="$old\KernAid-Windows-P96-SENZA-CHIAVE.zip"
    $oldBinary="$old\Singolo\Senza-chiave\KernAid.exe"
    $referenceVersion='0.3.0.96'
    $dlib="$sign\Tools\ArtifactSigning\bin\x64\Azure.CodeSigning.Dlib.dll"
}
$run="$tmp\Release-"+[guid]::NewGuid().ToString('N')
$release=if($Mode -eq 'Sign'){$current}else{"$run\KernAid-Windows-P97"}

function Assert-KernAidPlain([string]$Path) {
    $part=Get-Item -LiteralPath $Path
    if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input'}
    if(!$part.PSIsContainer){$part=$part.Directory}
    while($part){
        if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input directory'}
        $part=$part.Parent
    }
}
function Clear-KernAidCheckedBuild([string]$Path) {
    $base='D:\ailab\TestData\KernAid\Laboratorio\tmp'
    if($Path -cnotmatch '\AD:\\ailab\\TestData\\KernAid\\Laboratorio\\tmp\\Release-[0-9a-f]{32}\z' -or
       (Split-Path -LiteralPath $Path) -cne $base -or (Resolve-Path -LiteralPath $Path).ProviderPath -cne $Path -or
       !(Get-Acl -LiteralPath $Path).AreAccessRulesProtected){throw 'Unexpected check output path'}
    Assert-KernAidPlain $Path
    $roots=@(Get-ChildItem -LiteralPath $Path -Force)
    if($roots.Count -ne 3 -or ($roots | Where-Object {!$_.PSIsContainer -or $_.Name -cnotin 'apps','target','KernAid-Windows-P97'})){
        throw 'Unexpected content in private check folder'
    }
    foreach($part in Get-ChildItem -LiteralPath $Path -Recurse -Force){
        if($part.LinkType -or ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
           !$part.FullName.StartsWith("$Path\",[StringComparison]::Ordinal) -or
           $part.Name -in '.git','Gemrouter.private' -or $part.Extension -in '.vhdx','.avhdx','.pfx','.dpapi'){
            throw 'Unexpected file in private check folder'
        }
    }
    Remove-Item -LiteralPath $Path -Recurse -ErrorAction Stop
}
function New-KernAidPrivateFolder([string]$Path) {
    if(Test-Path -LiteralPath $Path){throw 'Use new staging and output folders'}
    Assert-KernAidPlain (Split-Path -LiteralPath $Path)
    $who=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($who)
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in $who,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')){
       $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path),$acl)
    if(!(Get-Acl -LiteralPath $Path).AreAccessRulesProtected){throw 'ACL verification failed'}
}
if(Test-Path -LiteralPath $release){throw 'P97 output already exists. Inspect it, do not overwrite it.'}
if($Mode -eq 'Sign' -and (Test-Path -LiteralPath $launchers)){throw 'P97 launchers already exist.'}
foreach($path in $repo,$tmp,$src,$single,$policy,$zip,$oldBinary){Assert-KernAidPlain $path}
if($Mode -eq 'Sign'){Assert-KernAidPlain $old;Assert-KernAidPlain $dlib}
New-KernAidPrivateFolder $run
if($Mode -eq 'Check'){Write-Output "P97 check staging $run"}
$before=$env:Path,$env:TEMP,$env:TMP,$env:DOTNET_ROOT
try{
    $env:TEMP=$env:TMP=$run
    if($Mode -eq 'Sign'){
        $env:DOTNET_ROOT="$sign\Tools\Dotnet"
        $env:Path="$sign\Tools\AzureCLI\bin;$env:DOTNET_ROOT;$env:Path"
        . "$src\artifact-signing.ps1"
        if((Get-Command az -CommandType Application | Select-Object -First 1).Source -ine "$sign\Tools\AzureCLI\bin\az.cmd"){throw 'Unexpected az'}
        $null=Get-KernAidMicrosoftFile $dlib 'Azure.CodeSigning.Dlib.dll'
    }
    $app="$run\apps\portable-windows"
    [void][IO.Directory]::CreateDirectory("$app\maintenance")
    foreach($leaf in 'build.ps1','verify-package.ps1','artifact-signing.ps1','winrt-references.ps1','Window.xaml','KernAid.manifest','KernAid.ico','LEGGIMI.txt'){
        Assert-KernAidPlain "$src\$leaf"
        [IO.File]::Copy("$src\$leaf","$app\$leaf")
    }
    foreach($leaf in 'Maintenance.xaml','PROVA.txt'){
        Assert-KernAidPlain "$src\maintenance\$leaf"
        [IO.File]::Copy("$src\maintenance\$leaf","$app\maintenance\$leaf")
    }
    foreach($part in '','\maintenance'){
        foreach($file in Get-ChildItem -LiteralPath "$src$part" -Filter '*.cs' -File){
            Assert-KernAidPlain $file.FullName
            [IO.File]::Copy($file.FullName,"$app$part\$($file.Name)")
        }
    }
    $archive=[IO.File]::OpenRead($zip)
    try{
        $prior=& "$single\Verify-Single.ps1" -Binary $oldBinary -Archive $zip -ArtifactSigningProfile $policy
        if($prior.FileVersion -cne $referenceVersion -or !$prior.Timestamped){throw 'Unverified reference launcher'}
        if($Mode -eq 'Check' -and ($prior.SHA256 -cne $referencePin -or $prior.IconCount -ne 10)){
            throw 'Unexpected P97 public launcher'
        }
        New-KernAidPrivateFolder $release
        $reader=[IO.Compression.ZipArchive]::new($archive,'Read',$true)
        try{
            $inputs=@($reader.Entries | Where-Object {$_.FullName -cmatch '\A(?:Antivirus|Sources)/'})
            if($reader.Entries.Count -ne 60 -or $inputs.Count -ne 54 -or $reader.GetEntry('Gemrouter.private')){throw 'Wrong reference archive'}
            foreach($name in 'KernAid.exe','KernAid.exe.sha256','KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','LEGGIMI.txt','PROVA.txt'){
                if(!$reader.GetEntry($name)){throw 'Incomplete public reference archive'}
            }
            foreach($item in $inputs){
                if($item.FullName -cnotmatch '\A(?:Antivirus|Sources)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9][A-Za-z0-9._-]*\z' -or
                   $item.Length -le 0 -or $item.Length -gt 256MB){throw 'Invalid ClamAV component'}
                $target=Join-Path $release $item.FullName
                [void][IO.Directory]::CreateDirectory((Split-Path -LiteralPath $target))
                if($item.FullName -ceq 'Sources/REDISTRIBUTION.md'){
                    [IO.File]::Copy("$repo\tools\clamav\REDISTRIBUTION.md",$target)
                }elseif($item.FullName -ceq 'Antivirus/LEGGIMI.md'){
                    [IO.File]::Copy("$repo\tools\clamav\README.md",$target)
                }else{[IO.Compression.ZipFileExtensions]::ExtractToFile($item,$target,$false)}
            }
        }finally{$reader.Dispose()}
    }finally{$archive.Dispose()}
    # Run the production scanner validation statements on just the fresh P97 inputs.
    $archiveScript="$repo\tools\windows-lab\Build-PortableZip.ps1"
    $null=& {
        $Folder=$release
        $clam="$repo\tools\clamav"
        $trusted=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')
        $files=[ordered]@{}
        $tokens=$errors=$null
        $tree=[Management.Automation.Language.Parser]::ParseFile($archiveScript,[ref]$tokens,[ref]$errors)
        if($errors){throw 'Scanner verification syntax'}
        foreach($fn in 'Assert-ArchiveItem','Add-ArchiveFile','Add-ScannerBundle'){
            $node=$tree.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true)
            . ([scriptblock]::Create($node.Extent.Text))
        }
        try{
            Assert-ArchiveItem $Folder $true
            Add-ScannerBundle
            if($files.Count -ne 54){throw 'Scanner count'}
        }finally{foreach($entry in $files.Values){$entry.Stream.Dispose()}}
    }
    "PASS signed public launcher $referenceVersion, ZIP digest and 54 verified antivirus and redistribution entries"
    $pair="$run\target\portable-windows-maintenance"
    if($Mode -eq 'Check'){
        & "$app\build.ps1" -MaintenanceCandidate
        & "$app\verify-package.ps1" -Profile MaintenanceCandidate -Folder $pair
        foreach($exe in 'KernAid.exe','KernAid.Maintenance.exe'){
            if([Diagnostics.FileVersionInfo]::GetVersionInfo("$pair\$exe").FileVersion -cne $expected){throw 'P97 version'}
        }
        # Only this invocation's verified public scratch build is disposable.
        $env:TEMP=$before[1]
        $env:TMP=$before[2]
        Clear-KernAidCheckedBuild $run
        'PASS P97 build without any signing or private profile. Temporary build removed.'
        return
    }
    # Only the operator's explicit Sign mode provisions the private
    # controller. Its key is distinct from Authenticode and the provider.
    New-KernAidPrivateFolder $launchers
    New-KernAidPrivateFolder $controlRoot
    New-KernAidPrivateFolder $keyDir
    $rsa=[Security.Cryptography.RSACng]::new(3072)
    try{
        $blob=$rsa.Key.Export([Security.Cryptography.CngKeyBlobFormat]::GenericPrivateBlob)
        try{
            $sealed=[Security.Cryptography.ProtectedData]::Protect($blob,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
            [IO.File]::WriteAllBytes("$keyDir\controller.dpapi",$sealed)
            [IO.File]::WriteAllBytes("$keyDir\controller.mod",$rsa.ExportParameters($false).Modulus)
        }finally{[Array]::Clear($blob,0,$blob.Length)}
    }finally{$rsa.Dispose()}
    $privateBuild="$controlRoot\Build-"+[guid]::NewGuid().ToString('N')
    New-KernAidPrivateFolder $privateBuild
    [void][IO.Directory]::CreateDirectory("$privateBuild\apps")
    Copy-Item -LiteralPath $app -Destination "$privateBuild\apps\portable-windows" -Recurse
    $privateStage="$controlRoot\KernAid-Windows-P97"
    New-KernAidPrivateFolder $privateStage
    foreach($part in 'Antivirus','Sources'){
        Copy-Item -LiteralPath "$release\$part" -Destination "$privateStage\$part" -Recurse
    }
    # Keep the ordinary reference separate. The private pair changes
    # executable code and broker pin, and requires separate signatures.
    & "$app\build.ps1" -MaintenanceCandidate -ArtifactSigningProfile $policy -ArtifactSigningDlib $dlib
    & "$privateBuild\apps\portable-windows\build.ps1" -MaintenanceCandidate -IntegrityController -ArtifactSigningProfile $policy -ArtifactSigningDlib $dlib
    $controlledPair="$privateBuild\target\portable-windows-maintenance"
    $keyless="$release\Senza-chiave"
    $reference="$privateStage\Senza-chiave"
    $preconfigured="$privateStage\Privata"
    $private="$release\Privata"
    $proof="$release\Prove"
    foreach($dir in $keyless,$private,$proof,$reference,$preconfigured){[void][IO.Directory]::CreateDirectory($dir)}
    foreach($leaf in 'KernAid.exe','KernAid.exe.sha256','KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','PROVA.txt','LEGGIMI.txt'){
        [IO.File]::Copy("$pair\$leaf","$keyless\$leaf")
        foreach($dest in $private,$reference,$preconfigured){[IO.File]::Copy("$controlledPair\$leaf","$dest\$leaf")}
    }
    & "$src\tests\SignedPackageTests.ps1" -Folder $keyless -ArtifactSigningProfile $policy
    foreach($edition in 'Senza-chiave','Privata'){
        $isPrivate=$edition -ceq 'Privata'
        if($isPrivate){
            $profilePath="$old\Privata\Gemrouter.private"
            Assert-KernAidPlain $profilePath
            $length=(Get-Item -LiteralPath $profilePath).Length
            if($length -lt 1 -or $length -gt 4096){throw 'Profile size'}
            [IO.File]::Copy($profilePath,"$private\Gemrouter.private")
            [IO.File]::Copy($profilePath,"$preconfigured\Gemrouter.private")
            & "$src\verify-package.ps1" -Profile PrivateCandidate -Folder $private
            & "$src\verify-package.ps1" -Profile SignedCandidate -Folder $reference -ArtifactSigningProfile $policy
        }
        $bundleRoot=if($isPrivate){$privateStage}else{$release}
        $made=& "$single\Build-Single.ps1" -Folder $bundleRoot -ArtifactSigningProfile $policy -ArtifactSigningDlib $dlib -PrivateTesting:$isPrivate
        $exe="$launchers\$edition\KernAid.exe"
        $archivePath="$release\KernAid-Windows-P97-$($edition.ToUpperInvariant()).zip"
        if($isPrivate){
            New-KernAidPrivateFolder "$launchers\Privata"
            [IO.File]::Copy("$bundleRoot\Singolo\Privata\KernAid.exe",$exe)
            [IO.File]::Copy("$bundleRoot\KernAid-Windows-P97-PRIVATA.zip",$archivePath)
        }
        $checked=& "$single\Verify-Single.ps1" -Binary $exe -Archive $archivePath -ArtifactSigningProfile $policy
        if($checked.FileVersion -cne $expected -or !$checked.Timestamped -or $checked.IconCount -ne 10 -or
           $made.SHA256 -cne $checked.SHA256){throw 'Published launcher mismatch'}
        $checked | ConvertTo-Json -Depth 3 | Out-File -LiteralPath "$proof\Singolo-$edition.json" -Encoding utf8 -NoClobber
        [pscustomobject]@{Edition=$edition;Binary=$exe;SHA256=$checked.SHA256;FileVersion=$checked.FileVersion;Timestamped=$checked.Timestamped}
    }
}finally{$env:Path,$env:TEMP,$env:TMP,$env:DOTNET_ROOT=$before}
