#requires -Version 7.2
# Forensic companion for the original R11 only. Requires the matching
# interrupted writer on F: and never changes the guest KVP status.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$base='D:\ailab\TestData\KernAid-0.2.0\Roadmap\Repair-11'
$out="$base\PowerRecovery"
$obj="$out\obj"
$media="$out\media"
function Assert-RecoveryInput([string]$File,[string]$Pin) {
    $info=Get-Item -LiteralPath $File
    while($null -ne $info) {
        if($info.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Recovery input redirected.'}
        $info=if($info -is [IO.DirectoryInfo]){$info.Parent}else{$info.Directory}
    }
    if((Get-FileHash -LiteralPath $File).Hash -cne $Pin){throw 'Wrong R11 input.'}
}
Assert-RecoveryInput "$base\sources.json" '8EEE289BA54FAF9B069B3A8FDB4408F66FA4A3C5DF76A2E425EA84DB28CB67C5'
Assert-RecoveryInput "$base\build\Disc.cs" 'B08D14C88A267C0CD995CFE8D24D99F55848380117745841220623577187248D'
if(Test-Path -LiteralPath $out){throw 'Recovery folder exists.'}
$all=Get-Content -LiteralPath "$base\sources.json" -Raw |ConvertFrom-Json
foreach($file in $all){Assert-RecoveryInput $file.Path $file.Hash}
New-Item -ItemType Directory -Path "$obj\original",$media|Out-Null
foreach($file in $all){
    $name=[IO.Path]::GetFileName($file.Path)
    Copy-Item -LiteralPath $file.Path -Destination "$obj\original\$name"
    Assert-RecoveryInput "$obj\original\$name" $file.Hash
}
$beforeTemp=$env:TEMP
$beforeTmp=$env:TMP
try {
    $env:TEMP=$env:TMP=$obj
    $fw="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
    $csc="$fw\csc.exe"
    $options=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    $refs=@('/r:System.Management.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',
        '/r:System.Security.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $src=[IO.File]::ReadAllText("$obj\original\TrialMedia.cs").
        Replace('Root=Path.GetPathRoot(Image);','Root=@"F:\";').
        Replace('var drive=new DriveInfo(Root);','ServiceRepair.VerifyRecovery();var drive=new DriveInfo(Root);').
        Replace('String.Equals(Image,Path.Combine(Root,"AvviaProva.exe"),StringComparison.OrdinalIgnoreCase)','File.Exists(Path.Combine(Root,"AvviaProva.exe"))')
    if(!$src.Contains('ServiceRepair.VerifyRecovery();') -or !$src.Contains('Root=@"F:\";') -or
       !$src.Contains('File.Exists(Path.Combine(Root,"AvviaProva.exe"))')){throw 'Wrong recovery media binding.'}
    [IO.File]::WriteAllText("$obj\TrialMedia.cs",$src)
    $files=@(Get-ChildItem -LiteralPath "$obj\original" -Filter '*.cs' |Where-Object Name -notin 'FaultService.cs','TrialMedia.cs','InterruptionController.cs','PowerTrial.cs'|ForEach-Object FullName)
    $files+="$obj\TrialMedia.cs","$PSScriptRoot\Registration11.cs"
    $inputs=$files|ForEach-Object {Get-FileHash -LiteralPath $_}
    & $csc @options /target:winexe /define:KERNAID_SCM_TRIAL /define:KERNAID_REGISTRATION_RECOVERY /main:KernAid.Maintenance.ServiceRepair "/out:$media\Recupero.exe" "/win32manifest:$obj\original\Trial.manifest" @refs @files
    if($LASTEXITCODE){throw 'Recovery build failed.'}
    foreach($part in $inputs){Assert-RecoveryInput $part.Path $part.Hash}
    $inputs|Select-Object Path,Hash|ConvertTo-Json|Out-File -LiteralPath "$out\sources.json" -Encoding utf8 -NoClobber
    $source=[IO.File]::ReadAllText("$base\build\Disc.cs").Replace('KERNAID_FIX','KERNAID_RCV')
    if(!$source.Contains('image.VolumeName="KERNAID_RCV";')){throw 'Wrong volume name.'}
    [IO.File]::WriteAllText("$obj\Disc.cs",$source)
    & $csc @options /target:exe /r:Microsoft.CSharp.dll "/out:$obj\Disc.exe" "$obj\Disc.cs"
    if($LASTEXITCODE){throw 'DVD builder failed.'}
    & "$obj\Disc.exe" $media "$out\Recovery.iso" $obj | Out-Host
    if($LASTEXITCODE){throw 'DVD creation failed.'}
    (Get-FileHash -LiteralPath "$out\Recovery.iso").Hash
} finally {$env:TEMP=$beforeTemp;$env:TMP=$beforeTmp}
