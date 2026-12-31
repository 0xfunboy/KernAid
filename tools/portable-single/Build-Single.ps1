#requires -Version 7.2
# Private lab release job. The only signing input is assembled from the
# already validated flat release, never an externally supplied ZIP or EXE.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$ArtifactSigningProfile,
    [Parameter(Mandatory)][string]$ArtifactSigningDlib,
    [switch]$PrivateTesting
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(!$IsWindows -or ![Environment]::Is64BitProcess){throw 'Use x64 PowerShell on Windows.'}
$app=[IO.Path]::GetFullPath("$PSScriptRoot\..\..\apps\portable-windows")
. "$app\artifact-signing.ps1"
$policy=Read-KernAidSigningProfile $ArtifactSigningProfile
$edition=if($PrivateTesting){'Privata'}else{'Senza-chiave'}
$published=$Folder -ceq 'D:\ailab\TestData\KernAid\Windows'
$parent=if($published){'D:\ailab\KernAid\Windows'}else{"$Folder\Singolo"}
$target="$parent\$edition"
$controlled=$Folder -ceq 'D:\ailab\KernAid-RC16-Lab\Controlled\KernAid-Windows-P97'
if([bool]$PrivateTesting -ne $controlled){throw 'The P97 private edition requires its own controlled reference.'}
if($published){
    $item=Get-Item -LiteralPath $parent
    if(!(Get-Acl -LiteralPath $parent).AreAccessRulesProtected){throw 'Expected private launcher destination.'}
    while($item){
        if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected launcher directory.'}
        $item=$item.Parent
    }
}
if((Test-Path -LiteralPath $target) -or (!$published -and $Folder -cnotmatch '\\KernAid-Windows-P97\z')){
    throw 'Select an unused P97 target.'
}

# Build-PortableZip enforces the lab ACL, checks publisher, engine, notices,
# definitions, sources and edition boundaries and verifies each ZIP entry.
$archive=& "$PSScriptRoot\..\windows-lab\Build-PortableZip.ps1" -Folder $Folder -ArtifactSigningProfile $ArtifactSigningProfile -PrivateTesting:$PrivateTesting
$inputFile=[IO.File]::Open($archive.Path,'Open','Read','Read')
try{
    if($inputFile.Length -ne $archive.Bytes -or (Get-FileHash -InputStream $inputFile).Hash -cne $archive.SHA256){
        throw 'Portable archive changed.'
    }
    $inputFile.Position=0
    $zip=[IO.Compression.ZipArchive]::new($inputFile,'Read',$true)
    try{
        $manifest=foreach($entry in $zip.Entries){
            if($entry.FullName -cnotmatch '\A(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9][A-Za-z0-9._-]*\z'){throw 'Invalid entry.'}
            $s=$entry.Open()
            try{$digest=(Get-FileHash -InputStream $s).Hash}finally{$s.Dispose()}
            '    {"'+$entry.FullName+'","'+$digest+'"},'
        }
        if($null -ne $zip.GetEntry('Gemrouter.private') -ne [bool]$PrivateTesting -or $manifest.Count -ne (60+[int][bool]$PrivateTesting)){
            throw 'Unexpected edition.'
        }
    }finally{$zip.Dispose()}
    $work="$Folder\Build-"+[guid]::NewGuid().ToString('N')
    New-Item -ItemType Directory -Path $work|Out-Null
    $source=@"
using System.Collections.Generic;
[assembly:System.Reflection.AssemblyFileVersion("0.3.0.97")]
namespace KernAid.Single {
    internal static class Bundle {
        internal const string Digest="$($archive.SHA256)";
        internal const long Bytes=$($archive.Bytes);
        internal static readonly Dictionary<string,string> Files=new Dictionary<string,string>{
$($manifest -join [Environment]::NewLine)
        };
    }
}
"@
    $source|Out-File -LiteralPath "$work\Bundle.cs" -Encoding utf8 -NoClobber
    $binary="$work\KernAid.exe"
    $compiler="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $compiler /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ /debug- /r:System.Security.dll /r:System.IO.Compression.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll "/win32manifest:$app\KernAid.manifest" "/win32icon:$app\KernAid.ico" "/resource:$($archive.Path),KernAid.Bundle,private" "/out:$binary" "$work\Bundle.cs" "$PSScriptRoot\Launcher.cs" "$PSScriptRoot\Storage.cs"
    if($LASTEXITCODE -ne 0){throw 'Single executable compilation failed.'}
    Add-KernAidArtifactSignature $binary $policy $ArtifactSigningDlib $work
    $verified=& "$PSScriptRoot\Verify-Single.ps1" -Binary $binary -Archive $archive.Path -ArtifactSigningProfile $ArtifactSigningProfile
    if(!$published -and !(Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent | Out-Null}
    if((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link.'}
    New-Item -ItemType Directory -Path $target | Out-Null
    [IO.File]::Move($binary,"$target\KernAid.exe")
    if((Get-FileHash -LiteralPath "$target\KernAid.exe").Hash -cne $verified.SHA256){throw 'Publication mismatch.'}
    $verified
}finally{$inputFile.Dispose()}
