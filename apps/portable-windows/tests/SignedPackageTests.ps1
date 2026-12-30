#requires -Version 7.2
# Verify an already signed candidate. No signing or network jobs are requested.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$ArtifactSigningProfile
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$app=(Get-Item -LiteralPath "$PSScriptRoot\..").FullName
. "$app\artifact-signing.ps1"
$check="$app\verify-package.ps1"
$policy=Read-KernAidSigningProfile $ArtifactSigningProfile
function Assert-KernAidRefuses([scriptblock]$Operation,[string]$Reason){
    try {& $Operation|Out-Null}
    catch {if($_.Exception.Message -like $Reason){return};throw}
    throw 'Signing gate failed to reject unexpected input.'
}
& $check -Profile SignedCandidate -Folder $Folder -ArtifactSigningProfile $ArtifactSigningProfile
Assert-KernAidRefuses {& $check -Folder $Folder -Profile SignedCandidate} 'Specify exactly one*'
Assert-KernAidRefuses {& $check -Folder $Folder -Profile SignedCandidate -ExpectedSigner ('0'*40) -ArtifactSigningProfile $ArtifactSigningProfile} 'Specify exactly one*'
Assert-KernAidRefuses {& $check -Folder $Folder -Profile MaintenanceCandidate -ArtifactSigningProfile $ArtifactSigningProfile} 'A signing identity requires*'
Assert-KernAidRefuses {& $check -Folder $Folder -Profile SignedCandidate -ExpectedSigner ('0'*40)} 'Missing or invalid code signature*'
foreach($name in 'KernAid.exe','KernAid.Maintenance.exe'){
    $s=Get-AuthenticodeSignature -LiteralPath (Join-Path $Folder $name)
    Assert-KernAidPublisher $s $policy
    foreach($field in 'SubjectSHA256','IdentityEku'){
        $other=$policy.Clone()
        $other[$field]=if($field -eq 'SubjectSHA256'){'0'*64}else{'1.3.6.1.4.1.311.97.0.0.0.0'}
        Assert-KernAidRefuses {Assert-KernAidPublisher $s $other} 'Unexpected Authenticode publisher*'
    }
    foreach($field in 'Status','SignatureType','TimeStamperCertificate','SignerCertificate'){
        $incomplete=[ordered]@{Status=$s.Status;SignatureType=$s.SignatureType
            TimeStamperCertificate=$s.TimeStamperCertificate;SignerCertificate=$s.SignerCertificate}
        $incomplete[$field]=$null
        Assert-KernAidRefuses {Assert-KernAidPublisher $incomplete $policy} 'A valid embedded Authenticode*'
    }
}
Assert-KernAidRefuses {& "$app\build.ps1" -MaintenanceCandidate -PrivateTesting -ArtifactSigningProfile $ArtifactSigningProfile} 'Never sign or publish*'
$testDir=Join-Path ([IO.Path]::GetTempPath()) ('KernAid-SignedTest-'+[Guid]::NewGuid().ToString('N'))
$files=@('KernAid.exe','KernAid.exe.sha256','KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','LEGGIMI.txt','PROVA.txt')
New-Item -ItemType Directory -Path $testDir|Out-Null
try {
    foreach($name in $files){Copy-Item -LiteralPath (Join-Path $Folder $name) -Destination $testDir}
    # A filename alone disqualifies the package. Never read or generate a credential.
    New-Item -ItemType File -Path "$testDir\Gemrouter.private"|Out-Null
    Assert-KernAidRefuses {& $check -Folder $testDir -Profile SignedCandidate -ArtifactSigningProfile $ArtifactSigningProfile} 'Unexpected file count*'
    Remove-Item -LiteralPath "$testDir\Gemrouter.private"
    foreach($name in 'KernAid.exe','KernAid.Maintenance.exe'){
        $dest=Join-Path $testDir $name
        $data=[IO.File]::ReadAllBytes($dest)
        $data[80]=$data[80] -bxor 1
        [IO.File]::WriteAllBytes($dest,$data)
        $hash=(Get-FileHash -LiteralPath $dest).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText("$dest.sha256","$hash  $name",[Text.Encoding]::ASCII)
        Assert-KernAidRefuses {& $check -Folder $testDir -Profile SignedCandidate -ArtifactSigningProfile $ArtifactSigningProfile} 'A valid embedded Authenticode*'
        foreach($file in $name,"$name.sha256"){Copy-Item -LiteralPath (Join-Path $Folder $file) -Destination $testDir -Force}
    }
} finally {
    if((Get-Item -LiteralPath $testDir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in test directory.'}
    foreach($name in $files+@('Gemrouter.private')){
        $path=Join-Path $testDir $name
        if(Test-Path -LiteralPath $path -PathType Leaf){Remove-Item -LiteralPath $path}
    }
    [IO.Directory]::Delete($testDir,$false)
}
'PASS signing policy, timestamp, identity, tamper detection on both binaries and private profile exclusion.'
