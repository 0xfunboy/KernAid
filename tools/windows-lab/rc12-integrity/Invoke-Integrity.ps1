#requires -Version 7.0
# Explicit PowerShell Direct session. The caller owns the lab lock and the
# Hyper-V checkpoint. No VM connections, configuration changes or credentials.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]$Session,
    [Parameter(Mandatory)][ValidateSet('VerifyOnly','ScanHealth','Scannow','RestoreHealth','Resume','Chat')][string]$Action,
    [string]$Request,
    [switch]$GemRouter,
    [Parameter(Mandatory)][guid]$CaseId,
    [guid]$CheckpointId,
    [string]$ParentVhdx,
    [string]$ParentSha256,
    [string]$BootEvidence,
    [string]$Dvd,
    [int]$Index=1,
    [string]$WimSha256='45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmid=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$lab='D:\ailab\KernAid-RC12-Lab'
$case=$CaseId.ToString('N')
function Assert-IntegrityTarget {
    if($CaseId -eq [guid]::Empty -or $Session.State -ne 'Opened' -or
       $Session.VMId -ne $vmid -or $Session.Transport -ne 'VMBus'){throw 'Wrong Direct session'}
    $vm=Get-VM -Id $vmid
    $nic=@(Get-VMNetworkAdapter -VM $vm)
    $disk=@(Get-VMHardDiskDrive -VM $vm)
    if($vm.Name -cne 'KernAid-LAB' -or $vm.Generation -ne 2 -or $vm.State -ne 'Running' -or
       $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB' -or $vm.Heartbeat -notlike 'Ok*' -or
       $nic.Count -ne 1 -or $nic[0].SwitchName -or $nic[0].MacAddress -ne '00155DB27703' -or
       $disk.Count -ne 1 -or $disk[0].ControllerType -ne 'SCSI' -or $disk[0].ControllerNumber -ne 0 -or
       $disk[0].ControllerLocation -ne 0 -or !$disk[0].Path.StartsWith('D:\ailab\', [StringComparison]::OrdinalIgnoreCase) -or
       (Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or !(Get-VMSecurity -VM $vm).TpmEnabled){throw 'Wrong VM or network'}
    if(!(Get-Acl -LiteralPath $lab).AreAccessRulesProtected){throw 'Unprotected lab'}
    foreach($part in 'D:\ailab',$lab,"$lab\tmp","$lab\Prove"){
        if((Get-Item -LiteralPath $part).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked lab path'}
    }
}
function Read-IntegrityEvidence {
    if($CheckpointId -eq [guid]::Empty -or $ParentSha256 -notmatch '\A[0-9a-f]{64}\z' -or
       $ParentSha256 -eq ('0'*64) -or $ParentVhdx -notmatch '\AD:\\ailab\\KernAid-RC1[12]-Lab\\[a-z0-9_-]+\.vhdx\z' -or
       $BootEvidence -notmatch '\AD:\\ailab\\KernAid-RC12-Lab\\Prove\\[a-z0-9_-]+\.json\z'){
        throw 'Missing independent restore evidence'
    }
    $item=Get-Item -LiteralPath $BootEvidence -ErrorAction Stop
    if($item.PSIsContainer -or $item.Length -gt 8192 -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid receipt'}
    $bytes=[IO.File]::ReadAllBytes($item.FullName)
    $boot=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xfeff) | ConvertFrom-Json
    if($boot.Schema -cne 'KernAid.Integrity.Boot.v1' -or [guid]$boot.VMId -ne $vmid -or
       [guid]$boot.CheckpointId -ne $CheckpointId -or $boot.ParentVhdx -ine $ParentVhdx -or
       $boot.ParentSha256 -ine $ParentSha256 -or $boot.BootVerified -isnot [bool] -or !$boot.BootVerified -or
       $boot.InteractiveRecoveryVerified -isnot [bool] -or !$boot.InteractiveRecoveryVerified){
        throw 'Boot or restore not verified'
    }
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}
function Assert-IntegrityBackup([bool]$Measure) {
    $vm=Get-VM -Id $vmid
    $cp=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $CheckpointId)
    if($cp.Count -ne 1 -or $cp[0].State -ne 'Off'){throw 'Missing offline checkpoint'}
    $saved=@(Get-VMHardDiskDrive -VMSnapshot $cp[0])
    $active=@(Get-VMHardDiskDrive -VM $vm)
    $directory=Split-Path -LiteralPath $ParentVhdx
    if($saved.Count -ne 1 -or $saved[0].Path -ine $ParentVhdx -or $active.Count -ne 1 -or
       $active[0].Path -notmatch '\AD:\\ailab\\KernAid-RC1[12]-Lab\\[a-z0-9_-]+\.avhdx\z' -or
       (Split-Path -LiteralPath $active[0].Path) -ine $directory){throw 'Unrecognised checkpoint chain'}
    foreach($part in $directory,$ParentVhdx,$active[0].Path){
        if((Get-Item -LiteralPath $part).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked disk path'}
    }
    if(!(Get-Acl -LiteralPath $directory).AreAccessRulesProtected){throw 'Unprotected image directory'}
    $parent=Get-VHD -Path $ParentVhdx
    $working=Get-VHD -Path $active[0].Path
    if($parent.VhdFormat -ne 'VHDX' -or $parent.VhdType -notin 'Dynamic','Fixed' -or $parent.ParentPath -or
       $parent.Size -ne 100GB -or $parent.DiskIdentifier -ne '4633B91D-BCB8-4B20-8B05-0DE4DA1F3336' -or
       $working.VhdType -ne 'Differencing' -or $working.ParentPath -ine $ParentVhdx -or
       $working.Size -ne $parent.Size -or $working.VhdFormat -ne 'VHDX'){throw 'Wrong parent or working disk'}
    if($Measure -and (Get-FileHash -LiteralPath $ParentVhdx -Algorithm SHA256).Hash -ine $ParentSha256){
        throw 'Parent digest mismatch'
    }
    if($Action -eq 'RestoreHealth'){
        $iso='D:\ailab\ISO\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_it-it.iso'
        $media=@(Get-VMDvdDrive -VM $vm | Where-Object Path)
        if($media.Count -ne 1 -or $media[0].Path -ine $iso -or
           (Get-Item -LiteralPath (Split-Path -LiteralPath $iso)).Attributes -band [IO.FileAttributes]::ReparsePoint -or
           (Get-Item -LiteralPath $iso).Attributes -band [IO.FileAttributes]::ReparsePoint -or
           ($Measure -and (Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash -ine '768bbee59cdab88a552fed6fb8cf13e6eb0be91884460838d947841a247303cc')){
            throw 'Windows source not verified'
        }
    }
    $active[0].Path
}
function Write-IntegrityMarker($Evidence,[string]$Path) {
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{
        $data=[Text.Encoding]::UTF8.GetBytes(($Evidence | ConvertTo-Json -Compress -Depth 4))
        $stream.Write($data,0,$data.Length)
        $stream.Flush($true)
    }finally{$stream.Dispose()}
}
function New-IntegrityClassifier([string]$Folder) {
    $fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
    $app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..\apps\portable-windows").FullName
    $refs=@('/r:System.Security.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $refs+=@(& "$app\winrt-references.ps1")
    $file="$Folder\IntegrityChat.exe"
    $before=$env:TEMP,$env:TMP
    try{
        $env:TEMP=$env:TMP=$Folder
        & "$fw\csc.exe" /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ /define:KERNAID_INTEGRITY_INTENT /main:KernAid.Portable.IntegrityChat "/out:$file" @refs "$app\*.cs" "$PSScriptRoot\IntegrityChat.cs"
        if($LASTEXITCODE -ne 0){throw 'Intent classifier build failed'}
        $file
    }finally{$env:TEMP,$env:TMP=$before}
}
function Read-IntegrityIntent([string]$File,[string]$Prompt,[string]$Observed='') {
    if(!$Prompt -or $Prompt.Length -gt 240 -or $Prompt -cmatch '[\p{C}\p{Zl}\p{Zp}]'){throw 'Invalid chat request'}
    $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($Prompt)
    $info=[Diagnostics.ProcessStartInfo]::new($File)
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.WorkingDirectory=Split-Path -LiteralPath $File
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.Environment.Clear()
    $info.Environment['SystemRoot']=$env:SystemRoot
    $info.Environment['TEMP']=$info.Environment['TMP']=$info.WorkingDirectory
    if($Observed){
        if($Observed -cnotin 'Healthy','Damaged','Unrepairable'){throw 'Invalid aggregate'}
        $info.ArgumentList.Add('--gemrouter')
        $info.ArgumentList.Add($Observed)
    }
    $process=[Diagnostics.Process]::Start($info)
    try{
        $process.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $process.StandardInput.Close()
        $timeout=if($Observed){130000}else{15000}
        if(!$process.WaitForExit($timeout) -or $process.ExitCode -ne 0){throw 'Chat scope refused'}
        $reply=$process.StandardOutput.ReadToEnd()
        $pattern='\AKernAid\.Integrity\.Intent\.v1\|(ProtectedFiles|ComponentStore)\|([0-9a-f]{64})'
        if($Observed){$pattern+='\|200\|([12])\|([0-9]{1,6})\|([a-z_]{1,32}(?:,[a-z_]{1,32})?)'}
        if($process.StandardError.ReadToEnd() -or $reply -cnotmatch ($pattern+'\z')){
            throw 'Invalid intent response'
        }
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -ine $Matches[2]){throw 'Wrong request digest'}
        if($Observed){
            $checks=$Matches[5].Split(',')
            foreach($id in $checks){if($id -cnotin 'boot_proof','confirm_damage','local_source','repeat_after_boot'){throw 'Invalid advisory'}}
            [pscustomobject]@{Target=$Matches[1];Digest=$Matches[2];Attempts=[int]$Matches[3];Elapsed=[int]$Matches[4];Checks=$checks}
        }else{[pscustomobject]@{Target=$Matches[1];Digest=$Matches[2]}}
    }finally{$process.Dispose()}
}
function New-IntegrityAssembly([string]$Folder,[string]$Define,[string[]]$Extra) {
    $fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
    $refs=@('/r:System.Security.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $m=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..\apps\portable-windows\maintenance").FullName
    $file="$Folder\IntegrityTrial.dll"
    $before=$env:TEMP,$env:TMP
    try {
        $env:TEMP=$env:TMP=$Folder
        & "$fw\csc.exe" /nologo /target:library /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ "/define:$Define" "/out:$file" @refs "$m\*.cs" "$PSScriptRoot\IntegrityTrial.cs" @Extra
        if($LASTEXITCODE -ne 0){throw 'Build failed'}
        [IO.File]::ReadAllBytes($file)
    }finally{$env:TEMP,$env:TMP=$before}
}
if($Action -cnotin 'VerifyOnly','ScanHealth','Scannow','RestoreHealth','Resume','Chat'){throw 'Invalid action'}
Assert-IntegrityTarget
$temp=Join-Path "$lab\tmp" ('Integrity-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $temp -ErrorAction Stop)
$requestHash='-'
$consultation=$null
if($Action -eq 'Chat'){
    $client=New-IntegrityClassifier $temp
    $intent=Read-IntegrityIntent $client $Request
    $requestHash=$intent.Digest
    $Action=if($intent.Target -ceq 'ProtectedFiles'){'Scannow'}else{'RestoreHealth'}
    if(($Action -eq 'RestoreHealth') -ne [bool]$Dvd){throw 'Wrong source for classified request'}
    if($GemRouter){
        # A fresh, observed guest state becomes an aggregate for the advisor.
        # The guest re-probes under lock later. Advice cannot change the
        # operation, supply parameters, satisfy gates or approve a plan.
        $probeAction=if($Action -eq 'Scannow'){'VerifyOnly'}else{'ScanHealth'}
        $observed=& $PSCommandPath -Session $Session -Action $probeAction -CaseId ([guid]::NewGuid())
        if($observed.RepairRequested -or $observed.State -cnotin 'Damaged','Healthy','Unrepairable'){throw 'Unconfirmed preflight'}
        $review=Read-IntegrityIntent $client $Request $observed.State
        if($review.Target -cne $intent.Target -or $review.Digest -cne $requestHash){throw 'Different intent during advisory'}
        $consultation=[ordered]@{Http=200;Attempts=$review.Attempts;LatencyMs=$review.Elapsed;Checks=$review.Checks;
            Probe=$observed.Action;ProbeCase=$observed.CaseId;State=$observed.State}
    }
}elseif($GemRouter -or $Request){
    throw 'Only the lab Chat action accepts a request and optional advisor'
}
$proof="$lab\Prove\Integrity-$case-$Action.json"
if(Test-Path -LiteralPath $proof){throw 'Already observed'}
$service=$Action -in 'Scannow','RestoreHealth','Resume'
$packet=$signature=''
if($service){
    $bootDigest=Read-IntegrityEvidence
    if($Index -ne 1 -or $WimSha256 -ine '45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e' -or
       ($Dvd -and $Dvd -cnotmatch '\A[D-Z]\z') -or ($Action -eq 'Scannow' -and $Dvd) -or
       ($Action -eq 'RestoreHealth' -and !$Dvd)){throw 'Incorrect Windows source'}
    if($Dvd){
        $target='ComponentStore'
        $source=$Dvd
        $wim=$WimSha256.ToLowerInvariant()
    }else{
        $target='ProtectedFiles'
        $source=$wim='-'
    }
    $working=Assert-IntegrityBackup $true
    $issued="$lab\Prove\Integrity-$case-issued.json"
    if($Action -eq 'Resume'){
        $prior=Get-Content -LiteralPath $issued -Raw | ConvertFrom-Json
        if($prior.Schema -cne 'KernAid.Integrity.Issued.v1' -or $prior.CaseId -cne $case -or $prior.BootSHA256 -cne $bootDigest -or
           $prior.WorkingVhdx -ine $working -or $prior.Source -cne $source -or $prior.Target -cne $target -or
           $prior.Action -cnotin 'Scannow','RestoreHealth'){throw 'Changed resume binding'}
        $requestHash=$prior.RequestSha256
        if($requestHash -cnotmatch '\A(?:[0-9a-f]{64}|-)\z'){throw 'Missing request identity'}
        $original=Get-Content -LiteralPath "$lab\Prove\Integrity-$case-$($prior.Action).json" -Raw | ConvertFrom-Json
        if($original.CaseId -cne $case -or $original.Action -cne $prior.Action -or !$original.RepairRequested -or
           $original.State -cnotin 'RestartRequired','AwaitingColdBoot'){throw 'No valid pending verification'}
        $issued="$lab\Prove\Integrity-$case-resume-issued.json"
    }
    $key=[Security.Cryptography.RSA]::Create(3072)
    try{
        $modulus=[Convert]::ToBase64String($key.ExportParameters($false).Modulus)
        $publicSource='namespace KernAid.Maintenance { internal static class TrialKey { internal const string Modulus="'+$modulus+'"; } }'
        $compileKey="$temp\TrialKey.cs"
        [IO.File]::WriteAllText($compileKey,$publicSource)
        [byte[]]$assembly=New-IntegrityAssembly $temp 'KERNAID_INTEGRITY_TRIAL;KERNAID_INTEGRITY_LAB' @($compileKey)
        Assert-IntegrityTarget
        if((Assert-IntegrityBackup $false) -ine $working -or (Read-IntegrityEvidence) -cne $bootDigest){throw 'Backup binding changed'}
        $issuedAt=[DateTime]::UtcNow.Ticks
        $packet=@('KernAid.Integrity.Lab.v1',$Action,$target,$case,$CheckpointId.ToString('N'),$ParentSha256.ToLowerInvariant(),
            $bootDigest,$source,$wim,$issuedAt,'BootVerified+RecoveryVerified',$requestHash) -join '|'
        $signature=[Convert]::ToBase64String($key.SignData([Text.Encoding]::UTF8.GetBytes($packet),
            [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1))
        Write-IntegrityMarker ([ordered]@{
            Schema='KernAid.Integrity.Issued.v1';Action=$Action;CaseId=$case;VMId=$vmid;Target=$target;Source=$source;WimSHA256=$wim
            CheckpointId=$CheckpointId;ParentVhdx=$ParentVhdx;ParentSha256=$ParentSha256;WorkingVhdx=$working
            RequestSha256=$requestHash;GemRouter=$consultation
            BootSHA256=$bootDigest;IssuedAt=$issuedAt;AssemblySHA256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($assembly))
            OnFailure='Preserve guest and evidence. Verify isolated checkpoint chain before recovery.'
        }) $issued
    }finally{$key.Dispose()}
}else{
    [byte[]]$assembly=New-IntegrityAssembly $temp 'KERNAID_INTEGRITY_TRIAL' @()
}
$sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($assembly))
Assert-IntegrityTarget
$raw=Invoke-Command -Session $Session -ErrorAction Stop -ArgumentList $assembly,$sha,$Action,$case,$packet,$signature -ScriptBlock {
    param([byte[]]$Bytes,[string]$Digest,[string]$Mode,[string]$Id,[string]$Ticket,[string]$Seal)
    $ErrorActionPreference='Stop'
    if($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or
       [Environment]::MachineName -cne 'KERNAID-RC10' -or [Environment]::UserName -ine 'AiAgent' -or
       (Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 10).UUID -ne '06946421-77db-4b33-9942-639e7ffd9aeb'){
        throw 'Unexpected Windows guest'
    }
    $h=[Security.Cryptography.SHA256]::Create()
    try{if([BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','') -cne $Digest){throw 'Transfer mismatch'}}
    finally{$h.Dispose()}
    $type=[Reflection.Assembly]::Load($Bytes).GetType('KernAid.Maintenance.IntegrityTrial',$true)
    if($Mode -in 'VerifyOnly','ScanHealth'){$type::Diagnose($Mode,$Id)}else{$type::Service($Ticket,$Seal)}
}
Assert-IntegrityTarget
if($raw -isnot [string] -or $raw.Length -gt 4096){throw 'Missing guest measurement'}
$result=$raw|ConvertFrom-Json
if($result.Action -cne $Action -or $result.CaseId -cne $case){throw 'Unexpected response'}
if($service){
    if((Assert-IntegrityBackup $false) -ine $working -or $result.Target -cne $target -or
       ($Action -eq 'Resume' -and $result.Binding -cne $original.Binding)){throw 'Unconfirmed target after servicing'}
}
if($service -and $requestHash -ne '-'){
    $result | Add-Member -NotePropertyName RequestSha256 -NotePropertyValue $requestHash
    if($consultation){$result | Add-Member -NotePropertyName GemRouter -NotePropertyValue $consultation}
}
Write-IntegrityMarker $result $proof
$result
