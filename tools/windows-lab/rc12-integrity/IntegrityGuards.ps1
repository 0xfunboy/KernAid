# Shared, fixed Hyper-V lab and sealed backup guards. Never start, stop or alter VM configuration here.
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
       $ParentSha256 -eq ('0'*64) -or $ParentVhdx -notmatch '\AD:\\ailab\\KernAid-RC1[123]-Lab\\[a-z0-9_-]+\.vhdx\z' -or
       $BootEvidence -notmatch '\AD:\\ailab\\KernAid-RC1[23]-Lab\\Prove\\[a-z0-9_-]+\.json\z'){
        throw 'Missing independent restore evidence'
    }
    $proofDir=Split-Path -LiteralPath $BootEvidence
    $proofRoot=Split-Path -LiteralPath $proofDir
    if(!(Get-Acl -LiteralPath $proofRoot).AreAccessRulesProtected -or
       (Get-Item -LiteralPath $proofDir).Attributes -band [IO.FileAttributes]::ReparsePoint -or
       (Get-Item -LiteralPath $proofRoot).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unprotected or linked evidence directory'}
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
       $active[0].Path -notmatch '\AD:\\ailab\\KernAid-RC1[123]-Lab\\[a-z0-9_-]+\.avhdx\z' -or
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
    if($Action -eq 'RestoreHealth' -or ($Action -eq 'Chat' -and $Dvd)){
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
function Assert-P94File([string]$Path) {
    $item=Get-Item -LiteralPath $Path
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or $item.FullName -ine $Path){throw 'Linked input'}
    if(!$item.PSIsContainer){$item=$item.Directory}
    while($item){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input directory'}
        $item=$item.Parent
    }
    $allowed=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544'
    foreach($rule in (Get-Acl -LiteralPath $Path).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed){throw 'Unprotected controller input'}
    }
}
function Read-P94Marker([string]$Path){
    Assert-P94File $Path
    if((Get-Item -LiteralPath $Path).Length -gt 16384){throw 'Oversized receipt'}
    Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}
