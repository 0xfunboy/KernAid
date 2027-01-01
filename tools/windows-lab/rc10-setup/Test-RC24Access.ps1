#requires -Version 7.5
# Read-only by default. -Start permits one offline, headless cold boot.
[CmdletBinding()]
param([switch]$Start)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$lab='D:\ailab\TestData\KernAid\Banco'
$lockPath='D:\ailab\TestData\KernAid-0.2.0\Roadmap\lab-kvp.lock'
$id=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$bios='06946421-77DB-4B33-9942-639E7FFD9AEB'
$disk="$lab\Work.vhdx"
$profilePath="$lab\Setup\AiAgent.dpapi.xml"
$pristine="$lab\Trials\Pristine.vhdx"
$manifest="$lab\Prove\Pristine.sha256"
$referencePin='d9e7486bfd4e6531dd3ae1e5fbcbab0c8a9d2186c65f92f7ade2d0d06e6a073f'
$bootPath='HD(1,GPT,6E59F922-E357-49AA-A37E-A85460B6828A,0x800,0xA0000)/\EFI\Microsoft\Boot\bootmgfw.efi'
function Assert-PlainItem([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    while($item){
        if($item.LinkType -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'Linked lab item'
        }
        if($item -is [IO.DirectoryInfo]){$item=$item.Parent}else{$item=$item.Directory}
    }
}
function Assert-PrivateProfileItem([string]$Path) {
    $acl=Get-Acl -LiteralPath $Path
    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowed=@($owner.Value,'S-1-5-18','S-1-5-32-544')
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    if((($Path -ine $profilePath) -and !$acl.AreAccessRulesProtected) -or
       $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $owner -or
       $rules.Count -ne 3 -or ($rules|Where-Object {$_.IdentityReference.Value -notin $allowed -or
           $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl'})){
        throw 'Untrusted local profile permissions'
    }
}
function Get-OfflineGuest {
    $vm=Get-VM -Id $id
    $nic=@(Get-VMNetworkAdapter -VM $vm)
    $vhd=@(Get-VMHardDiskDrive -VM $vm)
    $fw=Get-VMFirmware -VM $vm
    $identity=Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemSettingData -Filter "InstanceID='Microsoft:$id'"
    if($vm.Id -ne $id -or $vm.Name -cne 'KernAid-LAB' -or $vm.Generation -ne 2 -or $identity.BiosGuid -ine $bios -or
       $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB' -or $vm.AutomaticCheckpointsEnabled -or
       $vm.SnapshotFileLocation -ine 'D:\ailab\VMs\KernAid-LAB\Checkpoints' -or
       $vm.AutomaticStartAction -ne 'Nothing' -or $fw.SecureBoot -ne 'On' -or
       $fw.SecureBootTemplate -ne 'MicrosoftWindows' -or !(Get-VMSecurity -VM $vm).TpmEnabled -or
       $nic.Count -ne 1 -or $nic[0].SwitchName -or $nic[0].MacAddress -ne '00155DB27703' -or
       $nic[0].Id -ine "Microsoft:$id\FA221343-9700-4E9F-9B05-12C8E2886000" -or
       $vhd.Count -ne 1 -or $vhd[0].Path -ine $disk -or $vhd[0].ControllerType -ne 'SCSI' -or
       $vhd[0].ControllerNumber -ne 0 -or $vhd[0].ControllerLocation -ne 0 -or
       (Get-VMSnapshot -VM $vm) -or (Get-VMDvdDrive -VM $vm|Where-Object Path) -or
       (Get-Process -Name vmconnect,'qemu*' -ErrorAction SilentlyContinue)){
        throw 'The RC24 guest is not the isolated standalone installation'
    }
    $drive=Get-VHD -Path $disk
    if($drive.DiskIdentifier -ine 'D1B34B60-3C63-4B1B-A2E0-55DBFEE0FB76' -or $drive.Size -ne 100GB -or
       $drive.ParentPath -or $drive.VhdType -ne 'Dynamic' -or $drive.Path -ine $disk){throw 'Wrong disk'}
    $vm
}
function Assert-ColdBoot($Vm) {
    if($Vm.State -ne 'Off' -or $Vm.MemoryStartup -ne 4GB -or
       (Get-VHD -Path $disk).Attached -ne $false){throw 'Expected a stopped 4 GiB lab with inactive disk'}
    $order=@((Get-VMFirmware -VM $Vm).BootOrder)
    if(!$order.Count -or $order[0].FirmwarePath -cne $bootPath){throw 'Unexpected Windows boot path'}
    $balancer=@(Get-CimInstance -ClassName Win32_PerfFormattedData_BalancerStats_HyperVDynamicMemoryBalancer -OperationTimeoutSec 10)
    if($balancer.Count -ne 1 -or [long]$balancer[0].AvailableMemoryForBalancing -lt 4300){
        throw 'Insufficient or unknown Hyper-V memory for a cold boot'
    }
}
function Assert-ReferenceCopy {
    Assert-PlainItem $pristine
    Assert-PlainItem $manifest
    $file=Get-Item -LiteralPath $pristine -Force
    $pinFile=Get-Item -LiteralPath $manifest -Force
    $image=Get-VHD -Path $pristine
    if(!$file.IsReadOnly -or $image.Path -ine $pristine -or $image.Attached -ne $false -or
       $image.ParentPath -or $pinFile.Length -gt 256 -or
       (Get-Content -LiteralPath $manifest -Raw).Trim() -ine $referencePin){
        throw 'Missing or untrusted RC24 recovery copy'
    }
}
function Open-ReferenceCopy {
    [IO.File]::Open($pristine,'Open','Read','Read')
}
function Start-GuardedGuest {
    Assert-ColdBoot (Get-OfflineGuest)
    Assert-ReferenceCopy
    # Keep the checked reference sealed against writes or replacement until
    # Hyper-V has accepted the start. Never attach it or boot from it.
    $handle=Open-ReferenceCopy
    try {
        if((Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -ine $referencePin){
            throw 'Unexpected RC24 recovery bytes'
        }
        # A large VHDX hash can take time. Get fresh VM and capacity readings.
        Assert-ReferenceCopy
        $target=Get-OfflineGuest
        Assert-ColdBoot $target
        $null=Start-VM -VM $target -Confirm:$false -ErrorAction Stop
    }finally{$handle.Dispose()}
    $clock=[Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Seconds 3
        $current=Get-OfflineGuest
        if($current.State -notin 'Starting','Running'){throw 'Unexpected VM state after start'}
        if($current.State -eq 'Running' -and $current.Heartbeat -like 'Ok*'){return $current}
    }while($clock.Elapsed.TotalSeconds -lt 150)
    throw 'Windows heartbeat timeout. Guest state preserved.'
}
Assert-PlainItem $lockPath
$lease=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
$session=$credential=$null
try{
    Assert-PlainItem $disk
    Assert-PlainItem $profilePath
    # Hyper-V adds VM service ACLs to the VHDX container on attachment.
    # The protected Setup subtree and the profile must stay private.
    if(!(Get-Acl -LiteralPath $lab).AreAccessRulesProtected){throw 'Unexpected disk directory inheritance'}
    Assert-PrivateProfileItem "$lab\Setup"
    Assert-PrivateProfileItem $profilePath
    $vm=Get-OfflineGuest
    if(!$Start -and $vm.State -eq 'Off'){
        [pscustomobject]@{Guest=$vm.Name;State='Off';Connected=$false;Authenticated=$false}
        return
    }
    if($Start -and $vm.State -ne 'Off'){throw 'Cold start requires the guest to be off'}
    if(!$Start -and ($vm.State -ne 'Running' -or $vm.Heartbeat -notlike 'Ok*')){throw 'Not ready for PowerShell Direct'}
    $credential=Import-Clixml -LiteralPath $profilePath
    if($credential -isnot [pscredential] -or $credential.UserName -cne 'KERNAID-RC10\AiAgent' -or
       $credential.Password.Length -ne 32){throw 'Unexpected setup profile'}
    if($Start){$vm=Start-GuardedGuest}
    $session=New-PSSession -VMId $id -Credential $credential
    if($session.VMId -ne $id -or $session.State -ne 'Opened'){throw 'Wrong VM session'}
    $check=Invoke-Command -Session $session -ScriptBlock {
        $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
        $machine=Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 10
        $guest='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
        $nt='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if([Environment]::MachineName -cne 'KERNAID-RC10' -or [Environment]::UserName -ine 'AiAgent' -or
           [Microsoft.Win32.Registry]::GetValue($guest,'VirtualMachineName','') -cne 'KernAid-LAB' -or
           [Microsoft.Win32.Registry]::GetValue($nt,'EditionID','') -cne 'EnterpriseEval' -or
           (Get-ItemProperty 'HKLM:\SYSTEM\Setup').OOBEInProgress -ne 0){throw 'Unexpected installation'}
        [pscustomobject]@{Bios=$machine.UUID;Build=$os.BuildNumber;BootUtc=$os.LastBootUpTime.ToUniversalTime().ToString('o')}
    }
    if($check.Bios -ine $bios -or $check.Build -ne 26300 -or (Get-OfflineGuest).State -ne 'Running'){
        throw 'Unexpected guest after probe'
    }
    [pscustomobject]@{Guest=$vm.Name;State='Running';Connected=$false;Authenticated=$true;Build=$check.Build;BootUtc=$check.BootUtc}
}finally{
    try{if($session){Remove-PSSession -Session $session}}
    finally{if($credential -is [pscredential]){$credential.Password.Dispose()};$lease.Dispose()}
}
