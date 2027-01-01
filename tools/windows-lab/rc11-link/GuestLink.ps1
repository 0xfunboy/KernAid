#requires -Version 5.1
# PowerShell Direct in a pinned installation of the disposable lab.
# The host must verify its offline VM, dedicated disk and fresh checkpoint before Inject.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)]
    [ValidateSet('Preflight','Inject','VerifyFault','VerifyRepair')]
    [string]$Action,
    [Parameter(Mandatory,Position=1)][guid]$CaseId,
    [Parameter(Position=2)][ValidateSet('RC10','RC21','RC24')][string]$Installation='RC10'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$vmId='5ec11988-c299-459c-a80c-d6a5723bfdc2'
$firmwareId='06946421-77db-4b33-9942-639e7ffd9aeb'

$caseKey=$CaseId.ToString('N')
$homeDir='C:\Users\AiAgent'
$store="C:\ProgramData\KernAid-RC11-Link-$caseKey"
$deviceId='VMBUS\{f8615163-df3e-46c5-913f-f2d2f965ed0e}\{d833715c-6eff-4edd-9414-7890c63cb915}'
function Get-TrialInterface([string]$Revision) {
    # -FilePath sends a standalone script. Never derive the expected interface from guest input.
    switch -CaseSensitive ($Revision) {
        'RC10' {return '{7B2EF9EA-1B4A-4D9F-9F34-1B25C8AF579B}'}
        'RC21' {return '{7534D869-4F2A-4495-BEC2-A4BBFF5481E8}'}
        'RC24' {return '{E7E2DDCE-6724-40EC-893A-56744F752332}'}
        default {throw 'UnknownInstallation'}
    }
}
$interfaceId=Get-TrialInterface $Installation
$netClass='{4D36E972-E325-11CE-BFC1-08002BE10318}'
$nicKey="SYSTEM\CurrentControlSet\Enum\$deviceId"
$proxyKey='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
$reply=[ordered]@{
    Schema='KernAid.RC11.Link.v1'; Action=$Action; CaseId=$CaseId.ToString('D'); Ok=$false
    Stage='Identity'; Reason=''; GuestId=''; BootUtc=''; Volume=$null; Pending=@()
    Network=$null; WinHTTP=$null; BackupSHA256=''; Checks=[ordered]@{}; Restored=$false; FailureLine=0
}
function Assert-Trial([bool]$Condition,[string]$Code) {
    if(!$Condition){$reply.Reason=$Code; throw [InvalidOperationException]::new($Code)}
}
function Assert-PlainPath([string]$Path,[bool]$Directory) {
    $entry=Get-Item -LiteralPath $Path -Force
    Assert-Trial ($entry.PSIsContainer -eq $Directory) 'PathType'
    while($null -ne $entry) {
        Assert-Trial (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'PathLink'
        if($entry -is [IO.DirectoryInfo]){$entry=$entry.Parent}else{$entry=$entry.Directory}
    }
}
function Get-TrialHash([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','')}
    finally {$sha.Dispose()}
}
function Write-Exact([string]$Path,[byte[]]$Bytes) {
    Assert-PlainPath ([IO.Path]::GetDirectoryName($Path)) $true
    $stream=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    Assert-PlainPath $Path $false
    Assert-Trial ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ceq (Get-TrialHash $Bytes)) 'WriteReadback'
}
function Assert-Isolated {
    $adapters=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {$_.NetworkInterfaceType -ne [Net.NetworkInformation.NetworkInterfaceType]::Loopback})
    Assert-Trial ($adapters.Count -eq 0 -or ($adapters.Count -eq 1 -and
        [guid]$adapters[0].Id -eq [guid]$interfaceId -and $adapters[0].NetworkInterfaceType -eq 'Ethernet' -and
        [string]$adapters[0].OperationalStatus -in 'Down','LowerLayerDown')) 'NetworkNotIsolated'
    Assert-Trial (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\External') 'MissingLabChannel'
    $job=[Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\External','KernAid.Lab.v1.Job',$null)
    Assert-Trial ($null -eq $job) 'OtherLabJob'
}
function Assert-Guest {
    Assert-Trial ($CaseId -ne [guid]::Empty -and $PSVersionTable.PSEdition -eq 'Desktop' -and
        $PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1 -and
        [Environment]::Is64BitProcess -and [Environment]::MachineName -ceq 'KERNAID-RC10' -and
        [Environment]::UserName -eq 'AiAgent' -and [Environment]::UserDomainName -eq 'KERNAID-RC10' -and
        (Get-Variable -Name PSSenderInfo -ValueOnly -ErrorAction SilentlyContinue)) 'NotDirectGuest'
    $who=[Security.Principal.WindowsIdentity]::GetCurrent()
    Assert-Trial ([Security.Principal.WindowsPrincipal]::new($who).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'AdminRequired'
    $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
    $product=Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 10
    Assert-Trial ($cs.Model -eq 'Virtual Machine' -and $cs.Manufacturer -eq 'Microsoft Corporation' -and
        !$cs.PartOfDomain -and $product.UUID -eq $firmwareId) 'WrongGuest'
    $key='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
    $id=[Microsoft.Win32.Registry]::GetValue($key,'VirtualMachineId',$null)
    Assert-Trial ([Microsoft.Win32.Registry]::GetValue($key,'VirtualMachineName','') -ceq 'KernAid-LAB' -and
        ($null -eq $id -or [guid]$id -eq [guid]$vmId)) 'WrongHyperVIdentity'
    $reply.GuestId=$firmwareId
    Assert-Isolated
    $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
    $edition=[Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion','EditionID','')
    Assert-Trial ($os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000 -and $os.SystemDrive -eq 'C:' -and
        $os.WindowsDirectory -eq 'C:\Windows' -and $edition -eq 'EnterpriseEval') 'WrongWindowsEdition'
    $reply.BootUtc=$os.LastBootUpTime.ToUniversalTime().ToString('o')
    $reply.Checks.Build=[int]$os.BuildNumber
    $reply.Stage='Profiles'
    $users=@(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True AND Disabled=False' -OperationTimeoutSec 10)
    $profiles=@(Get-CimInstance Win32_UserProfile -Filter 'Special=False' -OperationTimeoutSec 10)
    $reply.Checks.UserCount=$users.Count
    $reply.Checks.ProfileCount=$profiles.Count
    # Fresh OOBE can retain the disabled, unloaded setup account temporarily.
    # Do not silently ignore profiles by display name, path or SID alone.
    if($profiles.Count -eq 2){
        $setup=@(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Disabled=True AND Name='defaultuser0'" -OperationTimeoutSec 10)
        $unused=@($profiles|Where-Object {$_.LocalPath -ceq 'C:\Users\defaultuser0' -and !$_.Loaded})
        if($unused.Count -eq 1 -and $setup.Count -eq 1 -and $setup[0].SID -eq $unused[0].SID -and
          $setup[0].SID -eq ($who.User.AccountDomainSid.Value+'-1001')){
            $profiles=@($profiles|Where-Object {$_.SID -ne $setup[0].SID})
            $reply.Checks.UnusedSetupProfile=$true
        }
    }
    Assert-Trial ($users.Count -eq 1 -and $users[0].SID -eq $who.User.Value -and
        $profiles.Count -eq 1 -and $profiles[0].SID -eq $who.User.Value -and $profiles[0].LocalPath -eq $homeDir) 'UnexpectedProfile'
    Assert-PlainPath $homeDir $true
    Assert-PlainPath 'C:\ProgramData' $true
    $reply.Stage='Volume'
    $volumes=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -OperationTimeoutSec 10)
    Assert-Trial ($volumes.Count -eq 1 -and $volumes[0].DeviceID -eq 'C:' -and $volumes[0].FileSystem -eq 'NTFS' -and
        $volumes[0].VolumeSerialNumber -match '^[0-9A-F]{8}$' -and $volumes[0].FreeSpace -gt 1GB) 'UnexpectedVolume'
    $enc=@(Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='C:'" -OperationTimeoutSec 10)
    Assert-Trial ($enc.Count -eq 1) 'NoBitLockerEvidence'
    $conversion=Invoke-CimMethod -InputObject $enc[0] -MethodName GetConversionStatus -OperationTimeoutSec 10
    $lock=Invoke-CimMethod -InputObject $enc[0] -MethodName GetLockStatus -OperationTimeoutSec 10
    $protect=Invoke-CimMethod -InputObject $enc[0] -MethodName GetProtectionStatus -OperationTimeoutSec 10
    $reply.Volume=[pscustomobject]@{
        IdHash=Get-TrialHash ([Text.Encoding]::ASCII.GetBytes($volumes[0].VolumeSerialNumber))
        Conversion=$conversion.ConversionStatus; Percent=$conversion.EncryptionPercentage
        Locked=$lock.LockStatus; Protection=$protect.ProtectionStatus
    }
    foreach($code in @($conversion.ReturnValue,$lock.ReturnValue,$protect.ReturnValue,$conversion.ConversionStatus,
        $conversion.EncryptionPercentage,$lock.LockStatus,$protect.ProtectionStatus)){
        Assert-Trial ($null -ne $code -and $code -eq 0) 'NotFullyDecrypted'
    }
}
function Assert-CleanState {
    $reply.Stage='Pending'
    $pending=@()
    foreach($name in 'RebootPending','RebootInProgress','PackagesPending'){
        if(Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\$name"){$pending+=$name}
    }
    if(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$pending+='Update'}
    if(Test-Path -LiteralPath 'C:\Windows\WinSxS\pending.xml'){$pending+='PendingXml'}
    foreach($name in 'PendingFileRenameOperations','PendingFileRenameOperations2'){
        $value=[Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager',$name,$null)
        if(![string]::IsNullOrWhiteSpace(($value -join ''))){$pending+=$name}
    }
    foreach($name in 'SystemSetupInProgress','OOBEInProgress','UpgradeInProgress','RestartSetup'){
        if([Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\Setup',$name,0) -ne 0){$pending+=$name}
    }
    $reply.Pending=$pending
    # Active Windows owns these logs. A non-empty file on a running OS does
    # not diagnose an unclean offline hive. The offline validator owns that gate.
    $sizes=@()
    foreach($log in 'SYSTEM.LOG','SYSTEM.LOG1','SYSTEM.LOG2'){
        $path="C:\Windows\System32\config\$log"
        if(Test-Path -LiteralPath $path){Assert-PlainPath $path $false;$sizes+=(Get-Item -LiteralPath $path -Force).Length}
        else {$sizes+=-1}
    }
    $reply.Checks.LiveLogLengths=$sizes
    Assert-Trial ($pending.Count -eq 0) 'PendingMaintenance'
}

function Add-LinkReader {
    if('KernAid.RC11.Observer' -as [type]){return}
    # Read-only native cross-checks. Never pass an observed device identifier
    # or untrusted proxy string to a native writer.
    Add-Type -TypeDefinition @'
using System;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
namespace KernAid.RC11 {
    public static class Observer {
        [StructLayout(LayoutKind.Sequential)]struct ProxyInfo {
            public uint Mode;
            public IntPtr Proxy,Bypass;
        }
        [DllImport("winhttp.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern bool WinHttpGetDefaultProxyConfiguration(out ProxyInfo info);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern IntPtr GlobalFree(IntPtr pointer);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint NetGetJoinInformation(IntPtr server,out IntPtr group,out int status);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint NetApiBufferFree(IntPtr pointer);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int NetGetAadJoinInformation(IntPtr tenant,out IntPtr info);
        [DllImport("netapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void NetFreeAadJoinInformation(IntPtr info);
        [DllImport("mdmregistration.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int IsDeviceRegisteredWithManagement(out int registered,uint size,IntPtr upn);
        [DllImport("cfgmgr32.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int CM_Locate_DevNodeW(out uint node,string id,uint flags);
        [DllImport("cfgmgr32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int CM_Get_DevNode_Status(out uint state,out uint problem,uint node,uint flags);
        [DllImport("advapi32.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int RegQueryInfoKeyW(SafeRegistryHandle key,IntPtr name,IntPtr length,IntPtr reserved,
            IntPtr count,IntPtr max,IntPtr cls,IntPtr values,IntPtr valueName,IntPtr valueData,IntPtr sd,out long stamp);
        public static long Generation(string path) {
            var z=IntPtr.Zero;
            long stamp=0;
            using(var h=Registry.LocalMachine.OpenSubKey(path,false)){
                if(h==null || RegQueryInfoKeyW(h.Handle,z,z,z,z,z,z,z,z,z,z,out stamp)!=0 || stamp<=0)
                    throw new InvalidOperationException();
            }
            return stamp;
        }
        public static bool Unmanaged() {
            IntPtr group=IntPtr.Zero,cloud=IntPtr.Zero;
            try {
                int status,registered;
                if(NetGetJoinInformation(IntPtr.Zero,out group,out status)!=0 || group==IntPtr.Zero || status!=2)return false;
                int joined=NetGetAadJoinInformation(IntPtr.Zero,out cloud);
                return (joined==0 || joined==1) && cloud==IntPtr.Zero &&
                    IsDeviceRegisteredWithManagement(out registered,0,IntPtr.Zero)==0 && registered==0;
            }finally{
                if(group!=IntPtr.Zero)NetApiBufferFree(group);
                if(cloud!=IntPtr.Zero)NetFreeAadJoinInformation(cloud);
            }
        }
        public static bool PortFree() {
            var ip=IPGlobalProperties.GetIPGlobalProperties();
            foreach(var x in ip.GetActiveTcpListeners())if(x==null || x.Port==49149)return false;
            foreach(var x in ip.GetActiveTcpConnections())if(x==null || x.LocalEndPoint.Port==49149)return false;
            return true;
        }
        public static int Problem(string id) {
            uint state,code,node;
            if(CM_Locate_DevNodeW(out node,id,0)!=0 ||
                CM_Get_DevNode_Status(out state,out code,node,0)!=0)return -1;
            const uint Started=8,HasProblem=0x400;
            return code==0 && (state&(Started|HasProblem))==Started?0:
                code==22 && (state&(Started|HasProblem))==HasProblem?22:-1;
        }
        public static string Profile() {
            ProxyInfo info;
            if(!WinHttpGetDefaultProxyConfiguration(out info))return "Unknown";
            try {
                if(!String.IsNullOrEmpty(Marshal.PtrToStringUni(info.Bypass)))return "Other";
                string proxy=Marshal.PtrToStringUni(info.Proxy);
                if(info.Mode==1 && String.IsNullOrEmpty(proxy))return "DIRECT";
                if(info.Mode==3 && proxy=="127.0.0.1:49149")return "LOOPBACK";
                return "Other";
            }finally{
                if(info.Proxy!=IntPtr.Zero)GlobalFree(info.Proxy);
                if(info.Bypass!=IntPtr.Zero && info.Bypass!=info.Proxy)GlobalFree(info.Bypass);
            }
        }
    }
}
'@
}
function Assert-Unmanaged {
    $reply.Stage='Management'
    Assert-Trial ([KernAid.RC11.Observer]::Unmanaged()) 'ManagedOrUnknown'
    foreach($hive in 'HKLM:', 'HKCU:'){
        $policy="$hive\SOFTWARE\Policies\Microsoft\Windows"
        if(Test-Path -LiteralPath "$policy\WindowsUpdate"){
            $wu=Get-Item -LiteralPath "$policy\WindowsUpdate"
            Assert-Trial ($wu.ValueCount -eq 0 -and $wu.SubKeyCount -eq 0) 'UpdatePolicy'
        }
        foreach($path in "$policy\CurrentVersion\Internet Settings","$policy\NetworkIsolation",
            "$hive\SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel"){
            if(Test-Path -LiteralPath $path){
                $key=Get-Item -LiteralPath $path
                Assert-Trial (@($key.GetValueNames()|Where-Object {$_ -match 'proxy|autoconfig'}).Count -eq 0) 'ProxyPolicy'
            }
        }
    }
    $reply.Checks.Unmanaged=$true
    $reply.Stage='Port'
    Assert-Trial ([KernAid.RC11.Observer]::PortFree()) 'LoopbackBusy'
    Start-Sleep -Milliseconds 150
    Assert-Trial ([KernAid.RC11.Observer]::PortFree()) 'LoopbackBusy'
    $reply.Checks.ListenerAbsent=$true
}

function Get-Device {
    $reply.Stage='EthernetInventory'
    $devices=@(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Net'" -OperationTimeoutSec 10 |
        Where-Object {$_.DeviceID -match '^(VMBUS|PCI|USB)\\' -or $_.Service -eq 'netvsc'})
    Assert-Trial ($devices.Count -eq 1 -and $devices[0].DeviceID -eq $deviceId -and
        $devices[0].Present -eq $true -and $devices[0].ClassGuid -eq $netClass -and
        $devices[0].Service -eq 'netvsc' -and $null -ne $devices[0].ConfigManagerErrorCode -and
        $devices[0].ConfigManagerErrorCode -in 0,22) 'UnexpectedAdapter'
    return $devices[0]
}
function Assert-TrialInterfaces([object[]]$Interfaces,[int]$Code) {
    # A disabled adapter can disappear from the .NET view. Its PnP and
    # registry identities must already have been verified by Get-Ethernet.
    Assert-Trial ($Code -in 0,22 -and (($Code -eq 22 -and $Interfaces.Count -eq 0) -or
        ($Interfaces.Count -eq 1 -and [guid]$Interfaces[0].Id -eq [guid]$interfaceId -and
        $Interfaces[0].NetworkInterfaceType -eq 'Ethernet' -and
        [string]$Interfaces[0].OperationalStatus -in 'Down','LowerLayerDown'))) 'InterfaceDrift'
    if($Code -eq 0){
        Assert-Trial ($Interfaces[0].GetPhysicalAddress().ToString() -ceq '00155DB27703') 'MacChanged'
    }
}
function Get-Ethernet {
    $device=Get-Device
    $code=[int]$device.ConfigManagerErrorCode
    $reply.Stage='EthernetRegistry'
    $generation=[KernAid.RC11.Observer]::Generation($nicKey)
    $node=Get-Item -LiteralPath "HKLM:\$nicKey"
    $driver=$node.GetValue('Driver')
    Assert-Trial ($node.GetValue('ClassGUID') -eq $netClass -and $node.GetValue('Service') -eq 'netvsc' -and
        $driver -eq "$netClass\0000") 'UnexpectedDevnode'
    $cfg=$node.GetValue('ConfigFlags',$null)
    Assert-Trial ($null -ne $cfg -and $node.GetValueKind('ConfigFlags') -eq 'DWord' -and
        (($code -eq 0 -and $cfg -eq 0) -or ($code -eq 22 -and $cfg -eq 1))) 'UnexpectedConfigFlags'
    $class=Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$driver"
    Assert-Trial ($class.GetValue('NetCfgInstanceId') -eq $interfaceId -and
        [string]$class.GetValue('*IfType') -eq '6' -and [string]$class.GetValue('*MediaType') -eq '0') 'UnexpectedInterfaceId'
    $fields=@($deviceId,$interfaceId,$driver)
    foreach($name in 'DriverVersion','InfPath','InfSection','MatchingDeviceId','ProviderName','*IfType','*MediaType'){
        $fields+=@($name,[string]$class.GetValue($name,''))
    }
    $profile=Get-TrialHash ([Text.Encoding]::UTF8.GetBytes(($fields -join '|')))
    $reply.Stage='NetworkAPI'
    $problem=[KernAid.RC11.Observer]::Problem($deviceId)
    Assert-Trial ($problem -eq $code) 'InconsistentProblem'
    $interfaces=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {$_.NetworkInterfaceType -ne [Net.NetworkInformation.NetworkInterfaceType]::Loopback})
    Assert-TrialInterfaces $interfaces $code
    Assert-Trial ([KernAid.RC11.Observer]::Generation($nicKey) -eq $generation) 'AdapterChanged'
    $reply.Network=[pscustomobject][ordered]@{
        PnpCode=$code; NativeProblem=$problem; ConfigFlags=[int]$cfg; IdentitySHA256=$profile
        Count=$interfaces.Count; Status=$(if($interfaces.Count){[string]$interfaces[0].OperationalStatus}else{'Disabled'})
    }
    return [pscustomobject][ordered]@{Pnp=$code; Flags=[int]$cfg; Identity=$profile; Stamp=$generation.ToString()}
}
function Get-Proxy {
    $reply.Stage='WinHTTP'
    $generation=[KernAid.RC11.Observer]::Generation($proxyKey)
    $profile=[KernAid.RC11.Observer]::Profile()
    Assert-Trial ($profile -cin 'DIRECT','LOOPBACK') 'UnexpectedProxyModeOrBypass'
    $key=Get-Item -LiteralPath "HKLM:\$proxyKey"
    $blob=$key.GetValue('WinHttpSettings',$null)
    Assert-Trial ($null -ne $blob -and $blob -is [byte[]] -and $key.GetValueKind('WinHttpSettings') -eq 'Binary' -and
        $blob.Length -ge 12 -and $blob.Length -le 128) 'UnexpectedProxyBlob'
    $mode=[BitConverter]::ToUInt32($blob,8)
    if($profile -ceq 'DIRECT'){
        Assert-Trial ($mode -eq 1 -and [BitConverter]::ToUInt32($blob,0) -eq 24 -and
            [BitConverter]::ToUInt32($blob,4) -eq 0 -and @($blob | Select-Object -Skip 12 | Where-Object {$_ -ne 0}).Count -eq 0) 'DirectPayload'
    }else{
        $loop='127.0.0.1:49149'
        Assert-Trial ($mode -eq 3 -and $blob.Length -ge (16+$loop.Length) -and
            [BitConverter]::ToUInt32($blob,12) -eq $loop.Length -and
            [Text.Encoding]::ASCII.GetString($blob,16,$loop.Length) -ceq $loop -and
            @($blob | Select-Object -Skip (16+$loop.Length) | Where-Object {$_ -ne 0}).Count -eq 0) 'LoopbackPayload'
    }
    Assert-Trial ([KernAid.RC11.Observer]::Profile() -ceq $profile -and
        [KernAid.RC11.Observer]::Generation($proxyKey) -eq $generation) 'ProxyChanged'
    $hash=Get-TrialHash $blob
    $reply.WinHTTP=[pscustomobject][ordered]@{Mode=$profile; NativeMode=[int]$mode; BlobBytes=$blob.Length; BlobSHA256=$hash}
    return [pscustomobject][ordered]@{Mode=$profile; Blob=[Convert]::ToBase64String($blob); Stamp=$generation.ToString()}
}
function Get-LinkState {
    Assert-Isolated
    Assert-Unmanaged
    $nic=Get-Ethernet
    $proxy=Get-Proxy
    Assert-Isolated
    return [pscustomobject][ordered]@{Nic=$nic; Proxy=$proxy}
}
function Assert-Matching($State,$Original) {
    Assert-Trial ($State.Nic.Identity -cmatch '^[0-9A-F]{64}$' -and $State.Nic.Identity -ceq $Original.Nic.Identity) 'IdentityDrift'
}
function Assert-Original($State,$Original) {
    Assert-Matching $State $Original
    Assert-Trial ($State.Nic.Pnp -eq 0 -and $State.Nic.Flags -eq 0 -and $State.Proxy.Mode -ceq 'DIRECT' -and
        $Original.Nic.Pnp -eq 0 -and $Original.Nic.Flags -eq 0 -and $Original.Proxy.Mode -ceq 'DIRECT') 'ExpectedDirectAndEnabled'
    $old=[Convert]::FromBase64String($Original.Proxy.Blob)
    $new=[Convert]::FromBase64String($State.Proxy.Blob)
    $same=$State.Proxy.Blob -ceq $Original.Proxy.Blob
    Assert-Trial ($old.Length -ge 12 -and $new.Length -ge 12 -and $old.Length -le 128 -and $new.Length -le 128) 'BlobSize'
    for($i=0;$i -lt [Math]::Max($old.Length,$new.Length);$i++){
        $x=if($i -lt $old.Length){$old[$i]}else{0}
        $y=if($i -lt $new.Length){$new[$i]}else{0}
        Assert-Trial ($x -eq $y -and ($i -lt 12 -or $x -eq 0)) 'NonPaddingChange'
    }
    $reply.Checks.BlobExact=$same
    $reply.Checks.PaddingOnly=!$same
}
function Assert-Faulted($State,$Original) {
    Assert-Matching $State $Original
    Assert-Trial ($State.Nic.Pnp -eq 22 -and $State.Nic.Flags -eq 1 -and $State.Proxy.Mode -ceq 'LOOPBACK') 'ExpectedLinkFaults'
}

function New-Backup($Before) {
    $reply.Stage='Backup'
    Assert-Trial (!(Test-Path -LiteralPath $store)) 'CaseAlreadyExists'
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in 'S-1-5-18','S-1-5-32-544'){
        $account=[Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [void][IO.Directory]::CreateDirectory($store,$acl)
    Assert-PlainPath $store $true
    $initial=[ordered]@{
        Schema=$reply.Schema; CaseId=$caseKey; Guest=$firmwareId; Volume=$reply.Volume.IdHash
        BootUtc=$reply.BootUtc; Build=$reply.Checks.Build; Link=$Before
        Preconditions='Pinned isolated guest, host checkpoint, exact synthetic Ethernet disconnected, untreated direct WinHTTP and no listener.'
        Risk='Network and update access unavailable. No policy change, account change or reboot.'
        Action='Set machine WinHTTP to 127.0.0.1:49149 and disable the verified synthetic adapter.'
        Validation='Recheck device identity, native PnP status, registry flags, interfaces, WinHTTP API and raw profile.'
        Rollback='Re-enable the owned instance then revert the owned WinHTTP fault. Preserve all uncertain states for checkpoint recovery.'
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $initial -Depth 7 -Compress))
    $sealed=[Security.Cryptography.ProtectedData]::Protect($bytes,$CaseId.ToByteArray(),'CurrentUser')
    Write-Exact "$store\original.bin" $sealed
    $record=Read-Backup
    Assert-Trial ($reply.BackupSHA256 -ceq (Get-TrialHash $sealed)) 'SealedBackupChanged'
    Assert-Original $Before $record.Link
    return $record
}
function Read-Backup {
    $reply.Stage='ReadBackup'
    Assert-PlainPath $store $true
    $acl=[IO.Directory]::GetAccessControl($store)
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    Assert-Trial ($acl.AreAccessRulesProtected -and $rules.Count -eq 2) 'UnexpectedBackupAcl'
    foreach($rule in $rules){
        Assert-Trial ($rule.IdentityReference.Value -in 'S-1-5-18','S-1-5-32-544' -and
            $rule.AccessControlType -eq 'Allow' -and $rule.FileSystemRights -eq 'FullControl') 'BackupPermissions'
    }
    $path="$store\original.bin"
    Assert-PlainPath $path $false
    Assert-Trial ((Get-Item -LiteralPath $path).Length -lt 32768) 'BackupSize'
    $sealed=[IO.File]::ReadAllBytes($path)
    $digest=Get-TrialHash $sealed
    Assert-Trial ($digest -ceq (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -and
        (!$reply.BackupSHA256 -or $reply.BackupSHA256 -ceq $digest)) 'BackupChanged'
    $bytes=[Security.Cryptography.ProtectedData]::Unprotect($sealed,$CaseId.ToByteArray(),'CurrentUser')
    $record=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes))
    Assert-Trial ($record.Schema -ceq $reply.Schema -and $record.CaseId -ceq $caseKey -and $record.Guest -ceq $firmwareId -and
        $record.Volume -ceq $reply.Volume.IdHash -and $record.Build -eq $reply.Checks.Build) 'BackupOtherCase'
    Assert-Original $record.Link $record.Link
    $reply.BackupSHA256=$digest
    return $record
}
function Write-Phase([string]$Phase) {
    $reply.Stage="Journal-$Phase"
    $bytes=[Text.Encoding]::ASCII.GetBytes("$caseKey|$($reply.BackupSHA256)|$Phase")
    Write-Exact "$store\$Phase.bin" $bytes
}
function Test-Phase([string]$Phase) {
    $path="$store\$Phase.bin"
    if(!(Test-Path -LiteralPath $path)){return $false}
    Assert-PlainPath $path $false
    $bytes=[Text.Encoding]::ASCII.GetBytes("$caseKey|$($reply.BackupSHA256)|$Phase")
    Assert-Trial ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ceq (Get-TrialHash $bytes)) 'InvalidJournal'
    return $true
}

function Assert-SameState($Current,$Expected) {
    Assert-Matching $Current $Expected
    Assert-Trial ($Current.Nic.Pnp -eq $Expected.Nic.Pnp -and $Current.Nic.Flags -eq $Expected.Nic.Flags -and
        $Current.Nic.Stamp -ceq $Expected.Nic.Stamp -and $Current.Proxy.Mode -ceq $Expected.Proxy.Mode -and
        $Current.Proxy.Blob -ceq $Expected.Proxy.Blob -and $Current.Proxy.Stamp -ceq $Expected.Proxy.Stamp) 'StateDrift'
}
function Assert-Bound($State){
    Assert-Isolated
    Assert-Trial ([KernAid.RC11.Observer]::PortFree() -and [KernAid.RC11.Observer]::Profile() -ceq $State.Proxy.Mode -and
        [KernAid.RC11.Observer]::Problem($deviceId) -eq $State.Nic.Pnp -and
        [KernAid.RC11.Observer]::Generation($nicKey).ToString() -ceq $State.Nic.Stamp -and
        [KernAid.RC11.Observer]::Generation($proxyKey).ToString() -ceq $State.Proxy.Stamp) 'StaleTransition'
}
function Assert-Netsh {
    $reply.Stage='VerifyNetsh'
    $tool='C:\Windows\System32\netsh.exe'
    Assert-PlainPath $tool $false
    $sig=Get-AuthenticodeSignature -LiteralPath $tool
    Assert-Trial ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)') 'UnexpectedNetsh'
}
function Invoke-ProxyStep($State,[bool]$Undo) {
    Assert-Netsh
    $reply.Stage='Netsh'
    Assert-Trial ($State.Nic.Pnp -eq 0 -and (($Undo -and $State.Proxy.Mode -ceq 'LOOPBACK') -or
        (!$Undo -and $State.Proxy.Mode -ceq 'DIRECT'))) 'WrongProxyStep'
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName='C:\Windows\System32\netsh.exe'
    $info.WorkingDirectory='C:\Windows\System32'
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $info.Arguments=if($Undo){'winhttp reset proxy'}else{'winhttp set proxy 127.0.0.1:49149'}
    Assert-Unmanaged
    Assert-Bound $State
    $reply.Stage='Netsh'
    $p=[Diagnostics.Process]::Start($info)
    try{
        $out=$p.StandardOutput.ReadToEndAsync()
        $err=$p.StandardError.ReadToEndAsync()
        Assert-Trial ($p.WaitForExit(20000) -and $p.ExitCode -eq 0) 'NetshNotConfirmed'
    }finally{$p.Dispose()}
}
function Invoke-PnpStep($State,[bool]$Undo) {
    Assert-Trial ($State.Proxy.Mode -ceq 'LOOPBACK' -and (($Undo -and $State.Nic.Pnp -eq 22) -or
        (!$Undo -and $State.Nic.Pnp -eq 0))) 'WrongDeviceStep'
    $method=if($Undo){'Enable'}else{'Disable'}
    $device=Get-Device
    Assert-Trial ($device.ConfigManagerErrorCode -eq $State.Nic.Pnp) 'DeviceDrift'
    Assert-Unmanaged
    Assert-Bound $State
    $reply.Stage="PnP-$method"
    $answer=Invoke-CimMethod -InputObject $device -MethodName $method -OperationTimeoutSec 20
    Assert-Trial ($null -ne $answer.ReturnValue -and $answer.ReturnValue -eq 0 -and
        $answer.rebootNeeded -is [bool] -and !$answer.rebootNeeded) 'PnpNotConfirmed'
}
function Wait-Transition($Before,[bool]$IsNic,[bool]$Undo) {
    $priorReason=$reply.Reason
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do{
        Start-Sleep -Milliseconds 400
        try{
            $state=Get-LinkState
            Assert-Matching $state $Before
            if($IsNic){
                $want=if($Undo){0}else{22}
                Assert-Trial ($state.Nic.Pnp -eq $want -and $state.Proxy.Mode -ceq $Before.Proxy.Mode -and
                    $state.Proxy.Blob -ceq $Before.Proxy.Blob -and $state.Proxy.Stamp -ceq $Before.Proxy.Stamp) 'AdapterNotReady'
            }else{
                $want=if($Undo){'DIRECT'}else{'LOOPBACK'}
                Assert-Trial ($state.Proxy.Mode -ceq $want -and $state.Nic.Pnp -eq $Before.Nic.Pnp -and
                    $state.Nic.Stamp -ceq $Before.Nic.Stamp) 'ProxyNotReady'
            }
            Start-Sleep -Milliseconds 200
            Assert-SameState (Get-LinkState) $state
            $reply.Reason=$priorReason
            return $state
        }catch{
            if($timer.Elapsed.TotalSeconds -ge 10 -or $reply.Reason -notin 'AdapterNotReady','ProxyNotReady',
                'AdapterChanged','UnexpectedConfigFlags','InconsistentProblem','InterfaceDrift','ProxyChanged'){throw}
        }
    }while($true)
}
function Restore-Link($Original,$Owned) {
    # Never infer ownership from a lone PnP code or proxy string. If a
    # transition did not produce an exact readback, preserve the checkpoint.
    $live=Get-LinkState
    Assert-SameState $live $Owned
    Assert-Matching $live $Original
    Write-Phase 'restoring'
    if($live.Nic.Pnp -eq 22){
        Write-Phase 'enable-pending'
        Invoke-PnpStep $live $true
        $live=Wait-Transition $live $true $true
        Write-Phase 'enabled'
    }
    if($live.Proxy.Mode -ceq 'LOOPBACK'){
        Write-Phase 'direct-pending'
        Invoke-ProxyStep $live $true
        $live=Wait-Transition $live $false $true
        Write-Phase 'direct'
    }
    Assert-Original $live $Original
    Write-Phase 'restored'
    $reply.Restored=$true
}
function Invoke-Fault($Before) {
    Assert-Original $Before $Before
    $record=New-Backup $Before
    Assert-SameState $record.Link $Before
    Write-Phase 'pending'
    $owned=$Before
    try {
        Write-Phase 'proxy-pending'
        Assert-SameState (Get-LinkState) $owned
        Invoke-ProxyStep $owned $false
        $owned=Wait-Transition $owned $false $false
        Write-Phase 'proxy-verified'
        Write-Phase 'disable-pending'
        Assert-SameState (Get-LinkState) $owned
        Invoke-PnpStep $owned $false
        $owned=Wait-Transition $owned $true $false
        Assert-Faulted $owned $record.Link
        Write-Phase 'disabled'
        $witness=[ordered]@{Backup=$reply.BackupSHA256; CaseId=$caseKey; Link=$owned}
        $raw=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $witness -Depth 6 -Compress))
        Write-Exact "$store\fault.bin" ([Security.Cryptography.ProtectedData]::Protect($raw,$CaseId.ToByteArray(),'CurrentUser'))
        Assert-SameState (Get-LinkState) $owned
        Write-Phase 'injected'
    }catch{
        $failed=$reply.Stage
        $cause=$reply.Reason
        $reply.Checks.RollbackAttempted=$true
        $reply.Checks.InjectionFailure=$failed
        $reply.Reason=''
        try {Restore-Link $record.Link $owned}
        catch {$reply.Checks.CheckpointRequired=$true;throw}
        $reply.Stage=$failed
        $reply.Reason=if($cause){$cause}else{'InjectionRolledBack'}
        throw
    }
}
function Read-LinkWitness {
    $reply.Stage='ReadWitness'
    $path="$store\fault.bin"
    Assert-PlainPath $path $false
    Assert-Trial ((Get-Item -LiteralPath $path).Length -lt 32768) 'WitnessSize'
    $bytes=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$CaseId.ToByteArray(),'CurrentUser')
    return ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes))
}
function Invoke-Observation {
    $record=Read-Backup
    foreach($phase in 'pending','proxy-pending','proxy-verified','disable-pending','disabled','injected'){
        Assert-Trial (Test-Phase $phase) 'IncompleteTrial'
    }
    Assert-Trial (!(Test-Phase 'restoring') -and !(Test-Phase 'restored')) 'NoIndependentTrial'
    $witness=Read-LinkWitness
    Assert-Trial ($witness.Backup -ceq $reply.BackupSHA256 -and $witness.CaseId -ceq $caseKey) 'OtherWitness'
    Assert-Faulted $witness.Link $record.Link
    $current=Get-LinkState
    Assert-SameState (Get-LinkState) $current
    $reply.Checks.NewBoot=$record.BootUtc -cne $reply.BootUtc
    if($Action -eq 'VerifyFault'){
        Assert-Faulted $current $record.Link
        Assert-Trial ($current.Proxy.Blob -ceq $witness.Link.Proxy.Blob) 'FaultChanged'
        if(!$reply.Checks.NewBoot){Assert-SameState $current $witness.Link}
    }else{
        Assert-Trial $reply.Checks.NewBoot 'NewBootRequired'
        Assert-Original $current $record.Link
    }
}
$held=$false
$mutex=$null
try{
    Assert-Guest
    $mutex=[Threading.Mutex]::new($false,'Global\KernAid-RC10-ServiceTrial-v1')
    $held=$mutex.WaitOne(0)
    Assert-Trial $held 'ConcurrentTrial'
    Add-Type -AssemblyName System.Security
    Add-LinkReader
    Assert-CleanState
    Assert-Netsh
    switch($Action){
        'Preflight' {
            Assert-Trial (!(Test-Path -LiteralPath $store)) 'CaseAlreadyExists'
            $initial=Get-LinkState
            Assert-Original $initial $initial
            Assert-SameState (Get-LinkState) $initial
        }
        'Inject' {Invoke-Fault (Get-LinkState)}
        default {Invoke-Observation}
    }
    Assert-Isolated
    $reply.Stage='Complete'
    $reply.Ok=$true
}catch{
    $reply.FailureLine=$_.InvocationInfo.ScriptLineNumber
    if(!$reply.Reason){$reply.Reason='OperationError:'+([int]$_.Exception.HResult)}
}finally{
    if($held){$mutex.ReleaseMutex()}
    if($null -ne $mutex){$mutex.Dispose()}
}
[pscustomobject]$reply
