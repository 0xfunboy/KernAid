#requires -Version 5.1
# Read-only follow-up sent by PowerShell Direct only after the host verifies
# GuestLink VerifyRepair, pins the sole adapter, and connects Default Switch.
# The host owns the connection and disconnects it in finally on every exit.
[CmdletBinding()]
param([Parameter(Mandatory,Position=0)][guid]$CaseId)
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
$interfaceId='{7B2EF9EA-1B4A-4D9F-9F34-1B25C8AF579B}'
$netClass='{4D36E972-E325-11CE-BFC1-08002BE10318}'
$nicKey="SYSTEM\CurrentControlSet\Enum\$deviceId"
$proxyKey='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
$reply=[ordered]@{
    Schema='KernAid.RC11.Link.v1'; Action='VerifyOnline'; CaseId=$CaseId.ToString('D'); Ok=$false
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
function Test-PrivateIPv4([Net.IPAddress]$Address) {
    if($Address.AddressFamily -ne 'InterNetwork'){return $false}
    $ip=$Address.GetAddressBytes()
    return ($ip[0] -eq 10 -or ($ip[0] -eq 172 -and $ip[1] -ge 16 -and $ip[1] -le 31) -or
        ($ip[0] -eq 192 -and $ip[1] -eq 168))
}
function Assert-Connected {
    $reply.Stage='OnlineAdapter'
    Assert-Trial (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\External') 'MissingLabChannel'
    $job=[Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\External','KernAid.Lab.v1.Job',$null)
    Assert-Trial ($null -eq $job) 'OtherLabJob'
    $adapters=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {$_.NetworkInterfaceType -ne [Net.NetworkInformation.NetworkInterfaceType]::Loopback})
    Assert-Trial ($adapters.Count -eq 1 -and [guid]$adapters[0].Id -eq [guid]$interfaceId -and
        $adapters[0].NetworkInterfaceType -eq 'Ethernet' -and [string]$adapters[0].OperationalStatus -eq 'Up' -and
        $adapters[0].GetPhysicalAddress().ToString() -ceq '00155DB27703') 'NotConnected'
    $checks.Link=$true
    $reply.Stage='IPv4'
    $props=$adapters[0].GetIPProperties()
    $v4=$props.GetIPv4Properties()
    $addresses=@($props.UnicastAddresses|Where-Object {$_.Address.AddressFamily -eq 'InterNetwork'})
    Assert-Trial ($addresses.Count -eq 1 -and (Test-PrivateIPv4 $addresses[0].Address) -and
        $addresses[0].DuplicateAddressDetectionState -eq 'Preferred' -and $v4.IsDhcpEnabled) 'NoDhcpIPv4'
    $checks.IPv4=$true
    $reply.Stage='DefaultRoute'
    $gateways=@($props.GatewayAddresses|Where-Object {$_.Address.AddressFamily -eq 'InterNetwork'})
    Assert-Trial ($gateways.Count -eq 1 -and (Test-PrivateIPv4 $gateways[0].Address) -and
        !$addresses[0].Address.Equals($gateways[0].Address)) 'NoGateway'
    $ip=$addresses[0].Address.GetAddressBytes()
    $mask=$addresses[0].IPv4Mask.GetAddressBytes()
    $gateway=$gateways[0].Address.GetAddressBytes()
    for($i=0;$i -lt 4;$i++){
        Assert-Trial (($ip[$i] -band $mask[$i]) -eq ($gateway[$i] -band $mask[$i])) 'GatewaySubnet'
    }
    $routes=@(Get-CimInstance Win32_IP4RouteTable -Filter "Destination='0.0.0.0' AND Mask='0.0.0.0'" -OperationTimeoutSec 6)
    Assert-Trial ($routes.Count -eq 1 -and $routes[0].InterfaceIndex -eq $v4.Index -and
        $routes[0].NextHop -eq $gateways[0].Address.ToString()) 'UnexpectedDefaultRoute'
    $checks.Gateway=$true
    $dns=@($props.DnsAddresses|Where-Object {$_.AddressFamily -eq 'InterNetwork'})
    Assert-Trial ($dns.Count -gt 0 -and @($dns|Where-Object {[Net.IPAddress]::IsLoopback($_) -or
        [Net.IPAddress]::Any.Equals($_)}).Count -eq 0) 'NoDns'
    $checks.DnsServers=$dns.Count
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
    Assert-Connected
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
    Assert-Trial (($code -eq 0) -and
        ($interfaces.Count -eq 1 -and [guid]$interfaces[0].Id -eq [guid]$interfaceId -and
        $interfaces[0].NetworkInterfaceType -eq 'Ethernet' -and
        [string]$interfaces[0].OperationalStatus -eq 'Up')) 'InterfaceDrift'
    if($code -eq 0){
        Assert-Trial ($interfaces[0].GetPhysicalAddress().ToString() -ceq '00155DB27703') 'MacChanged'
    }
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
    Assert-Connected
    Assert-Unmanaged
    $nic=Get-Ethernet
    $proxy=Get-Proxy
    Assert-Connected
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
function Test-Phase([string]$Phase) {
    $path="$store\$Phase.bin"
    if(!(Test-Path -LiteralPath $path)){return $false}
    Assert-PlainPath $path $false
    $bytes=[Text.Encoding]::ASCII.GetBytes("$caseKey|$($reply.BackupSHA256)|$Phase")
    Assert-Trial ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ceq (Get-TrialHash $bytes)) 'InvalidJournal'
    return $true
}

function Add-OnlineReader {
    if('KernAid.RC11.OnlineV1' -as [type]){return}
    Add-Type -ReferencedAssemblies 'System.dll','System.Core.dll','System.Net.Http.dll' -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Threading;
namespace KernAid.RC11 {
    // wuapi.h ISearchCompletedCallback, IUnknown. Arguments are unused.
    [ComVisible(true), Guid("88aee058-d4b0-4725-a2f1-814a67ae964c"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ICompleted {
        [PreserveSig] int Invoke(IntPtr job,IntPtr args);
    }
    [ComVisible(true),ClassInterface(ClassInterfaceType.None),ComDefaultInterface(typeof(ICompleted))]
    public sealed class Callback : ICompleted {
        public volatile bool Done;
        public int Invoke(IntPtr job,IntPtr args){Done=true;return 0;}
    }
    public sealed class OnlineV1 {
        const string Learn="learn.microsoft.com";
        const string Filter="Type='Software' AND IsInstalled=0 AND IsHidden=0";
        volatile bool cancelled;
        public volatile bool Finished,AbortRequested,CallbackObserved,NoUpgrade,TimedOut;
        public int Error,WebStatus=-1,Addresses,StatusCode,ResultCode=-1,Warnings=-1,Updates=-1;
        public long ElapsedMs;
        volatile HttpClient request;
        readonly Stopwatch timer=Stopwatch.StartNew();
        OnlineV1(){}
        static bool Connected() {
            if(Environment.MachineName!="KERNAID-RC10" || !Environment.Is64BitProcess ||
                !String.Equals(Environment.UserName,"AiAgent",StringComparison.OrdinalIgnoreCase))return false;
            int count=0;
            foreach(var n in NetworkInterface.GetAllNetworkInterfaces()) {
                if(n.NetworkInterfaceType==NetworkInterfaceType.Loopback)continue;
                if(++count>1 || n.NetworkInterfaceType!=NetworkInterfaceType.Ethernet ||
                    n.OperationalStatus!=OperationalStatus.Up ||
                    new Guid(n.Id)!=new Guid("7b2ef9ea-1b4a-4d9f-9f34-1b25c8af579b") ||
                    n.GetPhysicalAddress().ToString()!="00155DB27703")return false;
            }
            return count==1;
        }
        void Web() {
            if(cancelled || !Connected())return;
            foreach(var ip in Dns.GetHostAddresses(Learn)){
                if(ip.AddressFamily!=AddressFamily.InterNetwork)continue;
                var b=ip.GetAddressBytes();
                if(b[0]==0 || b[0]==10 || b[0]==127 || b[0]>=224 ||
                    (b[0]==172 && b[1]>=16 && b[1]<=31) || (b[0]==192 && b[1]==168) ||
                    (b[0]==169 && b[1]==254))return;
                ++Addresses;
            }
            if(Addresses==0 || !Connected() || cancelled || timer.ElapsedMilliseconds>=18000)return;
            // Do not change global TLS policy or allow a custom certificate override.
            if(ServicePointManager.ServerCertificateValidationCallback!=null || cancelled)return;
            using(var handler=new HttpClientHandler{UseProxy=false,UseCookies=false,UseDefaultCredentials=false,
                AllowAutoRedirect=false,SslProtocols=SslProtocols.Tls12})
            using(var client=new HttpClient(handler,false)) {
                request=client;
                var url=new Uri("https://learn.microsoft.com/en-us/");
                client.Timeout=TimeSpan.FromSeconds(12);
                client.DefaultRequestHeaders.ConnectionClose=true;
                client.DefaultRequestHeaders.CacheControl=new System.Net.Http.Headers.CacheControlHeaderValue{
                    NoCache=true,NoStore=true};
                if(cancelled)return;
                using(var response=client.GetAsync(url,HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult()) {
                    StatusCode=(int)response.StatusCode;
                    Finished=StatusCode==200 && response.RequestMessage.RequestUri==url;
                }
            }
        }

        static object Member(object obj,string name,BindingFlags action,params object[] args) {
            return obj.GetType().InvokeMember(name,action|BindingFlags.Public|BindingFlags.Instance,
                null,obj,args,CultureInfo.InvariantCulture);
        }
        static object Get(object obj,string name){return Member(obj,name,BindingFlags.GetProperty);}
        static void Set(object obj,string name,object value){Member(obj,name,BindingFlags.SetProperty,value);}
        static object Call(object obj,string name,params object[] args){return Member(obj,name,BindingFlags.InvokeMethod,args);}
        static void Release(object obj) {
            if(obj!=null && Marshal.IsComObject(obj))Marshal.ReleaseComObject(obj);
        }
        void Search(){
            object session=null,searcher=null,job=null,res=null,updates=null,warnings=null;
            var callback=new Callback();
            try {
                if(!Connected() || cancelled)return;
                session=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session",true));
                searcher=Call(session,"CreateUpdateSearcher");
                Set(searcher,"CanAutomaticallyUpgradeService",false);
                // ssWindowsUpdate is scoped to this searcher. Do not register
                // services or change the machine's default search source.
                Set(searcher,"ServerSelection",2);
                Set(searcher,"Online",true);
                NoUpgrade=!(bool)Get(searcher,"CanAutomaticallyUpgradeService");
                if(!NoUpgrade || Convert.ToInt32(Get(searcher,"ServerSelection"))!=2 ||
                    !(bool)Get(searcher,"Online") || !Connected() || cancelled ||
                    timer.ElapsedMilliseconds>=90000)return;
                job=Call(searcher,"BeginSearch",Filter,new UnknownWrapper(callback),null);
                while(!callback.Done && !cancelled && timer.ElapsedMilliseconds<90000)Thread.Sleep(125);
                if(cancelled || !callback.Done){
                    TimedOut=true;
                    AbortRequested=true;
                    Call(job,"RequestAbort");
                    while(!callback.Done && timer.ElapsedMilliseconds<96000)Thread.Sleep(100);
                }
                CallbackObserved=callback.Done;
                if(!callback.Done || !(bool)Get(job,"IsCompleted"))return;
                res=Call(searcher,"EndSearch",job);
                ResultCode=Convert.ToInt32(Get(res,"ResultCode"),CultureInfo.InvariantCulture);
                warnings=Get(res,"Warnings");
                Warnings=(int)Get(warnings,"Count");
                if(TimedOut || cancelled || ResultCode!=2 || Warnings!=0)return;
                updates=Get(res,"Updates");
                Updates=(int)Get(updates,"Count");
                Finished=Updates>=0 && !(bool)Get(searcher,"CanAutomaticallyUpgradeService") &&
                    Convert.ToInt32(Get(searcher,"ServerSelection"))==2 &&
                    (bool)Get(searcher,"Online") && Connected();
            }finally{
                if(job!=null && callback.Done)try{Call(job,"CleanUp");}catch(Exception){Finished=false;}
                Release(updates);Release(warnings);Release(res);Release(job);Release(searcher);Release(session);
                GC.KeepAlive(callback);
            }
        }
        void Run(bool search){
            try {if(search)Search();else Web();}
            catch(Exception e){
                Finished=false;
                Exception root=e.GetBaseException();
                var web=root as WebException;
                if(web!=null)WebStatus=(int)web.Status;
                Error=root.HResult;
            }
        }
        static OnlineV1 Probe(bool search) {
            var reader=new OnlineV1();
            var worker=new Thread(new ThreadStart(delegate{reader.Run(search);}));
            worker.IsBackground=true;
            worker.SetApartmentState(ApartmentState.MTA);
            worker.Start();
            if(!worker.Join(search?100000:20000)) {
                reader.cancelled=true;
                reader.TimedOut=true;
                var req=reader.request;
                if(req!=null)try{req.CancelPendingRequests();}catch(ObjectDisposedException){}
                reader.Finished=false;
            }
            reader.ElapsedMs=reader.timer.ElapsedMilliseconds;
            return reader;
        }
        public static OnlineV1 TestLearn(){return Probe(false);}
        public static OnlineV1 TestUpdate(){return Probe(true);}
    }
}
'@
}
function Assert-OnlineCase {
    $record=Read-Backup
    foreach($phase in 'pending','proxy-pending','proxy-verified','disable-pending','disabled','injected'){
        Assert-Trial (Test-Phase $phase) 'IncompleteTrial'
    }
    Assert-Trial (!(Test-Phase 'restoring') -and !(Test-Phase 'restored')) 'NoIndependentTrial'
    Assert-Trial ($reply.BootUtc -cne $record.BootUtc) 'NewBootRequired'
    $reply.Stage='ReadWitness'
    $path="$store\fault.bin"
    Assert-PlainPath $path $false
    Assert-Trial ((Get-Item -LiteralPath $path).Length -lt 32768) 'WitnessSize'
    $bytes=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$CaseId.ToByteArray(),'CurrentUser')
    $witness=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes))
    Assert-Trial ($witness.Backup -ceq $reply.BackupSHA256 -and $witness.CaseId -ceq $caseKey) 'OtherWitness'
    Assert-Faulted $witness.Link $record.Link
    $fresh=Get-LinkState
    Assert-Original $fresh $record.Link
    $checks.PnpCode=[int]$fresh.Nic.Pnp
    $checks.NativeProblem=[int]$reply.Network.NativeProblem
    $checks.Flags=[int]$fresh.Nic.Flags
    $checks.NativeWinHTTP=[int]$reply.WinHTTP.NativeMode
    $checks.BlobExact=$reply.Checks.BlobExact
    $checks.PaddingOnly=$reply.Checks.PaddingOnly
    $checks.Unmanaged=$reply.Checks.Unmanaged
    $checks.NewBoot=$true
    return $fresh
}
function Test-LearnResult($Value) {
    $checks.DnsAnswers=[int]$Value.Addresses
    $checks.HttpCode=[int]$Value.StatusCode
    $checks.WebStatus=[int]$Value.WebStatus
    $checks.WebError=[int]$Value.Error
    $checks.WebTimeout=[bool]$Value.TimedOut
    $checks.WebMs=[long]$Value.ElapsedMs
    $checks.TlsVerified=($Value.Finished -and !$Value.TimedOut -and $Value.StatusCode -eq 200 -and
        $Value.Addresses -gt 0 -and $Value.Error -eq 0)
    Assert-Trial $checks.TlsVerified 'LearnUnavailable'
}
function Test-UpdateResult($Value) {
    $checks.SearchMs=[long]$Value.ElapsedMs
    $checks.SearchTimeout=[bool]$Value.TimedOut
    $checks.AbortRequested=[bool]$Value.AbortRequested
    $checks.CallbackObserved=[bool]$Value.CallbackObserved
    $checks.AutoUpgradeDisabled=[bool]$Value.NoUpgrade
    $checks.ResultCode=[int]$Value.ResultCode
    $checks.WarningCount=[int]$Value.Warnings
    $checks.SoftwareCount=[int]$Value.Updates
    $checks.SearchError=[int]$Value.Error
    $checks.SearchSucceeded=($Value.Finished -and !$Value.TimedOut -and !$Value.AbortRequested -and
        $Value.Error -eq 0 -and $Value.NoUpgrade -and $Value.CallbackObserved -and
        $Value.ResultCode -eq 2 -and $Value.Warnings -eq 0 -and $Value.Updates -ge 0)
    Assert-Trial $checks.SearchSucceeded 'UpdateSearchIncomplete'
}
$watch=[Diagnostics.Stopwatch]::StartNew()
$checks=[ordered]@{}
$held=$false
$mutex=$null
$numericError=0
try {
    Assert-Guest
    $mutex=[Threading.Mutex]::new($false,'Global\KernAid-RC10-ServiceTrial-v1')
    $held=$mutex.WaitOne(0)
    Assert-Trial $held 'ConcurrentTrial'
    Add-Type -AssemblyName System.Security
    $reply.Stage='Readers'
    Add-LinkReader
    Add-OnlineReader
    Assert-CleanState
    $start=Assert-OnlineCase
    $reply.Stage='MicrosoftLearn'
    Test-LearnResult ([KernAid.RC11.OnlineV1]::TestLearn())
    $middle=Assert-OnlineCase
    Assert-Trial ($middle.Nic.Identity -ceq $start.Nic.Identity -and $middle.Proxy.Blob -ceq $start.Proxy.Blob) 'StateDrift'
    $reply.Stage='WindowsUpdate'
    $wu=[KernAid.RC11.OnlineV1]::TestUpdate()
    Test-UpdateResult $wu
    $end=Assert-OnlineCase
    Assert-Trial ($end.Nic.Identity -ceq $start.Nic.Identity -and $end.Proxy.Blob -ceq $start.Proxy.Blob) 'StateDrift'
    $reply.Stage='Complete'
    $reply.Ok=$true
}catch{
    $numericError=[int]$_.Exception.GetBaseException().HResult
    $reply.FailureLine=$_.InvocationInfo.ScriptLineNumber
    if(!$reply.Reason){$reply.Reason='OperationError'}
}finally{
    if($held){$mutex.ReleaseMutex()}
    if($null -ne $mutex){$mutex.Dispose()}
}
# Export only the result and counters. No storage, adapter, user, proxy,
# endpoint, server response, observation time, update ID or exception text.
[pscustomobject][ordered]@{
    Schema='KernAid.RC11.Online.v1'; Action='VerifyOnline'; Ok=$reply.Ok; Stage=$reply.Stage
    Reason=$reply.Reason; HResult=$numericError; FailureLine=$reply.FailureLine
    ElapsedMs=$watch.ElapsedMilliseconds; Checks=[pscustomobject]$checks
}
