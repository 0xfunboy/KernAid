#requires -Version 5.1
# PowerShell Direct guest payload. Controller owns isolation, the Default
# Switch window and its deadline. No component registration or installation.
# Adapted from rc11-link/VerifyOnline.ps1 for an independent functional
# observation. This script cannot attest a repair or replace its witnesses.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)][ValidateSet('Offline','Online','VerifyOffline')][string]$Action,
    [Parameter(Mandatory,Position=1)][guid]$RunId,
    [Parameter(Position=2)][string]$ExpectedBinding,
    [Parameter(Position=3)][ValidateSet('RC21','RC24')][string]$Installation='RC21'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$vmId='5ec11988-c299-459c-a80c-d6a5723bfdc2'
$firmwareId='06946421-77db-4b33-9942-639e7ffd9aeb'
$homeDir='C:\Users\AiAgent'
$deviceId='VMBUS\{f8615163-df3e-46c5-913f-f2d2f965ed0e}\{d833715c-6eff-4edd-9414-7890c63cb915}'
$netClass='{4D36E972-E325-11CE-BFC1-08002BE10318}'
$nicKey="SYSTEM\CurrentControlSet\Enum\$deviceId"
$proxyKey='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
$checks=[ordered]@{}
$reply=[ordered]@{
    Stage='Identity'; Reason=''; BootUtc=''; GuestId=''; Volume=$null
    BindingSHA256=''; Checks=$checks; Ok=$false; FailureLine=0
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
function Get-TrialInterface([string]$Revision) {
    # RC22 and RC23 used copies of RC21. The new Windows installation has
    # the same synthetic hardware but a different, independently observed ID.
    switch -CaseSensitive ($Revision) {
        'RC21' {return [guid]'7534D869-4F2A-4495-BEC2-A4BBFF5481E8'}
        'RC24' {return [guid]'E7E2DDCE-6724-40EC-893A-56744F752332'}
        default {throw 'UnknownInstallation'}
    }
}
function Test-PrivateIPv4([Net.IPAddress]$Address) {
    if($Address.AddressFamily -ne 'InterNetwork'){return $false}
    $ip=$Address.GetAddressBytes()
    return ($ip[0] -eq 10 -or ($ip[0] -eq 172 -and $ip[1] -ge 16 -and $ip[1] -le 31) -or
        ($ip[0] -eq 192 -and $ip[1] -eq 168))
}
function Get-LabAdapter {
    Assert-Trial (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\External') 'MissingLabChannel'
    $job=[Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Virtual Machine\External','KernAid.Lab.v1.Job',$null)
    Assert-Trial ($null -eq $job) 'OtherLabJob'
    [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {$_.NetworkInterfaceType -ne [Net.NetworkInformation.NetworkInterfaceType]::Loopback}
}
function Assert-Network([guid]$InterfaceId,[bool]$Online) {
    $reply.Stage='Adapter'
    $adapters=@(Get-LabAdapter)
    Assert-Trial ($adapters.Count -eq 1 -and [guid]$adapters[0].Id -eq $InterfaceId -and
        $adapters[0].NetworkInterfaceType -eq 'Ethernet' -and
        $adapters[0].GetPhysicalAddress().ToString() -ceq '00155DB27703') 'UnexpectedAdapter'
    $checks.Link=[string]$adapters[0].OperationalStatus
    if(!$Online){
        Assert-Trial ($checks.Link -in 'Down','LowerLayerDown') 'NetworkNotIsolated'
        return
    }
    Assert-Trial ($checks.Link -eq 'Up') 'NotConnected'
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
    Assert-Trial ($RunId -ne [guid]::Empty -and $PSVersionTable.PSEdition -eq 'Desktop' -and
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
    Assert-Trial ($pending.Count -eq 0) 'PendingMaintenance'
}

function Add-LinkReader {
    if('KernAid.RC21.Observer' -as [type]){return}
    # Read-only native cross-checks. Never pass an observed device identifier
    # or untrusted proxy string to a native writer.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace KernAid.RC21 {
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
    Assert-Trial ([KernAid.RC21.Observer]::Unmanaged()) 'ManagedOrUnknown'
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
}
function Test-DirectBlob([byte[]]$Blob) {
    if($null -eq $Blob -or $Blob.Length -lt 12 -or $Blob.Length -gt 128){return $false}
    return ([BitConverter]::ToUInt32($Blob,0) -eq 24 -and [BitConverter]::ToUInt32($Blob,4) -eq 0 -and
        [BitConverter]::ToUInt32($Blob,8) -eq 1 -and @($Blob | Select-Object -Skip 12 | Where-Object {$_ -ne 0}).Count -eq 0)
}
function Get-ProxyFingerprint {
    $reply.Stage='WinHTTP'
    Assert-Trial ([KernAid.RC21.Observer]::Profile() -ceq 'DIRECT') 'UnexpectedWinHTTP'
    $views=@()
    foreach($view in 'Registry32','Registry64'){
        $hive=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
        $key=$null
        try {
            $key=$hive.OpenSubKey($proxyKey,$false)
            Assert-Trial ($null -ne $key) 'MissingConnectionsKey'
            $blob=$key.GetValue('WinHttpSettings',$null)
            if($null -eq $blob){
                # A clean install may have no explicit proxy blob. Accept only
                # when both views agree and WinHTTP itself reports direct.
                Assert-Trial ($key.GetValueNames() -notcontains 'WinHttpSettings') 'UnreadableProxy'
                $views+='Absent'
            }else{
                Assert-Trial ($blob -is [byte[]] -and $key.GetValueKind('WinHttpSettings') -eq 'Binary' -and
                    (Test-DirectBlob $blob)) 'NonDirectProxy'
                $views+=(Get-TrialHash $blob)
            }
        }finally{
            if($null -ne $key){$key.Dispose()}
            $hive.Dispose()
        }
    }
    Assert-Trial (($views[0] -eq 'Absent') -eq ($views[1] -eq 'Absent')) 'InconsistentProxy'
    Assert-Trial ([KernAid.RC21.Observer]::Profile() -ceq 'DIRECT') 'ProxyChanged'
    $checks.WinHTTP='DIRECT'
    $checks.ProxyViews=$views.Count
    return ($views -join '|')
}
function Get-AdapterIdentity {
    $reply.Stage='EthernetInventory'
    $devices=@(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Net'" -OperationTimeoutSec 10 |
        Where-Object {$_.DeviceID -match '^(VMBUS|PCI|USB)\\' -or $_.Service -eq 'netvsc'})
    Assert-Trial ($devices.Count -eq 1 -and $devices[0].DeviceID -eq $deviceId -and
        $devices[0].Present -eq $true -and $devices[0].ClassGuid -eq $netClass -and
        $devices[0].Service -eq 'netvsc' -and $null -ne $devices[0].ConfigManagerErrorCode -and
        $devices[0].ConfigManagerErrorCode -eq 0) 'UnexpectedAdapter'
    $node=Get-Item -LiteralPath "HKLM:\$nicKey"
    $driver=$node.GetValue('Driver')
    Assert-Trial ($node.GetValue('ClassGUID') -eq $netClass -and $node.GetValue('Service') -eq 'netvsc' -and
        $driver -match ('^'+[regex]::Escape($netClass)+'\\\d{4}$')) 'UnexpectedDevnode'
    $cfg=$node.GetValue('ConfigFlags',$null)
    Assert-Trial ($null -ne $cfg -and $node.GetValueKind('ConfigFlags') -eq 'DWord' -and $cfg -eq 0 -and
        [KernAid.RC21.Observer]::Problem($deviceId) -eq 0) 'InactiveAdapter'
    $class=Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$driver"
    $interfaceId=[guid]$class.GetValue('NetCfgInstanceId')
    Assert-Trial ($interfaceId -ne [guid]::Empty -and
        [string]$class.GetValue('*IfType') -eq '6' -and [string]$class.GetValue('*MediaType') -eq '0') 'UnexpectedInterfaceId'
    $checks.PnpCode=[int]$devices[0].ConfigManagerErrorCode
    $checks.ConfigFlags=[int]$cfg
    return $interfaceId
}

function Add-OnlineReader {
    if('KernAid.RC21.OnlineV1' -as [type]){return}
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
namespace KernAid.RC21 {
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
        const string Filter="Type='Software' AND IsInstalled=0 AND IsHidden=0";
        volatile bool cancelled;
        public volatile bool Finished,AbortRequested,CallbackObserved,NoUpgrade,TimedOut;
        public bool Online;
        public int Error,ServerSelection=-1,ResultCode=-1,Warnings=-1,Updates=-1;
        public long ElapsedMs;
        readonly Guid adapter;
        readonly Stopwatch timer=Stopwatch.StartNew();
        OnlineV1(Guid id){adapter=id;}
        bool Connected() {
            if(Environment.MachineName!="KERNAID-RC10" || !Environment.Is64BitProcess ||
                !String.Equals(Environment.UserName,"AiAgent",StringComparison.OrdinalIgnoreCase))return false;
            int count=0;
            foreach(var n in NetworkInterface.GetAllNetworkInterfaces()) {
                if(n.NetworkInterfaceType==NetworkInterfaceType.Loopback)continue;
                if(++count>1 || n.NetworkInterfaceType!=NetworkInterfaceType.Ethernet ||
                    n.OperationalStatus!=OperationalStatus.Up ||
                    new Guid(n.Id)!=adapter ||
                    n.GetPhysicalAddress().ToString()!="00155DB27703")return false;
            }
            return count==1;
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
                if(timer.ElapsedMilliseconds>=90000){TimedOut=true;return;}
                session=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session",true));
                searcher=Call(session,"CreateUpdateSearcher");
                Set(searcher,"CanAutomaticallyUpgradeService",false);
                // ssWindowsUpdate is scoped to this searcher. Do not register
                // services or change the machine's default search source.
                Set(searcher,"ServerSelection",2);
                Set(searcher,"Online",true);
                NoUpgrade=!(bool)Get(searcher,"CanAutomaticallyUpgradeService");
                ServerSelection=Convert.ToInt32(Get(searcher,"ServerSelection"));
                Online=(bool)Get(searcher,"Online");
                if(!NoUpgrade || ServerSelection!=2 || !Online || !Connected() || cancelled)return;
                if(timer.ElapsedMilliseconds>=90000){TimedOut=true;return;}
                job=Call(searcher,"BeginSearch",Filter,new UnknownWrapper(callback),null);
                while(!callback.Done && !cancelled && timer.ElapsedMilliseconds<90000)Thread.Sleep(125);
                if(cancelled || !callback.Done || timer.ElapsedMilliseconds>=90000){
                    TimedOut=true;
                    if(!callback.Done){
                        AbortRequested=true;
                        Call(job,"RequestAbort");
                        while(!callback.Done && timer.ElapsedMilliseconds<96000)Thread.Sleep(100);
                    }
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
        void Run(){
            try {Search();}
            catch(Exception e){Finished=false;Error=e.GetBaseException().HResult;}
        }
        public static OnlineV1 TestUpdate(Guid id) {
            var reader=new OnlineV1(id);
            var worker=new Thread(new ThreadStart(reader.Run));
            worker.IsBackground=true;
            worker.SetApartmentState(ApartmentState.MTA);
            worker.Start();
            if(!worker.Join(100000)) {
                reader.cancelled=true;
                reader.TimedOut=true;
                reader.Finished=false;
            }
            reader.ElapsedMs=reader.timer.ElapsedMilliseconds;
            return reader;
        }
    }
}
'@
}
function Invoke-UpdateSearch([guid]$InterfaceId) {
    return [KernAid.RC21.OnlineV1]::TestUpdate($InterfaceId)
}
function Test-UpdateResult($Value) {
    $checks.Online=[bool]$Value.Online
    $checks.ServerSelection=[int]$Value.ServerSelection
    $checks.SearchMs=[long]$Value.ElapsedMs
    $checks.SearchTimeout=[bool]$Value.TimedOut
    $checks.AbortRequested=[bool]$Value.AbortRequested
    $checks.CallbackObserved=[bool]$Value.CallbackObserved
    $checks.AutoUpgradeDisabled=[bool]$Value.NoUpgrade
    $checks.ResultCode=[int]$Value.ResultCode
    $checks.WarningCount=[int]$Value.Warnings
    $checks.SoftwareCount=[int]$Value.Updates
    $checks.SearchError=[int]$Value.Error
    $checks.SearchSucceeded=($Value.Online -and $Value.ServerSelection -eq 2 -and
        $Value.ElapsedMs -ge 0 -and $Value.ElapsedMs -lt 100000 -and
        $Value.Finished -and !$Value.TimedOut -and !$Value.AbortRequested -and
        $Value.Error -eq 0 -and $Value.NoUpgrade -and $Value.CallbackObserved -and
        $Value.ResultCode -eq 2 -and $Value.Warnings -eq 0 -and $Value.Updates -ge 0)
    Assert-Trial (!$Value.TimedOut) 'UpdateSearchTimeout'
    Assert-Trial $checks.SearchSucceeded 'UpdateSearchIncomplete'
}
function Get-Binding([guid]$InterfaceId,[string]$Proxy) {
    $items=@($RunId.ToString('N'),$reply.GuestId,$reply.Volume.IdHash,$reply.BootUtc,$checks.Build,
        $deviceId,$InterfaceId.ToString('N'),$Proxy)
    return Get-TrialHash ([Text.Encoding]::UTF8.GetBytes(($items -join '|')))
}
function Test-State([bool]$Online) {
    Assert-CleanState
    Assert-Unmanaged
    $id=Get-AdapterIdentity
    Assert-Trial ($id -eq (Get-TrialInterface $Installation)) 'UnexpectedInterfaceId'
    $profile=Get-ProxyFingerprint
    Assert-Network $id $Online
    $reply.Stage='Binding'
    # Per-run commitment shared with the two independent repair receipts.
    $context=@($RunId.ToString('N'),$reply.GuestId,$reply.Volume.IdHash,$reply.BootUtc,$checks.Build)
    $checks.RepairBinding=Get-TrialHash ([Text.Encoding]::UTF8.GetBytes(($context -join '|')))
    $binding=Get-Binding $id $profile
    if($Action -ne 'Offline'){
        Assert-Trial ($binding -ceq $ExpectedBinding) 'StateDrift'
    }
    $reply.BindingSHA256=$binding
    return $id
}
function Invoke-Observation {
    $online=$Action -eq 'Online'
    if($Action -eq 'Offline'){
        Assert-Trial ([string]::IsNullOrEmpty($ExpectedBinding)) 'UnexpectedBinding'
    }else{
        Assert-Trial ($ExpectedBinding -cmatch '^[0-9A-F]{64}$') 'MissingBinding'
    }
    $id=Test-State $online
    if($online){
        $reply.Stage='WindowsUpdate'
        Test-UpdateResult (Invoke-UpdateSearch $id)
        [void](Test-State $true)
    }
    $reply.Stage='Complete'
    $reply.Ok=$true
}
$watch=[Diagnostics.Stopwatch]::StartNew()
$held=$false
$mutex=$null
$numericError=0
try {
    Assert-Guest
    $mutex=[Threading.Mutex]::new($false,'Global\KernAid-RC10-ServiceTrial-v1')
    $held=$mutex.WaitOne(0)
    Assert-Trial $held 'ConcurrentTrial'
    $reply.Stage='Readers'
    Add-LinkReader
    if($Action -eq 'Online'){Add-OnlineReader}
    Invoke-Observation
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
    Schema='KernAid.RC21.Update.v1'; Action=$Action; RunId=$RunId.ToString('D')
    BindingSHA256=$reply.BindingSHA256; Ok=$reply.Ok; Stage=$reply.Stage
    Reason=$reply.Reason; HResult=$numericError; FailureLine=$reply.FailureLine
    ElapsedMs=$watch.ElapsedMilliseconds; Checks=[pscustomobject]$checks
}
