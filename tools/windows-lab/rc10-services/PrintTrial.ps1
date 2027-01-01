#requires -Version 5.1
# One synthetic PDF only, in the existing protected RC10 case on the disposable
# guest. Deploy via PowerShell Direct with the CaseId used for VerifyRepair.
# This is a standalone -FilePath transfer. The guards mirror GuestTrial.ps1.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)][guid]$CaseId,
    [Parameter(Position=1)][ValidateSet('Initial','AfterRestart')][string]$Pass='Initial',
    [Parameter(Position=2)][ValidateSet('RC10','RC21','RC24')][string]$Installation='RC10'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$vmId='5ec11988-c299-459c-a80c-d6a5723bfdc2'
$firmwareId='06946421-77db-4b33-9942-639e7ffd9aeb'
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
$names=@('Spooler','WSearch')
$caseKey=$CaseId.ToString('N')
$homeDir='C:\Users\AiAgent'
$store="C:\ProgramData\KernAid-RC10-$caseKey"
$printer='Microsoft Print to PDF'
$reply=[ordered]@{
    Schema='KernAid.RC10.Services.v1'; Action='PrintTrial'; CaseId=$CaseId.ToString('D'); Ok=$false
    Stage='Identity'; Reason=''; GuestId=''; BootUtc=''; Volume=$null; Pending=@()
    Services=@(); BackupSHA256=''; Checks=[ordered]@{}; Restored=$false; FailureLine=0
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
function Assert-IsolatedAdapter([object[]]$Adapters) {
    Assert-Trial ($Adapters.Count -eq 1 -and $Adapters[0].NetworkInterfaceType -eq 'Ethernet' -and
        [string]$Adapters[0].OperationalStatus -in 'Down','LowerLayerDown') 'NetworkNotIsolated'
    Assert-Trial ([guid]$Adapters[0].Id -eq [guid]$interfaceId -and
        $Adapters[0].GetPhysicalAddress().ToString() -ceq '00155DB27703') 'WrongTrialAdapter'
}
function Assert-Isolated {
    $adapters=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {$_.NetworkInterfaceType -ne [Net.NetworkInformation.NetworkInterfaceType]::Loopback})
    Assert-IsolatedAdapter $adapters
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
function Get-Profile([ValidateSet('Spooler','WSearch')][string]$Name) {
    $reply.Stage="Profile-$Name"
    if($Name -eq 'Spooler'){
        $exe='C:\Windows\System32\spoolsv.exe'; $command=$exe
        $dep='HTTP'; $expectedType=272
    } else {
        $exe='C:\Windows\System32\SearchIndexer.exe'; $command="$exe /Embedding"
        $dep='BrokerInfrastructure'; $expectedType=16
    }
    $key=Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $start=$key.GetValue('Start',$null)
    $delay=$key.GetValue('DelayedAutoStart',$null)
    $deps=@($key.GetValue('DependOnService',$null))
    Assert-Trial ($key.GetValueKind('Start') -eq 'DWord' -and $start -in 2,4 -and
        ($null -eq $delay -or $key.GetValueKind('DelayedAutoStart') -eq 'DWord') -and
        $key.GetValue('ImagePath') -eq $command -and $key.GetValue('ObjectName') -eq 'LocalSystem' -and
        $key.GetValue('Type') -eq $expectedType -and $key.GetValue('ErrorControl') -eq 1 -and
        $deps.Count -eq 2 -and $deps -contains 'RpcSs' -and $deps -contains $dep) 'ServiceProfile'
    $raw=[ordered]@{}
    foreach($field in @($key.GetValueNames() | Sort-Object)){
        if($field -ne 'Start' -and $field -ne 'DelayedAutoStart'){
            $raw[$field]=@([int]$key.GetValueKind($field),$key.GetValue($field,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
        }
    }
    $digest=Get-TrialHash ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $raw -Depth 6 -Compress)))
    $reply.Stage="Binary-$Name"
    Assert-PlainPath $exe $false
    $binary=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    $sig=Get-AuthenticodeSignature -LiteralPath $exe
    $reply.Checks["Signature$Name"]=[int]$sig.Status
    Assert-Trial ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)' -and
        $binary -cmatch '^[0-9A-F]{64}$' -and $binary -ceq (Get-TrialHash ([IO.File]::ReadAllBytes($exe)))) 'BinarySignature'
    $reply.Stage="SCM-$Name"
    $service=Get-CimInstance Win32_Service -Filter "Name='$Name'" -OperationTimeoutSec 10
    $mode=if($start -eq 2){'Auto'}else{'Disabled'}
    Assert-Trial ($service.Name -eq $Name -and $service.PathName -eq $command -and
        $service.StartName -eq 'LocalSystem' -and $service.StartMode -eq $mode -and
        $service.State -in 'Running','Stopped' -and $service.ServiceSpecificExitCode -eq 0 -and
        $service.ExitCode -in 0,1077) 'SCMDisagreement'
    $ctl=[ServiceProcess.ServiceController]::new($Name)
    try{
        $active=@($ctl.DependentServices | Where-Object {$_.Status -ne 'Stopped'})
        Assert-Trial ($active.Count -eq 0 -and [string]$ctl.Status -eq $service.State) 'ActiveDependents'
    }finally{$ctl.Dispose()}
    $dependenciesReady=$true
    foreach($d in @('RpcSs',$dep)){
        $dependency=[ServiceProcess.ServiceController]::new($d)
        try {if($dependency.Status -ne 'Running'){$dependenciesReady=$false}}finally{$dependency.Dispose()}
    }
    if($service.State -eq 'Running'){
        $process=Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)" -OperationTimeoutSec 10
        Assert-Trial ($service.ProcessId -gt 0 -and $service.ExitCode -eq 0 -and
            $process.ExecutablePath -eq $exe -and $dependenciesReady) 'UnexpectedProcess'
    }else{Assert-Trial ($service.ProcessId -eq 0) 'StoppedWithPID'}
    return [pscustomobject][ordered]@{
        Name=$Name; Start=$start; DelayedAutoStart=$delay; State=$service.State
        ProcessId=[long]$service.ProcessId; CanStop=[bool]$service.AcceptStop; DependenciesReady=$dependenciesReady
        BinarySHA256=$binary; ConfigSHA256=$digest
    }
}
function Get-Pair {
    $pair=@(Get-Profile 'Spooler'; Get-Profile 'WSearch')
    $reply.Services=$pair
    return $pair
}
function Assert-Pair($Pair,[int]$Start,[string]$State) {
    Assert-Trial ($Pair.Count -eq 2 -and $Pair[0].Name -ceq 'Spooler' -and $Pair[1].Name -ceq 'WSearch') 'UnexpectedPair'
    for($i=0;$i -lt 2;$i++){
        $s=$Pair[$i]
        Assert-Trial ($s.Start -eq $Start -and $s.State -eq $State) "UnexpectedState-$($s.Name)"
        Assert-Trial (($i -eq 0 -and ($null -eq $s.DelayedAutoStart -or $s.DelayedAutoStart -eq 0)) -or
            ($i -eq 1 -and $s.DelayedAutoStart -eq 1)) "UnexpectedDelay-$($s.Name)"
        if($State -eq 'Running'){Assert-Trial ($s.DependenciesReady -and $s.ProcessId -gt 0) 'DependencyNotRunning'}
    }
    if($State -eq 'Running'){Assert-Trial ($Pair[0].ProcessId -ne $Pair[1].ProcessId) 'SharedProcess'}
}
function Assert-Matching($Pair,$Original) {
    $reply.Stage='MatchBackup'
    Assert-Pair $Original 2 'Running'
    Assert-Trial ($Pair.Count -eq 2) 'PairMissing'
    for($i=0;$i -lt 2;$i++){
        $s=$Pair[$i]; $b=$Original[$i]
        Assert-Trial ($s.Name -ceq $b.Name -and $s.ConfigSHA256 -ceq $b.ConfigSHA256 -and
            $s.BinarySHA256 -ceq $b.BinarySHA256 -and $s.DelayedAutoStart -eq $b.DelayedAutoStart) 'ConfigurationDrift'
    }
}
function Assert-Queue([bool]$Running) {
    $reply.Stage='PrintDirectory'
    $dir='C:\Windows\System32\spool\PRINTERS'
    Assert-PlainPath $dir $true
    $entries=@([IO.Directory]::GetFileSystemEntries($dir))
    if($entries.Count -ne 0){
        # On this build the PDF printer retains two empty FP00000 files
        # after a completed job. Accept only this pair after our own print.
        $intent="$store\print-pending.bin"
        Assert-Trial ($Running -and $reply.Action -in 'Functional','PrintTrial' -and
            $entries.Count -eq 2 -and $entries -ccontains "$dir\FP00000.SPL" -and
            $entries -ccontains "$dir\FP00000.SHD") 'SpoolFiles'
        Assert-PlainPath $intent $false
        $stamp=(Get-Item -LiteralPath $intent).CreationTimeUtc
        foreach($file in $entries){
            Assert-PlainPath $file $false
            $entry=Get-Item -LiteralPath $file -Force
            Assert-Trial ($entry.Length -eq 0 -and $entry.CreationTimeUtc -ge $stamp) 'SpoolData'
        }
        $reply.Checks.EmptyPrintBuffers=$entries.Count
    }
    $base=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers'
    Assert-Trial ($base.SubKeyCount -eq 1 -and $base.GetSubKeyNames()[0] -eq $printer) 'UnexpectedPrintInventory'
    $pdf=Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers\$printer"
    Assert-Trial ($pdf.GetValue('Printer Driver') -eq $printer -and $pdf.GetValue('Port') -eq 'PORTPROMPT:' -and
        $pdf.GetValue('Print Processor') -eq 'winprint' -and !$pdf.GetValue('Share Name') -and !$pdf.GetValue('Separator File')) 'PrintConfiguration'
    Assert-Trial ($pdf.GetValue('Attributes') -eq 512 -and $base.GetValue('DefaultSpoolDirectory') -eq $dir -and
        (!$pdf.GetValue('SpoolDirectory') -or $pdf.GetValue('SpoolDirectory') -eq $dir)) 'UnexpectedSpoolDirectory'
    if($Running) {
        $reply.Stage='PrintAPI'
        $printers=@(Get-CimInstance Win32_Printer -OperationTimeoutSec 10)
        Assert-Trial ($printers.Count -eq 1 -and $printers[0].Local -and !$printers[0].Shared -and
            $printers[0].Name -eq $printer -and $printers[0].PortName -eq 'PORTPROMPT:' -and $printers[0].DriverName -eq $printer) 'PrinterMismatch'
        $jobs=@(Get-PrintJob -PrinterName $printer -ErrorAction Stop)
        $wmiJobs=@(Get-CimInstance Win32_PrintJob -Property JobId -OperationTimeoutSec 10)
        Assert-Trial ($jobs.Count -eq 0 -and $wmiJobs.Count -eq 0) 'PrintJobs'
        $reply.Checks.QueueApi=$true
        $reply.Checks.PrintJobs=0
    }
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
    Assert-Pair $record.Services 2 'Running'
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
function Add-PageWorker {
    if('KernAid.RC10.PrintPageV1' -as [type]){return}
    Add-Type -ReferencedAssemblies 'System.dll','System.Core.dll','System.Drawing.dll' -TypeDefinition @'
using System;
using System.IO;
using System.Drawing;
using System.Drawing.Printing;
using System.Threading;
using System.Net.NetworkInformation;
using System.Linq;
namespace KernAid.RC10 {
    public sealed class PrintPageV1 {
        const string Printer="Microsoft Print to PDF";
        volatile bool timeout,ok;
        readonly Guid expectedInterface;
        private PrintPageV1(Guid expected) {expectedInterface=expected;}
        static string Bars(Guid id) {
            int value=Convert.ToInt32(id.ToString("N").Substring(0,4),16);
            return "1010"+Convert.ToString(value,2).PadLeft(16,'0')+"0101";
        }
        // Verify a visible pattern, not just the presence of a PDF header.
        public static bool Rendered(Stream stream,Guid id) {
            string pattern=Bars(id);
            using(var page=new Bitmap(stream)) {
                if(page.Width!=640 || page.Height<400 || page.Height>1280)return false;
                int hits=0;
                for(int y=0;y<page.Height;y+=8) {
                    var row=new bool[page.Width];
                    for(int x=0;x<row.Length;x++){
                        var c=page.GetPixel(x,y);
                        row[x]=c.A>200 && c.R<96 && c.G<96 && c.B<96;
                    }
                    int left=Array.IndexOf(row,true),right=Array.LastIndexOf(row,true);
                    if(left<0 || right-left<row.Length/3)continue;
                    bool match=true;
                    for(int i=0;i<pattern.Length;i++)
                        if(row[left+(int)((i+0.5)*(right+1-left)/pattern.Length)]!=(pattern[i]=='1'))match=false;
                    if(match && ++hits>=3)return true;
                }
                return false;
            }
        }
        bool Offline() {
            var n=NetworkInterface.GetAllNetworkInterfaces().Where(x=>x.NetworkInterfaceType!=NetworkInterfaceType.Loopback).ToArray();
            return n.Length==1 && n[0].NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                expectedInterface!=Guid.Empty && new Guid(n[0].Id)==expectedInterface &&
                n[0].GetPhysicalAddress().ToString()=="00155DB27703" &&
                (n[0].OperationalStatus==OperationalStatus.Down || n[0].OperationalStatus==OperationalStatus.LowerLayerDown);
        }
        void Send(Guid id,Guid nonce,bool afterRestart) {
            if(Environment.MachineName!="KERNAID-RC10" ||
                !String.Equals(Environment.UserName,"AiAgent",StringComparison.OrdinalIgnoreCase) ||
                id==Guid.Empty || nonce==Guid.Empty || !Offline())return;
            string folder=@"C:\ProgramData\KernAid-RC10-"+id.ToString("N");
            string output=Path.Combine(folder,"Print-"+nonce.ToString("N")+".pdf");
            using(var doc=new PrintDocument()){
                doc.PrintController=new StandardPrintController();
                doc.DocumentName="KernAid RC10 "+id.ToString("N");
                doc.PrinterSettings.PrinterName=Printer;
                doc.PrinterSettings.PrintToFile=true;
                doc.PrinterSettings.PrintFileName=output;
                doc.PrinterSettings.Copies=1;
                if(!doc.PrinterSettings.IsValid || !doc.PrinterSettings.PrintToFile ||
                    doc.PrinterSettings.PrintFileName!=output ||
                    !String.Equals(doc.PrinterSettings.PrinterName,Printer,StringComparison.OrdinalIgnoreCase))return;
                int pages=0;
                doc.PrintPage+=delegate(object sender,PrintPageEventArgs e) {
                    if(++pages!=1 || timeout){e.Cancel=true;return;}
                    using(var heading=new Font("Segoe UI",24,FontStyle.Bold))
                    using(var small=new Font("Segoe UI",12)) {
                        e.Graphics.DrawString("KernAid   /   Prova di stampa",heading,Brushes.Black,96,96);
                        e.Graphics.DrawString("RC10    "+id.ToString("N"),small,Brushes.Black,96,170);
                    }
                    string pattern=Bars(id);
                    for(int i=0;i<pattern.Length;i++)
                        if(pattern[i]=='1')e.Graphics.FillRectangle(Brushes.Black,96+22*i,254,22,96);
                    e.HasMorePages=false;
                };
                if((File.GetAttributes(folder)&FileAttributes.ReparsePoint)!=0 ||
                    !File.Exists(Path.Combine(folder,afterRestart?"recheck-pending.bin":"print-pending.bin")) ||
                    Directory.GetFileSystemEntries(folder,Path.GetFileName(output)).Length!=0 ||
                    !Offline() || timeout)return;
                doc.Print();
                ok=pages==1;
            }
        }
        public static string PrintOnce(Guid id,Guid nonce,bool afterRestart,Guid expected) {
            var p=new PrintPageV1(expected);
            var job=new Thread(new ThreadStart(delegate {
                try {p.Send(id,nonce,afterRestart);}catch(Exception){p.ok=false;}
            }));
            job.IsBackground=true;
            job.SetApartmentState(ApartmentState.MTA);
            job.Start();
            if(!job.Join(25000)){p.timeout=true;return "PrintTimeout";}
            return p.ok?"Sent":"PrintFailed";
        }
    }
}
'@
}
function Wait-PageTask($Operation,[type]$ResultType) {
    $asyncName=if($ResultType){'IAsyncOperation`1'}else{'IAsyncAction'}
    $methods=@([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -ceq 'AsTask' -and $_.GetParameters().Length -eq 1 -and $_.GetParameters()[0].ParameterType.Name -ceq $asyncName
    })
    Assert-Trial ($methods.Count -eq 1) 'NoAsyncBridge'
    $method=$methods[0]
    if($ResultType){$method=$method.MakeGenericMethod($ResultType)}
    $task=$method.Invoke($null,@($Operation))
    Assert-Trial ($task.Wait(12000)) 'PdfTimeout'
    if($ResultType){return $task.Result}
}
function Test-Page([byte[]]$Data) {
    $reply.Stage='Header'
    Assert-Trial ($Data.Length -gt 512 -and $Data.Length -le 4MB -and
        [Text.Encoding]::ASCII.GetString($Data,0,5) -ceq '%PDF-' -and
        [Text.Encoding]::ASCII.GetString($Data,$Data.Length-256,256).TrimEnd().EndsWith('%%EOF')) 'PdfStructure'
    $reply.Checks.PdfHeader=$true
    $reply.Checks.PdfBytes=$Data.Length
    $reply.Checks.PdfSHA256=Get-TrialHash $Data
    $reply.Stage='PdfReader'
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $pdfType=[Windows.Data.Pdf.PdfDocument,Windows.Data.Pdf,ContentType=WindowsRuntime]
    $source=[IO.MemoryStream]::new($Data,$false)
    $stream=$null; $page=$null; $rendered=$null; $image=$null
    try {
        $stream=[IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($source)
        $pdf=Wait-PageTask ($pdfType::LoadFromStreamAsync($stream)) $pdfType
        $reply.Checks.Pages=[int]$pdf.PageCount
        Assert-Trial ($pdf.PageCount -eq 1 -and !$pdf.IsPasswordProtected) 'WrongPageCount'
        $reply.Stage='PdfRender'
        $page=$pdf.GetPage(0)
        $options=[Windows.Data.Pdf.PdfPageRenderOptions,Windows.Data.Pdf,ContentType=WindowsRuntime]::new()
        $options.DestinationWidth=640
        $rendered=[Windows.Storage.Streams.InMemoryRandomAccessStream,Windows.Storage.Streams,ContentType=WindowsRuntime]::new()
        Wait-PageTask ($page.RenderToStreamAsync($rendered,$options)) $null
        $rendered.Seek(0)
        $reply.Stage='GraphicCode'
        $image=[IO.WindowsRuntimeStreamExtensions]::AsStreamForRead($rendered)
        Assert-Trial ([KernAid.RC10.PrintPageV1]::Rendered($image,$CaseId)) 'WrongGraphicCode'
        $reply.Checks.GraphicCode=$true
    } finally {
        foreach($item in @($image,$rendered,$page,$stream,$source)){
            if($null -ne $item -and $item -is [IDisposable]){([IDisposable]$item).Dispose()}
        }
    }
}
function Get-VerifiedPair {
    $record=Read-Backup
    Assert-Trial ((Test-Phase 'pending') -and (Test-Phase 'injected') -and
        !(Test-Phase 'restoring') -and !(Test-Phase 'restored')) 'NoIndependentTrial'
    foreach($name in $names){
        Assert-Trial ((Test-Phase "begin-$name") -and (Test-Phase "disable-$name")) 'MissingServiceReceipt'
    }
    $reply.Stage='Reboot'
    Assert-Trial ($reply.BootUtc -cne $record.BootUtc) 'NewBootRequired'
    $pair=@(Get-Pair)
    Assert-Matching $pair $record.Services
    Assert-Pair $pair 2 'Running'
    Assert-Queue $true
    Assert-Isolated
    return $pair
}
function Read-Seal([string]$Path) {
    Assert-PlainPath $Path $false
    Assert-Trial ((Get-Item -LiteralPath $Path -Force).Length -lt 8192) 'UnexpectedReceipt'
    $data=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($Path),$CaseId.ToByteArray(),'CurrentUser')
    return [Text.Encoding]::ASCII.GetString($data)
}
function Save-Seal([string]$Path,[string]$Value) {
    $data=[Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes($Value),$CaseId.ToByteArray(),'CurrentUser')
    Write-Exact $Path $data
    Assert-Trial ((Read-Seal $Path) -ceq $Value) 'ReceiptReadback'
}
function Invoke-PrintTrial {
    $pair=@(Get-VerifiedPair)
    $reply.Stage='PageWorker'
    Add-PageWorker
    $prefix='print'
    if($Pass -eq 'AfterRestart'){
        $prior=Read-Seal "$store\print-verified.bin"
        $fields=$prior.Split('|')
        Assert-Trial ($fields.Length -eq 8 -and $fields[0] -ceq 'PrintTrial' -and
            $fields[1] -ceq $caseKey -and $fields[2] -ceq $reply.BackupSHA256 -and
            [datetimeoffset]::Parse($fields[3]) -lt [datetimeoffset]::Parse($reply.BootUtc) -and
            $fields[6] -cmatch '^[a-f0-9]{32}$' -and $fields[7] -cmatch '^[A-F0-9]{64}$' -and
            (Read-Seal "$store\print-printed.bin") -ceq $prior) 'EarlierPrintRequired'
        $previous="$store\Print-$($fields[6]).pdf"
        Assert-PlainPath $previous $false
        Assert-Trial ((Get-FileHash -LiteralPath $previous).Hash -ceq $fields[7]) 'PriorPdfChanged'
        $prefix='recheck'
        $reply.Checks.EarlierPage=$fields[7]
    }
    $pending="$store\$prefix-pending.bin"
    $printed="$store\$prefix-printed.bin"
    $proof="$store\$prefix-verified.bin"
    $reply.Stage='PrintPlan'
    $head="PrintTrial|$caseKey|$($reply.BackupSHA256)|$($reply.BootUtc)|$($pair[0].ProcessId)|$($pair[1].ProcessId)|"
    $repeat=Test-Path -LiteralPath $pending
    $reply.Checks.ReusingPdf=$repeat
    if($repeat) {
        $saved=Read-Seal $pending
        Assert-Trial ($saved.StartsWith($head,[StringComparison]::Ordinal)) 'SessionChanged'
        $token=($saved.Substring($head.Length) -split '\|')[0]
        Assert-Trial ($token -cmatch '^[0-9a-f]{32}$') 'WrongReceipt'
        $nonce=[guid]::ParseExact($token,'N')
        # Reconcile a completed PDF after a controller timeout. No resubmission.
        $reply.Checks.Reconcile=!(Test-Path -LiteralPath $printed)
    } else {
        Assert-Trial (!(Test-Path -LiteralPath $printed) -and !(Test-Path -LiteralPath $proof)) 'OrphanReceipt'
        $nonce=[guid]::NewGuid()
    }
    $stamp=$head+$nonce.ToString('N')
    $file="$store\Print-$($nonce.ToString('N')).pdf"
    $plan=$stamp+'|Offline guest, matching sealed backup and empty PDF queue. One synthetic page only. '+
        'New file and transient print job. No old file at target. Verify queue, PID, PDF and session pattern. '+
        'Never delete, retry a print or overwrite. Retain the output. Recover disposable disk from the host checkpoint if needed.'
    if(!$repeat){
        Assert-Trial (!(Test-Path -LiteralPath $file)) 'ExistingOutput'
        Assert-Isolated
        Save-Seal $pending $plan
        Assert-Queue $true
        Assert-Isolated
        $reply.Stage='PrintDocument'
        $status=[KernAid.RC10.PrintPageV1]::PrintOnce($CaseId,$nonce,($Pass -eq 'AfterRestart'),[guid]$interfaceId)
        Assert-Trial ($status -ceq 'Sent') $status
        $reply.Checks.PrintSubmitted=$true
        $wait=[Diagnostics.Stopwatch]::StartNew()
        $reply.Stage='WaitForPdf'
        do {
            Assert-Isolated
            $ready=$false
            if(Test-Path -LiteralPath $file){
                Assert-PlainPath $file $false
                try {
                    $probe=[IO.File]::Open($file,'Open','Read','None')
                    try { $ready=$probe.Length -gt 512 } finally {$probe.Dispose()}
                } catch [IO.IOException] {}
            }
            Assert-PlainPath 'C:\Windows\System32\spool\PRINTERS' $true
            if($ready -and @(Get-PrintJob -PrinterName $printer -ErrorAction Stop).Count -eq 0){break}
            Assert-Trial ($wait.Elapsed.TotalSeconds -lt 15) 'OutputTimeout'
            Start-Sleep -Milliseconds 400
        }while($true)
    }
    $reply.Stage='ReadPdf'
    Assert-Trial ((Read-Seal $pending) -ceq $plan) 'IntentChanged'
    Assert-PlainPath $file $false
    Assert-Trial ((Get-Item -LiteralPath $file).Length -le 4MB) 'PdfTooLarge'
    $bytes=[IO.File]::ReadAllBytes($file)
    $hash=Get-TrialHash $bytes
    $binding=$stamp+'|'+$hash
    if(!$repeat){Save-Seal $printed $binding}
    if(Test-Path -LiteralPath $printed){Assert-Trial ((Read-Seal $printed) -ceq $binding) 'PdfChanged'}
    Assert-Queue $true
    Test-Page $bytes
    $fresh=@(Get-VerifiedPair)
    Assert-Trial ($pair[0].ProcessId -eq $fresh[0].ProcessId -and $pair[1].ProcessId -eq $fresh[1].ProcessId) 'ProcessRestarted'
    $reply.Checks.SpoolerPID=$fresh[0].ProcessId
    $reply.Checks.SearchPID=$fresh[1].ProcessId
    $reply.Stage='Proof'
    Assert-PlainPath $file $false
    Assert-Trial ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ceq $hash) 'PdfChanged'
    if(!(Test-Path -LiteralPath $printed)){Save-Seal $printed $binding}
    Assert-Trial ((Read-Seal $printed) -ceq $binding) 'PdfChanged'
    if(!(Test-Path -LiteralPath $proof)){Save-Seal $proof $binding}
    Assert-Trial ((Read-Seal $proof) -ceq $binding) 'ProofChanged'
    $reply.Checks.PdfVerified=$true
    $reply.Checks.PhysicalPrint=$false
}
$mutex=$null
$held=$false
$watch=[Diagnostics.Stopwatch]::StartNew()
try {
    Assert-Guest
    $mutex=[Threading.Mutex]::new($false,'Global\KernAid-RC10-ServiceTrial-v1')
    $held=$mutex.WaitOne(0)
    Assert-Trial $held 'ConcurrentTrial'
    Add-Type -AssemblyName System.Security
    Add-Type -AssemblyName System.ServiceProcess
    Add-Type -AssemblyName System.Drawing
    Assert-CleanState
    Assert-Isolated
    Invoke-PrintTrial
    Assert-Isolated
    $reply.Stage='Complete'
    $reply.Ok=$true
}catch{
    $reply.FailureLine=$_.InvocationInfo.ScriptLineNumber
    if(!$reply.Reason){$reply.Reason='OperationError:'+([int]$_.Exception.HResult)}
}finally{
    if($held){$mutex.ReleaseMutex()}
    if($null -ne $mutex){$mutex.Dispose()}
    $reply.Checks.ElapsedMs=$watch.ElapsedMilliseconds
}
[pscustomobject]$reply
