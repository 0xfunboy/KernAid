#requires -Version 5.1
# PowerShell Direct in a pinned installation of the disposable lab.
# The host must verify its offline VM, dedicated disk and fresh checkpoint before Inject.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)]
    [ValidateSet('Preflight','Inject','VerifyFault','VerifyRepair','Functional','Restore')]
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
$note="KernAid-RC10-$caseKey.txt"
$docs="$homeDir\Documents"
$sample=[Text.Encoding]::ASCII.GetBytes("KernAid RC10 test $caseKey")
$printer='Microsoft Print to PDF'
$reply=[ordered]@{
    Schema='KernAid.RC10.Services.v1'; Action=$Action; CaseId=$CaseId.ToString('D'); Ok=$false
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
        Assert-Trial ($Running -and $Action -in 'Functional','PrintTrial' -and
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
function Test-IndexedSample {
    $reply.Stage='SearchAPI'
    $uri='file:'+$docs.Replace('\','/')
    $db=[Data.OleDb.OleDbConnection]::new("Provider=Search.CollatorDSO.1;Extended Properties='Application=Windows';")
    try{
        $db.Open()
        $query=$db.CreateCommand()
        try{
            $query.CommandTimeout=8
            $query.CommandText="SELECT TOP 2 System.FileName, System.ItemUrl, System.Size FROM SYSTEMINDEX WHERE DIRECTORY='$uri' AND System.FileName='$note'"
            $rows=$query.ExecuteReader()
            try {
                $reply.Checks.QueryExecuted=$true
                if(!$rows.Read()){return $false}
                $url=[string]$rows.GetValue(1)
                Assert-Trial ($rows.GetValue(0) -eq $note -and ($url -eq "$uri/$note" -or $url -eq $uri.Replace('file:','file:///')+"/$note") -and
                    [long]$rows.GetValue(2) -eq $sample.Length -and !$rows.Read()) 'WrongIndexedSample'
                return $true
            }finally{$rows.Dispose()}
        }finally{$query.Dispose()}
    }finally{$db.Dispose()}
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
        BootUtc=$reply.BootUtc; Build=$reply.Checks.Build; Services=$Before
        Preconditions='Pinned clean offline guest and host-verified rollback checkpoint. Both automatic and running. Empty local PDF queue.'
        Risk='Printing and indexing temporarily unavailable. No deletion, policy change or reboot.'
        Action='SCM stop and disable Spooler and WSearch only. If sc.exe also clears WSearch delayed start, put its verified original DWORD back during fault setup.'
        Validation='SCM and registry readback, process and binary checks, queue and targeted Windows Search query.'
        Rollback='Restore saved startup and running state in reverse order. Preserve unknown states for checkpoint recovery.'
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $initial -Depth 7 -Compress))
    $sealed=[Security.Cryptography.ProtectedData]::Protect($bytes,$CaseId.ToByteArray(),'CurrentUser')
    Write-Exact "$store\original.bin" $sealed
    $record=Read-Backup
    Assert-Trial ($reply.BackupSHA256 -ceq (Get-TrialHash $sealed)) 'SealedBackupChanged'
    Assert-Matching $Before $record.Services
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
    Assert-Pair $record.Services 2 'Running'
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
function Invoke-Transition([ValidateSet('Spooler','WSearch')][string]$Name,[ValidateSet('Stop','Disable','Automatic','Start')][string]$Operation) {
    $reply.Stage="$Operation-$Name"
    Assert-Isolated
    $service=Get-CimInstance Win32_Service -Filter "Name='$Name'" -OperationTimeoutSec 10
    $want='Stopped'
    switch($Operation){
        'Stop' {
            Assert-Trial ($service.AcceptStop -and $service.State -eq 'Running' -and $service.StartMode -eq 'Auto') 'CannotStop'
            $result=Invoke-CimMethod -InputObject $service -MethodName StopService -OperationTimeoutSec 20
        }
        'Start' {
            Assert-Trial ($service.State -eq 'Stopped' -and $service.StartMode -eq 'Auto') 'CannotStart'
            $result=Invoke-CimMethod -InputObject $service -MethodName StartService -OperationTimeoutSec 20
            $want='Running'
        }
        default {
            # Win32_Service.ChangeStartMode can persist a localized DisplayName.
            # sc.exe with only start= leaves resource strings and unrelated fields intact.
            $mode=if($Operation -eq 'Disable'){'disabled'}elseif($Name -eq 'WSearch'){'delayed-auto'}else{'auto'}
            $from=if($Operation -eq 'Disable'){'Auto'}else{'Disabled'}
            Assert-Trial ($service.State -eq 'Stopped' -and $service.StartMode -eq $from) 'ModeChanged'
            $tool='C:\Windows\System32\sc.exe'
            Assert-PlainPath $tool $false
            $signature=Get-AuthenticodeSignature -LiteralPath $tool
            Assert-Trial ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)') 'UnexpectedSc'
            & $tool config $Name start= $mode | Out-Null
            $result=[pscustomobject]@{ReturnValue=$LASTEXITCODE}
        }
    }
    Assert-Trial ($null -ne $result.ReturnValue -and $result.ReturnValue -eq 0) "SCM-$($result.ReturnValue)"
    $ctl=[ServiceProcess.ServiceController]::new($Name)
    try{$ctl.WaitForStatus($want,[TimeSpan]::FromSeconds(25))}finally{$ctl.Dispose()}
}
function Restore-Pair {
    $original=Read-Backup
    Assert-Trial (Test-Phase 'pending') 'NoPendingTrial'
    $pair=@(Get-Pair)
    Assert-Matching $pair $original.Services
    Assert-Queue ($pair[0].State -eq 'Running')
    for($i=0;$i -lt 2;$i++){
        $s=$pair[$i]
        $owned=Test-Phase "begin-$($names[$i])"
        Assert-Trial (($s.Start -eq 2 -and $s.State -eq 'Running') -or
            ($owned -and $s.Start -in 2,4 -and $s.State -eq 'Stopped')) 'UnownedState'
    }
    if(Test-Phase 'restored'){
        Assert-Pair $pair 2 'Running'
        $reply.Restored=$true
        return
    }
    if(!(Test-Phase 'restoring')){Write-Phase 'restoring'}
    foreach($i in 1,0) {
        $pair=@(Get-Pair)
        Assert-Matching $pair $original.Services
        $name=$names[$i]
        if($pair[$i].State -eq 'Running'){Assert-Trial ($pair[$i].Start -eq 2) 'UnknownRestoration';continue}
        Assert-Trial (Test-Phase "begin-$name") 'UnownedStop'
        if($pair[$i].Start -eq 4){
            Assert-Trial (Test-Phase "disable-$name") 'UnownedDisable'
            Invoke-Transition $name 'Automatic'
            $pair=@(Get-Pair)
            Assert-Matching $pair $original.Services
        }
        Assert-Trial ($pair[$i].Start -eq 2 -and $pair[$i].State -eq 'Stopped') 'CannotResume'
        Invoke-Transition $name 'Start'
    }
    $pair=@(Get-Pair)
    Assert-Matching $pair $original.Services
    Assert-Pair $pair 2 'Running'
    Assert-Queue $true
    Write-Phase 'restored'
    $reply.Restored=$true
}
function New-TrialSample {
    if(!(Test-Path -LiteralPath $docs)){[void][IO.Directory]::CreateDirectory($docs)}
    Write-Exact "$docs\$note" $sample
}
function Set-TrialDelay {
    $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\WSearch',$true)
    try{
        Assert-Trial ($key.GetValueKind('DelayedAutoStart') -eq 'DWord' -and
            $key.GetValue('Start') -eq 4 -and $key.GetValue('DelayedAutoStart') -eq 0) 'DelayChanged'
        $key.SetValue('DelayedAutoStart',1,[Microsoft.Win32.RegistryValueKind]::DWord)
        $key.Flush()
        Assert-Trial ($key.GetValue('DelayedAutoStart') -eq 1) 'DelayMismatch'
    }finally{$key.Dispose()}
}
# Windows sc.exe may also clear DelayedAutoStart on disable. The fixture
# represents an isolated Start corruption, so preserve the original delay
# only when the entire transition is owned and independently verified.
function Preserve-TrialDelay($Pair,$Original) {
    $s=$Pair[1]
    if($s.DelayedAutoStart -eq 1){return}
    $reply.Stage='PreserveDelay'
    Assert-Isolated
    Assert-Trial ((Test-Phase 'pending') -and (Test-Phase 'disable-WSearch') -and
        !(Test-Phase 'injected') -and !(Test-Phase 'restoring') -and
        $Original[1].Name -ceq 'WSearch' -and $Original[1].DelayedAutoStart -eq 1 -and
        $s.Start -eq 4 -and $s.State -eq 'Stopped' -and $s.DelayedAutoStart -eq 0) 'UnknownDelay'
    $expected=$s.PSObject.Copy()
    $expected.DelayedAutoStart=1
    Assert-Matching @($Pair[0],$expected) $Original
    Write-Phase 'preserve-delay'
    Set-TrialDelay
    $reply.Checks.PreservedSearchDelay=$true
}
function Invoke-Fault($Before) {
    Assert-Pair $Before 2 'Running'
    Assert-Trial ($Before[0].CanStop -and $Before[1].CanStop) 'NotStoppable'
    Assert-Queue $true
    Assert-Trial (!(Test-Path -LiteralPath "$docs\$note")) 'ExistingSample'
    $record=New-Backup $Before
    New-TrialSample
    Write-Phase 'pending'
    try {
        for($i=0;$i -lt 2;$i++) {
            $name=$names[$i]
            $pair=@(Get-Pair)
            Assert-Matching $pair $record.Services
            Assert-Queue ($i -eq 0)
            Assert-Trial ($pair[$i].ProcessId -eq $Before[$i].ProcessId -and $pair[$i].CanStop) 'InstanceChanged'
            Write-Phase "begin-$name"
            Invoke-Transition $name 'Stop'
            $pair=@(Get-Pair)
            Assert-Matching $pair $record.Services
            Assert-Queue $false
            Write-Phase "disable-$name"
            Invoke-Transition $name 'Disable'
            $pair=@(Get-Pair)
            if($i -eq 1){
                Preserve-TrialDelay $pair $record.Services
                $pair=@(Get-Pair)
            }
            Assert-Matching $pair $record.Services
            Assert-Trial ($pair[$i].State -eq 'Stopped' -and $pair[$i].Start -eq 4) 'FaultNotObserved'
        }
        Assert-Pair $pair 4 'Stopped'
        Assert-Isolated
        Write-Phase 'injected'
    }catch{
        $failed=$reply.Stage
        $cause=$reply.Reason
        $reply.Checks.RollbackAttempted=$true
        $reply.Reason=''
        try {Restore-Pair} catch {$reply.Checks.InjectionFailure=$failed;throw}
        $reply.Stage=$failed
        $reply.Reason=if($cause){$cause}else{'InjectionRolledBack'}
        throw
    }
}
function Invoke-Observation {
    $record=Read-Backup
    Assert-Trial ((Test-Phase 'pending') -and (Test-Phase 'injected') -and
        !(Test-Phase 'restoring') -and !(Test-Phase 'restored')) 'NoIndependentTrial'
    foreach($name in $names){
        Assert-Trial ((Test-Phase "begin-$name") -and (Test-Phase "disable-$name")) 'MissingServiceReceipt'
    }
    $pair=@(Get-Pair)
    Assert-Matching $pair $record.Services
    if($Action -eq 'VerifyFault'){
        Assert-Pair $pair 4 'Stopped'
        Assert-Queue $false
        return
    }
    $reply.Stage='Reboot'
    Assert-Trial ($reply.BootUtc -cne $record.BootUtc) 'NewBootRequired'
    $reply.Stage='Running'
    Assert-Pair $pair 2 'Running'
    Assert-Queue $true
    if($Action -eq 'Functional'){
        Assert-PlainPath "$docs\$note" $false
        Assert-Trial ((Get-FileHash -LiteralPath "$docs\$note" -Algorithm SHA256).Hash -ceq (Get-TrialHash $sample)) 'SampleChanged'
        $timer=[Diagnostics.Stopwatch]::StartNew()
        do {
            $found=Test-IndexedSample
            if($found -or $timer.Elapsed.TotalSeconds -ge 60){break}
            Start-Sleep -Seconds 3
        }while($true)
        $reply.Checks.IndexMatch=$found
        Assert-Trial $found 'IndexNotReady'
        $fresh=@(Get-Pair)
        Assert-Matching $fresh $record.Services
        Assert-Pair $fresh 2 'Running'
        Assert-Trial ($pair[0].ProcessId -eq $fresh[0].ProcessId -and $pair[1].ProcessId -eq $fresh[1].ProcessId) 'ProcessRestarted'
        Assert-Queue $true
    }
}

$mutex=$null
$held=$false
try {
    Assert-Guest
    $mutex=[Threading.Mutex]::new($false,'Global\KernAid-RC10-ServiceTrial-v1')
    $held=$mutex.WaitOne(0)
    Assert-Trial $held 'ConcurrentTrial'
    Add-Type -AssemblyName System.Security
    Add-Type -AssemblyName System.Data
    Add-Type -AssemblyName System.ServiceProcess
    Assert-CleanState
    Assert-Isolated
    switch($Action){
        'Preflight' {
            $pair=@(Get-Pair)
            Assert-Pair $pair 2 'Running'
            Assert-Trial ($pair[0].CanStop -and $pair[1].CanStop) 'NotStoppable'
            Assert-Queue $true
            Assert-Trial (!(Test-Path -LiteralPath $store) -and !(Test-Path -LiteralPath "$docs\$note")) 'CaseAlreadyExists'
            if(Test-Path -LiteralPath $docs){Assert-PlainPath $docs $true}
            Assert-Trial (!(Test-IndexedSample)) 'SampleAlreadyIndexed'
        }
        'Inject' {Invoke-Fault @(Get-Pair)}
        'Restore' {Restore-Pair}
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
