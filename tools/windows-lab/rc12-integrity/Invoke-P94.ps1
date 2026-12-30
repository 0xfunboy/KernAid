#requires -Version 7.2
# The signed app runs unprivileged with an actual, bounded chat request on
# this host. Only its pinned signed broker bytes and a fixed one-use ticket
# cross PowerShell Direct. Never read or copy the provider profile here.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Management.Automation.Runspaces.PSSession]$Session,
    [Parameter(Mandatory)][ValidateSet('Chat','Resume')][string]$Action,
    [Parameter(Mandatory)][guid]$CaseId,
    [Parameter(Mandatory)][guid]$CheckpointId,
    [Parameter(Mandatory)][string]$ParentVhdx,
    [Parameter(Mandatory)][string]$ParentSha256,
    [Parameter(Mandatory)][string]$BootEvidence,
    [ValidatePattern('\A[D-Z]\z')][string]$Dvd,
    [string]$Request,
    [switch]$Interactive,
    [switch]$GemRouter
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmid=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$lab='D:\ailab\KernAid-RC13-Lab'
$case=$CaseId.ToString('N')
$repo=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..").FullName
$policy='D:\ailab\TestData\KernAid-0.2.0\Roadmap\KernAid-Signing\publisher.json'
$reference="$lab\Controlled\KernAid-Windows-P94\Senza-chiave"
$pair='D:\ailab\KernAid-Windows-P94\Privata'
$keyDir="$lab\Controller"
$utf8=[Text.UTF8Encoding]::new($false,$true)
. "$PSScriptRoot\IntegrityGuards.ps1"
function Assert-KernAidPlain([string]$Path) {
    $part=Get-Item -LiteralPath $Path
    if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input'}
    if(!$part.PSIsContainer){$part=$part.Directory}
    while($part){
        if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked input directory'}
        $part=$part.Parent
    }
}
function New-KernAidPrivateFolder([string]$Path) {
    if(Test-Path -LiteralPath $Path){throw 'Use new staging and output folders'}
    Assert-KernAidPlain (Split-Path -LiteralPath $Path)
    $who=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($who)
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in $who,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')){
       $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path),$acl)
    if(!(Get-Acl -LiteralPath $Path).AreAccessRulesProtected){throw 'ACL verification failed'}
}
function Get-P94Digest([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Get-P94Seal([byte[]]$Bytes) {
    [Convert]::ToBase64String($key.SignData($Bytes,[Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1))
}
function Send-P94Frame([string]$Packet){
    $bytes=$utf8.GetBytes($Packet)
    if($bytes.Length -gt 2048 -or $process.HasExited){throw 'Closed controller session'}
    $process.StandardInput.WriteLine([Convert]::ToBase64String($bytes)+'.'+(Get-P94Seal $bytes))
    $process.StandardInput.Flush()
}
function Read-P94Frame([string]$Stage,[int]$Timeout=30000){
    $next=$process.StandardOutput.ReadLineAsync()
    if(!$next.Wait($Timeout)){throw "Timeout at chat stage $Stage"}
    $line=$next.Result
    if(!$line -or $line.Length -gt 512 -or $line -cmatch '[^A-Za-z0-9_,|]'){
        throw "Refused or invalid response at chat stage $Stage"
    }
    $line
}
function New-P94Process {
    $info=[Diagnostics.ProcessStartInfo]::new("$pair\KernAid.exe")
    $info.WorkingDirectory=$pair
    $info.ArgumentList.Add('--controlled-integrity')
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.StandardInputEncoding=$info.StandardOutputEncoding=$utf8
    $info.Environment.Clear()
    foreach($name in 'SystemRoot','WINDIR','SystemDrive','USERPROFILE','LOCALAPPDATA','APPDATA','PROGRAMDATA'){
        $value=[Environment]::GetEnvironmentVariable($name)
        if($value){$info.Environment[$name]=$value}
    }
    $info.Environment['TEMP']=$info.Environment['TMP']="$lab\tmp"
    [Diagnostics.Process]::Start($info)
}
function Assert-P94Active {
    Assert-IntegrityTarget
    if((Read-IntegrityEvidence) -cne $bootDigest -or (Assert-IntegrityBackup $false) -ine $working){throw 'Backup binding changed'}
    if($Action -eq 'Chat' -and ($process.HasExited -or $process.MainModule.FileName -ine "$pair\KernAid.exe")){throw 'Closed or invalid chat process'}
}
function Invoke-P94Guest([string]$Operation,[string]$Packet='',[string]$Signature=''){
    Assert-P94Active
    $sha=$brokerHash.ToUpperInvariant()
    $raw=Invoke-Command -Session $Session -ErrorAction Stop -ArgumentList $assembly,$sha,$Operation,$case,$Packet,$Signature -ScriptBlock {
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
        $type=[Reflection.Assembly]::Load($Bytes).GetType('KernAid.Maintenance.IntegritySession',$true)
        if($Mode -in 'VerifyOnly','ScanHealth'){$type::Diagnose($Mode,$Id)}else{$type::Service($Ticket,$Seal)}
    }
    Assert-IntegrityTarget
    if($raw -isnot [string] -or $raw.Length -gt 4096){throw 'Missing guest measurement'}
    $result=$raw|ConvertFrom-Json
    if($result.Action -cne $Operation -or $result.CaseId -cne $case -or $result.RepairRequested -isnot [bool] -or
       (Assert-IntegrityBackup $false) -ine $working){throw 'Unconfirmed target after servicing'}
    $result
}
if(!$IsWindows -or ![Environment]::Is64BitProcess -or
   [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Use an unelevated PowerShell 7 x64 session'
}
if($Action -ceq 'Chat'){
    if([bool]$Interactive -eq [bool]$Request -or $Request.Length -gt 240 -or $Request -cmatch '[\p{C}\p{Zl}\p{Zp}]'){
        throw 'Supply one explicit request or opt in to interactive chat'
    }
}elseif($Action -cne 'Resume' -or $GemRouter -or $Request -or $Interactive){throw 'Resume accepts a pending case only'}
if($Dvd -and $Dvd -cnotmatch '\A[D-Z]\z'){throw 'Invalid DVD letter'}
Assert-IntegrityTarget
$bootDigest=Read-IntegrityEvidence
$parentHash=$ParentSha256.ToLowerInvariant()
$source=if($Dvd){$Dvd}else{'-'}
$wim=if($Dvd){'45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e'}else{'-'}
$receiptDir="$lab\Prove\P94"
$prefix="$receiptDir\P94-$case"
$caseLock=$key=$ck=$process=$null
$locks=[Collections.Generic.List[IDisposable]]::new()
$consultation=$null
try{
    if(!(Test-Path -LiteralPath $receiptDir)){New-KernAidPrivateFolder $receiptDir}
    foreach($inputPath in $receiptDir,$keyDir,"$keyDir\controller.mod","$keyDir\controller.dpapi",$reference,$pair){Assert-P94File $inputPath}
    $caseLock=[IO.File]::Open("$keyDir\P94-lock",[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    foreach($dir in $pair,$reference){
        foreach($leaf in 'KernAid.exe','KernAid.Maintenance.exe'){
            $file="$dir\$leaf"
            Assert-P94File $file
            $locks.Add([IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read))
            if([Diagnostics.FileVersionInfo]::GetVersionInfo($file).FileVersion -cne '0.3.0.94'){throw 'Expected signed P94'}
        }
    }
    & "$repo\apps\portable-windows\verify-package.ps1" -Profile SignedCandidate -Folder $reference -ArtifactSigningProfile $policy|Out-Null
    $appHash=(Get-FileHash -LiteralPath "$pair\KernAid.exe").Hash.ToLowerInvariant()
    [byte[]]$assembly=[IO.File]::ReadAllBytes("$pair\KernAid.Maintenance.exe")
    $brokerHash=Get-P94Digest $assembly
    if((Get-FileHash -LiteralPath "$reference\KernAid.exe").Hash -ine $appHash -or
       (Get-FileHash -LiteralPath "$reference\KernAid.Maintenance.exe").Hash -ine $brokerHash){throw 'Unexpected application pair'}
    $blob=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$keyDir\controller.dpapi"),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    try{$ck=[Security.Cryptography.CngKey]::Import($blob,[Security.Cryptography.CngKeyBlobFormat]::GenericPrivateBlob)}
    finally{[Array]::Clear($blob,0,$blob.Length)}
    $key=[Security.Cryptography.RSACng]::new($ck)
    if($key.KeySize -ne 3072 -or (Get-P94Digest $key.ExportParameters($false).Modulus) -cne (Get-P94Digest ([IO.File]::ReadAllBytes("$keyDir\controller.mod")))){
        throw 'Controller key mismatch'
    }
    $working=Assert-IntegrityBackup $true
    $issued="$prefix-issued.json"
    if($Action -ceq 'Chat'){
        foreach($step in 'issued','preflight','RestoreHealth','Scannow','Resume','resume-issued','recovery'){
            if(Test-Path -LiteralPath "$prefix-$step.json"){throw 'Case already in use'}
        }
        $process=New-P94Process
        $ready=Read-P94Frame 'ready'
        if($ready -cnotmatch '\AReady\|([a-f0-9]{32})\z'){throw 'Missing challenge'}
        $nonce=$Matches[1]
        $question=if($Interactive){'Interactive'}else{[Convert]::ToBase64String($utf8.GetBytes($Request))}
        $mode=if($GemRouter){'GemRouter'}else{'Local'}
        $open=@('KernAid.Integrity.Open.v2',$nonce,$case,$CheckpointId.ToString('N'),$parentHash,$bootDigest,
            [DateTime]::UtcNow.Ticks,$appHash,$brokerHash,$mode,$question,$source) -join '|'
        Send-P94Frame $open
        $timeout=if($Interactive){300000}else{30000}
        $intent=Read-P94Frame 'intent' $timeout
        if($intent -cnotmatch '\AIntent\|([0-9a-f]{32})\|(ProtectedFiles|ComponentStore)\|([0-9a-f]{64})\z' -or
           $Matches[1] -cne $nonce){throw 'Invalid request identity'}
        $target=$Matches[2]
        $requestHash=$Matches[3]
        if((!$Interactive -and (Get-P94Digest $utf8.GetBytes($Request)) -cne $requestHash) -or
           ($target -ceq 'ComponentStore') -ne [bool]$Dvd){throw 'Request or Windows source mismatch'}
        $operation=if($Dvd){'RestoreHealth'}else{'Scannow'}
        $probe=if($Dvd){'ScanHealth'}else{'VerifyOnly'}
        $observed=Invoke-P94Guest $probe
        if($observed.RepairRequested -or $observed.State -cnotin 'Damaged','Healthy','Unrepairable' -or
           $observed.OutputSha256 -cnotmatch '\A[a-f0-9]{64}\z'){throw 'No trustworthy preflight'}
        Write-IntegrityMarker $observed "$prefix-preflight.json"
        $evidence=$observed.OutputSha256
        $plan=@('KernAid.Integrity.Review.v2',$operation,$target,$case,$CheckpointId.ToString('N'),$parentHash,$bootDigest,$source,
            $wim,[DateTime]::UtcNow.Ticks,'BootVerified+RecoveryVerified',$requestHash,$nonce,$appHash,$brokerHash,$evidence,$observed.State)
        $review=$plan -join '|'
        Send-P94Frame $review
        $reply=(Read-P94Frame 'review' 140000).Split('|')
        $accept=$observed.State -ceq 'Damaged'
        $verb=if($accept){'Commit'}else{'Decline'}
        if($reply.Length -ne (3+4*[int][bool]$GemRouter) -or $reply[0] -cne $verb -or $reply[1] -cne $nonce -or
           $reply[2] -cne (Get-P94Digest $utf8.GetBytes($review))){throw 'No matching chat decision'}
        if($GemRouter){
            $ids='(?:boot_proof|confirm_damage|local_source|repeat_after_boot)'
            if($reply[3] -cne '200' -or $reply[4] -cnotmatch '\A[12]\z' -or $reply[5] -cnotmatch '\A[0-9]{1,6}\z' -or
               $reply[6] -cnotmatch ("\A$ids(?:,$ids)?\z")){throw 'Invalid advisory'}
            $consultation=[ordered]@{Http=200;Attempts=[int]$reply[4];LatencyMs=[int]$reply[5];Checks=$reply[6].Split(',');Probe=$probe;State=$observed.State}
        }
    }else{
        $prior=Read-P94Marker $issued
        if($prior.Schema -cne 'KernAid.Integrity.Issued.v2' -or $prior.CaseId -cne $case -or [guid]$prior.VMId -ne $vmid -or
           [guid]$prior.CheckpointId -ne $CheckpointId -or $prior.ParentVhdx -ine $ParentVhdx -or $prior.ParentSha256 -ine $parentHash -or
           $prior.BootSha256 -cne $bootDigest -or $prior.WorkingVhdx -ine $working -or $prior.Source -cne $source -or
           $prior.Target -cnotin 'ProtectedFiles','ComponentStore' -or ($prior.Target -ceq 'ComponentStore') -ne [bool]$Dvd -or
           $prior.Action -cnotin 'Scannow','RestoreHealth' -or $prior.AppSHA256 -cne $appHash -or $prior.BrokerSHA256 -cne $brokerHash -or
           $prior.RequestSha256 -cnotmatch '\A[a-f0-9]{64}\z'){throw 'Changed resume binding'}
        $target=$prior.Target
        $requestHash=$prior.RequestSha256
        $original=Read-P94Marker "$prefix-$($prior.Action).json"
        if($original.CaseId -cne $case -or $original.Action -cne $prior.Action -or !$original.RepairRequested -or
           $original.State -cnotin 'RestartRequired','AwaitingColdBoot' -or $original.Binding -cnotmatch '\A[a-f0-9]{64}\z' -or
           $original.Target -cne $target -or $original.RequestSha256 -cne $requestHash){throw 'No valid pending verification'}
        $issued="$prefix-resume-issued.json"
        $operation='Resume'
        $accept=$true
        $evidence=$original.Binding
        $nonce=[guid]::NewGuid().ToString('N')
        $plan=@('KernAid.Integrity.Portable.v2',$operation,$target,$case,$CheckpointId.ToString('N'),$parentHash,$bootDigest,$source,
            $wim,[DateTime]::UtcNow.Ticks,'BootVerified+RecoveryVerified',$requestHash,$nonce,$appHash,$brokerHash,$evidence,'PostBoot')
    }
    $proof="$prefix-$operation.json"
    if(Test-Path -LiteralPath $proof){throw 'Already observed'}
    Assert-P94Active
    if($accept){
        $plan[0]='KernAid.Integrity.Portable.v2'
        $plan[9]=[DateTime]::UtcNow.Ticks
        $packet=$plan -join '|'
        $signature=Get-P94Seal $utf8.GetBytes($packet)
        Write-IntegrityMarker ([ordered]@{
            Schema='KernAid.Integrity.Issued.v2';Action=$operation;CaseId=$case;VMId=$vmid;Target=$target;Source=$source;WimSHA256=$wim
            CheckpointId=$CheckpointId;ParentVhdx=$ParentVhdx;ParentSha256=$parentHash;WorkingVhdx=$working
            RequestSha256=$requestHash;GemRouter=$consultation;AppSHA256=$appHash;BrokerSHA256=$brokerHash
            BootSha256=$bootDigest;Evidence=$evidence;IssuedAt=$plan[9];TicketDigest=(Get-P94Digest $utf8.GetBytes($packet))
            Preconditions='Verified cold boot and checkpoint, isolated guest, signed P94 private pair, live chat, confirmed damage'
            Risk='Servicing may replace protected files and schedule changes on reboot.'
            Validation='Probe again now and after cold boot. Retain all receipts.'
            OnFailure='Preserve guest and evidence. Verify isolated checkpoint chain before recovery.'
        }) $issued
        $result=Invoke-P94Guest $operation $packet $signature
        if($result.Target -cne $target -or $result.Binding -cnotmatch '\A[a-f0-9]{64}\z' -or
           ($operation -eq 'Resume' -and ($result.Binding -cne $original.Binding -or $result.State -cnotin 'Verified','RecoveryRequired' -or
                $result.RepairRequested -or ($result.State -ceq 'Verified') -ne [bool]$result.PostBootVerified)) -or
           ($operation -ne 'Resume' -and ($result.State -cnotin 'NoChange','AwaitingColdBoot','RestartRequired','RecoveryRequired','Interrupted' -or
                ($result.State -ceq 'NoChange') -eq $result.RepairRequested -or $result.PostBootVerified))){throw 'Unconfirmed guest outcome'}
    }else{
        $result=[pscustomobject]@{Action=$operation;CaseId=$case;State='NoChange';Before=$observed.State;Target=$target
            RepairRequested=$false;RequiresCheckpointRecovery=$false;PostBootVerified=$false}
    }
    $result|Add-Member -NotePropertyName RequestSha256 -NotePropertyValue $requestHash
    if($consultation){$result|Add-Member -NotePropertyName GemRouter -NotePropertyValue $consultation}
    Write-IntegrityMarker $result $proof
    if($Action -eq 'Chat'){
        Send-P94Frame (@('KernAid.Integrity.Outcome.v2',$nonce,$case,[DateTime]::UtcNow.Ticks,$result.State,$result.Before) -join '|')
        if((Read-P94Frame 'recorded') -cne "Recorded|$nonce|$($result.State)"){throw 'Result preserved. No chat acknowledgement.'}
        Write-IntegrityMarker ([ordered]@{Schema='KernAid.Integrity.Recorded.v2';CaseId=$case;State=$result.State;AppSHA256=$appHash
            ReceiptSHA256=(Get-FileHash -LiteralPath $proof).Hash.ToLowerInvariant()}) "$prefix-recorded.json"
    }
    $result
}finally{
    if($process){$process.StandardInput.Close();$process.Dispose()}
    if($key){$key.Dispose()}
    if($ck){$ck.Dispose()}
    foreach($lease in $locks){$lease.Dispose()}
    if($caseLock){$caseLock.Dispose()}
}
