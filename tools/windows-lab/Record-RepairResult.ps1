#requires -Version 7.2
# Record a terminal reading for a single mounted disc. A finding is never
# treated as authorization to change the guest or to eject the media.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision,
      [Parameter(Mandatory)][ValidatePattern('\A[A-F0-9]{64}\z')][string]$ExpectedIso,
      [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{32}\z')][string]$Session)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Test-RepairResultIdentity($Reading,[string]$ExpectedSession) {
    return $Reading.Session -is [string] -and $Reading.Stage -is [string] -and
        $Reading.Code -is [int] -and $Reading.Flags -is [int] -and
        $ExpectedSession -cmatch '\A[a-f0-9]{32}\z' -and $ExpectedSession.Equals($Reading.Session)
}
function Test-RepairResultComplete($Reading,[string]$ExpectedSession) {
    return (Test-RepairResultIdentity $Reading $ExpectedSession) -and
        'FINISHED'.Equals($Reading.Stage) -and $Reading.Code -eq 0 -and $Reading.Flags -eq 65535
}
function Get-RepairReconciliation($Reading,[string]$ExpectedSession) {
    if(!(Test-RepairResultIdentity $Reading $ExpectedSession) -or !'RECONCILED'.Equals($Reading.Stage) -or
       $Reading.Code -notin 1,2,3 -or $Reading.Flags -ne 65535){return}
    [pscustomobject]@{ControlError=1061;FirstTrial=[bool]($Reading.Code -band 1);SecondTrial=[bool]($Reading.Code -band 2)}
}
if($MyInvocation.InvocationName -eq '.'){return}
$tag=$Revision.ToString('00')
$kit="D:\ailab\TestData\KernAid-0.2.0\Roadmap\Repair-$tag"
$path="D:\ailab\TestData\KernAid\Reports\KernAid-Repair-$tag-$Session.json"
$stage="$PSScriptRoot\Stage-RepairDisc.ps1"
$monitor="$PSScriptRoot\Read-RepairResult.ps1"
$boundary=& $stage -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
if(!$boundary.Mounted -or $boundary.Phase -cne 'mounted' -or $boundary.Connected -or $boundary.Journal -cne $kit){
    throw 'Expected the original offline mounted revision.'
}
$metadata=Get-Content -LiteralPath "$kit\media.json" -Raw|ConvertFrom-Json
$binary="KaSvc$($Session.Substring(0,12)).exe"
if($metadata.Session -cne $Session -or $metadata.Iso -cne $ExpectedIso -or $metadata.Revision -ne $Revision -or
   $metadata.Binary -cne $binary -or $metadata.Service -cne ("KernAidLabT"+$Session.Substring(0,12)) -or
   $metadata.AppHash -cne (Get-FileHash -LiteralPath "$kit\media\AvviaProva.exe").Hash -or
   $metadata.ServiceHash -ne (Get-FileHash -LiteralPath "$kit\media\$binary").Hash){throw 'Unexpected build.'}
$reading=& $monitor -Session $Session
$chat=$metadata.PSObject.Properties['Chat'] -and $metadata.Chat -eq $true
if($chat -and $metadata.ChatHash -cne (Get-FileHash -LiteralPath "$kit\media\KernAid.exe").Hash){throw 'Chat build changed.'}
if(!(Test-RepairResultIdentity $reading $Session) -or $reading.Stage -cnotin 'FAILED','CANCELLED','FINISHED','RECONCILED'){throw 'Not a terminal status.'}
$passed=Test-RepairResultComplete $reading $Session
$reconciliation=Get-RepairReconciliation $reading $Session
if($reading.Stage -ceq 'RECONCILED' -and !$reconciliation){throw 'Invalid reconciliation status.'}
$check=& $stage -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
$again=& $monitor -Session $Session
if(!$check.Mounted -or $check.Phase -cne 'mounted' -or $check.Connected -or !(Test-RepairResultIdentity $again $Session) -or
   $again.Stage -cne $reading.Stage -or $again.Code -ne $reading.Code -or $again.Flags -ne $reading.Flags){
    throw 'Guest outcome or media changed before recording.'
}
$parts=([ordered]@{
  guestChecked=1;exclusiveLock=2;intent=4;temporaryService=8;firstFault=16;firstBackup=32
  verifiedStart=64;verifiedReopen=128;verifiedUndo=256;secondFault=512;secondBackup=1024
  healthFaultInjection=2048;automaticUndo=4096;removalConfirmed=8192;imageChecked=16384
  independentRunningCheck=32768
})
$flags=[ordered]@{}
foreach($pair in $parts.GetEnumerator()){$flags[$pair.Key]=[bool]($reading.Flags -band $pair.Value)}
$record=[ordered]@{
   DateUtc=[DateTime]::UtcNow.ToString('o');VM=$boundary.VM;Revision=$Revision
   Session=$Session;MediaHash=$ExpectedIso;AppHash=$metadata.AppHash;ServiceHash=$metadata.ServiceHash
   SourceManifestHash=(Get-FileHash -LiteralPath "$kit\sources.json").Hash
   Stage=$reading.Stage;Code=$reading.Code;Flags=$reading.Flags;Checks=$flags
   GuestReportedPass=$passed;Offline=$true
   ChatTrial=[bool]$chat;ChatHash=$(if($chat){$metadata.ChatHash});ChatRemeasuredBoth=($passed -and $chat)
   GuestReportedReconciled=[bool]$reconciliation;Reconciliation=$reconciliation
   Scope='Temporary demand-start service only. No customer driver, system service or release qualification. Guest self-report.'
}
$folder=Get-Item -LiteralPath (Split-Path -Parent $path)
while($null -ne $folder){
    if($folder.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in report directory.'}
    $folder=$folder.Parent
}
$record |ConvertTo-Json -Depth 4 |Out-File -LiteralPath $path -NoClobber -Encoding utf8
[pscustomobject]@{Report=$path;Stage=$reading.Stage;Code=$reading.Code;Flags=$reading.Flags;GuestReportedPass=$passed
    GuestReportedReconciled=[bool]$reconciliation;Reconciliation=$reconciliation}
