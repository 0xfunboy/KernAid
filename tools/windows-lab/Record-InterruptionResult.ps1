#requires -Version 7.2
# Read the terminal status twice on the same isolated, mounted revision.
# A guest report cannot authorize a change or an ejection.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision,
    [Parameter(Mandatory)][ValidatePattern('\A[A-F0-9]{64}\z')][string]$ExpectedIso,
    [Parameter(Mandatory)][string]$Session
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($Session -cnotmatch '\A[a-f0-9]{32}\z'){throw 'Invalid interruption session identifier.'}
$ExpectedIso=$ExpectedIso.ToUpperInvariant()

function Test-InterruptionTerminal($Reading,[string]$ExpectedSession) {
    return $Reading.Session -is [string] -and $Reading.Stage -is [string] -and
        $Reading.Code -is [int] -and $Reading.Code -ge 0 -and $Reading.Code -le 99999 -and
        $Reading.Flags -is [int] -and $Reading.Flags -ge 0 -and $Reading.Flags -le 65535 -and
        $ExpectedSession -cmatch '\A[a-f0-9]{32}\z' -and $ExpectedSession.Equals($Reading.Session) -and
        (('FAILED'.Equals($Reading.Stage) -and $Reading.Code -gt 0) -or
         ('CANCELLED'.Equals($Reading.Stage) -and $Reading.Code -eq 2) -or
         ('FINISHED'.Equals($Reading.Stage) -and $Reading.Code -eq 0 -and $Reading.Flags -eq 65535))
}
function Test-InterruptionResultComplete($Reading,[string]$ExpectedSession) {
    return (Test-InterruptionTerminal $Reading $ExpectedSession) -and
        $Reading.Stage -ceq 'FINISHED' -and $Reading.Code -eq 0 -and $Reading.Flags -eq 65535
}
function Get-InterruptionChecks([ValidateRange(0,65535)][int]$Flags) {
    $bits=[ordered]@{
        guest=1;intent=2;created=4;pendingBeforeStart=8;splitSeal=16;applied=32
        restoringBeforeStop=64;restoringAfterStop=128;lostOwnership=256;freshProcesses=512
        verifiedBackup=1024;explicitUndo=2048;noReplay=4096;serviceRemoved=8192
        independentRead=16384;allChecksComplete=32768
    }
    $checks=[ordered]@{}
    foreach($bit in $bits.GetEnumerator()){$checks[$bit.Key]=[bool]($Flags -band $bit.Value)}
    return $checks
}
function ConvertFrom-InterruptionMedia([string]$Json) {
    # Reject duplicate fields and string or numeric substitutes for true
    # before converting the locally generated manifest to a PS object.
    if(!$Json -or $Json.Length -gt 16384){throw 'Invalid interruption manifest size.'}
    $doc=[Text.Json.JsonDocument]::Parse($Json)
    try {
        $seen=@{}
        foreach($field in $doc.RootElement.EnumerateObject()){
            if($seen.ContainsKey($field.Name)){throw 'Ambiguous interruption manifest.'}
            $seen[$field.Name]=$true
        }
        if($doc.RootElement.GetProperty('Interruption').ValueKind -ne [Text.Json.JsonValueKind]::True){
            throw 'The mounted media must be an interruption trial.'
        }
        if($seen.ContainsKey('PowerLoss') -and $doc.RootElement.GetProperty('PowerLoss').ValueKind -notin
            [Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False){throw 'Invalid power trial flag.'}
        $number=$doc.RootElement.GetProperty('Revision').GetInt32()
        if($number -lt 1 -or $number -gt 99){throw 'Invalid interruption revision.'}
    } finally {$doc.Dispose()}
    return ($Json | ConvertFrom-Json)
}
function Assert-InterruptionBoundary($Boundary,[string]$Kit,[string]$Hash) {
    if(!'KernAid-LAB'.Equals($Boundary.VM) -or $Boundary.Slot -isnot [int] -or $Boundary.Slot -ne 3 -or
       $Boundary.Mounted -isnot [bool] -or !$Boundary.Mounted -or !'mounted'.Equals($Boundary.Phase) -or
       $Boundary.Connected -isnot [int] -or $Boundary.Connected -ne 0 -or
       !$Kit.Equals($Boundary.Journal) -or !$Hash.Equals($Boundary.SHA256)){
        throw 'Expected the original offline mounted revision.'
    }
}
function Assert-InterruptionPath([string]$Path) {
    $entry=Get-Item -LiteralPath $Path
    while($null -ne $entry){
        if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in the interruption report or media path.'}
        $entry=if($entry -is [IO.DirectoryInfo]){$entry.Parent}else{$entry.Directory}
    }
}
if($MyInvocation.InvocationName -eq '.'){return}
$tag=$Revision.ToString('D2',[Globalization.CultureInfo]::InvariantCulture)
$kit="D:\ailab\TestData\KernAid-0.2.0\Roadmap\Repair-$tag"
$path="D:\ailab\TestData\KernAid\Reports\KernAid-Interruption-$tag-$Session.json"
$stage="$PSScriptRoot\Stage-RepairDisc.ps1"
$monitor="$PSScriptRoot\Read-InterruptionResult.ps1"
$boundary=& $stage -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
Assert-InterruptionBoundary $boundary $kit $ExpectedIso
$binary="KaSvc$($Session.Substring(0,12)).exe"
foreach($part in 'media.json','sources.json','media\AvviaProva.exe',"media\$binary"){
    Assert-InterruptionPath "$kit\$part"
}
if((Get-Item -LiteralPath "$kit\media.json").Length -gt 16384){throw 'Oversized interruption manifest.'}
$metadata=ConvertFrom-InterruptionMedia ([IO.File]::ReadAllText("$kit\media.json"))
if(!$Session.Equals($metadata.Session) -or !$ExpectedIso.Equals($metadata.Iso) -or $metadata.Revision -ne $Revision -or
   !$boundary.Path.Equals($metadata.Path,[StringComparison]::OrdinalIgnoreCase) -or
   !$binary.Equals($metadata.Binary) -or !("KernAidLabT"+$Session.Substring(0,12)).Equals($metadata.Service) -or
   !($metadata.AppHash -is [string]) -or !($metadata.ServiceHash -is [string]) -or
   !$metadata.AppHash.Equals((Get-FileHash -LiteralPath "$kit\media\AvviaProva.exe").Hash) -or
   !$metadata.ServiceHash.Equals((Get-FileHash -LiteralPath "$kit\media\$binary").Hash,[StringComparison]::OrdinalIgnoreCase)){
    throw 'Unexpected interruption build.'
}
$reading=& $monitor -Session $Session
if(!(Test-InterruptionTerminal $reading $Session)){throw 'Expected a terminal interruption status.'}
$check=& $stage -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
Assert-InterruptionBoundary $check $kit $ExpectedIso
$again=& $monitor -Session $Session
if(!(Test-InterruptionTerminal $again $Session) -or $again.Stage -cne $reading.Stage -or
   $again.Code -ne $reading.Code -or $again.Flags -ne $reading.Flags){throw 'Guest outcome changed before recording.'}
$passed=Test-InterruptionResultComplete $reading $Session
$power=$metadata.PSObject.Properties.Name -ccontains 'PowerLoss' -and $metadata.PowerLoss
$powerHash=$null
$assisted=Test-Path -LiteralPath "$kit\PowerRecovery"
if($passed -and $power){
    $base="D:\ailab\TestData\KernAid\Reports\KernAid-Power-$Session"
    foreach($suffix in 'running','plan','pending','off','start'){Assert-InterruptionPath "$base-$suffix.json"}
    $powerHash=(Get-FileHash -LiteralPath "$base-running.json").Hash
    $receipt=Get-Content -LiteralPath "$base-running.json" -Raw |ConvertFrom-Json
    $pending=(Get-FileHash -LiteralPath "$base-pending.json").Hash
    if(!$Session.Equals($receipt.Session) -or $receipt.Revision -ne $Revision -or
        $receipt.VMId -ne '5ec11988-c299-459c-a80c-d6a5723bfdc2' -or
        !$ExpectedIso.Equals($receipt.MediaHash) -or !$true.Equals($receipt.Offline) -or
        !$true.Equals($receipt.OffObserved) -or !'Running'.Equals($receipt.State) -or
        $receipt.AfterTicks -le 0 -or $receipt.AfterTicks -ge $receipt.BeforeTicks -or
        !(Get-FileHash -LiteralPath "$base-plan.json").Hash.Equals($receipt.PlanHash) -or
        !$pending.Equals($receipt.PendingHash) -or
        !$pending.Equals((Get-FileHash -LiteralPath "$base-off.json").Hash) -or
        !$pending.Equals((Get-FileHash -LiteralPath "$base-start.json").Hash)){
        throw 'Power cycle receipt does not match the mounted trial.'
    }
}
$record=[ordered]@{
    DateUtc=[DateTime]::UtcNow.ToString('o');VM=$boundary.VM;Revision=$Revision;Interruption=$true
    Session=$Session;MediaHash=$ExpectedIso;AppHash=$metadata.AppHash;ServiceHash=$metadata.ServiceHash
    SourceManifestHash=(Get-FileHash -LiteralPath "$kit\sources.json").Hash
    Stage=$reading.Stage;Code=$reading.Code;Flags=$reading.Flags;Checks=(Get-InterruptionChecks $reading.Flags)
    GuestReportedPass=$passed;Offline=$true
    PowerTrial=$power;PowerReceiptSHA256=$powerHash;SeparateRecovery=$assisted
    CompletedWithoutRecoveryMedia=($passed -and !$assisted)
    Scope='Windows service fixture only. Virtual power loss covers a separate cancelled journal after cleanup. No OEM driver or production qualification.'
}
Assert-InterruptionPath (Split-Path -Parent $path)
$record | ConvertTo-Json -Depth 4 | Out-File -LiteralPath $path -NoClobber -Encoding utf8
[pscustomobject]@{Report=$path;Stage=$reading.Stage;Code=$reading.Code;Flags=$reading.Flags;GuestReportedPass=$passed}
