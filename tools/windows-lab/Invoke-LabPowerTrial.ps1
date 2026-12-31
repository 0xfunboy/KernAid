#requires -Version 7.2
# Single-use, offline power interruption for one approved KernAid-LAB DVD.
# Inspect the guest's "ready for power loss" screen before requesting Cycle.
# Resume can only start a still-off guest. It never issues another power cut.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Cycle','Resume')][string]$Action,
    [Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedIso,
    [Parameter(Mandatory)][string]$Session
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($Session -cnotmatch '\A[a-f0-9]{32}\z'){throw 'Invalid power trial session.'}
# LabHost also has a parameter named Action. Retain the explicit request.
$powerRequest=$Action
. "$PSScriptRoot\Stage-RepairDisc.ps1" -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
. "$PSScriptRoot\Record-InterruptionResult.ps1" -Revision $Revision -ExpectedIso $digest -Session $Session
$receiptBase="$root\TestData\KernAid\Reports\KernAid-Power-$Session"

function Assert-PowerConsoleIdle {
    # Query focus only. Never activate, close or send input to a window.
    $consoles=[Diagnostics.Process]::GetProcessesByName('vmconnect')
    try {
        if(!$consoles.Count){return}
        if(!('KernAidPowerFocus' -as [type])){
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class KernAidPowerFocus { [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); }'
        }
        $front=[KernAidPowerFocus]::GetForegroundWindow()
        if($front -eq [IntPtr]::Zero){throw 'Cannot determine foreground console.'}
        foreach($p in $consoles){
            if($p.MainWindowHandle -eq $front){throw 'Operator is using a VM console.'}
        }
    } finally {foreach($p in $consoles){$p.Dispose()}}
}

function Read-PowerManifest {
    if((Get-Item -LiteralPath "$kit\media.json").Length -gt 16384){throw 'Oversized manifest.'}
    [IO.File]::ReadAllText("$kit\media.json")
}
function Get-PowerTrialPlan([switch]$ExpectOff) {
    $tx=Get-RepairTransaction -ExpectOff:$ExpectOff
    if(!$tx.Mounted -or $tx.Phase -cne 'mounted' -or
       !$candidate.Equals($tx.Slot.Path,[StringComparison]::OrdinalIgnoreCase) -or
       !$tx.Plan.Equals((Read-RepairRecord 'plan')) -or !$tx.Plan.Equals((Read-RepairRecord 'mounted'))){
        throw 'Power trial requires the unchanged mounted repair DVD.'
    }
    $binary='KaSvc'+$Session.Substring(0,12)+'.exe'
    $service='KernAidLabT'+$Session.Substring(0,12)
    foreach($part in 'media.json','sources.json','media\AvviaProva.exe',"media\$binary"){Assert-LabPath "$kit\$part"}
    $media=ConvertFrom-InterruptionMedia (Read-PowerManifest)
    $app=(Get-FileHash -LiteralPath "$kit\media\AvviaProva.exe").Hash
    $svc=(Get-FileHash -LiteralPath "$kit\media\$binary").Hash
    if($media.PowerLoss -isnot [bool] -or !$media.PowerLoss -or $media.Revision -ne $Revision -or
       !$Session.Equals($media.Session) -or !$digest.Equals($media.Iso) -or
       !$candidate.Equals($media.Path) -or !$binary.Equals($media.Binary) -or !$service.Equals($media.Service) -or
       !$app.Equals($media.AppHash) -or $media.ServiceHash -isnot [string] -or
       !$svc.Equals($media.ServiceHash,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Wrong power-loss trial build.'
    }
    [ordered]@{
        version=1;session=$Session;revision=$Revision;disc=($tx.Plan | ConvertFrom-Json)
        appHash=$app;serviceHash=$svc;mediaHash=(Get-FileHash -LiteralPath "$kit\media.json").Hash
        sourcesHash=(Get-FileHash -LiteralPath "$kit\sources.json").Hash
        evidence="v1|$Session|INTERRUPTED|70|16383"
        risk='Abrupt virtual power loss can discard unsaved guest work or corrupt its disk.'
        preconditions='Approved disposable guest, idle console and mailbox, six interruptions, service removed, isolated adapter, pinned discs and checkpoints.'
        backup='Preserve both existing Hyper-V checkpoints including 87704b83-ab55-4eb9-ac8c-e5b9a37788ca.'
        validation='Observe Off then Running with new uptime and the same isolated inventory. Verify the journal separately in the guest.'
        rollback='Start only this same offline guest. Never repeat the power cut or restore a checkpoint automatically.'
    } | ConvertTo-Json -Depth 6 -Compress
}

function Get-PowerReportPath([ValidateSet('plan','pending','off','start','running')][string]$Name){
    "$receiptBase-$Name.json"
}
function Read-PowerReceipt([string]$Name) {
    $path=Get-PowerReportPath $Name
    if(!(Test-Path -LiteralPath $path)){return}
    Assert-LabPath $path
    if((Get-Item -LiteralPath $path).Length -gt 16384){throw 'Oversized power receipt.'}
    [IO.File]::ReadAllText($path)
}
function Write-PowerReceipt([string]$Name,[string]$Text) {
    $path=Get-PowerReportPath $Name
    Assert-LabPath "$root\TestData\KernAid\Reports"
    $file=[IO.File]::Open($path,'CreateNew','Write','None')
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($Text)
        $file.Write($bytes,0,$bytes.Length)
        $file.Flush($true)
    } finally {$file.Dispose()}
    if(!$Text.Equals((Read-PowerReceipt $Name))){throw 'Cannot verify power receipt.'}
}
function Get-PowerDigest([string]$Value){
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Value)))
}
function New-PowerIntent([string]$Plan,[long]$BeforeTicks,[long]$UtcTicks){
    if($BeforeTicks -le 0 -or $UtcTicks -le 0 -or $UtcTicks -gt [DateTime]::UtcNow.Ticks){throw 'Invalid power timestamp.'}
    [ordered]@{Session=$Session;PlanHash=(Get-PowerDigest $Plan);BeforeTicks=$BeforeTicks;UtcTicks=$UtcTicks} | ConvertTo-Json -Compress
}
function Assert-PowerReceipts([string]$Plan,[string]$Pending,[bool]$Off,[bool]$Start) {
    if(!$Plan.Equals((Read-PowerReceipt 'plan')) -or !$Pending.Equals((Read-PowerReceipt 'pending')) -or
       $null -ne (Read-PowerReceipt 'running')){throw 'Wrong or completed power trial.'}
    foreach($name in 'off','start'){
        $stored=Read-PowerReceipt $name
        $expected=if($name -eq 'off'){$Off}else{$Start}
        if(($expected -and !$Pending.Equals($stored)) -or (!$expected -and $null -ne $stored)){
            throw 'Unexpected power phase. Preserve the current state.'
        }
    }
}

function Read-PowerGate {
    & "$PSScriptRoot\Read-InterruptionResult.ps1" -Session $Session
}
function Assert-PowerGate {
    $r=@(Read-PowerGate)
    if($r.Count -ne 1 -or !$Session.Equals($r[0].Session) -or !'INTERRUPTED'.Equals($r[0].Stage) -or
       $r[0].Code -isnot [int] -or $r[0].Code -ne 70 -or $r[0].Flags -isnot [int] -or $r[0].Flags -ne 16383){
        throw 'Guest must be waiting for this power cut after verified service removal.'
    }
}
function Get-PowerMachine([switch]$ExpectOff,[switch]$Wait) {
    $state=if($ExpectOff){'Off'}else{'Running'}
    $transient=if($ExpectOff){'Running','Stopping'}else{'Off','Starting'}
    for($i=0;;$i++){
        $vms=@(Get-VM -Id $vmId)
        if($vms.Count -ne 1 -or $vms[0].Id -ne $vmId -or $vms[0].Name -cne 'KernAid-LAB' -or
           $vms[0].Path -ne "$root\VMs\KernAid-LAB\Config\KernAid-LAB" -or $vms[0].Uptime -isnot [TimeSpan]){
            throw 'Power trial target changed.'
        }
        $current=[string]$vms[0].State
        if($current -ceq $state -and ($ExpectOff -or $vms[0].Uptime.Ticks -gt 0)){return $vms[0]}
        if(!$Wait -or $i -ge 60 -or ($current -cne $state -and $current -cnotin $transient)){
            throw 'VM power transition unconfirmed. Do not retry the power cut.'
        }
        Start-Sleep -Milliseconds 250
    }
}

function Invoke-PowerTrial {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidateSet('Cycle','Resume')][string]$Request)
    $resume=$Request -eq 'Resume'
    $plan=Get-PowerTrialPlan -ExpectOff:$resume
    Assert-PowerConsoleIdle
    if(!$resume){
        foreach($name in 'plan','pending','off','start','running'){
            if($null -ne (Read-PowerReceipt $name)){throw 'One-use power trial already claimed.'}
        }
        Assert-PowerGate
        $before=(Get-PowerMachine).Uptime.Ticks
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Interrupt virtual power once and start offline for session $Session")){return}
        $pending=New-PowerIntent $plan $before ([DateTime]::UtcNow.Ticks)
        Write-PowerReceipt 'plan' $plan
        Write-PowerReceipt 'pending' $pending
        if(!$plan.Equals((Get-PowerTrialPlan))){throw 'Lab changed before power loss.'}
        Assert-PowerReceipts $plan $pending $false $false
        Assert-PowerGate
        $target=Get-PowerMachine
        if($target.Uptime.Ticks -lt $before){throw 'Guest restarted before power loss.'}
        Assert-PowerConsoleIdle
        Stop-VM -VM $target -TurnOff -Confirm:$false -ErrorAction Stop
        $null=Get-PowerMachine -ExpectOff -Wait
        $haveOff=$false
    } else {
        $pending=Read-PowerReceipt 'pending'
        $claim=$pending | ConvertFrom-Json
        $before=[long]$claim.BeforeTicks
        if(!$pending.Equals((New-PowerIntent $plan $before $claim.UtcTicks))){throw 'Unrecognised pending power trial.'}
        $haveOff=$null -ne (Read-PowerReceipt 'off')
        Assert-PowerReceipts $plan $pending $haveOff $false
        $null=Get-PowerMachine -ExpectOff
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Resume startup only from the verified offline Off state for session $Session")){return}
    }

    if(!$plan.Equals((Get-PowerTrialPlan -ExpectOff))){throw 'Changed lab while Off.'}
    Assert-PowerReceipts $plan $pending $haveOff $false
    if(!$haveOff){Write-PowerReceipt 'off' $pending}
    Assert-PowerConsoleIdle
    Write-PowerReceipt 'start' $pending
    if(!$plan.Equals((Get-PowerTrialPlan -ExpectOff))){throw 'Changed lab before startup.'}
    Assert-PowerReceipts $plan $pending $true $true
    $target=Get-PowerMachine -ExpectOff
    Assert-PowerConsoleIdle
    Start-VM -VM $target -Confirm:$false -ErrorAction Stop
    $null=Get-PowerMachine -Wait
    if(!$plan.Equals((Get-PowerTrialPlan))){throw 'Lab changed after startup.'}
    Assert-PowerReceipts $plan $pending $true $true
    $after=(Get-PowerMachine).Uptime.Ticks
    if($after -ge $before){throw 'Fresh uptime not established.'}
    $result=[ordered]@{
        VM='KernAid-LAB';VMId=$vmId;Revision=$Revision;Session=$Session;MediaHash=$digest;PlanHash=(Get-PowerDigest $plan)
        DateUtc=[DateTime]::UtcNow.ToString('o');PendingHash=(Get-PowerDigest $pending);Resume=$resume
        BeforeTicks=$before;AfterTicks=$after;OffObserved=$true;State='Running';Offline=$true
        Scope='Hyper-V power cycle only. Guest journal recovery must be verified separately.'
    }
    Write-PowerReceipt 'running' ($result | ConvertTo-Json -Compress)
    $result.Report=Get-PowerReportPath 'running'
    [pscustomobject]$result
}

if($MyInvocation.InvocationName -eq '.'){return}
$lockPath="$road\lab-kvp.lock"
Assert-LabPath $lockPath
Assert-LabPath "$root\TestData\KernAid\Reports"
$lease=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
try {Invoke-PowerTrial -Request $powerRequest} finally {$lease.Dispose()}
