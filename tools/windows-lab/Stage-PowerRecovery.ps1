#requires -Version 7.2
# R11 only. Replace QA temporarily with the reviewed KERNAID_RCV DVD.
# Leave the control and interrupted service DVD mounted throughout.
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Status','Mount','Restore')][string]$Mode='Status',
    [Parameter(Mandatory)][ValidateRange(11,11)][int]$Revision,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedIso,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$RecoveryHash,
    [Parameter(Mandatory)][string]$Session
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$swapRequest=$Mode
# Import the inventory, prior receipts and read-only guest checks only.
. "$PSScriptRoot\Invoke-LabPowerTrial.ps1" -Action Resume -Revision $Revision -ExpectedIso $ExpectedIso -Session $Session
$swapDir="$kit\PowerRecovery"
$swapIso="$swapDir\Recovery.iso"
$swapHash=$RecoveryHash.ToUpperInvariant()

function Read-SwapStep([ValidateSet('plan','mounted','restore','restored')][string]$Name){
    $path="$swapDir\slot2-$Name.json"
    if(!(Test-Path -LiteralPath $path)){return}
    Assert-LabPath $path
    if((Get-Item -LiteralPath $path).Length -gt 16384){throw 'Oversized recovery media receipt.'}
    [IO.File]::ReadAllText($path)
}

function Write-SwapStep([ValidateSet('plan','mounted','restore','restored')][string]$Name,[string]$Plan){
    Assert-LabPath $swapDir
    $file=[IO.File]::Open("$swapDir\slot2-$Name.json",'CreateNew','Write','None')
    try{
        $bytes=[Text.Encoding]::UTF8.GetBytes($Plan)
        $file.Write($bytes,0,$bytes.Length)
        $file.Flush($true)
    }finally{$file.Dispose()}
    if(!$Plan.Equals((Read-SwapStep $Name))){throw 'Recovery media record not confirmed.'}
}

function Get-SwapState {
    Assert-LabPath $swapIso
    if($Revision -ne 11 -or (Get-FileHash -LiteralPath $swapIso).Hash -cne $swapHash){throw 'Wrong recovery ISO.'}
    # This first observation chooses which exact, fully verified inventory
    # to require. Never write using the object from this preliminary read.
    $target=Get-PowerMachine
    $second=@(Get-VMDvdDrive -VM $target | Where-Object {$_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 2})
    if($second.Count -ne 1){throw 'Missing or ambiguous QA slot.'}
    $loaded=$swapIso.Equals($second[0].Path,[StringComparison]::OrdinalIgnoreCase)
    $tx=if($loaded){Get-RepairTransaction -RecoveryHash $swapHash}else{Get-RepairTransaction}
    if(!$tx.Mounted -or $tx.Phase -cne 'mounted' -or $tx.Slot.Path -ne $candidate -or
       $tx.SecondSlot.Path -ne $second[0].Path -or !$tx.Plan.Equals((Read-RepairRecord 'plan')) -or
       !$tx.Plan.Equals((Read-RepairRecord 'mounted'))){throw 'R11 media changed.'}

    $base=Read-PowerReceipt 'plan'
    $pending=Read-PowerReceipt 'pending'
    $boot=Read-PowerReceipt 'running'
    $info=$boot | ConvertFrom-Json
    $claim=$pending | ConvertFrom-Json
    $original=$base | ConvertFrom-Json
    if(!$Session.Equals($info.Session) -or $info.Revision -ne 11 -or $info.VMId -ne $vmId -or
       !$digest.Equals($info.MediaHash) -or !'KernAid-LAB'.Equals($info.VM) -or !'Running'.Equals($info.State) -or
       !$true.Equals($info.Offline) -or !$true.Equals($info.OffObserved) -or
       $info.BeforeTicks -ne $claim.BeforeTicks -or $info.AfterTicks -le 0 -or $info.AfterTicks -ge $info.BeforeTicks -or
       !(Get-PowerDigest $base).Equals($info.PlanHash) -or !(Get-PowerDigest $pending).Equals($info.PendingHash) -or
       !$pending.Equals((New-PowerIntent $base $claim.BeforeTicks $claim.UtcTicks)) -or
       !$pending.Equals((Read-PowerReceipt 'off')) -or !$pending.Equals((Read-PowerReceipt 'start')) -or
       !$Session.Equals($original.session) -or $original.revision -ne 11 -or
       !$tx.Plan.Equals(($original.disc | ConvertTo-Json -Compress -Depth 6)) -or
       (!$loaded -and !$base.Equals((Get-PowerTrialPlan)))){
        throw 'Power loss and subsequent offline boot not verified for this mounted revision.'
    }
    $plan=[ordered]@{
        vm=$vmId;revision=11;session=$Session;slot=2;controller=0;original=$qaDisc;originalHash=$original.disc.qaHash
        recovery=$swapIso;recoveryHash=$swapHash;repair=$candidate;repairHash=$digest;powerHash=(Get-PowerDigest $boot)
        inventoryHash=(Get-PowerDigest $tx.Plan)
        evidence="v1|$Session|INTERRUPTED|70|16383"
        risk='QA media temporarily unavailable. Close the recovery application before restoring the QA DVD.'
        preconditions='Confirmed R11 power cycle, idle mailbox, offline guest and unchanged control and repair media.'
        backup='Original QA image, SHA-256, mounted repair transaction and both original checkpoints retained.'
        validate='Verify every optical slot, disk chain, checkpoints, receipts, hashes, guest gate and offline adapter.'
        rollback='Restore only the original pinned QA DVD in controller 0 slot 2. Preserve any unknown state.'
    } | ConvertTo-Json -Compress
    $phase='new'
    $gap=$false
    foreach($name in 'plan','mounted','restore','restored'){
        $saved=Read-SwapStep $name
        if($null -eq $saved){$gap=$true;continue}
        if($gap -or !$plan.Equals($saved)){throw 'Invalid or changed recovery media record.'}
        $phase=$name
    }
    if(($loaded -and $phase -in 'new','restored') -or (!$loaded -and $phase -eq 'mounted')){
        throw 'Unexpected slot 2 media. Preserved for review.'
    }
    Assert-PowerGate
    [pscustomobject]@{Plan=$plan;Phase=$phase;Recovery=$loaded;Drive=$tx.SecondSlot}
}

function Invoke-PowerRecoverySwap {
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateSet('Status','Mount','Restore')][string]$Request)
    $state=Get-SwapState
    if($Request -ne 'Status'){
        $mount=$Request -eq 'Mount'
        $from=if($mount){'new'}else{'mounted'}
        $intent=if($mount){'plan'}else{'restore'}
        $end=if($mount){'mounted'}else{'restored'}
        $image=if($mount){$swapIso}else{$qaDisc}
        $plan=$state.Plan
        if($state.Phase -notin $from,$intent){throw 'Wrong recovery swap phase.'}
        Assert-PowerConsoleIdle
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"$Request controller 0 DVD 2 to $image")){return}
        if($state.Phase -eq $from){
            Write-SwapStep $intent $plan
            $fresh=Get-SwapState
            if(!$plan.Equals($fresh.Plan) -or $fresh.Phase -cne $intent -or $fresh.Recovery -eq $mount){
                throw 'Slot 2 changed before the media swap.'
            }
            Assert-PowerConsoleIdle
            Set-VMDvdDrive -VMDvdDrive $fresh.Drive -Path $image -Confirm:$false -ErrorAction Stop
        }
        # A retry after a lost response only rechecks the requested state.
        for($poll=0;;$poll++){
            $fresh=Get-SwapState
            if(!$plan.Equals($fresh.Plan) -or $fresh.Phase -cne $intent){throw 'Recovery media transaction changed.'}
            if($fresh.Recovery -eq $mount){break}
            if($poll -ge 5){throw 'Pending media swap. Inspect Status. Do not issue another change.'}
            Start-Sleep -Milliseconds 250
        }
        Write-SwapStep $end $plan
        $state=Get-SwapState
        if(!$plan.Equals($state.Plan) -or $state.Phase -cne $end -or $state.Recovery -ne $mount){throw 'Swap unconfirmed.'}
    }
    [pscustomobject]@{VM='KernAid-LAB';Slot=2;Recovery=$state.Recovery;Phase=$state.Phase
        Path=$state.Drive.Path;RepairHash=$digest;RecoveryHash=$swapHash;Journal=$swapDir;Connected=0}
}

if($MyInvocation.InvocationName -eq '.'){return}
$lockPath="$road\lab-kvp.lock"
Assert-LabPath $lockPath
$lease=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
try{Invoke-PowerRecoverySwap -Request $swapRequest}finally{$lease.Dispose()}
