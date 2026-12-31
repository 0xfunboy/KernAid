#requires -Version 7.2
# One foreground test DVD per revision. Close the guest test before Eject.
# The ordinary LabHost guard deliberately rejects the occupied third slot.
# Use Status here until Eject has revalidated the original LabHost state.
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Status','Mount','Eject')][string]$Mode='Status',
    [Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedIso
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\LabHost.ps1"
$number=$Revision.ToString('D2',[Globalization.CultureInfo]::InvariantCulture)
$candidate="$road\KernAid-Repair-$number.iso"
$kit="$road\Repair-$number"
$digest=$ExpectedIso.ToUpperInvariant()

# A deterministic plan also acts as the inventory of the original empty slot.
# Never take a drive, VM, destination or command from a stored record.
function Get-RepairDiscState([switch]$ExpectOff,[string]$RecoveryHash) {
    # Internal power-trial inspection only. Mount, eject and the public
    # status interface continue to require a running guest.
    $requiredState=if($ExpectOff){'Off'}else{'Running'}
    foreach($path in $kit,$checker,$candidate,$controlDisc,$qaDisc){Assert-LabPath $path}
    if((Get-FileHash -LiteralPath $checker).Hash -cne $expectedGuard -or
       (Get-FileHash -LiteralPath $candidate).Hash -cne $digest){throw 'Unexpected guard or repair DVD digest.'}
    $vm=Get-VM -Id $vmId
    if($vm.Id -ne $vmId -or $vm.Name -cne 'KernAid-LAB' -or [string]$vm.State -cne $requiredState -or
       $vm.Generation -ne 2 -or $vm.Path -ne "$root\VMs\KernAid-LAB\Config\KernAid-LAB" -or
       $vm.SnapshotFileLocation -ne "$root\VMs\KernAid-LAB\Checkpoints" -or
       $vm.SmartPagingFilePath -ne "$root\VMs\KernAid-LAB\Paging" -or
       $vm.AutomaticStartAction -ne 'Nothing' -or $vm.AutomaticCheckpointsEnabled -or
       (Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or !(Get-VMSecurity -VM $vm).TpmEnabled){
        throw 'Unexpected lab identity, state or startup policy.'
    }
    $snapshots=@(Get-VMSnapshot -VM $vm)
    if($snapshots.Count -ne 2 -or [guid]'489661fe-c7d0-4a55-9a63-ddc31323b949' -notin $snapshots.Id -or
        [guid]'87704b83-ab55-4eb9-ac8c-e5b9a37788ca' -notin $snapshots.Id){throw 'Lab checkpoints changed.'}
    $drives=@(Get-VMHardDiskDrive -VM $vm)
    if($drives.Count -ne 1 -or $drives[0].ControllerNumber -ne 0 -or $drives[0].ControllerLocation -ne 0){
        throw 'Unexpected system disk slot.'
    }
    $chain=@()
    $file=$drives[0].Path
    $disks="$root\VMs\KernAid-LAB\Disks"
    while($file){
        if($chain.Count -ge 3 -or $file -in $chain -or [IO.Path]::GetDirectoryName($file) -ne $disks){
            throw 'Unexpected lab disk chain.'
        }
        Assert-LabPath $file
        $vhd=Get-VHD -Path $file
        if($vhd.DiskIdentifier -ne '13AEC5CC-AD4C-4A23-AA88-90D931DBB429' -or $vhd.Size -ne 100GB){
            throw 'Lab disk identity changed.'
        }
        $chain+=$file
        $file=$vhd.ParentPath
    }
    if($chain.Count -ne 3 -or $chain[-1] -ne "$disks\KernAid-LAB.vhdx" -or $vhd.VhdType -ne 'Dynamic'){
        throw 'Unexpected base disk.'
    }
    $plan=[ordered]@{
        vm=$vmId; adapter=$nicId; slot=3; guard=$expectedGuard; chain=$chain
        control=$controlDisc; controlHash=(Get-FileHash -LiteralPath $controlDisc).Hash
        qa=$qaDisc; qaHash=(Get-FileHash -LiteralPath $qaDisc).Hash
        dvd=$candidate; sha256=$digest
        evidence='Operator requested a dedicated foreground repair test on KernAid-LAB.'
        risk='Read-only media become visible to the guest. The operator launches the test and approves its plan separately.'
        preconditions='Running pinned VM, offline NIC, no pending host job, exact controller and QA media. Close the foreground test before eject.'
        backup='Controller 0 slot 3 originally empty. Clean checkpoint 87704b83-ab55-4eb9-ac8c-e5b9a37788ca retained.'
        validate='Compare the requested path and SHA-256, disk chain, snapshots, slots, network and host mailbox after each change.'
        rollback='Eject only this matching DVD. Verify the empty slot with the unchanged LabHost guard. Preserve conflicts.'
    } | ConvertTo-Json -Compress
    Assert-LabIdleHost
    if((Get-LabAdapter).Connected){throw 'The lab must remain offline.'}
    $dvds=@(Get-VMDvdDrive -VM $vm | Sort-Object ControllerLocation)
    if($dvds.Count -ne 3){throw 'Expected three DVD drives.'}
    foreach($i in 0..2){
        if($dvds[$i].ControllerNumber -ne 0 -or $dvds[$i].ControllerLocation -ne ($i+1)){
            throw 'Unexpected DVD slot.'
        }
    }
    # Keep the original QA path and digest in the inventory above. Only
    # an explicit R11 recovery inspection can expect a replacement in slot 2.
    $second=$qaDisc
    if($RecoveryHash){
        if($ExpectOff -or $Revision -ne 11 -or $RecoveryHash -cnotmatch '\A[0-9A-Fa-f]{64}\z' -or
           $dvds[2].Path -ne $candidate){throw 'Unexpected recovery context.'}
        $second="$kit\PowerRecovery\Recovery.iso"
        Assert-LabPath $second
        if((Get-FileHash -LiteralPath $second).Hash -cne $RecoveryHash.ToUpperInvariant()){throw 'Recovery ISO changed.'}
    }
    if($dvds[0].Path -ne $controlDisc -or $dvds[1].Path -ne $second -or
        ($dvds[2].Path -and $dvds[2].Path -ne $candidate)){throw 'Unexpected DVD. Preserved for review.'}
    [pscustomobject]@{Plan=$plan;Slot=$dvds[2];SecondSlot=$dvds[1];Mounted=[bool]$dvds[2].Path}
}

function Read-RepairRecord([ValidateSet('plan','mounted','eject','empty')][string]$Name) {
    $path="$kit\disc-$Name.json"
    if(!(Test-Path -LiteralPath $path)){return}
    Assert-LabPath $path
    if((Get-Item -LiteralPath $path).Length -gt 16384){throw 'Oversized media record.'}
    return [IO.File]::ReadAllText($path)
}

function Write-RepairRecord([ValidateSet('plan','mounted','eject','empty')][string]$Name,[string]$Plan) {
    Assert-LabPath $kit
    $stream=[IO.File]::Open("$kit\disc-$Name.json",'CreateNew','Write','None')
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($Plan)
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
    } finally {$stream.Dispose()}
    if((Read-RepairRecord $Name) -cne $Plan){throw 'Failed to verify durable DVD record.'}
}

function Get-RepairTransaction([switch]$ExpectOff,[string]$RecoveryHash) {
    $state=Get-RepairDiscState -ExpectOff:$ExpectOff -RecoveryHash $RecoveryHash
    $phase='New'
    foreach($name in 'plan','mounted','eject','empty'){
        $saved=Read-RepairRecord $name
        if($null -eq $saved){continue}
        if($saved -cne $state.Plan -or ($name -ne 'plan' -and $phase -eq 'New') -or
           ($name -eq 'empty' -and $phase -ne 'eject')){throw 'DVD records do not match the current lab.'}
        $phase=$name
    }
    if($state.Mounted -and $phase -in 'New','empty'){throw 'Unowned DVD. Preserved for review.'}
    $state | Add-Member -NotePropertyName Phase -NotePropertyValue $phase
    return $state
}

function Confirm-RepairBoundary([string]$Plan,[string]$Phase,[bool]$Mounted) {
    $fresh=Get-RepairTransaction
    if($fresh.Plan -cne $Plan -or $fresh.Phase -cne $Phase -or $fresh.Mounted -ne $Mounted){
        throw 'Repair DVD state changed. No further changes attempted.'
    }
    return $fresh.Slot
}

function Dismount-RepairDisc([string]$Plan) {
    $current=Get-RepairTransaction
    if($current.Plan -cne $Plan -or $current.Phase -notin 'plan','mounted','eject'){throw 'No matching open DVD plan.'}
    if($current.Phase -ne 'eject'){Write-RepairRecord 'eject' $Plan}
    # Never reissue an eject after an interruption or an uncertain result.
    if($current.Mounted -and $current.Phase -ne 'eject'){
        $slot=Confirm-RepairBoundary $Plan 'eject' $true
        Set-VMDvdDrive -VMDvdDrive $slot -Path $null -Confirm:$false
    }
    # Hyper-V can briefly report the original ISO after accepting the eject.
    # Only that exact observation warrants a retry. Each read checks the
    # full inventory, hashes, idle mailbox, isolation and journal again.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    for($poll=0;;$poll++){
        $fresh=Get-RepairTransaction
        if($fresh.Plan -cne $Plan -or $fresh.Phase -cne 'eject'){throw 'Repair DVD transaction changed during ejection.'}
        if(!$fresh.Mounted){break}
        if(!$current.Mounted -or $fresh.Slot.Path -cne $current.Slot.Path){throw 'Repair DVD changed during ejection.'}
        # Two runs on the same guest kept showing the original DVD after four
        # reads. Only retry observation, never issue a second eject.
        if($poll -ge 16 -or $clock.ElapsedMilliseconds -ge 9000){throw 'Ejection not yet confirmed. Preserve the pending record and check Status.'}
        Start-Sleep -Milliseconds 250
    }
    $null=Get-LabState
    Write-RepairRecord 'empty' $Plan
}

function Invoke-RepairDisc {
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateSet('Status','Mount','Eject')][string]$Request)
    $current=Get-RepairTransaction
    $plan=$current.Plan
    if(!$current.Mounted){$null=Get-LabState}
    if($Request -eq 'Mount'){
        if($current.Mounted -or $current.Phase -ne 'New'){throw 'Expected an empty slot and unused revision.'}
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Mount KernAid-Repair-$number.iso on DVD 3")){return}
        Write-RepairRecord 'plan' $plan
        $slot=Confirm-RepairBoundary $plan 'plan' $false
        Set-VMDvdDrive -VMDvdDrive $slot -Path $candidate -Confirm:$false
        try {
            $null=Confirm-RepairBoundary $plan 'plan' $true
            Write-RepairRecord 'mounted' $plan
        } catch {
            # Only compensate after our own successful attach and with a
            # still matching plan. Never eject a replacement or touch KVP.
            Dismount-RepairDisc $plan
            throw
        }
        $current=Get-RepairTransaction
        if(!$current.Mounted -or $current.Phase -ne 'mounted'){throw 'Mount could not be verified.'}
    } elseif($Request -eq 'Eject'){
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Eject KernAid-Repair-$number.iso from DVD 3 after closing the guest test")){return}
        Dismount-RepairDisc $plan
        $current=Get-RepairTransaction
        if($current.Mounted -or $current.Phase -ne 'empty'){throw 'Ejection could not be verified.'}
    }
    [pscustomobject]@{VM='KernAid-LAB';Slot=3;Mounted=$current.Mounted;Phase=$current.Phase
        Path=$current.Slot.Path;SHA256=$digest;Connected=0;Journal=$kit}
}

if($MyInvocation.InvocationName -eq '.'){return}
$lockPath="$road\lab-kvp.lock"
Assert-LabPath $lockPath
$lease=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
try {Invoke-RepairDisc $Mode} finally {$lease.Dispose()}
