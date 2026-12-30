#requires -Version 7.2
# Recovery rehearsal only. No shell, mount, registration, restore over a
# running disk, guest input or authorization to perform Windows repairs.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Backup','Verify','RestoreDrill','VerifyDrill','VerifyContents')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$Run,
    [ValidatePattern('^[0-9A-F]{64}$')][string]$Approval,
    [long]$Issued
)
$taskName=$Action
. "$PSScriptRoot\LabHost.ps1"
$runId=[guid]::ParseExact($Run,'N').ToString('N')
$vault="$road\Integrity-$runId"
$lockPath="$road\lab-kvp.lock"
$operatorSid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$trusted=@($operatorSid.Value,'S-1-5-18','S-1-5-32-544')
$utf=[Text.UTF8Encoding]::new($false,$true)
$entropy=$utf.GetBytes("KernAid.Integrity.1/$vmId/$runId")
$capture="$vault\Image"
$drill="$vault\Drill"

function Get-IntegrityHash([string]$Text) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf.GetBytes($Text)))
}
function ConvertTo-IntegrityJson($Value) {
    ConvertTo-Json -InputObject $Value -Depth 10 -Compress
}
function Write-IntegrityRecord([string]$Name,$Value) {
    $buffer=$utf.GetBytes((ConvertTo-IntegrityJson $Value))
    $sealed=[Security.Cryptography.ProtectedData]::Protect($buffer,$entropy,'CurrentUser')
    $fs=[IO.File]::Open("$vault\$Name.bin",'CreateNew','Write','None')
    try { $fs.Write($sealed,0,$sealed.Length); $fs.Flush($true) } finally { $fs.Dispose() }
}
function Read-IntegrityRecord([string]$Name) {
    $path="$vault\$Name.bin"
    Assert-LabPath $path
    $item=Get-Item -LiteralPath $path -Force
    if($item.Length -gt 2MB -or $item.LinkType){throw 'Unexpected record.'}
    $clear=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$entropy,'CurrentUser')
    $record=$utf.GetString($clear) | ConvertFrom-Json
    if($record.Record -cne $Name -or $record.Run -cne $runId -or $record.VM -ne $vmId){throw 'Recovery record mismatch.'}
    return $record
}
function Assert-IntegrityDirectory([string]$Path) {
    Assert-LabPath $Path
    $acl=Get-Acl -LiteralPath $Path
    if(!$acl.AreAccessRulesProtected){throw 'Recovery root must be private.'}
    $sids=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
        Where-Object AccessControlType -eq Allow | ForEach-Object {$_.IdentityReference.Value})
    if($operatorSid.Value -notin $sids -or @($sids|Where-Object {$_ -notin $trusted}).Count){throw 'Unexpected access to the recovery root.'}
}
function New-IntegrityDirectory([string]$Path) {
    if(Test-Path -LiteralPath $Path){throw 'Use a fresh destination.'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in $trusted) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit, ObjectInherit','None','Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path),$acl)
    Assert-IntegrityDirectory $Path
    if(@([IO.Directory]::EnumerateFileSystemEntries($Path)).Count){throw 'Destination not empty.'}
}

# Normalize the identity without volatile fields such as free space and
# file sizes of the live guest. These are checked again before each write.
function Get-IntegrityTarget {
    $status=Get-LabChannelStatus (Get-LabState)
    Assert-LabIdleHost
    $vm=Get-VM -Id $vmId
    if($status.State -cne 'Running' -or $status.Connected -or $status.JobPresent -or $status.GuestResultPresent -or
       $vm.Id -ne $vmId -or $vm.Name -cne 'KernAid-LAB' -or $vm.Heartbeat -notlike 'Ok*' -or
       (Get-Process -Name vmconnect -ErrorAction SilentlyContinue)){throw 'Only the idle disconnected lab guest is eligible.'}
    $drive=@(Get-VMHardDiskDrive -VM $vm)
    if($drive.Count -ne 1 -or $drive[0].ControllerType -ne 'SCSI' -or $drive[0].ControllerLocation -ne 0){throw 'Unexpected disk target.'}
    $names=@()
    $total=0L
    $source=$drive[0].Path
    while($source) {
        if($names.Count -ge 3 -or [IO.Path]::GetDirectoryName($source) -ne "$root\VMs\KernAid-LAB\Disks"){throw 'Unexpected disk chain.'}
        Assert-LabPath $source
        $vhd=Get-VHD -Path $source
        $total+=(Get-Item -LiteralPath $source).Length
        $names+=[IO.Path]::GetFileName($source)
        $source=$vhd.ParentPath
    }
    if($names.Count -ne 3 -or $names[-1] -ne 'KernAid-LAB.vhdx'){throw 'Unrecognized VM storage.'}
    $snaps=@(Get-VMSnapshot -VM $vm)
    $media=@(Get-VMDvdDrive -VM $vm)
    foreach($snap in $snaps){$media+=@(Get-VMDvdDrive -VMSnapshot $snap)}
    foreach($iso in @($media.Path | Where-Object {$_} | Sort-Object -Unique)) {
        if(!$iso.StartsWith("$root\",[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($iso) -ne '.iso'){
            throw 'Unexpected optical source.'
        }
        Assert-LabPath $iso
        $total+=(Get-Item -LiteralPath $iso).Length
    }
    $identity=[ordered]@{
        VM=$vmId.ToString(); Name=$vm.Name; Chain=$names; Size=[long]$vhd.Size
        Snapshots=@($snaps | ForEach-Object {$_.Id.ToString()} | Sort-Object)
        Guard=$expectedGuard; Media=$status.DVD; Controller=$drive[0].Id.ToString()
    }
    return [pscustomobject]@{VM=$vm; Identity=$identity; Bytes=$total; Key=Get-IntegrityHash (ConvertTo-IntegrityJson $identity)}
}

# Do not follow links or take paths from a manifest. Build the listing from
# this private copy and compare the entire sorted result with the seal.
function Get-IntegrityTree([string]$Path) {
    Assert-IntegrityDirectory $Path
    $queue=[Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($Path)
    $result=@()
    $count=0
    while($queue.Count) {
        foreach($item in Get-ChildItem -LiteralPath $queue.Dequeue() -Force) {
            if(++$count -gt 2048 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType){
                throw 'Unexpected link or oversized export.'
            }
            if($item.PSIsContainer){$queue.Enqueue($item.FullName);continue}
            $relative=$item.FullName.Substring($Path.Length+1)
            if(!$relative.StartsWith('KernAid-LAB\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected export layout.'}
            $result+=[pscustomobject][ordered]@{File=$relative; Bytes=[long]$item.Length; Hash=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash}
        }
    }
    if(!$result.Count){throw 'No exported files.'}
    return $result | Sort-Object -Property File
}
function Test-IntegrityChain([string]$Path,$Entries,[long]$Size) {
    $folder="$Path\KernAid-LAB\Virtual Hard Disks"
    $config="KernAid-LAB\Virtual Machines\$vmId.vmcx"
    if($config -notin $Entries.File){throw 'Missing the exported machine configuration.'}
    $diskSet=@($Entries | Where-Object {[IO.Path]::GetExtension($_.File) -in '.vhdx','.avhdx'})
    if($diskSet.Count -ne 3){throw 'Expected only the three exported disk images.'}
    $parents=@{}
    foreach($item in $diskSet) {
        $pathToDisk="$Path\$($item.File)"
        if([IO.Path]::GetDirectoryName($pathToDisk) -ne $folder){throw 'Disk outside the export.'}
        $v=Get-VHD -Path $pathToDisk
        if($v.Attached -or $v.Path -ne $pathToDisk -or $v.Size -ne $Size -or $v.VhdFormat -ne 'VHDX'){throw 'Unexpected recovered disk geometry or attachment.'}
        if($v.ParentPath -and [IO.Path]::GetDirectoryName($v.ParentPath) -ne $folder){throw 'A recovered disk depends on another directory.'}
        if(($v.ParentPath -and $v.VhdType -ne 'Differencing') -or (!$v.ParentPath -and $v.VhdType -ne 'Dynamic')){throw 'Wrong disk type.'}
        $parents[$pathToDisk]=$v.ParentPath
    }
    $leaf=@($parents.Keys | Where-Object {$_ -notin $parents.Values})
    if($leaf.Count -ne 1){throw 'Incomplete or branched recovery chain.'}
    $cursor=$leaf[0]
    for($i=0;$i -lt 3;$i++) {
        if(!$cursor -or !$parents.ContainsKey($cursor)){throw 'Incomplete parent mapping.'}
        $cursor=$parents[$cursor]
    }
    if($cursor -or !(Test-VHD -Path $leaf[0])){throw 'Unusable recovered VHD chain.'}
    return [IO.Path]::GetFileName($leaf[0])
}
function Get-IntegritySnapshot([string]$Path,[long]$Size) {
    $files=@(Get-IntegrityTree $Path)
    $leaf=Test-IntegrityChain $Path $files $Size
    return [pscustomobject]@{Files=$files; Leaf=$leaf; Bytes=($files|Measure-Object -Property Bytes -Sum).Sum
        Digest=Get-IntegrityHash (ConvertTo-IntegrityJson $files)}
}
function Get-IntegrityVerified([string]$Name,[string]$Path,[long]$Size) {
    $receipt=Read-IntegrityRecord $Name
    $pending=Read-IntegrityRecord "$Name-Pending"
    $bound=$pending.Plan
    $actionName=if($Name -ceq 'Image'){'Backup'}else{'RestoreDrill'}
    if($receipt.Approval -cne $pending.Approval -or $receipt.Size -ne $Size -or
       $receipt.Approval -cne (Get-IntegrityHash (ConvertTo-IntegrityJson $bound)) -or
       $bound.Schema -ne 1 -or $bound.Id -cne $runId -or $bound.Action -cne $actionName -or
       $bound.Destination -cne $Path -or $bound.Guest.VM -ne $vmId -or
       $receipt.Digest -cne (Get-IntegrityHash (ConvertTo-IntegrityJson $receipt.Files))){
        throw 'Approval receipt mismatch.'
    }
    # Optical media and its guard rotate independently of the system disk.
    # Compare stable fields with the approved guest, even for an old export.
    foreach($field in 'Name','Chain','Size','Snapshots','Controller') {
        if((ConvertTo-IntegrityJson $bound.Guest.$field) -cne (ConvertTo-IntegrityJson $before.Identity.$field)){
            throw 'Recovery source differs from the lab.'
        }
    }
    $expected=if($Name -ceq 'Image'){Get-IntegrityHash (ConvertTo-IntegrityJson $bound.Guest)}else{$image.Digest}
    if($bound.Source -cne $expected){throw 'Recovery source receipt mismatch.'}
    $actual=Get-IntegritySnapshot $Path $Size
    if($actual.Digest -cne $receipt.Digest -or $actual.Leaf -ne $receipt.Leaf){throw 'Recovery contents have changed.'}
    return $actual
}
function Get-IntegritySummary([string]$Name,$Snapshot) {
    [pscustomobject]@{State=$Name; Run=$runId; VM=$vmId; Path=$vault; Files=$Snapshot.Files.Count; Bytes=$Snapshot.Bytes
        Digest=$Snapshot.Digest; DiskChainValidated=$true; RestoreCopyValidated=($Name -eq 'Drill')
        BootValidated=$false; SeparatePhysicalMedia=$false; ServicingAllowed=$false}
}

foreach($path in $road,$lockPath){Assert-LabPath $path}
$lease=[IO.File]::Open($lockPath,'Open','ReadWrite','None')
try {
    $before=Get-IntegrityTarget
    $size=$before.Identity.Size
    $isBackup=$taskName -eq 'Backup'
    if($isBackup) {
        if(Test-Path -LiteralPath $vault){throw 'Recovery ID already reserved.'}
        $required=2*$before.Bytes+16GB
        $baseDigest=$before.Key
    } else {
        Assert-IntegrityDirectory $vault
        $image=Get-IntegrityVerified 'Image' $capture $size
        if($taskName -eq 'Verify'){Get-IntegritySummary 'Image' $image;return}
        if($taskName -in 'VerifyDrill','VerifyContents') {
            $copy=Get-IntegrityVerified 'Drill' $drill $size
            if($copy.Digest -cne $image.Digest){throw 'Restore drill differs from backup.'}
            if($taskName -eq 'VerifyContents'){
                . "$PSScriptRoot\RecoveryContents.ps1"
                Import-IntegrityReaders
                $original=Get-IntegrityResources $capture $image
                $restored=Get-IntegrityResources $drill $copy
                if((ConvertTo-IntegrityJson $original) -cne (ConvertTo-IntegrityJson $restored)){
                    throw 'Windows recovery resources differ.'
                }
                if((Get-IntegrityTarget).Key -cne $before.Key){throw 'Lab changed during verification.'}
                $summary=Get-IntegritySummary 'Drill' $copy
                Add-Member -InputObject $summary -NotePropertyName RecoveryResources -NotePropertyValue $restored
                return $summary
            }
            Get-IntegritySummary 'Drill' $copy
            return
        }
        if(Test-Path -LiteralPath $drill){throw 'Restore destination already used.'}
        $required=$image.Bytes+8GB
        $baseDigest=$image.Digest
    }
    $free=Get-LabFreeBytes
    if($free -lt $required){throw "Insufficient space on D. Required $required bytes, available $free."}
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if(!$Issued){$Issued=$now}
    if($Issued -gt $now -or $now-$Issued -gt 900){throw 'Expired plan. Inspect a fresh preview.'}
    $name=if($isBackup){'Image'}else{'Drill'}
    $to=if($isBackup){$capture}else{$drill}
    $plan=[ordered]@{Schema=1;Action=$taskName;Id=$runId;Issued=$Issued;Guest=$before.Identity;Source=$baseDigest;Destination=$to
        Evidence='Pinned idle guest, optical media, original disk chain and two checkpoints.'
        Risk='Private system image on D. Temporary I/O load. Production export can use a temporary guest checkpoint.'
        Prerequisite='Idle isolated guest, NTFS and free space for the rehearsal. No replacement of any existing file.'
        Backup='Original guest and both checkpoints retained. Rehearsal writes only into a new private destination.'
        Validation='Verify all file hashes, machine identity, parent paths, disk geometry and Test-VHD.'
        Rollback='Leave the source in place. Preserve partial copies without issuing a success record. No disk registration or automatic boot.'}
    $digest=Get-IntegrityHash (ConvertTo-IntegrityJson $plan)
    if(!$Approval -or $WhatIfPreference) {
        [pscustomobject]@{Approval=$digest; Issued=$Issued; Run=$runId; FreeGiB=[math]::Round($free/1GB,2)
            RequiredGiB=[math]::Round($required/1GB,2); Plan=$plan}
        return
    }
    if($Approval -cne $digest){throw 'Approved plan does not match the current VM and destination.'}
    if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"$taskName to $to")){return}
    if($isBackup){New-IntegrityDirectory $vault}
    Write-IntegrityRecord "$name-Pending" ([ordered]@{Record="$name-Pending"; Run=$runId; VM=$vmId; Approval=$digest; Plan=$plan})
    $request=Read-IntegrityRecord "$name-Pending"
    if($request.Approval -cne $digest){throw 'Missing sealed request.'}
    New-IntegrityDirectory $to
    $fresh=Get-IntegrityTarget
    if($fresh.Key -cne $before.Key -or (Get-LabFreeBytes) -lt $required){throw 'Guest or available space changed.'}
    if($isBackup) {
        Export-VM -VM $fresh.VM -Path $to -CaptureLiveState CaptureDataConsistentState -Confirm:$false -ErrorAction Stop
    } else {
        foreach($entry in $image.Files) {
            $src="$capture\$($entry.File)"
            $dst="$drill\$($entry.File)"
            Assert-LabPath $src
            $dir=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst))
            Assert-LabPath $dir.FullName
            [IO.File]::Copy($src,$dst,$false)
        }
    }
    $snapshot=Get-IntegritySnapshot $to $size
    if(!$isBackup -and $snapshot.Digest -cne $image.Digest){throw 'Restore copy mismatched.'}
    if((Get-IntegrityTarget).Key -cne $before.Key){throw 'Guest identity changed.'}
    Write-IntegrityRecord $name ([ordered]@{Record=$name; Run=$runId; VM=$vmId; Approval=$digest; Size=$size
        Leaf=$snapshot.Leaf; Digest=$snapshot.Digest; Files=$snapshot.Files; Completed=[datetime]::UtcNow.ToString('o')})
    $seal=Read-IntegrityRecord $name
    if($seal.Digest -cne $snapshot.Digest){throw 'Missing image seal.'}
    Get-IntegritySummary $name $snapshot
} finally {$lease.Dispose()}
