#requires -Version 7.2
# Read-only. Never use existence of another disk or an empty directory as
# evidence that a registered chain is healthy. This is not a deletion tool.
[CmdletBinding()]
param([switch]$RC24Lab)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=if($RC24Lab){'D:\ailab\TestData\KernAid\Banco'}else{'D:\ailab\KernAid-RC21-Lab'}
$label=if($RC24Lab){'RC24'}else{'RC21'}
$vm=Get-VM -Id '5ec11988-c299-459c-a80c-d6a5723bfdc2'
if($vm.Name -cne 'KernAid-LAB' -or $vm.Generation -ne 2 -or
   $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB'){
    throw 'Unexpected Hyper-V guest'
}
function Test-LocalPath([string]$Path) {
    $file=[IO.Path]::GetFullPath($Path)
    if($file -ine $Path -or !$file.StartsWith('D:\ailab\',[StringComparison]::OrdinalIgnoreCase) -or
       $file.Substring(3).Contains(':')){throw 'Unexpected lab path'}
    while($file -ne 'D:\'){
        if(!(Test-Path -LiteralPath $file)){return $false}
        if((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){
            throw 'Linked path in lab'
        }
        $file=[IO.Path]::GetDirectoryName($file)
    }
    return $true
}
function Read-Chain([string]$Source,[string]$Start) {
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $path=$Start
    while($path){
        if(!$seen.Add($path) -or $seen.Count -gt 64){throw 'Unexpected virtual disk chain'}
        if(!(Test-LocalPath $path)){
            [pscustomobject]@{Source=$Source; Path=$path; Status='Missing'}
            return
        }
        try{$item=Get-VHD -Path $path -ErrorAction Stop}catch{
            [pscustomobject]@{Source=$Source; Path=$path; Status='Unreadable'}
            return
        }
        if($item.Path -ine $path -or ($item.VhdType -eq 'Differencing' -and !$item.ParentPath)){
            throw 'Incomplete parent identity'
        }
        [pscustomobject]@{Source=$Source; Path=$path; Status='Retain'}
        $path=$item.ParentPath
    }
}
$active=@(Get-VMHardDiskDrive -VM $vm)
if($active.Count -ne 1){throw 'Unexpected live storage'}
if($RC24Lab){
    $work="$root\Work.vhdx"
    if($active[0].Path -ine $work -or !(Test-LocalPath $work)){throw 'Missing RC24 work disk'}
    $disk=Get-VHD -Path $work -ErrorAction Stop
    if($disk.DiskIdentifier -ne 'D1B34B60-3C63-4B1B-A2E0-55DBFEE0FB76' -or $disk.ParentPath){
        throw 'Unexpected RC24 disk identity'
    }
}
$rows=@(
    Read-Chain 'Active' $active[0].Path
    foreach($snapshot in Get-VMSnapshot -VM $vm){
        $drives=@(Get-VMHardDiskDrive -VMSnapshot $snapshot)
        if($drives.Count -ne 1){throw 'Unexpected checkpoint storage'}
        Read-Chain $snapshot.Id.ToString('D') $drives[0].Path
    }
    foreach($name in 'Setup\AiAgent.dpapi.xml','Trials\Pristine.vhdx','Prove\Pristine.sha256','Work.vhdx'){
        $path=Join-Path $root $name
        $status=if((Test-LocalPath $path) -and (Test-Path -LiteralPath $path -PathType Leaf)){'Retain'}else{'Missing'}
        [pscustomobject]@{Source=$label; Path=$path; Status=$status}
    }
)
$rows
if($rows | Where-Object Status -ne 'Retain'){throw 'Lab inventory incomplete. Preserve disks and profiles.'}
