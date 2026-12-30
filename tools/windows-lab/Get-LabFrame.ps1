#requires -Version 7.2
# Read only the pinned guest display. No VMConnect, host screen or input.
[CmdletBinding(DefaultParameterSetName='Suite')]
param(
    [Parameter(Mandatory,ParameterSetName='Repair')][ValidateRange(1,99)][int]$Revision,
    [Parameter(Mandatory,ParameterSetName='Repair')][ValidatePattern('\A[A-F0-9]{64}\z')][string]$ExpectedIso,
    [Parameter(ParameterSetName='Repair')][ValidatePattern('\A[A-F0-9]{64}\z')][string]$RecoveryHash
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repair=$PSCmdlet.ParameterSetName -eq 'Repair'
if($repair){
    . "$PSScriptRoot\Stage-RepairDisc.ps1" -Mode Status -Revision $Revision -ExpectedIso $ExpectedIso
}else{
    . "$PSScriptRoot\LabHost.ps1"
}
function Assert-OfflineFrame {
    if($repair){
        $bound=Get-RepairTransaction -RecoveryHash $RecoveryHash
        if(!$bound.Mounted -or $bound.Phase -cne 'mounted'){throw 'Expected the pinned mounted trial.'}
    }else{
        $current=Get-LabState
        if($current.State -ne 'Running' -or $current.Connected){throw 'Expected an offline running guest.'}
        Assert-LabIdleHost
    }
}
$lock="$road\lab-kvp.lock"
$destination="$road\build"
Assert-LabPath $lock
Assert-LabPath $destination
$lease=[IO.File]::Open($lock,'Open','ReadWrite','None')
try{
    Assert-OfflineFrame
    $ns='root\virtualization\v2'
    $guest=@(Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$vmId'")
    if($guest.Count -ne 1 -or $guest[0].Name -ne $vmId -or $guest[0].ElementName -cne 'KernAid-LAB' -or
       $guest[0].EnabledState -ne 2){throw 'Guest identity changed.'}
    $realized=@(Get-CimAssociatedInstance -InputObject $guest[0] -ResultClassName Msvm_VirtualSystemSettingData |
        Where-Object {$_.InstanceID -eq "Microsoft:$vmId" -and $_.VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'})
    if($realized.Count -ne 1){throw 'Expected one active console.'}
    $svc=Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService
    $w=1024
    $h=768
    $frame=Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{
        TargetSystem=$realized[0];WidthPixels=[uint16]$w;HeightPixels=[uint16]$h
    } -OperationTimeoutSec 8
    if($frame.ReturnValue -ne 0 -or $frame.ImageData.Length -ne ($w*$h*2+4)){throw 'Invalid virtual screen.'}
    $bytes=[byte[]]$frame.ImageData
    if([Array]::FindIndex[byte]($bytes,4,[Predicate[byte]]{param($value)$value -ne 0}) -lt 0){
        throw 'Black guest frame. Do not send input blindly.'
    }
    Assert-OfflineFrame
    Add-Type -AssemblyName System.Drawing
    $format=[Drawing.Imaging.PixelFormat]::Format16bppRgb565
    $bitmap=[Drawing.Bitmap]::new($w,$h,$format)
    try{
        $rect=[Drawing.Rectangle]::new(0,0,$w,$h)
        $data=$bitmap.LockBits($rect,[Drawing.Imaging.ImageLockMode]::WriteOnly,$format)
        try{
            if($data.Stride -ne $w*2){throw 'Unexpected display stride.'}
            [Runtime.InteropServices.Marshal]::Copy($bytes,4,$data.Scan0,$w*$h*2)
        }finally{$bitmap.UnlockBits($data)}
        $path=Join-Path $destination ('KernAid-Guest-'+[guid]::NewGuid().ToString('N')+'.png')
        $output=[IO.File]::Open($path,'CreateNew','Write','None')
        try{$bitmap.Save($output,[Drawing.Imaging.ImageFormat]::Png)}finally{$output.Dispose()}
        $path
    }finally{$bitmap.Dispose()}
}finally{$lease.Dispose()}
