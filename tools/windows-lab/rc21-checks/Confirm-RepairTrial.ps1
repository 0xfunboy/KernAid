#requires -Version 7.5
# Read local receipts only. Keep the two case IDs distinct, but require one
# machine, one volume, and exactly the same boots across both fault families.
[CmdletBinding()]
param([Parameter(Mandatory)][guid]$RunId,
      [ValidateSet('Initial','AfterRestart')][string]$Pass='Initial',
      [switch]$RC22Lab,
      [switch]$RC23Lab,
      [switch]$RC24Lab,
      [switch]$RC24Review)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(@($RC22Lab,$RC23Lab,$RC24Lab,$RC24Review | Where-Object IsPresent).Count -gt 1){throw 'Ambiguous lab selection'}
$root=if($RC24Lab -or $RC24Review){'D:\ailab\TestData\KernAid\Banco\Prove'}
      elseif($RC23Lab){'D:\ailab\TestData\KernAid\Laboratorio\Prove'}
      elseif($RC22Lab){'D:\ailab\KernAid-RC22-Lab\Prove'}
      else{'D:\ailab\KernAid-RC21-Lab\Prove'}
if(!(Get-Acl -LiteralPath $root).AreAccessRulesProtected -or (Get-Item -LiteralPath $root).LinkType){
    throw 'Missing private receipts'
}
$resultRoot=$root
if($RC24Review){
    # Bind the original measurements to the same two immutable inputs as
    # rc23_review_run.verify_link_receipts, never a later network sample.
    $linkPins=@{
        PreflightLinkA='89fee2bd5927497fc14399b9faac0191c51e2f08d633fdbe61f6d4eafebfa71e'
        VerifyFaultLinkA='a4c673cc7296177fda0b0fd6d9730a5d791fe751272921666a947d8597b02d10'
    }
    # The review disk starts from the same verified fault. Only its Windows
    # observations after Rescue belong to the separate review directory.
    $trials='D:\ailab\TestData\KernAid\Banco\Trials'
    $resultRoot="$trials\Review\Prove"
    foreach($path in $trials,"$trials\Review",$resultRoot){
        $folder=Get-Item -LiteralPath $path
        if(!$folder.PSIsContainer -or $folder.LinkType -or $folder.Attributes -band [IO.FileAttributes]::ReparsePoint){
            throw 'Unexpected review directory'
        }
    }
    if(!(Get-Acl -LiteralPath $resultRoot).AreAccessRulesProtected){throw 'Missing private review receipts'}
}
function Read-Receipt([string]$Name,[string]$Action,[guid]$Case) {
    $directory=if($Action -in 'VerifyRepair','PrintTrial','Functional'){$resultRoot}else{$root}
    $file=Get-Item -LiteralPath "$directory\$Name.json"
    if($file.Length -gt 65536 -or $file.LinkType){throw 'Unexpected file'}
    if($RC24Review -and $linkPins.ContainsKey($Name) -and
       (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ine $linkPins[$Name]){
        throw 'Changed network measurement'
    }
    $r=Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -DateKind String -NoEnumerate
    $schema=if($Case -eq $servicesId){'KernAid.RC10.Services.v1'}else{'KernAid.RC11.Link.v1'}
    if($r -isnot [pscustomobject] -or $r.Ok -isnot [bool] -or !$r.Ok -or $r.Reason -cne '' -or
       $r.Schema -cne $schema -or $r.GuestId -cne '06946421-77db-4b33-9942-639e7ffd9aeb' -or
       $r.Action -cne $Action -or $r.CaseId -cne $Case.ToString('D') -or $r.Stage -cne 'Complete' -or
       $r.Volume.IdHash -cnotmatch '^[A-F0-9]{64}$' -or $r.BootUtc -cnotmatch '^\d{4}-\d\d-\d\dT.+Z$' -or
       $r.Checks.Build -ne 26300 -or $r.Volume.Percent -ne 0){
        throw "Invalid $Name"
    }
    $r
}
function Assert-Seal($Family) {
    $digest=$Family[1].BackupSHA256
    if($digest -cnotmatch '^[A-F0-9]{64}$'){throw 'Missing backup'}
    foreach($receipt in $Family[2..($Family.Count-1)]){
        if($receipt.BackupSHA256 -cne $digest){throw 'Different backup'}
    }
}
function Read-Case([string]$Name) {
    $item=Get-Item -LiteralPath "$root\$Name.txt"
    if($item.LinkType -or $item.Length -gt 256){throw 'Unexpected case file'}
    [guid](Get-Content -LiteralPath $item.FullName -Raw)
}
$servicesId=Read-Case case
$linkId=Read-Case link
$suffix=if($Pass -eq 'Initial'){'A'}else{'B'}
if($servicesId -eq $linkId -or [guid]::Empty -in $servicesId,$linkId,$RunId){throw 'Invalid cases'}
$services=@(
    Read-Receipt PreflightB Preflight $servicesId
    Read-Receipt InjectB Inject $servicesId
    Read-Receipt VerifyFaultB VerifyFault $servicesId
    Read-Receipt "VerifyRepair$suffix" VerifyRepair $servicesId
    Read-Receipt "PrintTrial$suffix" PrintTrial $servicesId
    Read-Receipt "Functional$suffix" Functional $servicesId
)
$network=@(
    Read-Receipt PreflightLinkA Preflight $linkId
    Read-Receipt InjectLinkA Inject $linkId
    Read-Receipt VerifyFaultLinkA VerifyFault $linkId
    Read-Receipt "VerifyRepairLink$suffix" VerifyRepair $linkId
)
Assert-Seal $services
Assert-Seal $network
$before=$services[0].BootUtc
$after=$services[3].BootUtc
if([datetimeoffset]::Parse($before) -ge [datetimeoffset]::Parse($after)){throw 'Missing new boot'}
foreach($family in @($services,$network)){
    for($i=0;$i -lt $family.Count;$i++){
        $r=$family[$i]
        $boot=if($i -lt 3){$before}else{$after}
        if($r.BootUtc -cne $boot -or $r.Volume.IdHash -cne $services[0].Volume.IdHash -or
            $r.GuestId -cne $services[0].GuestId){throw 'Crossed disk or boot'}
    }
}
foreach($index in 0,1){
    $original=$services[0].Services[$index]
    $fault=$services[2].Services[$index]
    $fixed=$services[3].Services[$index]
    if($original.Name -cne @('Spooler','WSearch')[$index] -or
       $original.ConfigSHA256 -cnotmatch '^[A-F0-9]{64}$' -or $original.BinarySHA256 -cnotmatch '^[A-F0-9]{64}$' -or
       $original.Start -ne 2 -or $original.State -cne 'Running' -or
       $fault.Name -cne $original.Name -or $fault.Start -ne 4 -or $fault.State -cne 'Stopped' -or
       $fixed.Name -cne $original.Name -or $fixed.Start -ne 2 -or $fixed.State -cne 'Running' -or
       $fixed.ConfigSHA256 -cne $original.ConfigSHA256 -or $fixed.BinarySHA256 -cne $original.BinarySHA256 -or
       $fault.BinarySHA256 -cne $original.BinarySHA256){throw 'Service configuration mismatch'}
}
$print=$services[4].Checks
if($Pass -eq 'AfterRestart'){
    $prior=Read-Receipt PrintTrialA PrintTrial $servicesId
    if($prior.BackupSHA256 -cne $services[4].BackupSHA256 -or $prior.Volume.IdHash -cne $services[4].Volume.IdHash -or
       [datetimeoffset]::Parse($prior.BootUtc) -ge [datetimeoffset]::Parse($after) -or
       $prior.Checks.PdfSHA256 -cne $print.EarlierPage -or $print.EarlierPage -ceq $print.PdfSHA256){
        throw 'Second page not bound to prior boot'
    }
}
$find=$services[5].Checks
if($print.PdfVerified -isnot [bool] -or !$print.PdfVerified -or $print.PhysicalPrint -isnot [bool] -or
    $print.PhysicalPrint -or $print.GraphicCode -isnot [bool] -or !$print.GraphicCode -or $print.Pages -ne 1 -or
    $print.PdfBytes -lt 1 -or $print.PdfSHA256 -cnotmatch '^[A-F0-9]{64}$' -or
    $find.IndexMatch -isnot [bool] -or !$find.IndexMatch -or $find.QueueApi -isnot [bool] -or
    !$find.QueueApi -or $find.PrintJobs -ne 0){throw 'Unproven functional result'}
$nic=$network[3].Network
if($RC24Review){
    # The two original observations must support both network facts used
    # during review. A loopback proxy alone does not establish a dead end.
    foreach($i in 0,2){
        $observation=$network[$i]
        if($observation.Checks.ListenerAbsent -isnot [bool] -or !$observation.Checks.ListenerAbsent -or
           $observation.Checks.Unmanaged -isnot [bool] -or !$observation.Checks.Unmanaged){
            throw 'Unverified loopback listener state'
        }
        $problem=if($i -eq 0){0L}else{22L}
        $flags=if($i -eq 0){0L}else{1L}
        $mode=if($i -eq 0){1L}else{3L}
        if(![object]::Equals($observation.Network.NativeProblem,$problem) -or
           ![object]::Equals($observation.Network.PnpCode,$problem) -or
           ![object]::Equals($observation.WinHTTP.NativeMode,$mode) -or
           ![object]::Equals($observation.Network.ConfigFlags,$flags)){
            throw 'Unverified adapter transition'
        }
    }
}
if($network[3].Checks.NewBoot -isnot [bool] -or !$network[3].Checks.NewBoot -or
    $network[0].Network.PnpCode -ne 0 -or $network[0].Network.ConfigFlags -ne 0 -or
    $network[0].WinHTTP.Mode -cne 'DIRECT' -or $network[2].Network.PnpCode -ne 22 -or
    $network[2].Network.ConfigFlags -ne 1 -or $network[2].WinHTTP.Mode -cne 'LOOPBACK' -or
    $nic.PnpCode -ne 0 -or $nic.NativeProblem -ne 0 -or $nic.ConfigFlags -ne 0 -or
    $network[3].WinHTTP.Mode -cne 'DIRECT' -or $nic.IdentitySHA256 -cnotmatch '^[A-F0-9]{64}$' -or
    $network[0].Network.IdentitySHA256 -cne $nic.IdentitySHA256 -or
    $network[2].Network.IdentitySHA256 -cne $nic.IdentitySHA256){throw 'Link not recovered'}
$context=@($RunId.ToString('N'),$services[3].GuestId,$services[3].Volume.IdHash,$after,$services[3].Checks.Build)
[pscustomobject]@{
    RepairBinding=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($context -join '|'))))
    WindowsBuild=$services[3].Checks.Build
    NewBoot=$true
    RestoredConfiguration=$true
    GuestBackupsVerified=2
    PdfPages=$print.Pages
    PdfBytes=$print.PdfBytes
    GraphicCodeVerified=$true
    PhysicalPrint=$false
    QueueAfter=$find.PrintJobs
    FoundIndexedDocument=$true
    EthernetPnpBefore=$network[2].Network.PnpCode
    EthernetPnpAfter=$nic.PnpCode
    ProxyBefore=$network[2].WinHTTP.Mode
    ProxyAfter=$network[3].WinHTTP.Mode
}
