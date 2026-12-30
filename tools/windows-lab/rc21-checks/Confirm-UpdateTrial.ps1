#requires -Version 5.1
# Pure receipt validation. Host isolation and disk identity remain the
# responsibility of the Hyper-V controller. Never connect from this file.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][object[]]$Offline,
    [Parameter(Mandatory)][object[]]$Online,
    [Parameter(Mandatory)][object[]]$VerifyOffline
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($RunId -eq [guid]::Empty){throw 'Empty trial'}
foreach($name in 'Offline','Online','VerifyOffline'){
    $answers=$PSBoundParameters[$name]
    if($answers.Count -ne 1){throw "Ambiguous $name"}
    $row=$answers[0]
    if($row.Schema -cne 'KernAid.RC21.Update.v1' -or $row.Action -cne $name -or
        $row.RunId -cne $RunId.ToString('D') -or $row.Ok -isnot [bool] -or !$row.Ok -or
        $row.Stage -cne 'Complete' -or $row.Reason -cne '' -or $row.HResult -ne 0 -or
        $row.BindingSHA256 -cnotmatch '^[0-9A-F]{64}$' -or $row.BindingSHA256 -cne $Offline[0].BindingSHA256){
        throw "Invalid $name receipt"
    }
    $c=$row.Checks
    if($c.RepairBinding -cnotmatch '^[A-F0-9]{64}$' -or $c.RepairBinding -cne $Offline[0].Checks.RepairBinding -or
        $c.PnpCode -ne 0 -or $c.ConfigFlags -ne 0 -or $c.WinHTTP -cne 'DIRECT' -or
        $c.ProxyViews -ne 2 -or $c.Unmanaged -isnot [bool] -or !$c.Unmanaged -or
        $c.Build -ne $Offline[0].Checks.Build -or $c.Build -lt 22000){
        throw "Invalid $name prerequisites"
    }
    if($name -ne 'Online'){
        if($c.Link -cnotin 'Down','LowerLayerDown' -or $c.PSObject.Properties['SearchSucceeded']){
            throw "Invalid $name network"
        }
        continue
    }
    foreach($property in 'DnsServers','SearchMs','SoftwareCount','ServerSelection','ResultCode','SearchError','WarningCount'){
        if($c.$property -isnot [int] -and $c.$property -isnot [long]){throw "Invalid $property"}
    }
    if($c.Link -cne 'Up' -or $c.DnsServers -lt 1 -or
        $c.ServerSelection -ne 2 -or $c.ResultCode -ne 2 -or $c.SearchError -ne 0 -or
        $c.WarningCount -ne 0 -or $c.SearchMs -lt 0 -or $c.SearchMs -ge 100000 -or
        $c.SoftwareCount -lt 0){throw 'Invalid Windows Update result'}
    foreach($property in 'IPv4','Gateway','Online','CallbackObserved','AutoUpgradeDisabled','SearchSucceeded',
        'SearchTimeout','AbortRequested'){
        $expected=$property -notin 'SearchTimeout','AbortRequested'
        if($c.$property -isnot [bool] -or $c.$property -ne $expected){throw "Invalid $property"}
    }
}
[pscustomobject]@{
    Schema='KernAid.RC21.UpdateSequence.v1'
    RunId=$RunId.ToString('D')
    BindingSHA256=$Offline[0].BindingSHA256
    SoftwareCount=$Online[0].Checks.SoftwareCount
    SearchMs=$Online[0].Checks.SearchMs
    Verified=$true
}
