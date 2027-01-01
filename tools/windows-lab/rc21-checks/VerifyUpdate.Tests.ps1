#requires -Version 5.1
# Synthetic inputs only. No execution of the guest entry point, WUA, network,
# registry, device inspection, lab connection, or machine-specific fixtures.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\VerifyUpdate.ps1",[ref]$null,[ref]$errors)
if($errors.Count){throw 'Payload parse error'}
foreach($name in 'Assert-Trial','Get-TrialHash','Get-TrialInterface','Test-PrivateIPv4','Test-DirectBlob','Assert-Network',
    'Get-Binding','Test-State','Test-UpdateResult','Invoke-Observation'){
    $nodes=@($ast.EndBlock.Statements|Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if($nodes.Count -ne 1){throw "Missing or ambiguous $name"}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
function Confirm-Check([bool]$Success,[string]$Label){
    if(!$Success){throw "Failed $Label"}
    $script:passed++
}
function Confirm-Refusal([scriptblock]$Operation,[string]$Reason,[int]$Queries){
    try {& $Operation}
    catch {
        if($_.Exception.Message -cne $Reason){throw}
        Confirm-Check (!$reply.Ok -and $reply.Reason -ceq $Reason -and $trial.Queries -eq $Queries) $Reason
        return
    }
    throw "Accepted $Reason"
}
function Assert-CleanState {Assert-Trial (!$trial.Pending) 'PendingMaintenance'}
function Assert-Unmanaged {Assert-Trial (!$trial.Managed) 'ManagedOrUnknown'}
function Get-AdapterIdentity {return $trial.Id}
function Get-ProxyFingerprint {return $trial.Proxy}
function Get-LabAdapter {return $trial.Adapters}
function Get-CimInstance([string]$ClassName,[string]$Filter,[int]$OperationTimeoutSec){
    if($ClassName -ne 'Win32_IP4RouteTable'){throw 'Unexpected CIM query'}
    return $trial.Route
}
function Invoke-UpdateSearch([guid]$InterfaceId){
    if($InterfaceId -ne $trial.Id){throw 'Adapter drift'}
    $trial.Queries++
    if($trial.ChangeProxy){$trial.Proxy='fresh'}
    return $trial.Observation
}
function Reset-Trial([string]$Phase){
    $script:RunId=$run
    $script:Action=$Phase
    $script:ExpectedBinding=$binding
    $script:checks=[ordered]@{Build=26300;PnpCode=0;ConfigFlags=0;WinHTTP='DIRECT';ProxyViews=2;Unmanaged=$true}
    $script:reply=[ordered]@{GuestId='fixture';BootUtc='first';Volume=@{IdHash='synthetic'}
        BindingSHA256='';Checks=$checks;Ok=$false;Reason='';Stage=''}
    $ip=[pscustomobject]@{
        UnicastAddresses=@(@{Address=[ipaddress]'172.20.0.4';IPv4Mask=[ipaddress]'255.255.255.0';DuplicateAddressDetectionState='Preferred'})
        GatewayAddresses=@(@{Address=[ipaddress]'172.20.0.1'})
        DnsAddresses=@([ipaddress]'172.20.0.1')
        Dhcp=$true
    }
    Add-Member -InputObject $ip ScriptMethod GetIPv4Properties {return @{IsDhcpEnabled=$this.Dhcp;Index=9}}
    $nic=[pscustomobject]@{Id=$adapter;NetworkInterfaceType='Ethernet';OperationalStatus='Down';Properties=$ip;Mac='00155DB27703'}
    Add-Member -InputObject $nic ScriptMethod GetPhysicalAddress {return $this.Mac}
    Add-Member -InputObject $nic ScriptMethod GetIPProperties {return $this.Properties}
    if($Phase -eq 'Online'){$nic.OperationalStatus='Up'}
    $script:trial=@{
        Id=$adapter;Adapters=@($nic);Proxy='same';ChangeProxy=$false;Pending=$false;Managed=$false;Queries=0
        Route=@{InterfaceIndex=9;NextHop='172.20.0.1'}
        Observation=@{Online=$true;ServerSelection=2;Finished=$true;CallbackObserved=$true;NoUpgrade=$true
            ElapsedMs=110;TimedOut=$false;AbortRequested=$false;Error=0;ResultCode=2;Warnings=0;Updates=0}
    }
}
function Get-TestReceipt {
    [pscustomobject]@{
        Schema='KernAid.RC21.Update.v1';Action=$Action;RunId=$RunId.ToString('D');BindingSHA256=$reply.BindingSHA256
        Ok=$reply.Ok;Reason=$reply.Reason;Stage=$reply.Stage;HResult=0;Checks=[pscustomobject]$checks
    }
}
$passed=0
$deviceId='fixture-vmbus'
$adapter=[guid]'E7E2DDCE-6724-40EC-893A-56744F752332'
$Installation='RC24'
$run=[guid]::NewGuid()
$binding=''
Reset-Trial Offline
$trial.Id=[guid]'7534D869-4F2A-4495-BEC2-A4BBFF5481E8'
$trial.Adapters[0].Id=$trial.Id
Confirm-Refusal {Invoke-Observation} 'UnexpectedInterfaceId' 0
$Installation='RC21'
Reset-Trial Offline
$trial.Id=[guid]'7534D869-4F2A-4495-BEC2-A4BBFF5481E8'
$trial.Adapters[0].Id=$trial.Id
Invoke-Observation
Confirm-Check $reply.Ok 'RC21 interface'
Reset-Trial Offline
Confirm-Refusal {Invoke-Observation} 'UnexpectedInterfaceId' 0
$Installation='RC24'
Reset-Trial Offline
Invoke-Observation
Confirm-Check ($reply.Ok -and $reply.BindingSHA256 -cmatch '^[0-9A-F]{64}$' -and !$trial.Queries) 'offline'
$binding=$reply.BindingSHA256
$first=Get-TestReceipt
foreach($count in 0,7){
    Reset-Trial Online
    $trial.Observation.Updates=$count
    Invoke-Observation
    Confirm-Check ($reply.Ok -and $reply.BindingSHA256 -ceq $binding -and $trial.Queries -eq 1 -and
        $checks.SearchSucceeded -and $checks.SoftwareCount -eq $count) 'search result'
}
$middle=Get-TestReceipt
Reset-Trial VerifyOffline
Invoke-Observation
Confirm-Check ($reply.Ok -and $reply.BindingSHA256 -ceq $binding -and !$trial.Queries) 'offline again'
$last=Get-TestReceipt
$verify="$PSScriptRoot\Confirm-UpdateTrial.ps1"
$summary=& $verify -RunId $run -Offline $first -Online $middle -VerifyOffline $last
Confirm-Check ($summary.Verified -and $summary.SoftwareCount -eq 7) 'receipt set'
foreach($alter in @(
    {$case.Online=@($case.Online,$case.Online)},
    {$case.VerifyOffline=$case.Offline},
    {$case.VerifyOffline.Checks.Link='Up'},
    {$case.Online.Checks.RepairBinding='E'*64},
    {$case.Offline.Checks.RepairBinding=''},
    {$case.Online.Checks.SearchSucceeded='true'},
    {$case.Online.Checks.CallbackObserved=$false},
    {$case.Online.Checks.ServerSelection=0},
    {$case.Online.Checks.ResultCode=3},
    {$case.Online.Checks.WarningCount=1},
    {$case.Online.Checks.AbortRequested=$true},
    {$case.Online.BindingSHA256='A'*64},
    {$case.Online.RunId=([guid]::NewGuid()).ToString('D')}
)){
    $case=[Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize(
        @{RunId=$run;Offline=$first;Online=$middle;VerifyOffline=$last},6))
    . $alter
    $refused=$false
    try {& $verify @case | Out-Null}
    catch {if($_.Exception.Message -notmatch '^(Ambiguous|Invalid) '){throw};$refused=$true}
    Confirm-Check $refused 'invalid receipt rejected'
}
$bad=@{
    Online=$false;ServerSelection=1;Finished=$false;CallbackObserved=$false;NoUpgrade=$false
    Error=-1;ResultCode=3;Warnings=1;Updates=-1;ElapsedMs=100000;AbortRequested=$true;TimedOut=$true
}
foreach($field in $bad.Keys){
    Reset-Trial Online
    $trial.Observation[$field]=$bad[$field]
    $reason=if($field -eq 'TimedOut'){'UpdateSearchTimeout'}else{'UpdateSearchIncomplete'}
    Confirm-Refusal {Invoke-Observation} $reason 1
}
Reset-Trial Online
$trial.ChangeProxy=$true
Confirm-Refusal {Invoke-Observation} 'StateDrift' 1
Reset-Trial Online
$trial.Id=[guid]::NewGuid()
$trial.Adapters[0].Id=$trial.Id
Confirm-Refusal {Invoke-Observation} 'UnexpectedInterfaceId' 0
foreach($alter in @({$RunId=[guid]::NewGuid()},{ $reply.BootUtc='another' },{$reply.Volume.IdHash='different'},
    {$trial.Proxy='different'})){
    Reset-Trial Online
    . $alter
    Confirm-Refusal {Invoke-Observation} 'StateDrift' 0
}
Reset-Trial Online
$ExpectedBinding=''
Confirm-Refusal {Invoke-Observation} 'MissingBinding' 0
Reset-Trial VerifyOffline
$trial.Adapters[0].OperationalStatus='Up'
Confirm-Refusal {Invoke-Observation} 'NetworkNotIsolated' 0
Reset-Trial Online
$trial.Managed=$true
Confirm-Refusal {Invoke-Observation} 'ManagedOrUnknown' 0
Reset-Trial Online
$trial.Pending=$true
Confirm-Refusal {Invoke-Observation} 'PendingMaintenance' 0
Reset-Trial Online
$trial.Adapters[0].OperationalStatus='Down'
Confirm-Refusal {Invoke-Observation} 'NotConnected' 0
Reset-Trial Online
$trial.Adapters+=$trial.Adapters[0]
Confirm-Refusal {Invoke-Observation} 'UnexpectedAdapter' 0
Reset-Trial Online
$trial.Adapters[0].Mac='00155DB27704'
Confirm-Refusal {Invoke-Observation} 'UnexpectedAdapter' 0
Reset-Trial Online
$trial.Adapters[0].Properties.Dhcp=$false
Confirm-Refusal {Invoke-Observation} 'NoDhcpIPv4' 0
Reset-Trial Online
$trial.Adapters[0].Properties.GatewayAddresses[0].Address=[ipaddress]'172.20.1.1'
Confirm-Refusal {Invoke-Observation} 'GatewaySubnet' 0
Reset-Trial Online
$trial.Route.InterfaceIndex=10
Confirm-Refusal {Invoke-Observation} 'UnexpectedDefaultRoute' 0
Reset-Trial Online
$trial.Adapters[0].Properties.DnsAddresses=@([ipaddress]'127.0.0.1')
Confirm-Refusal {Invoke-Observation} 'NoDns' 0
$direct=[byte[]]::new(32)
$direct[0]=24
$direct[8]=1
Confirm-Check (Test-DirectBlob $direct) 'direct WinHTTP'
foreach($i in 0,4,8,12,31){
    $blob=$direct.Clone()
    $blob[$i]+=2
    Confirm-Check (!(Test-DirectBlob $blob)) 'unexpected WinHTTP'
}
"PASS $passed RC21/RC24 synthetic checks. No machine or live search."
