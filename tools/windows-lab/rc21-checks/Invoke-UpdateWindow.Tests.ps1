#requires -Version 7.5
# Import just the offline guard and adapter check. Every machine or path
# inspection is mocked except hashing the repository scripts themselves.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$file=Join-Path $PSScriptRoot 'Invoke-UpdateWindow.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Controller parse error'}
foreach($name in 'Get-BenchSelection','Get-BenchNic','Assert-BenchOffline'){
    $nodes=@($ast.EndBlock.Statements|Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if($nodes.Count -ne 1){throw "Missing or ambiguous $name"}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$scriptFile=Join-Path $PSScriptRoot 'VerifyUpdate.ps1'
$validator=Join-Path $PSScriptRoot 'Confirm-UpdateTrial.ps1'
foreach($name in 'Confirm-RC24Series.ps1','Confirm-RC24Review.ps1','Confirm-RepairTrial.ps1'){
    $pin=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name)).Hash
    if(!$ast.Extent.Text.Contains("'$pin'")){throw "Stale pin for $name"}
}
$rc24=$true
$review=$false
$RunId=[guid]::NewGuid()
$root='D:\ailab\TestData\KernAid\Banco'
$bank=$root
$disk="$root\Work.vhdx"
$diskId='D1B34B60-3C63-4B1B-A2E0-55DBFEE0FB76'
$vmId=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$nicId="Microsoft:$vmId\FA221343-9700-4E9F-9B05-12C8E2886000"
$Guest=@{VMId=$vmId;State='Opened'}
$HostLock=@{CanWrite=$true;Name='D:\ailab\TestData\KernAid-0.2.0\Roadmap\lab-kvp.lock'}
function Get-Process($Name){if($fixture.Console){'present'}}
function Get-VM($Id){
    if($Id -ne $vmId){throw 'Wrong VM'}
    $fixture.Reads++
    $snapshot=$fixture.Guest.Clone()
    $snapshot.Nic=$fixture.Nic.Clone()
    $snapshot
}
function Get-VMNetworkAdapter($VM){$VM.Nic}
function Get-VMHardDiskDrive($VM){$fixture.Drive}
function Get-VHD($Path){if($Path -ine $disk){throw 'Wrong VHDX'};$fixture.Vhd}
function Get-VMDvdDrive($VM){[pscustomobject]@{Path=$fixture.Dvd}}
function Get-Acl($LiteralPath){@{AreAccessRulesProtected=$fixture.Protected}}
function Get-Item($LiteralPath){
    if($LiteralPath -like '*.xml'){
        if($LiteralPath -ine "$bank\Setup\AiAgent.dpapi.xml"){throw 'Wrong profile'}
        $fixture.ProfileSeen=$true
    }
    @{Attributes=if($LiteralPath -eq $fixture.Link){[IO.FileAttributes]::ReparsePoint}else{[IO.FileAttributes]::Normal}
      LinkType=$null;Length=$fixture.Bytes;PSIsContainer=$false}
}
function New-Fixture {
    @{
        Console=$false;Protected=$true;Dvd=$null;Link=$null;ProfileSeen=$false;Bytes=128;Reads=0
        Guest=@{Id=$vmId;Name='KernAid-LAB';State='Running';Heartbeat='Ok';Generation=2;MemoryStartup=4GB
            Path='D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB';AutomaticCheckpointsEnabled=$false}
        Nic=@{Id=$nicId;MacAddress='00155DB27703';SwitchName=''}
        Drive=@{Path=$disk;ControllerNumber=0;ControllerLocation=0;ControllerType='SCSI'}
        Vhd=@{Path=$disk;ParentPath='';Attached=$true;DiskIdentifier=$diskId}
    }
}
$fixture=New-Fixture
Assert-BenchOffline
if(!$fixture.ProfileSeen){throw 'Missing profile check'}
$fixture.Guest.MemoryStartup=8GB
Assert-BenchOffline
$before=$fixture.Reads
foreach($state in '','Default Switch',''){
    $fixture.Nic.SwitchName=$state
    if((Get-BenchNic).SwitchName -cne $state){throw 'Stale NIC attachment'}
}
if($fixture.Reads -ne ($before+3)){throw 'Missing per-observation VM refresh'}
$tests=@(
    {$fixture.Bytes=0},
    {$fixture.Console=$true},
    {$fixture.Link="$root\Setup\AiAgent.dpapi.xml"},
    {$fixture.Link='D:\ailab\TestData\KernAid'},
    {$fixture.Guest.MemoryStartup=2GB},
    {$fixture.Guest.Id=[guid]::NewGuid()},
    {$fixture.Guest.AutomaticCheckpointsEnabled=$true},
    {$fixture.Protected=$false},
    {$fixture.Nic.SwitchName='Unexpected'},
    {$fixture.Nic.MacAddress='000000000000'},
    {$fixture.Drive.ControllerLocation=1},
    {$fixture.Vhd.DiskIdentifier='68BFADF9-F6B6-4ED1-88AA-1CDAB2835E42'},
    {$fixture.Vhd.ParentPath='unexpected'},
    {$fixture.Dvd='unexpected'}
)
foreach($test in $tests){
    $fixture=New-Fixture
    & $test
    try{Assert-BenchOffline}catch{continue}
    throw "Accepted unexpected RC24 configuration $test"
}
"PASS RC24 offline guard, script pins, 4 and 8 GiB and $($tests.Count) rejected configurations."
foreach($name in 'RC22EvidenceSHA256','RC23EvidenceSHA256','RC24EvidenceSHA256','RC24ReviewSHA256'){
    $argsForBench=@{$name='a'*64}
    if($name -like 'RC24*'){$argsForBench.RC24DiskSHA256='b'*64}
    if((Get-BenchSelection $argsForBench) -cne $name){throw 'Wrong bench'}
}
if((Get-BenchSelection @{}) -cne 'RC21'){throw 'Wrong historical default'}
foreach($bad in @(@{RC24ReviewSHA256=1},@{RC24DiskSHA256=1},@{RC24EvidenceSHA256=1},
    @{RC24ReviewSHA256=1;RC24DiskSHA256=1;RC24EvidenceSHA256=1},
    @{RC24ReviewSHA256=1;RC24DiskSHA256=1;RC23EvidenceSHA256=1},
    @{RC24ReviewSHA256=1;RC24DiskSHA256=1;RC22EvidenceSHA256=1})){
    try{$null=Get-BenchSelection $bad}catch{continue}
    throw 'Accepted conflicting or incomplete evidence'
}
$review=$true
$root="$bank\Trials\Review"
$disk="$root\Work.vhdx"
$fixture=New-Fixture
Assert-BenchOffline
if(!$fixture.ProfileSeen){throw 'Review did not use the installation profile'}
foreach($change in @({$fixture.Drive.Path="$bank\Work.vhdx"},{$fixture.Link="$bank\Trials"},
                    {$fixture.Link="$bank\Setup"},{$fixture.Link="$root\Prove"})){
    $fixture=New-Fixture
    & $change
    try{Assert-BenchOffline}catch{continue}
    throw "Accepted unsafe review configuration $change"
}
"PASS R7 review isolation, shared profile and exclusive bench selection."
