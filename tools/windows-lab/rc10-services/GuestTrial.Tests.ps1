#requires -Version 5.1
# No guest invocation or disk writes. Import ONLY the named, pure controller
# functions from the AST. All OS adapters here are in-memory substitutes.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$errors=$null
$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\GuestTrial.ps1",[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Guest script does not parse.'}
$functions=@('Assert-Trial','Get-TrialHash','Get-Pair','Assert-Pair','Assert-Matching','Invoke-Fault','Preserve-TrialDelay','Restore-Pair','Invoke-Observation')
foreach($name in $functions){
    $matchesFound=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if($matchesFound.Count -ne 1){throw 'Expected exactly one controller definition.'}
    . ([scriptblock]::Create($matchesFound[0].Extent.Text))
}
function Assert-Test([bool]$Value,[string]$Label){if(!$Value){throw "Failed: $Label"}}
function New-TestState {
    $script:mock=@{Pair=@();Journal=@{};Events=@();Sample=$false;Saved=$null;Fail='';Jobs=$false;BadIndex=$false;DuringSearch=''}
    $script:reply=[ordered]@{Stage='';Reason='';Checks=[ordered]@{};Services=@();Restored=$false;BootUtc='before'}
    foreach($index in 0,1){
        $mock.Pair+=[pscustomobject]@{
            Name=$names[$index]; Start=2; DelayedAutoStart=$(if($index){1}else{$null})
            State='Running'; ProcessId=(40+$index); CanStop=$true; DependenciesReady=$true
            BinarySHA256=('C'*64);ConfigSHA256=('D'*64)
        }
    }
}
function Assert-Isolated {}
function Assert-PlainPath($Path,$Directory){}
function New-TrialSample {$mock.Sample=$true}
function Get-FileHash([string]$LiteralPath,[string]$Algorithm){return @{Hash=Get-TrialHash $sample}}
function Get-Profile([string]$Name){return $mock.Pair[[array]::IndexOf($names,$Name)].PSObject.Copy()}
function Assert-Queue([bool]$Running){
    Assert-Trial (!$mock.Jobs) 'JobsPresent'
    if($Running){$reply.Checks.QueueApi=$true}
}
function Test-IndexedSample {
    Assert-Trial (!$mock.BadIndex) 'WrongIndexedSample'
    $reply.Checks.QueryExecuted=$true
    switch($mock.DuringSearch){
        'restart' {$mock.Pair[1].ProcessId++}
        'queue' {$mock.Jobs=$true}
    }
    return $mock.Sample
}
function New-Backup($Before){
    Assert-Trial ($null -eq $mock.Saved) 'DuplicateCase'
    $mock.Saved=[pscustomobject]@{Services=$Before; BootUtc=$reply.BootUtc}
    $mock.Events+='backup'
    return $mock.Saved
}
function Read-Backup {return $mock.Saved}
function Write-Phase([string]$Phase){
    Assert-Trial (!$mock.Journal.ContainsKey($Phase)) 'DuplicatePhase'
    $mock.Journal[$Phase]=$true
    $mock.Events+=$Phase
}
function Test-Phase([string]$Phase){return $mock.Journal.ContainsKey($Phase)}
function Set-TrialDelay {
    Assert-Test (Test-Phase 'preserve-delay') 'record before preserve'
    $mock.Pair[1].DelayedAutoStart=1
}
function Invoke-Transition([string]$Name,[string]$Operation){
    $s=$mock.Pair[[array]::IndexOf($names,$Name)]
    $id="$Operation-$Name"
    $mock.Events+=$id
    Assert-Trial ($null -ne $mock.Saved -and $mock.Journal.ContainsKey('pending')) 'MissingBackup'
    if($id -eq $mock.Fail){throw 'Controlled interruption'}
    switch($Operation){
        'Stop' {$s.State='Stopped';$s.ProcessId=0}
        'Disable' {$s.Start=4}
        'Automatic' {$s.Start=2}
        'Start' {$s.State='Running';$s.ProcessId=60+[array]::IndexOf($names,$Name)}
        default {throw 'Unknown transition'}
    }
}
function Assert-Rejected([scriptblock]$Call,[string]$Test){
    $blocked=$false
    try {& $Call} catch {$blocked=$true}
    Assert-Test $blocked $Test
}
$names=@('Spooler','WSearch')
$docs='synthetic'
$note='case.txt'
$sample=[byte[]](1,2,3)
# Override the one filesystem query with a simulated existing Documents folder.
function Test-Path([string]$LiteralPath){return $LiteralPath -ceq $docs}
New-TestState
Invoke-Fault @(Get-Pair)
Assert-Test (($mock.Events -join ',') -ceq 'backup,pending,begin-Spooler,Stop-Spooler,disable-Spooler,Disable-Spooler,begin-WSearch,Stop-WSearch,disable-WSearch,Disable-WSearch,injected') 'order'
Assert-Test ($mock.Pair[1].DelayedAutoStart -eq 1 -and $null -eq $mock.Pair[0].DelayedAutoStart) 'delayed'
$Action='VerifyFault'
Invoke-Observation
Assert-Rejected {Invoke-Fault @(Get-Pair)} 'replay'
Restore-Pair
Assert-Pair @(Get-Pair) 2 'Running'
Assert-Test (($mock.Events[-6..-1] -join ',') -ceq 'restoring,Automatic-WSearch,Start-WSearch,Automatic-Spooler,Start-Spooler,restored') 'reverse rollback'
$reply.BootUtc='after'; $Action='VerifyRepair'
Assert-Rejected {Invoke-Observation} 'manual restore never counts as independent repair'
foreach($point in 'Stop-Spooler','Disable-Spooler','Stop-WSearch','Disable-WSearch'){
    New-TestState
    $mock.Fail=$point
    Assert-Rejected {Invoke-Fault @(Get-Pair)} $point
    Assert-Pair @(Get-Pair) 2 'Running'
    Assert-Test ($reply.Restored -and $reply.Checks.RollbackAttempted) 'bounded rollback'
}
New-TestState
$mock.Jobs=$true
Assert-Rejected {Invoke-Fault @(Get-Pair)} 'jobs'
Assert-Test ($mock.Events.Count -eq 0) 'no changes with jobs'
New-TestState
Invoke-Fault @(Get-Pair)
$mock.Pair[1].BinarySHA256='F'*64
$prior=$mock.Events.Count
Assert-Rejected {Restore-Pair} 'binary drift'
Assert-Test ($mock.Events.Count -eq $prior) 'no changes after drift'
New-TestState
Invoke-Fault @(Get-Pair)
$mock.Pair[1].DelayedAutoStart=0
Assert-Rejected {Restore-Pair} 'delayed drift'
New-TestState
Invoke-Fault @(Get-Pair)
foreach($s in $mock.Pair){$s.Start=2;$s.State='Running';$s.ProcessId=80+[array]::IndexOf($names,$s.Name)}
$Action='VerifyRepair'
Assert-Rejected {Invoke-Observation} 'requires new boot'
$reply.BootUtc='after'
Invoke-Observation
$Action='Functional'
$mock.BadIndex=$true
Assert-Rejected {Invoke-Observation} 'real row must match'
$mock.BadIndex=$false
Invoke-Observation
Assert-Test ($reply.Checks.QueueApi -and $reply.Checks.QueryExecuted -and $reply.Checks.IndexMatch) 'functional probes'
$mock.DuringSearch='restart'
Assert-Rejected {Invoke-Observation} 'process restarted after initial check'
Assert-Test ($reply.Reason -ceq 'ProcessRestarted') 'fresh process evidence'
$mock.DuringSearch='queue'
Assert-Rejected {Invoke-Observation} 'jobs appeared during search'
Assert-Test ($reply.Reason -ceq 'JobsPresent') 'fresh queue evidence'
'RC10 guest controller in-memory tests passed.'
New-TestState
$mock.Saved=New-Backup @(Get-Pair)
Write-Phase 'pending'
Write-Phase 'disable-WSearch'
$mock.Pair[1].Start=4
$mock.Pair[1].State='Stopped'
$mock.Pair[1].DelayedAutoStart=0
$mock.Pair[1].ConfigSHA256='F'*64
Assert-Rejected {Preserve-TrialDelay @(Get-Pair) $mock.Saved.Services} 'delay ownership'
Assert-Test (!(Test-Phase 'preserve-delay')) 'no delay write on drift'
$mock.Pair[1].ConfigSHA256='D'*64
Preserve-TrialDelay @(Get-Pair) $mock.Saved.Services
Assert-Test ($mock.Pair[1].DelayedAutoStart -eq 1) 'delay restored'

# Execute only the parameter block and the two pure adapter guards of
# each standalone script. An omitted or mixed installation cannot select RC24.
$currentPin='{E7E2DDCE-6724-40EC-893A-56744F752332}'
foreach($role in 'GuestTrial','PrintTrial'){
    $tree=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\$role.ps1",[ref]$null,[ref]$errors)
    if($errors.Count){throw "$role does not parse"}
    foreach($name in 'Get-TrialInterface','Assert-IsolatedAdapter'){
        $found=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
        if($found.Count -ne 1){throw "Missing $name in $role"}
        . ([scriptblock]::Create($found[0].Extent.Text))
    }
    $bind=[scriptblock]::Create($tree.ParamBlock.Extent.Text + [Environment]::NewLine + 'Get-TrialInterface $Installation')
    $id=[guid]::NewGuid()
    $argsForRole=if($role -ceq 'PrintTrial'){@($id,'Initial')}else{@('Preflight',$id)}
    $interfaceId=& $bind @argsForRole 'RC24'
    Assert-Test ($interfaceId -ceq $currentPin) "$role pin"
    Assert-Rejected {& $bind @argsForRole 'RC25'} "$role unknown installation"
    $nic=[pscustomobject]@{Id=$interfaceId;NetworkInterfaceType='Ethernet';OperationalStatus='Down';Mac='00155DB27703'}
    Add-Member -InputObject $nic -MemberType ScriptMethod -Name GetPhysicalAddress -Value {return $this.Mac}
    Assert-IsolatedAdapter @($nic)
    $nic.OperationalStatus='LowerLayerDown'
    Assert-IsolatedAdapter @($nic)
    $nic.OperationalStatus='Up'
    Assert-Rejected {Assert-IsolatedAdapter @($nic)} "$role connected"
    $nic.OperationalStatus='Down'
    Assert-Rejected {Assert-IsolatedAdapter @()} "$role no adapter"
    Assert-Rejected {Assert-IsolatedAdapter @($nic,$nic)} "$role two adapters"
    foreach($other in @((& $bind @argsForRole),(& $bind @argsForRole 'RC21'))){
        $nic.Id=$other
        Assert-Rejected {Assert-IsolatedAdapter @($nic)} "$role other installation"
    }
    $nic.Id=$interfaceId
    $nic.Mac='00155DB27704'
    Assert-Rejected {Assert-IsolatedAdapter @($nic)} "$role other MAC"
}
'PASS RC24 service and print installation binding, isolation and adapter drift.'
