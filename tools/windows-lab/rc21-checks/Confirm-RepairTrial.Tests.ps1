#requires -Version 7.5
# Run the complete receipt validator against in-memory lab data. The mocks
# are scoped to this test. No files, guest, credentials or network needed.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$validator=Join-Path $PSScriptRoot 'Confirm-RepairTrial.ps1'
$run=[guid]::NewGuid()
$cases=@{'case.txt'=[guid]::NewGuid().ToString('D');'link.txt'=[guid]::NewGuid().ToString('D')}
$rows=@{}
$actions='Preflight','Inject','VerifyFault','VerifyRepair','PrintTrial','Functional'
foreach($link in $false,$true){
    $suffixes=if($link){'LinkA','LinkA','LinkA','LinkA'}else{'B','B','B','A','A','A'}
    for($i=0;$i -lt $suffixes.Count;$i++){
        $action=$actions[$i]
        $key=$action+$suffixes[$i]+'.json'
        $broken=$i -in 1,2
        $rows[$key]=@{
            CaseId=if($link){$cases['link.txt']}else{$cases['case.txt']}
            Schema=if($link){'KernAid.RC11.Link.v1'}else{'KernAid.RC10.Services.v1'}
            Action=$action;Ok=$true;Stage='Complete';Reason=''
            GuestId='06946421-77db-4b33-9942-639e7ffd9aeb'
            BootUtc=if($i -lt 3){'2026-03-01T04:02:01.0000000Z'}else{'2026-03-01T04:04:02.0000000Z'}
            Volume=@{IdHash='A'*64;Percent=0}
            Checks=@{Build=26300;IndexMatch=$true;PrintJobs=0;QueueApi=$true;NewBoot=$true
                PdfVerified=$true;PhysicalPrint=$false;Pages=1;GraphicCode=$true;PdfBytes=8200;PdfSHA256='F'*64}
            BackupSHA256=if($link){'B'*64}else{'C'*64}
            Network=@{PnpCode=if($broken){22}else{0};ConfigFlags=[int]$broken;NativeProblem=0;IdentitySHA256='D'*64}
            WinHTTP=@{Mode=if($broken){'LOOPBACK'}else{'DIRECT'}}
            Services=@(foreach($name in 'Spooler','WSearch'){
                @{Name=$name;Start=if($broken){4}else{2};State=if($broken){'Stopped'}else{'Running'}
                    BinarySHA256='E'*64;ConfigSHA256='F'*64}
            })
        }
    }
}
$expectedRoot='D:\ailab\KernAid-RC21-Lab\Prove'
function Get-Acl($LiteralPath){
    if($LiteralPath -ine $expectedRoot){throw 'Wrong lab'}
    [pscustomobject]@{AreAccessRulesProtected=$true}
}
function Get-Item($LiteralPath){[pscustomobject]@{Length=1024;LinkType=$null;FullName=$LiteralPath}}
function Get-Content($LiteralPath,[switch]$Raw){
    if([IO.Path]::GetDirectoryName($LiteralPath) -ine $expectedRoot){throw 'Crossed lab'}
    $name=[IO.Path]::GetFileName($LiteralPath)
    if($cases.ContainsKey($name)){return $cases[$name]}
    if(!$Raw -or !$rows.ContainsKey($name)){throw 'Invalid receipt path'}
    $rows[$name] | ConvertTo-Json -Depth 6
}
$valid=& $validator -RunId $run
if(!$valid.FoundIndexedDocument -or $valid.PdfPages -ne 1 -or $valid.RepairBinding -cnotmatch '^[A-F0-9]{64}$'){
    throw 'Valid case rejected'
}
$expectedRoot='D:\ailab\KernAid-RC22-Lab\Prove'
$power=& $validator -RunId $run -RC22Lab
if(!$power.FoundIndexedDocument -or $power.GuestBackupsVerified -ne 2){throw 'RC22 trial rejected'}
$expectedRoot='D:\ailab\TestData\KernAid\Laboratorio\Prove'
$sectors=& $validator -RunId $run -RC23Lab
if(!$sectors.FoundIndexedDocument -or $sectors.GuestBackupsVerified -ne 2){throw 'RC23 trial rejected'}
$failed=$false
try {& $validator -RunId $run -RC22Lab -RC23Lab |Out-Null}
catch {$failed=$_.Exception.Message -ceq 'Ambiguous lab selection'}
if(!$failed){throw 'Accepted conflicting lab selectors'}
$expectedRoot='D:\ailab\KernAid-RC21-Lab\Prove'
$base=ConvertTo-Json -InputObject $rows -Depth 9
$tests=@(
    {$rows['VerifyRepairA.json'].Services[0].State='Stopped'},
    {$rows['VerifyRepairA.json'].Services[1].ConfigSHA256='B'*64},
    {$rows['VerifyFaultLinkA.json'].Network.PnpCode=0},
    {$rows['VerifyRepairLinkA.json'].WinHTTP.Mode='LOOPBACK'},
    {$rows['PrintTrialA.json'].Checks.GraphicCode=$false},
    {$rows['PrintTrialA.json'].Volume.IdHash='B'*64},
    {$rows['VerifyRepairA.json'].BackupSHA256='D'*64},
    {$rows['VerifyRepairLinkA.json'].BootUtc=$rows['InjectB.json'].BootUtc},
    {$rows['FunctionalA.json'].Checks.PrintJobs=1},
    {$rows['FunctionalA.json'].Checks.IndexMatch='true'},
    {$rows['FunctionalA.json'].CaseId=$cases['link.txt']},
    {$rows['VerifyRepairLinkA.json'].Network.IdentitySHA256='B'*64}
)
foreach($test in $tests){
    $rows=$base|ConvertFrom-Json -AsHashtable -DateKind String
    & $test
    $failed=$false
    try{$null=& $validator -RunId $run}catch{$failed=$true}
    if(!$failed){throw "Accepted damaged receipt $test"}
}
"PASS valid case and $($tests.Count) rejected changes."
$rows=$base|ConvertFrom-Json -AsHashtable -DateKind String
foreach($name in 'VerifyRepair','VerifyRepairLink','PrintTrial','Functional'){
    $r=$rows[$name+'A.json']|ConvertTo-Json -Depth 9|ConvertFrom-Json -AsHashtable -DateKind String
    $r.BootUtc='2026-03-01T04:14:02.0000000Z'
    $rows[$name+'B.json']=$r
}
$page=$rows['PrintTrialB.json']
$page.Checks.EarlierPage=$rows['PrintTrialA.json'].Checks.PdfSHA256
$page.Checks.PdfSHA256='A'*64
$second=& $validator -RunId $run -Pass AfterRestart
if($second.RepairBinding -ceq $valid.RepairBinding){throw 'Boot binding reused'}
$base=ConvertTo-Json -InputObject $rows -Depth 9
foreach($test in @(
    {$rows['PrintTrialB.json'].Checks.PdfSHA256=$rows['PrintTrialA.json'].Checks.PdfSHA256},
    {$rows['PrintTrialB.json'].Checks.EarlierPage='B'*64},
    {$rows['PrintTrialB.json'].BootUtc=$rows['PrintTrialA.json'].BootUtc},
    {$rows['VerifyRepairLinkB.json'].BootUtc=$rows['VerifyRepairLinkA.json'].BootUtc}
)){
    $rows=$base|ConvertFrom-Json -AsHashtable -DateKind String
    & $test
    $failed=$false
    try{$null=& $validator -RunId $run -Pass AfterRestart}catch{$failed=$true}
    if(!$failed){throw "Accepted damaged retry $test"}
}
"PASS second boot and 4 rejected changes."
