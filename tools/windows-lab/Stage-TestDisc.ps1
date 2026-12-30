#requires -Version 7.2
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateRange(3,999)][int]$Revision,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}$')][string]$ExpectedIso
)
# Host only. Hold the same lock as the test runner. The operator must pin the
# printed guard and entry points in LabHost before any tests of the new media.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\LabHost.ps1"
$kit="$road\P$Revision"
$candidate="$road\KernAid-PRIVATE-03-P$Revision.iso"
$folder="$root\TestData\KernAid-0.2.0\KernAid-0.3.0-P$Revision"
$backup="$kit\Get-KernAidLabStatus.before.ps1"
$next="$kit\Get-KernAidLabStatus.new.ps1"
$journal="$kit\stage-plan.json"
$lock="$road\lab-kvp.lock"
foreach($file in $kit,$lock,$candidate,"$folder\VerificaLab.exe","$folder\QA\GuestNetworkTests.exe"){
    Assert-LabPath $file
}
function Get-TestSlot([string]$Expected) {
    $target=Get-VM -Id $vmId
    $dvd=@(Get-VMDvdDrive -VM $target|Where-Object ControllerLocation -eq 2)
    if($target.Name -cne 'KernAid-LAB' -or $target.State -ne 'Running' -or $dvd.Count -ne 1 -or
       $dvd[0].ControllerNumber -ne 0 -or $dvd[0].Path -ne $Expected -or
       (Get-LabAdapter).Connected -or (Get-KernAidExchange -Direction Host)){
        throw 'Unexpected guest, DVD, network or job state.'
    }
    return $dvd[0]
}
$lease=[IO.File]::Open($lock,'Open','ReadWrite','None')
try {
    $before=Get-LabState
    $null=Get-TestSlot $qaDisc
    $hash=(Get-FileHash -LiteralPath $candidate).Hash
    if($hash -cne $ExpectedIso -or $candidate -eq $qaDisc){throw 'Wrong ISO.'}
    foreach($path in $journal,$backup,$next,"$kit\previous.ps1"){
        if(Test-Path -LiteralPath $path){throw 'Preserve the previous operation and use a new revision.'}
    }
    $source=[IO.File]::ReadAllText($checker)
    $name=[IO.Path]::GetFileName($candidate)
    $marker='$expected=@{'
    if($source.Contains($name) -or [regex]::Matches($source,[regex]::Escape($marker)).Count -ne 1){throw 'Unrecognised guard.'}
    $replacement=$source.Replace($marker,$marker+[Environment]::NewLine+" '$name'='$hash'")
    if(!$PSCmdlet.ShouldProcess('KernAid-LAB','Register approved disc and replace only DVD in slot 2')){return}
    [IO.File]::Copy($checker,$backup,$false)
    if((Get-FileHash -LiteralPath $backup).Hash -cne $expectedGuard){throw 'Backup mismatch.'}
    [IO.File]::WriteAllText($next,$replacement,[Text.UTF8Encoding]::new($true))
    $newGuard=(Get-FileHash -LiteralPath $next).Hash
    $previous=$qaDisc
    $oldGuard=$expectedGuard
    $plan=[ordered]@{
        utc=[DateTime]::UtcNow.ToString('o');vm=$vmId;before=$before;slot=2;priorDVD=$previous
        priorHash=$oldGuard;backup=$backup;guardHash=$newGuard;dvd=$candidate;iso=$hash
        suite=(Get-FileHash -LiteralPath "$folder\VerificaLab.exe").Hash
        network=(Get-FileHash -LiteralPath "$folder\QA\GuestNetworkTests.exe").Hash
        evidence='New private QA build for testing on the same offline guest. No pending lab work.'
        risk='Replace private QA DVD only. The previous ISO is retained. The control process stays on slot 1.'
        validate='Verify guard, media hashes, checkpoint, disk chain, offline NIC and vacant job slot.'
        rollback='Restore previous ISO and guard only when current identities match the staged state.'
    }
    $plan|ConvertTo-Json -Depth 6|Out-File -LiteralPath $journal -NoClobber -Encoding utf8
    try {
        $null=Get-LabState
        $null=Get-TestSlot $previous
        if((Get-FileHash -LiteralPath $next).Hash -cne $newGuard -or (Get-FileHash -LiteralPath $candidate).Hash -cne $hash){throw 'Staging changed.'}
        [IO.File]::Replace($next,$checker,"$kit\previous.ps1")
        $expectedGuard=$newGuard
        $null=Get-LabState
        Set-VMDvdDrive -VMDvdDrive (Get-TestSlot $previous) -Path $candidate -Confirm:$false
        $qaDisc=$candidate
        $after=Get-LabState
        $null=Get-TestSlot $candidate
        $after|ConvertTo-Json -Depth 5|Out-File -LiteralPath "$kit\stage-verified.json" -NoClobber
        [pscustomobject]@{guard=$newGuard;qaDisc=$qaDisc;suite=$plan.suite;network=$plan.network;journal=$journal}
    } catch {
        $failure=$_
        $live=(Get-FileHash -LiteralPath $checker).Hash
        if($live -ceq $newGuard -and (Get-FileHash -LiteralPath $backup).Hash -ceq $oldGuard){
            $current=@(Get-VMDvdDrive -VM (Get-VM -Id $vmId)|Where-Object ControllerLocation -eq 2)
            if($current.Count -eq 1 -and $current[0].Path -eq $candidate -and (Get-FileHash -LiteralPath $candidate).Hash -ceq $hash){
                $qaDisc=$candidate
                $null=Get-LabState
                Set-VMDvdDrive -VMDvdDrive (Get-TestSlot $candidate) -Path $previous -Confirm:$false
            }
            $null=Get-TestSlot $previous
            [IO.File]::Copy($backup,"$kit\restore.ps1",$false)
            [IO.File]::Replace("$kit\restore.ps1",$checker,"$kit\failed.ps1")
            $expectedGuard=$oldGuard
            $qaDisc=$previous
            $null=Get-LabState
        }
        throw $failure
    }
} finally {$lease.Dispose()}
