param(
    [Parameter(Mandatory)][string]$Trial,
    [switch]$Portable,
    [string]$ExpectedBundleSha256,
    [string]$LauncherSha256,
    [string]$AppSha256,
    [string]$BrokerSha256,
    [string]$HId,
    [string]$GId,
    [switch]$FullAuto
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Only read exported lab evidence. These records are neither approvals nor
# signed attestations. Check source files and the functional result separately.
function Get-ReceiptDigest([string]$Value) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $bytes=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))
        return [BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}
if ($Trial -cnotmatch '\A[a-f0-9]{32}\z') {throw 'Expected trial nonce.'}
if ($FullAuto -and !$Portable){throw 'Full Auto requires -Portable.'}
$lab=if ($FullAuto) {'D:\ailab\KernAid-RC16-Lab'} else {'D:\ailab\KernAid-RC15-Lab'}
$proof="$lab\Prove"
$folder="$proof\UI-$Trial"
foreach ($path in @('D:\ailab',$lab,$proof,$folder)) {
    $dir=Get-Item -LiteralPath $path -Force
    if (!$dir.PSIsContainer -or $dir.LinkType -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $dir.FullName -ine $path){throw 'Unexpected folder.'}
}

# PortableRepairTrial hashes the three binary pins and the H and G disk IDs
# together. A launcher hash alone cannot identify that set of five inputs.
$pinNames='LauncherSha256','AppSha256','BrokerSha256','HId','GId'
$provided=@($pinNames | Where-Object {$PSBoundParameters.ContainsKey($_)})
$bundleGiven=$PSBoundParameters.ContainsKey('ExpectedBundleSha256')
$binding=if ($Portable) {'SessionConsistencyOnly'} else {'NotPortable'}
if ($provided.Count -or $bundleGiven) {
    if (!$Portable -or ($provided.Count -and $bundleGiven)) {throw 'Use one independent pin source with -Portable.'}
    if ($provided.Count) {
        if ($provided.Count -ne 5 -or $LauncherSha256 -notmatch '\A[a-f0-9]{64}\z' -or
            $AppSha256 -notmatch '\A[a-f0-9]{64}\z' -or $BrokerSha256 -notmatch '\A[a-f0-9]{64}\z' -or
            $HId -notmatch '\A[a-f0-9]{32}\z' -or $GId -notmatch '\A[a-f0-9]{32}\z' -or $HId -ieq $GId) {
            throw 'Supply all three SHA256 hashes and both distinct guest disk IDs.'
        }
        $pins=($LauncherSha256,$AppSha256,$BrokerSha256,$HId,$GId -join '|').ToLowerInvariant()
        $ExpectedBundleSha256=Get-ReceiptDigest $pins
        $binding='MatchedExecutableHashesAndDiskIds'
    } else {
        if ($ExpectedBundleSha256 -notmatch '\A[a-f0-9]{64}\z') {throw 'Invalid expected bundle.'}
        $binding='MatchedExpectedBundle'
    }
}
if ($FullAuto -and !$ExpectedBundleSha256) {throw 'Full Auto requires an independent bundle digest or all five pins.'}

# Match the exact single-line ASCII protocol emitted by Record. Reject
# duplicate or missing fields, loose Boolean or integer conversions, arrays,
# trailing values and unknown stages. These are protocol values, not build pins.
$requestHash=Get-ReceiptDigest 'Ripara Windows con DISM e SFC, con backup e rollback.'
$verifyHash=Get-ReceiptDigest 'Controlla SFC e DISM.'
$planField=',"plan_sha256":"(?<plan>[a-f0-9]{64})"'
$results=',"dism_attempted":true,"sfc_attempted":true,"both_in_order":true,"immediate_dism_healthy":true,"immediate_sfc_healthy":true'
$tails=@{
    Start=''
    Request=',"request_sha256":"'+$requestHash+'","assisted":true'
    Consulted=',"gemrouter_validated":true,"combined":true'
    Broker=',"offline":true,"destination":"G","source":"D"'
    Plan=$planField+',"faults":2,"source_match":true,"backup_first":true'
    Submitted=$planField
    Receipt=',"exit_code":89505'+$planField+$results
    Done=',"exit_code":89505,"awaiting_boot":true,"verified_after_boot":false'+$results
    VerifyStart=''
    VerifyRequest=',"request_sha256":"'+$verifyHash+'","offline":true'
    VerifyBroker=$planField+',"destination":"G","offline":true'
    VerifyReceipt=',"exit_code":89506'+$planField+',"both_healthy":true'
    VerifyDone=',"exit_code":89506'+$planField+',"verified_after_boot":true,"chat_receipt":true,"functional_test":false'
    PortablePins=',"bundle_sha256":"(?<bundle>[a-f0-9]{64})","cache_sha256":"(?<cache>[a-f0-9]{64})","launcher":(?<launcher>[1-9][0-9]{0,9}),"signed":true'
    PortableClosed=',"cache_reclaimed":true'
}
$tails.VerifyPortablePins=$tails.PortablePins
$tails.VerifyPortableClosed=$tails.PortableClosed
if ($FullAuto) {
    $tails.Request=',"request_sha256":"'+$requestHash+'"'
    foreach ($phase in 'Start','Request','Consulted','Plan','VerifyStart','VerifyRequest') {
        $tails[$phase]+= ',"automatic":true'
    }
    $tails.Broker+= ',"automatic_handoff":true'
    # This is an observation by the UI runner. Approval is exclusively
    # bound to the signed application pair, never to a lab receipt.
    $tails.Submitted+= ',"plan_observed":true'
}
$stages=@('Start','Request','Consulted','Broker','Plan','Submitted','Receipt','Done',
          'VerifyStart','VerifyRequest','VerifyBroker','VerifyReceipt','VerifyDone')
if ($Portable) {
    $stages=@('Start','PortablePins') + $stages[1..7] + @('PortableClosed','VerifyStart','VerifyPortablePins') +
        $stages[9..12] + @('VerifyPortableClosed')
}
$expected=@($stages | ForEach-Object {"$_.json"})
foreach ($item in Get-ChildItem -LiteralPath $folder -Force) {
    if ($FullAuto -and $item.Name -ieq 'Approve.ok') {throw 'Unexpected assisted approval.'}
    if ($item.Name -match '\.json(?:\.tmp)?\z' -and $item.Name -cnotin $expected) {
        throw 'Unexpected, failed or unfinished receipt. Check the trial and -Portable selection.'
    }
}
$records=@{}
$previous=[datetime]::MinValue
foreach ($stage in $stages) {
    $file=Get-Item -LiteralPath "$folder\$stage.json" -Force
    if ($file.LinkType -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.PSIsContainer -or $file.Length -gt 2400){throw 'Invalid receipt.'}
    $wire=[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($file.FullName))
    $pattern='\A\{"stage":"'+$stage+'","nonce":"'+$Trial+'","utc":"(?<utc>[0-9T:.-]{27}Z)",'+
        '"chat":(?<chat>0|[1-9][0-9]{0,9}),"broker":(?<broker>0|[1-9][0-9]{0,9})'+$tails[$stage]+'\}\z'
    $match=[regex]::Match($wire,$pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant)
    if (!$match.Success){throw "Invalid or incomplete evidence in $stage."}
    $time=[datetime]::ParseExact($match.Groups['utc'].Value,'o',[Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind)
    if ($time.Kind -ne 'Utc' -or $time -lt $previous){throw "Invalid timestamp in $stage."}
    $previous=$time
    $records[$stage]=[pscustomobject]@{
        utc=$time; chat=[int]$match.Groups['chat'].Value; broker=[int]$match.Groups['broker'].Value
        plan=$match.Groups['plan'].Value; bundle=$match.Groups['bundle'].Value
        cache=$match.Groups['cache'].Value; launcher=$match.Groups['launcher'].Value
    }
}
foreach ($prefix in '','Verify') {
    $start=$records[$prefix+'Start']
    $request=$records[$prefix+'Request']
    $broker=$records[$prefix+'Broker']
    if ($start.chat -ne 0 -or $start.broker -ne 0 -or $request.chat -le 0 -or $request.broker -ne 0 -or
        $broker.chat -ne $request.chat -or $broker.broker -le 0 -or $broker.broker -eq $request.chat) {
        throw 'Invalid chat or broker identity.'
    }
    $phases=@('Receipt','Done')
    if (!$prefix) {
        if ($records.Consulted.chat -ne $request.chat -or $records.Consulted.broker -ne 0){throw 'Consultation process drift.'}
        $phases+=@('Plan','Submitted')
    }
    if ($Portable) {
        $pins=$records[$prefix+'PortablePins']
        if ($pins.chat -ne $request.chat -or $pins.broker -ne 0 -or [int]$pins.launcher -in @($request.chat,$broker.broker)) {
            throw 'Unexpected portable process identity.'
        }
        $phases+='PortableClosed'
    }
    foreach ($phase in $phases) {
        $r=$records[$prefix+$phase]
        if ($r.chat -ne $request.chat -or $r.broker -ne $broker.broker){throw "Process drift in $prefix$phase."}
    }
}
if ($Portable -and ($records.PortablePins.cache -ceq $records.VerifyPortablePins.cache -or
        $records.PortablePins.bundle -cne $records.VerifyPortablePins.bundle -or
        ($ExpectedBundleSha256 -and $records.PortablePins.bundle -ine $ExpectedBundleSha256))) {
    throw 'Unexpected bundle or reused cache.'
}
$plan=$records.Plan.plan
foreach ($stage in 'Submitted','Receipt','VerifyBroker','VerifyReceipt','VerifyDone') {
    if ($records[$stage].plan -cne $plan){throw 'Plan drift.'}
}
[pscustomobject]@{
    Trial=$Trial; Portable=$Portable.IsPresent; Plan=$plan
    Mode=if ($FullAuto) {'Full Auto'} else {'Assistita'}
    ManualPlanApproval=!$FullAuto
    MissingInputs=if ($FullAuto) {@('Backup disk G','DISM source D')}
    GemRouterMs=[math]::Round(($records.Consulted.utc-$records.Request.utc).TotalMilliseconds)
    TimingScope='Request to Consulted including local checks'
    Started=$records.Request.utc; AwaitingBoot=$records.Done.utc; Verified=$records.VerifyDone.utc
    NativeChecks='DISM+SFC'; BrokerExitCodes=@(89505,89506); FunctionalTest=$false
    ChatObserved=@('Restart required heading','Post-boot heading and combined DISM + SFC note')
    BundleBinding=$binding
    BundleSha256=if ($Portable) {$records.PortablePins.bundle}
    LauncherSha256=if ($provided.Count) {$LauncherSha256.ToLowerInvariant()}
}
