#requires -Version 7.2
# Read one guest-originated status. Use a new random session for each trial.
# A matching value correlates the report with a session. It cannot authorize
# changes or prove that the reported actions took place.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Session,
    [ValidateRange(0,900)][int]$WaitSeconds=0
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($Session -cnotmatch '\A[0-9a-f]{32}\z'){throw 'Invalid interruption session identifier.'}
$clock=[Diagnostics.Stopwatch]::StartNew()

function Get-InterruptionReadTimeout {
    if(!$WaitSeconds){return 5}
    $remaining=$WaitSeconds-$clock.Elapsed.TotalSeconds
    if($remaining -le 0){throw 'Deadline elapsed.'}
    return [int][Math]::Min(5.0,[Math]::Ceiling($remaining))
}

function Read-InterruptionEnvelope([string[]]$Items){
    if(!$Items){return}
    if($Items.Count -gt 1024){throw 'Too many items.'}
    $key='KernAid.Lab.v1.Interrupt'
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=32768
    $result=$null
    foreach($row in $Items){
        if(!$row -or $row.Length -gt 32768){throw 'Invalid envelope.'}
        $inputText=[IO.StringReader]::new($row)
        $reader=$null
        try {
            $reader=[Xml.XmlReader]::Create($inputText,$settings)
            $document=[Xml.XmlDocument]::new()
            $document.XmlResolver=$null
            $document.Load($reader)
        } finally {
            if($reader){$reader.Dispose()}
            $inputText.Dispose()
        }
        $item=$document.SelectSingleNode("/INSTANCE[@CLASSNAME='Msvm_KvpExchangeDataItem']")
        if(!$item){throw 'Invalid item.'}
        # Inspect the key before reading any data. Reject collisions even if
        # only one of the values would have matched the requested session.
        $fields=@{}
        foreach($property in $item.SelectNodes('PROPERTY')){
            $name=$property.GetAttribute('NAME')
            if($name -notin 'Name','Source','Data'){continue}
            if($fields.ContainsKey($name) -or $name -cnotin 'Name','Source','Data'){throw 'Ambiguous property.'}
            $fields[$name]=$property
        }
        foreach($name in 'Name','Source','Data'){
            $field=$fields[$name]
            $type=if($name -eq 'Source'){'uint16'}else{'string'}
            if(!$field -or $field.GetAttribute('TYPE') -cne $type -or $field.ChildNodes.Count -ne 1 -or
                $field.FirstChild.Name -cne 'VALUE' -or $field.FirstChild.ChildNodes.Count -ne 1 -or
                $field.FirstChild.FirstChild.NodeType -ne [Xml.XmlNodeType]::Text){throw 'Malformed property.'}
            $value=$field.FirstChild.InnerText
            if($name -eq 'Name'){
                if(!$key.Equals($value,[StringComparison]::OrdinalIgnoreCase)){break}
                if(!$key.Equals($value) -or $null -ne $result){throw 'Ambiguous key.'}
            } elseif($name -eq 'Source'){
                if(!$value.Equals('1')){throw 'Wrong source.'}
            } else {
                if($value -cnotmatch '\Av1\|([a-f0-9]{32})\|(PLAN|ACTIVE|INTERRUPTED|RECOVERED|FAILED|CANCELLED|FINISHED)\|(0|[1-9][0-9]{0,4})\|(0|[1-9][0-9]{0,4})\z' -or
                    [int]$Matches[4] -gt 65535){throw 'Invalid interruption status.'}
                $result=[pscustomobject]@{Session=$Matches[1];Stage=$Matches[2];Code=[int]$Matches[3];Flags=[int]$Matches[4]}
                # Match the guest writer's terminal contract even for callers
                # using the monitor directly, before any report is created.
                if(($result.Stage -ceq 'FINISHED' -and ($result.Code -ne 0 -or $result.Flags -ne 65535)) -or
                   ($result.Stage -ceq 'FAILED' -and $result.Code -eq 0) -or
                   ($result.Stage -ceq 'CANCELLED' -and $result.Code -ne 2)){
                    throw 'Inconsistent terminal status.'
                }
            }
        }
    }
    if($result -and $result.Session -ceq $Session){return $result}
}

function Get-InterruptionReading {
    $id='5ec11988-c299-459c-a80c-d6a5723bfdc2'
    $component='Microsoft:2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
    $vm=@(Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "Name='$id'" -OperationTimeoutSec (Get-InterruptionReadTimeout) -Verbose:$false -Debug:$false)
    if($vm.Count -ne 1 -or !$id.Equals($vm[0].Name,[StringComparison]::OrdinalIgnoreCase) -or
        !'KernAid-LAB'.Equals($vm[0].ElementName) -or $vm[0].EnabledState -ne 2){throw 'Wrong machine.'}
    $kvp=@(Get-CimAssociatedInstance -InputObject $vm[0] -ResultClassName Msvm_KvpExchangeComponent -OperationTimeoutSec (Get-InterruptionReadTimeout) -Verbose:$false -Debug:$false)
    if($kvp.Count -ne 1 -or !$id.Equals($kvp[0].SystemName,[StringComparison]::OrdinalIgnoreCase) -or
        !$component.Equals($kvp[0].DeviceID,[StringComparison]::OrdinalIgnoreCase) -or $kvp[0].EnabledState -ne 2){throw 'Wrong exchange.'}
    return Read-InterruptionEnvelope $kvp[0].GuestExchangeItems
}

$last='No matching status.'
do {
    try { $reading=Get-InterruptionReading }
    catch {
        # Provider and XML exceptions can include unrelated guest data.
        if($WaitSeconds -and $clock.Elapsed.TotalSeconds -ge $WaitSeconds){break}
        throw 'Cannot validate the KernAid-LAB interruption status.'
    }
    if(!$WaitSeconds){
        if(!$reading){throw 'No matching interruption status.'}
        return $reading
    }
    if($clock.Elapsed.TotalSeconds -ge $WaitSeconds){break}
    if($reading){
        $summary="Stage $($reading.Stage), code $($reading.Code), flags $($reading.Flags)."
        if($last -cne $summary){$last=$summary;Write-Verbose $last}
        if($reading.Stage -cin 'FAILED','CANCELLED','FINISHED'){return $reading}
    }
    $delay=[int][Math]::Min(750.0,$WaitSeconds*1000-$clock.Elapsed.TotalMilliseconds)
    if($delay -le 0){break}
    Start-Sleep -Milliseconds $delay
} while($clock.Elapsed.TotalSeconds -lt $WaitSeconds)
throw "Interruption monitor timed out. $last"
