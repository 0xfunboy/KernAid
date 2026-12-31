#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Folder,
    [ValidateSet('Diagnostics','MaintenanceCandidate','PrivateCandidate','SignedCandidate')][string]$Profile='Diagnostics',
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$ExpectedSigner,
    [ValidateNotNullOrEmpty()][string]$ArtifactSigningProfile
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($Profile -eq 'SignedCandidate') {
    if ([bool]$ExpectedSigner -eq [bool]$ArtifactSigningProfile) {throw 'Specify exactly one approved signing identity.'}
    if ($ArtifactSigningProfile) {
        . "$PSScriptRoot\artifact-signing.ps1"
        $signingPolicy=Read-KernAidSigningProfile $ArtifactSigningProfile
    }
} elseif ($ExpectedSigner -or $ArtifactSigningProfile) {throw 'A signing identity requires the SignedCandidate profile.'}
$dir=Get-Item -LiteralPath $Folder
if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Expected an ordinary local folder.'}
$names=@('KernAid.exe','KernAid.exe.sha256','LEGGIMI.txt')
if ($Profile -ne 'Diagnostics') {$names+=@('KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','PROVA.txt')}
if ($Profile -eq 'PrivateCandidate') {$names+='Gemrouter.private'}
$contents=@(Get-ChildItem -LiteralPath $dir.FullName -Force)
if ($contents.Count -ne $names.Count) {throw 'Unexpected file count. Check for mixed distributions.'}
foreach($entry in $contents){
    if ($entry.Name -cnotin $names -or $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Length -eq 0) {
        throw 'Missing, empty or unexpected file in distribution.'
    }
}
$pin=''
$pairSigner=''
$maintenanceHash=''
foreach($name in $names | Where-Object { $_.EndsWith('.exe') }){
    $path=Join-Path $dir.FullName $name
    $digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ([IO.File]::ReadAllText("$path.sha256").Trim() -cne "$digest  $name") {throw 'Binary digest mismatch.'}
    if ($Profile -eq 'SignedCandidate') {
        $s=Get-AuthenticodeSignature -LiteralPath $path
        if(!$s.SignerCertificate -or ($pairSigner -and $pairSigner -cne $s.SignerCertificate.Thumbprint)){
            throw 'Full Auto requires a matching signer on both images.'
        }
        $pairSigner=$s.SignerCertificate.Thumbprint
        if ($ArtifactSigningProfile) {Assert-KernAidPublisher $s $signingPolicy}
        elseif ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Thumbprint -ne $ExpectedSigner) {throw 'Missing or invalid code signature or timestamp.'}
    }
    $stream=[IO.File]::OpenRead($path)
    try {
        $pe=[System.Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (!$pe.HasMetadata -or $pe.PEHeaders.CoffHeader.Machine -ne 'Amd64') {throw 'Incorrect Windows architecture.'}
            $metadata=[System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
            if($metadata.GetAssemblyDefinition().Version.ToString() -ne '0.3.0.0'){throw 'Unexpected application version.'}
            $win32=$pe.PEHeaders.PEHeader.ResourceTableDirectory
            $section=$pe.GetSectionData($win32.RelativeVirtualAddress)
            $xml=[Text.Encoding]::UTF8.GetString([byte[]]$section.GetContent(0,$win32.Size))
            $levels=[regex]::Matches($xml,'<requestedExecutionLevel[^>]+>')
            $expected=if($name -eq 'KernAid.exe'){'asInvoker'}else{'requireAdministrator'}
            if($levels.Count -ne 1 -or $levels[0].Value -cne ('<requestedExecutionLevel level="'+$expected+'" uiAccess="false"/>')){
                throw 'Unexpected execution level in the Windows manifest.'
            }
            $resources=@()
            foreach($handle in $metadata.ManifestResources){
                $r=$metadata.GetManifestResource($handle)
                $label=$metadata.GetString($r.Name)
                $resources+=$label
                if ($label -ceq 'Broker.sha256') {
                    if ($pin -or $name -ne 'KernAid.exe') {throw 'Unexpected broker reference.'}
                    $segment=$pe.GetSectionData($pe.PEHeaders.CorHeader.ResourcesDirectory.RelativeVirtualAddress)
                    if ([BitConverter]::ToInt32([byte[]]$segment.GetContent([int]$r.Offset,4),0) -ne 64) {throw 'Wrong reference length.'}
                    $pin=[Text.Encoding]::ASCII.GetString([byte[]]$segment.GetContent([int]$r.Offset+4,64))
                }
            }
            # Test entry points are built in separate assemblies that also
            # contain application classes. Keep them out of both packages.
            $privateTypes=@()
            foreach ($id in $metadata.TypeDefinitions) {
                $type=$metadata.GetTypeDefinition($id)
                $ns=$metadata.GetString($type.Namespace)
                $typeName=$metadata.GetString($type.Name)
                if($typeName -cin 'ControllerPin','ControllerChat','IntegrityAdvice','IntegrityAuthority','IntegritySession'){$privateTypes+=$typeName}
                if ($typeName -match 'Tests$|^(?:TrialBuild|TrialMedia|TrialController|TrialService|FaultService|TrialPin|TrialReport|TrialHistory|TrialChat|TrialChatPipe|ChatPin|IntegrityTrial|TrialKey|IntegrityChat)$' -or $ns -eq 'KernAid.Lab') {
                    throw 'Unexpected lab or test code in distribution.'
                }
                if (($name -eq 'KernAid.Maintenance.exe' -and $ns -eq 'KernAid.Portable') -or
                    ($name -eq 'KernAid.exe' -and $ns -eq 'KernAid.Maintenance')) {
                    throw 'Unexpected code across privilege boundary.'
                }
            }
            # The controller-enabled pair has a separate, private signing
            # reference. Reject any mix with the ordinary public tree.
            $isControlled=$dir.FullName -cmatch '\AD:\\ailab\\KernAid-RC16-Lab\\Controlled\\(?:Build-[0-9a-f]{32}\\target\\portable-windows-maintenance|KernAid-Windows-P97\\(?:Privata|Senza-chiave))\z' -or
                $dir.FullName -ceq 'D:\ailab\TestData\KernAid\Windows\Privata'
            if($isControlled){
                $wanted=if($name -eq 'KernAid.exe'){'ControllerChat,ControllerPin,IntegrityAdvice'}else{'ControllerPin,IntegrityAuthority,IntegritySession'}
                if($Profile -notin 'SignedCandidate','PrivateCandidate' -or ($privateTypes|Sort-Object) -join ',' -cne $wanted){
                    throw 'Missing private controller module or invalid profile.'
                }
            }elseif($privateTypes.Count){throw 'Private controller code outside the controlled release.'}
            # The product starts a verified existing service. Only the
            # separate VM fixture can register, host or remove a service.
            foreach($id in $metadata.MethodDefinitions) {
                $method=$metadata.GetMethodDefinition($id)
                if(!($method.Attributes -band [Reflection.MethodAttributes]::PinvokeImpl)){continue}
                $import=$method.GetImport()
                if($metadata.GetString($import.Name) -match '^(?:CreateService[WA]?|DeleteService|StartServiceCtrlDispatcher[WA]?)$') {
                    throw 'Unexpected service registration or deletion in distribution.'
                }
            }
            if ($name -eq 'KernAid.Maintenance.exe') {
                $maintenanceHash=$digest
                if ($resources.Count -ne 1 -or $resources[0] -cne 'Maintenance.xaml') {throw 'Unexpected maintenance resources.'}
            } elseif ('Window.xaml' -cnotin $resources -or $resources.Count -ne $(if ($Profile -eq 'Diagnostics'){1}else{2})){
                throw 'Unexpected resources in the agent.'
            }
        }finally{$pe.Dispose()}
    }finally{$stream.Dispose()}
    Write-Output "PASS $name  $digest"
}
if ($pin -cne $maintenanceHash) {throw 'The administrative component is not the one pinned by the agent.'}
Write-Output "PASS $Profile file boundaries and matching components. No applications launched."
