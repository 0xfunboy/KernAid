#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Folder,
    [ValidateSet('Diagnostics','MaintenanceCandidate','PrivateCandidate','SignedCandidate')][string]$Profile='Diagnostics',
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$ExpectedSigner
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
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
$maintenanceHash=''
foreach($name in $names | Where-Object { $_.EndsWith('.exe') }){
    $path=Join-Path $dir.FullName $name
    $digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ([IO.File]::ReadAllText("$path.sha256").Trim() -cne "$digest  $name") {throw 'Binary digest mismatch.'}
    if ($Profile -eq 'SignedCandidate') {
        if (!$ExpectedSigner) {throw 'Specify the approved signing identity.'}
        $s=Get-AuthenticodeSignature -LiteralPath $path
        if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Thumbprint -ne $ExpectedSigner) {throw 'Missing or invalid code signature or timestamp.'}
    }
    $stream=[IO.File]::OpenRead($path)
    try {
        $pe=[System.Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (!$pe.HasMetadata -or $pe.PEHeaders.CoffHeader.Machine -ne 'Amd64') {throw 'Incorrect Windows architecture.'}
            $metadata=[System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
            if($metadata.GetAssemblyDefinition().Version.ToString() -ne '0.2.0.0'){throw 'Unexpected application version.'}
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
            if ($name -eq 'KernAid.Maintenance.exe') {
                $maintenanceHash=$digest
                if ($resources.Count -ne 1 -or $resources[0] -cne 'Maintenance.xaml') {throw 'Unexpected maintenance resources.'}
                foreach ($id in $metadata.TypeDefinitions) {
                    $type=$metadata.GetTypeDefinition($id)
                    if ($metadata.GetString($type.Namespace) -eq 'KernAid.Portable' -or $metadata.GetString($type.Name) -match 'Tests$') {
                        throw 'Unexpected provider, chat or test code in maintenance component.'
                    }
                }
            } elseif ('Window.xaml' -cnotin $resources -or $resources.Count -ne $(if ($Profile -eq 'Diagnostics'){1}else{2})){
                throw 'Unexpected resources in the agent.'
            }
        }finally{$pe.Dispose()}
    }finally{$stream.Dispose()}
    Write-Output "PASS $name  $digest"
}
if ($pin -cne $maintenanceHash) {throw 'The administrative component is not the one pinned by the agent.'}
Write-Output "PASS $Profile file boundaries and matching components. No applications launched."
