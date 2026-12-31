#requires -Version 7.2
# Internal lab media only. Use the already signed pair, never re-sign or
# launch the app here. Choose -PrivateTesting only for the owner's lab.
[CmdletBinding(DefaultParameterSetName='Artifact')]
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory,ParameterSetName='Artifact')][ValidateNotNullOrEmpty()][string]$ArtifactSigningProfile,
    [Parameter(Mandatory,ParameterSetName='Thumbprint')][ValidatePattern('\A[0-9A-Fa-f]{40}\z')][string]$ExpectedSigner,
    [switch]$PrivateTesting
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or [IO.Path]::GetFullPath($Folder) -cne $Folder){throw 'Expected a canonical Windows path.'}
if($Folder -ceq 'D:\ailab\TestData\KernAid\Windows'){
    if($PrivateTesting){throw 'Use the separate controlled reference to package the private edition.'}
    $release='P97'
}elseif($Folder -cmatch '\AD:\\ailab\\(?:[a-zA-Z0-9_-]+\\)*KernAid-Windows-P([1-9][0-9]{1,4})\z'){
    $release='P'+$Matches[1]
    if([int]$Matches[1] -lt 57){throw 'A flat layout requires P57 or later.'}
}else{
    throw 'Select an existing protected KernAid Windows release directory under D:\ailab.'
}
$edition=if($PrivateTesting){'PRIVATA'}else{'SENZA-CHIAVE'}
$output=Join-Path $Folder "KernAid-Windows-$release-$edition.zip"
$app=[IO.Path]::GetFullPath("$PSScriptRoot\..\..\apps\portable-windows")
$clam=[IO.Path]::GetFullPath("$PSScriptRoot\..\clamav")
$trusted=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')

function Assert-ArchiveItem([string]$Path,[bool]$Directory) {
    $item=Get-Item -LiteralPath $Path -Force
    if($item.FullName -cne $Path -or $item.PSIsContainer -ne $Directory -or $item.LinkType -or
       ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid release entry or link.'}
    $acl=Get-Acl -LiteralPath $Path
    if(($Path -ceq $Folder -and !$acl.AreAccessRulesProtected) -or
       $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Unprotected lab release.'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted){
            throw 'Unexpected access to the lab release.'
        }
    }
}

# Resolve components in order. Never follow a junction out of the lab.
$cursor='D:\'
foreach($component in $Folder.Substring(3).Split('\')){
    $cursor=Join-Path $cursor $component
    $dir=Get-Item -LiteralPath $cursor -Force
    if(!$dir.PSIsContainer -or $dir.LinkType -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Linked lab paths are forbidden.'
    }
}
Assert-ArchiveItem $Folder $true
if(Test-Path -LiteralPath $output){throw 'The archive already exists. This script never replaces it.'}

# Hold the exact input files read-only throughout verification and compression.
# No wildcard copies, nested archives of the release, preferences, or lab reports.
$files=[ordered]@{}
function Add-ArchiveFile([string]$Name,[string]$Path,[string]$Pin='',[long]$Limit=128MB) {
    if($files.Contains($Name) -or $Name -cnotmatch '\A(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9][A-Za-z0-9._-]*\z'){
        throw 'Invalid or duplicate archive name.'
    }
    Assert-ArchiveItem $Path $false
    $stream=[IO.File]::Open($Path,'Open','Read','Read')
    try {
        if(!$stream.Length -or $stream.Length -gt $Limit){throw 'Unexpected input length.'}
        $digest=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        if($Pin -and $digest -cne $Pin){throw "Incorrect component digest for $Name."}
        $stream.Position=0
        $files.Add($Name,@{Stream=$stream;Digest=$digest})
    } catch {$stream.Dispose();throw}
}

function Add-PortableEdition {
    $keyless="$Folder\Senza-chiave"
    $selected=if($PrivateTesting){"$Folder\Privata"}else{$keyless}
    Assert-ArchiveItem $keyless $true
    if($PrivateTesting){Assert-ArchiveItem $selected $true}
    foreach($name in 'KernAid.exe','KernAid.exe.sha256','KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','LEGGIMI.txt','PROVA.txt'){
        if($PrivateTesting){
            Assert-ArchiveItem "$keyless\$name" $false
            $references.Add([IO.File]::Open("$keyless\$name",'Open','Read','Read'))
        }
        Add-ArchiveFile $name "$selected\$name" '' 16MB
    }
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    foreach($name in 'LEGGIMI.txt','PROVA.txt'){
        $reference=if($name -ceq 'LEGGIMI.txt'){"$app\LEGGIMI.txt"}else{"$app\maintenance\PROVA.txt"}
        $guide=[IO.File]::ReadAllText("$selected\$name",$utf8)
        if($guide -cne [IO.File]::ReadAllText($reference,$utf8)){throw 'Unexpected application guide.'}
        if($name -ceq 'LEGGIMI.txt' -and !(($guide -split '\r?\n',2)[0].EndsWith(" · $release",[StringComparison]::Ordinal))){
            throw 'Release and application guide disagree.'
        }
    }
    foreach($name in 'KernAid.exe','KernAid.Maintenance.exe'){
        $v=[Diagnostics.FileVersionInfo]::GetVersionInfo("$selected\$name")
        if($v.FileMajorPart -ne 0 -or $v.FileMinorPart -ne 3 -or $v.FileBuildPart -ne 0 -or
           "P$($v.FilePrivatePart)" -cne $release){throw 'Executable version does not match the flat layout release.'}
    }
    if($PrivateTesting) {
        Add-ArchiveFile 'Gemrouter.private' "$selected\Gemrouter.private" '' 4096
        $profileStream=$files['Gemrouter.private'].Stream
        try {
            while(($value=$profileStream.ReadByte()) -ge 0){
                if($value -lt 33 -or $value -gt 126){throw 'Invalid private lab profile.'}
            }
        }finally{$profileStream.Position=0}
        & "$app\verify-package.ps1" -Folder $selected -Profile PrivateCandidate | Out-Null
    }
    $identity=if($ArtifactSigningProfile){@{ArtifactSigningProfile=$ArtifactSigningProfile}}else{@{ExpectedSigner=$ExpectedSigner}}
    & "$app\verify-package.ps1" -Folder $keyless -Profile SignedCandidate @identity | Out-Null
    # In the private edition the keyless pair is the signed reference for
    # the held files. Do not rely on an unsigned per-package digest alone.
    foreach($name in 'KernAid.exe','KernAid.Maintenance.exe'){
        if((Get-FileHash -LiteralPath "$keyless\$name").Hash -cne $files[$name].Digest){throw 'Signed pair mismatch.'}
    }
}

function Add-ScannerBundle {
    foreach($part in 'Antivirus','Antivirus\Engine','Antivirus\Definitions','Antivirus\Licenses','Sources'){
        Assert-ArchiveItem "$Folder\$part" $true
    }
    $av="$Folder\Antivirus"
    Add-ArchiveFile 'Antivirus/LEGGIMI.md' "$av\LEGGIMI.md" (Get-FileHash -LiteralPath "$clam\README.md").Hash
    $pins=[regex]::Matches([IO.File]::ReadAllText("$app\ClamPins.cs"),'\{@"([a-zA-Z0-9._\\-]+)","([0-9A-F]{64})"\}')
    if($pins.Count -ne 27){throw 'Unexpected ClamAV profile.'}
    foreach($row in $pins){
        $name=$row.Groups[1].Value.Replace('\','_')+'.bin'
        Add-ArchiveFile "Antivirus/Engine/$name" "$av\Engine\$name" $row.Groups[2].Value 40MB
    }
    # The release is a new kit, not a customer's working cache. Only include
    # the three named complete slots. The scanner authenticates them on use.
    $slots=@(Get-ChildItem -LiteralPath "$av\Definitions" -Directory -Force)
    if($slots.Count -ne 3){throw 'Expected three original definition slots.'}
    foreach($family in 'main','daily','bytecode'){
        $slot=@($slots | Where-Object {$_.Name -cmatch ("^$family-[1-9][0-9]{0,7}$")})
        if($slot.Count -ne 1){throw 'Missing or duplicate definition slot.'}
        $slotName=$slot[0].Name
        $folderPath=$slot[0].FullName
        Assert-ArchiveItem $folderPath $true
        $root="Antivirus/Definitions/$slotName"
        Add-ArchiveFile "$root/$family.cvd" "$folderPath\$family.cvd" '' 256MB
        Add-ArchiveFile "$root/$slotName.cvd.sign" "$folderPath\$slotName.cvd.sign" '' 1MB
        $cvd=$files["$root/$family.cvd"].Stream
        $header=[byte[]]::new(512)
        if($cvd.Read($header,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($header) -cnotmatch '^ClamAV-VDB:[^:]+:([1-9][0-9]{0,7}):' -or
           "$family-$($Matches[1])" -cne $slotName){throw 'Definition version mismatch.'}
        $cvd.Position=0
    }
    # ClamAV 1.5.5 x64 original notices. Pin SHA256 of the fixed ordered
    # ASCII lines "<leaf> <uppercase SHA256>" separated by LF, no final LF.
    $noticeLines=foreach($name in 'COPYING.bzip2','COPYING.curl','COPYING.file','COPYING.getopt','COPYING.LGPL',
        'COPYING.llvm','COPYING.lzma','COPYING.pcre','COPYING.regex','COPYING.txt','COPYING.unrar','COPYING.YARA',
        'COPYING.zlib','NEWS.md','README.md'){
        $leaf="Antivirus/Licenses/$name"
        Add-ArchiveFile $leaf "$av\Licenses\$name"
        "$name $($files[$leaf].Digest)"
    }
    $manifest=[Text.Encoding]::ASCII.GetBytes(($noticeLines -join [char]10))
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifest)) -cne
       '878F2B93F8ACAA69609923DE36578C704CDA192C1EAE66024BA77DE430D95227'){throw 'ClamAV notices changed.'}
    $sourcePins=[ordered]@{
        'REDISTRIBUTION.md'=(Get-FileHash -LiteralPath "$clam\REDISTRIBUTION.md").Hash
        'cisco-talos.gpg'='5BFCA75F112F04B89CD992F5F925018E8DFC28E0E7F6E33F6A4C33ED9E29D911'
        'clamav-1.5.5.tar.gz'='90284644E5568732C15FC4F4312FD0F09AC14C14E5B29FBA3909D4DA4E281B1E'
        'clamav-1.5.5.tar.gz.sig'='78D28AB2A2EA5B1B8FD51DD0EECAA9A6334E88FBC8BC24E43132A0A8884791E2'
        'clamav-1.5.5.win.x64.zip.sig'='C416E8CC1F6587537D49DBC4151446731A02CACFDF5957D9E119B0F00FBC43FA'
    }
    foreach($name in $sourcePins.Keys){Add-ArchiveFile "Sources/$name" "$Folder\Sources\$name" $sourcePins[$name]}
}

function Write-PortableArchive([IO.FileStream]$Destination) {
    $zip=[IO.Compression.ZipArchive]::new($Destination,'Create',$true,[Text.Encoding]::UTF8)
    try {
        foreach($name in $files.Keys){
            $level=if($name -match '\.(cvd|gz)$'){'NoCompression'}else{'Optimal'}
            $entry=$zip.CreateEntry($name,[IO.Compression.CompressionLevel]$level)
            $content=$entry.Open()
            try {$files[$name].Stream.CopyTo($content)}finally{$content.Dispose()}
        }
    }finally{$zip.Dispose()}
    $Destination.Flush($true)
    $Destination.Position=0
    $read=[IO.Compression.ZipArchive]::new($Destination,'Read',$true)
    try {
        $names=@($files.Keys)
        if($read.Entries.Count -ne $names.Count){throw 'Wrong entry count.'}
        for($index=0;$index -lt $names.Count;$index++){
            $name=$names[$index]
            $entry=$read.Entries[$index]
            if($entry.FullName -cne $name -or $entry.Length -ne $files[$name].Stream.Length){throw 'Wrong ZIP layout.'}
            $content=$entry.Open()
            try {
                if((Get-FileHash -InputStream $content).Hash -cne $files[$name].Digest){throw 'ZIP round trip failed.'}
            }finally{$content.Dispose()}
        }
    }finally{$read.Dispose()}
    $Destination.Position=0
    (Get-FileHash -InputStream $Destination).Hash
}

$partial=Join-Path $Folder ('.pending-'+[guid]::NewGuid().ToString('N'))
$references=[Collections.Generic.List[IO.FileStream]]::new()
$created=$false
try {
    Add-PortableEdition
    Add-ScannerBundle
    $destination=[IO.File]::Open($partial,'CreateNew','ReadWrite','None')
    $created=$true
    try {
        Assert-ArchiveItem $partial $false
        $hash=Write-PortableArchive $destination
        $size=$destination.Length
    }finally{$destination.Dispose()}
    [IO.File]::Move($partial,$output)
    $created=$false
    [pscustomobject]@{Path=$output;Edition=$edition;Entries=$files.Count;Bytes=$size;SHA256=$hash}
} finally {
    foreach($held in $files.Values){$held.Stream.Dispose()}
    foreach($held in $references){$held.Dispose()}
    if($created){[IO.File]::Delete($partial)}
}
