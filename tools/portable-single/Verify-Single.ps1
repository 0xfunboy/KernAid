#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$ArtifactSigningProfile
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or ![Environment]::Is64BitProcess) {throw 'Use 64-bit PowerShell on Windows.'}
. "$PSScriptRoot\..\..\apps\portable-windows\artifact-signing.ps1"

# Traverse the numeric Win32 resource directories emitted by the launcher compiler.
# Do not load the application, its dependencies or any code from the archive.
function Read-ResourceDirectory([byte[]]$Data,[int]$Offset,[bool]$Subdirectories) {
    if ($Offset -lt 0 -or $Offset -gt $Data.Length-16 -or [BitConverter]::ToUInt16($Data,$Offset+12)) {
        throw 'Unexpected Win32 resource directory.'
    }
    $count=[BitConverter]::ToUInt16($Data,$Offset+14)
    if (!$count -or $Offset+16+8*$count -gt $Data.Length) {throw 'Invalid Win32 resource count.'}
    $entries=@{}
    for ($i=0; $i -lt $count; $i++) {
        $at=$Offset+16+8*$i
        $id=[BitConverter]::ToInt32($Data,$at)
        $target=[BitConverter]::ToInt32($Data,$at+4)
        if ($id -lt 0 -or $entries.ContainsKey($id) -or ($target -lt 0) -ne $Subdirectories) {
            throw 'Unexpected Win32 resource entry.'
        }
        $entries[$id]=$target -band [int]::MaxValue
    }
    return $entries
}

function Read-ResourceLeaf([byte[]]$Data,[int]$BaseRva,[int]$Offset) {
    $languages=Read-ResourceDirectory $Data $Offset $false
    if ($languages.Count -ne 1) {throw 'Expected one icon language.'}
    $entry=@($languages.Values)[0]
    if ($entry -gt $Data.Length-16) {throw 'Truncated Win32 resource entry.'}
    $at=[BitConverter]::ToUInt32($Data,$entry)-[long]$BaseRva
    $length=[BitConverter]::ToUInt32($Data,$entry+4)
    if ($at -lt 0 -or $length -lt 6 -or $at+$length -gt $Data.Length) {throw 'Invalid Win32 resource bounds.'}
    $bytes=[byte[]]::new($length)
    [Buffer]::BlockCopy($Data,$at,$bytes,0,$length)
    return ,$bytes
}

function Get-KernAidIconSizes([System.Reflection.PortableExecutable.PEReader]$Reader) {
    $dir=$Reader.PEHeaders.PEHeader.ResourceTableDirectory
    if ($dir.Size -lt 16 -or $dir.Size -gt 4MB) {throw 'Missing or oversized native resources.'}
    $rva=$dir.RelativeVirtualAddress
    $data=[byte[]]$Reader.GetSectionData($rva).GetContent(0,$dir.Size)
    $types=Read-ResourceDirectory $data 0 $true
    if (!$types.ContainsKey(14) -or !$types.ContainsKey(3)) {throw 'Missing native application icon.'}
    $groups=Read-ResourceDirectory $data $types[14] $true
    $images=Read-ResourceDirectory $data $types[3] $true
    if ($groups.Count -ne 1) {throw 'Expected one native icon group.'}
    $group=Read-ResourceLeaf $data $rva @($groups.Values)[0]
    $count=[BitConverter]::ToUInt16($group,4)
    if ([BitConverter]::ToUInt32($group,0) -ne 65536 -or $group.Length -ne 6+14*$count -or $images.Count -ne $count) {
        throw 'Invalid icon group.'
    }
    $sizes=for ($i=0; $i -lt $count; $i++) {
        $at=6+14*$i
        $size=if ($group[$at]) {[int]$group[$at]} else {256}
        $id=[int][BitConverter]::ToUInt16($group,$at+12)
        if (!$images.ContainsKey($id) -or $group[$at] -ne $group[$at+1]) {throw 'Invalid icon reference.'}
        $icon=Read-ResourceLeaf $data $rva $images[$id]
        $images.Remove($id)
        if ($icon.Length -lt 40 -or $icon.Length -ne [BitConverter]::ToUInt32($group,$at+8)) {throw 'Truncated icon.'}
        if ([BitConverter]::ToUInt32($icon,0) -eq 40) {
            # DIB height includes the AND mask.
            if ([BitConverter]::ToInt32($icon,4) -ne $size -or [BitConverter]::ToInt32($icon,8) -ne 2*$size) {
                throw 'Incorrect bitmap icon dimensions.'
            }
        } elseif ([Convert]::ToHexString($icon,0,16) -cne '89504E470D0A1A0A0000000D49484452' -or
            [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($icon,16)) -ne $size -or
            [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($icon,20)) -ne $size) {
            throw 'Invalid PNG icon or dimensions.'
        }
        $size
    }
    if (($sizes | Sort-Object) -join ',' -cne '16,20,24,32,40,48,64,96,128,256') {throw 'Incomplete icon size set.'}
    return $sizes
}

function Get-KernAidBundleDigest([System.Reflection.PortableExecutable.PEReader]$Reader,[IO.Stream]$Stream,[long]$Length) {
    if (!$Reader.HasMetadata -or $Reader.PEHeaders.CoffHeader.Machine -ne 'Amd64') {throw 'Expected a managed x64 launcher.'}
    $metadata=[System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($Reader)
    if ($metadata.ManifestResources.Count -ne 1) {throw 'Expected exactly one managed resource.'}
    foreach ($handle in $metadata.ManifestResources) {
        $resource=$metadata.GetManifestResource($handle)
        if (!$resource.Implementation.IsNil -or $metadata.GetString($resource.Name) -cne 'KernAid.Bundle') {
            throw 'Unexpected launcher resource.'
        }
    }
    $dir=$Reader.PEHeaders.CorHeader.ResourcesDirectory
    [int]$offset=0
    if (!$Reader.PEHeaders.TryGetDirectoryOffset($dir,[ref]$offset) -or
        $resource.Offset+4+$Length -gt $dir.Size -or [long]$offset+$dir.Size -gt $Stream.Length) {
        throw 'Invalid bundle bounds.'
    }
    # Stream only the resource body, excluding the CLR length prefix and alignment bytes.
    $Stream.Position=$offset+$resource.Offset
    $buffer=[byte[]]::new(1MB)
    if ($Stream.Read($buffer,0,4) -ne 4 -or [BitConverter]::ToUInt32($buffer,0) -ne $Length) {throw 'Wrong bundle size.'}
    $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        while ($Length -gt 0) {
            $n=$Stream.Read($buffer,0,[int][Math]::Min([long]$buffer.Length,$Length))
            if (!$n) {throw 'Truncated bundle.'}
            $hash.AppendData($buffer,0,$n)
            $Length-=$n
        }
        return [Convert]::ToHexString($hash.GetHashAndReset())
    } finally {$hash.Dispose()}
}

if (![IO.Path]::IsPathFullyQualified($Binary)) {throw 'Supply an absolute launcher path.'}
$exe=Get-Item -LiteralPath $Binary
$zip=Get-Item -LiteralPath $Archive
foreach ($file in @($exe,$zip)) {
    if ($file -isnot [IO.FileInfo] -or $file.Length -le 0 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected ordinary nonempty release files.'
    }
}
try {$policy=Read-KernAidSigningProfile $ArtifactSigningProfile} catch {throw 'Invalid release signing policy.'}
$stream=[IO.File]::OpenRead($exe.FullName)
try {
    $signature=Get-AuthenticodeSignature -LiteralPath $exe.FullName
    Assert-KernAidPublisher $signature $policy
    $version=[Diagnostics.FileVersionInfo]::GetVersionInfo($exe.FullName).FileVersion
    if ($version -cnotin '0.3.0.91','0.3.0.92','0.3.0.93','0.3.0.94','0.3.0.95','0.3.0.96','0.3.0.97') {throw 'Unexpected launcher file version.'}
    $archiveStream=[IO.File]::OpenRead($zip.FullName)
    try {
        $reader=[System.Reflection.PortableExecutable.PEReader]::new($stream,[System.Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen)
        try {
            $sizes=@(Get-KernAidIconSizes $reader)
            $bundle=Get-KernAidBundleDigest $reader $stream $archiveStream.Length
        } finally {$reader.Dispose()}
        if ($bundle -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($archiveStream))) {
            throw 'Embedded bundle differs from the verified archive.'
        }
        $stream.Position=0
        [pscustomobject]@{
            SHA256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))
            Bytes=$stream.Length
            ArchiveSHA256=$bundle
            ArchiveBytes=$archiveStream.Length
            FileVersion=$version
            Publisher=$signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
            Timestamped=[bool]$signature.TimeStamperCertificate
            IconCount=$sizes.Count
        }
    } finally {$archiveStream.Dispose()}
} finally {$stream.Dispose()}
