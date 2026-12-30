# Lab only. Read a verified export via read-only streams. No Windows disk
# attachment, drive-letter assignment, automatic parent lookup or execution.
# Load the five pinned net5.0 libraries directly from NuGet archives under
# D:\ailab. No package provider, install, extraction or implicit downloads.
function Import-IntegrityReaders {
    $lab="$road\RecoveryContents"
    Assert-LabPath $lab
    if([AppDomain]::CurrentDomain.GetAssemblies()|Where-Object {$_.GetName().Name -like 'DiscUtils*'}){
        throw 'Use a fresh PowerShell process for the export verification.'
    }
    $packages=[ordered]@{
        Streams='0D27AD1C0E7A33F18B83471784C8CB264F063D16B94C089E69749B396ADF9F0F'
        Core='10C97C55CD6704E88F1B48A51CBC1AAFF507D8916E98F119D67B2DD38F5EB7E0'
        Vhdx='13F9420E9578E39012B5DBB0DBBAEACCB4C464245D279FA330EDC1D1B4EA639D'
        Fat='FB31DD250E8AB7B847E560F95EEF9F209BCD99B3E0C4F0A811C17AC41B1BC8F4'
        Ntfs='BF02826334CF8564B5BA7D7B34028E335D065295250636ADFACA714EF2211430'
    }
    foreach($n in $packages.Keys) {
        $out="$lab\discutils.$n.0.16.13.nupkg"
        Assert-LabPath $out
        $fs=[IO.File]::Open($out,'Open','Read','Read')
        try{
            if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($fs)) -cne $packages[$n]){throw 'Wrong package.'}
            $fs.Position=0
            $zip=[IO.Compression.ZipArchive]::new($fs,'Read',$true)
            try{
                $bytes=[IO.MemoryStream]::new()
                $stream=$zip.GetEntry("lib/net5.0/DiscUtils.$n.dll").Open()
                try{$stream.CopyTo($bytes)}finally{$stream.Dispose()}
                $bytes.Position=0
                $assembly=[Runtime.Loader.AssemblyLoadContext]::Default.LoadFromStream($bytes)
                $bytes.Dispose()
                if($assembly.GetName().Name -cne "DiscUtils.$n"){throw 'Unexpected assembly.'}
            }finally{$zip.Dispose()}
        }finally{$fs.Dispose()}
    }
    [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance)
}
# Structural checks on the already authenticated, read-only view. No native
# image loading, registry import, shell commands or execution of recovered code.
# References: Microsoft PE/COFF, libregf REGF, wimlib header.h and resource.h.
function Read-RecoverySpan([IO.Stream]$Stream,[long]$Offset,[int]$Count) {
    if(!$Stream.CanRead -or !$Stream.CanSeek -or $Stream.CanWrite -or $Offset -lt 0 -or
       $Count -lt 1 -or $Count -gt 1MB -or $Offset -gt ($Stream.Length-$Count)){
        throw 'Invalid read-only recovery span.'
    }
    $Stream.Position=$Offset
    $bytes=[byte[]]::new($Count)
    $read=0
    while($read -lt $Count) {
        $n=$Stream.Read($bytes,$read,$Count-$read)
        if($n -le 0){throw 'Short recovery span.'}
        $read+=$n
    }
    return ,$bytes
}
function Get-RecoveryEfi([IO.Stream]$Stream) {
    $dos=Read-RecoverySpan $Stream 0 64
    $pe=[long][BitConverter]::ToUInt32($dos,60)
    if([BitConverter]::ToUInt16($dos,0) -ne 0x5a4d -or $pe -lt 64){throw 'Invalid EFI DOS header.'}
    $file=Read-RecoverySpan $Stream $pe 24
    $count=[BitConverter]::ToUInt16($file,6)
    $optional=[BitConverter]::ToUInt16($file,20)
    if([BitConverter]::ToUInt32($file,0) -ne 0x4550 -or [BitConverter]::ToUInt16($file,4) -ne 0x8664 -or
       !([BitConverter]::ToUInt16($file,22) -band 2) -or $count -lt 1 -or $count -gt 96 -or $optional -lt 112){
        throw 'Unexpected EFI machine or section count.'
    }
    $image=Read-RecoverySpan $Stream ($pe+24) $optional
    $entry=[long][BitConverter]::ToUInt32($image,16)
    $mapped=[long][BitConverter]::ToUInt32($image,56)
    $headers=[long][BitConverter]::ToUInt32($image,60)
    if([BitConverter]::ToUInt16($image,0) -ne 0x20b -or [BitConverter]::ToUInt16($image,68) -ne 10 -or
       $headers -lt ($pe+24+$optional+40*$count) -or $headers -gt $Stream.Length -or
       $entry -lt $headers -or $entry -ge $mapped){throw 'Invalid PE32+ EFI application header.'}
    $table=Read-RecoverySpan $Stream ($pe+24+$optional) (40*$count)
    $owners=0
    for($i=0;$i -lt $table.Length;$i+=40) {
        $virtual=[long][BitConverter]::ToUInt32($table,$i+8)
        $rva=[long][BitConverter]::ToUInt32($table,$i+12)
        $raw=[long][BitConverter]::ToUInt32($table,$i+16)
        $pos=[long][BitConverter]::ToUInt32($table,$i+20)
        if($rva+$virtual -gt $mapped -or ($raw -gt 0 -and ($pos -lt $headers -or $pos+$raw -gt $Stream.Length))){
            throw 'Invalid EFI section bounds.'
        }
        if($entry -ge $rva -and $entry -lt $rva+$virtual) {
            if($entry-$rva -ge $raw -or !([BitConverter]::ToUInt32($table,$i+36) -band 0x20000000)){
                throw 'EFI entry point is not backed by executable file bytes.'
            }
            $owners++
        }
    }
    if($owners -ne 1){throw 'Missing or ambiguous EFI entry point.'}
    [pscustomobject][ordered]@{Format='AMD64 PE32+ EFI';Sections=$count;EntryInCode=$true}
}
function Get-RecoveryBcd([IO.Stream]$Stream) {
    $h=Read-RecoverySpan $Stream 0 512
    $rootCell=[long][BitConverter]::ToUInt32($h,36)
    $extent=[long][BitConverter]::ToUInt32($h,40)
    if([Text.Encoding]::ASCII.GetString($h,0,4) -cne 'regf' -or [BitConverter]::ToUInt32($h,20) -ne 1 -or
       [BitConverter]::ToUInt32($h,28) -ne 0 -or $extent -lt 4096 -or $extent%4096 -or
       $extent+4096 -gt $Stream.Length -or $rootCell%8 -or $rootCell+80 -gt $extent){
        throw 'Invalid BCD hive geometry.'
    }
    $sum=0L
    for($i=0;$i -lt 508;$i+=4){$sum=$sum -bxor [long][BitConverter]::ToUInt32($h,$i)}
    if($sum -eq 0){$sum=1L}elseif($sum -eq 4294967295L){$sum--}
    if($sum -ne [BitConverter]::ToUInt32($h,508)){throw 'Invalid BCD hive header checksum.'}
    $bins=0
    $hasRoot=$false
    for($pos=0L;$pos -lt $extent;$pos+=$span) {
        $bin=Read-RecoverySpan $Stream (4096+$pos) 32
        $span=[long][BitConverter]::ToUInt32($bin,8)
        if([Text.Encoding]::ASCII.GetString($bin,0,4) -cne 'hbin' -or [BitConverter]::ToUInt32($bin,4) -ne $pos -or
           $span -lt 4096 -or $span%4096 -or $pos+$span -gt $extent){throw 'Invalid BCD hive bin.'}
        if($rootCell -ge $pos+32 -and $rootCell+80 -le $pos+$span){
            $rootKey=Read-RecoverySpan $Stream (4096+$rootCell) 80
            $cell=-[long][BitConverter]::ToInt32($rootKey,0)
            if($cell -lt 80 -or $cell%8 -or $rootCell+$cell -gt $pos+$span -or
               [Text.Encoding]::ASCII.GetString($rootKey,4,2) -cne 'nk' -or
               !([BitConverter]::ToUInt16($rootKey,6) -band 4) -or
               [BitConverter]::ToUInt16($rootKey,76)+80 -gt $cell){throw 'Invalid BCD root key.'}
            $hasRoot=$true
        }
        $bins++
    }
    if(!$hasRoot){throw 'BCD root outside hive bins.'}
    # A sequence mismatch can require log replay. Never replay a log or
    # infer that the boot entries point at a working Windows installation.
    [pscustomobject][ordered]@{Format='REGF';HeaderChecksum=$true;Bins=$bins;RootKey=$hasRoot
        SequenceMatched=([BitConverter]::ToUInt32($h,4) -eq [BitConverter]::ToUInt32($h,8))}
}
function Get-RecoveryWim([IO.Stream]$Stream) {
    $h=Read-RecoverySpan $Stream 0 208
    $count=[BitConverter]::ToUInt32($h,44)
    $bootIndex=[BitConverter]::ToUInt32($h,120)
    if([Convert]::ToHexString($h,0,8) -cne '4D5357494D000000' -or [BitConverter]::ToUInt32($h,8) -ne 208 -or
       [BitConverter]::ToUInt32($h,12) -notin 0x10d00,0xe00 -or [BitConverter]::ToUInt16($h,40) -ne 1 -or
       [BitConverter]::ToUInt16($h,42) -ne 1 -or $count -lt 1 -or $count -gt 32 -or $bootIndex -gt $count){
        throw 'Invalid Windows RE WIM header.'
    }
    $ranges=@()
    foreach($slot in 48,72,96,124) {
        $sizeFlags=[BitConverter]::ToUInt64($h,$slot)
        $packed=$sizeFlags -band 0x00ffffffffffffffUL
        $offset=[BitConverter]::ToUInt64($h,$slot+8)
        $original=[BitConverter]::ToUInt64($h,$slot+16)
        if($slot -eq 124 -or ($slot -eq 96 -and !$bootIndex)){
            if(!$sizeFlags -and !$offset -and !$original){continue}
            if($slot -eq 96){throw 'WIM has boot metadata without an image index.'}
        }
        if(!$packed -or !$original -or $offset -lt 208 -or $offset -gt $Stream.Length -or
           $packed -gt ($Stream.Length-[long]$offset)){throw 'Windows RE WIM resource outside image.'}
        $end=[long]$offset+[long]$packed
        foreach($other in $ranges){
            if($offset -lt $other.End -and $end -gt $other.Start){throw 'Overlapping WIM resources.'}
        }
        $ranges+=[pscustomobject]@{Start=$offset;End=$end}
        if($slot -eq 72) {
            if($packed -gt 1MB -or $packed -ne $original -or $packed%2 -or ($h[79] -band 4)){
                throw 'Unexpected WIM XML resource.'
            }
            $xmlBytes=Read-RecoverySpan $Stream $offset $packed
        }
    }
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing='Prohibit'
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=1MB
    $indices=[Collections.Generic.HashSet[int]]::new()
    try {
        $xml=[Text.UnicodeEncoding]::new($false,$false,$true).GetString($xmlBytes).TrimStart([char]0xfeff)
        $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xml),$settings)
        try {
            while($reader.Read()){
                if($reader.Depth -gt 32){throw 'Depth'}
                if($reader.NodeType -ne 'Element'){continue}
                if(!$reader.Depth -and $reader.Name -cne 'WIM'){throw 'Root'}
                if($reader.Depth -eq 1 -and $reader.Name -ceq 'IMAGE'){
                    $value=$reader.GetAttribute('INDEX')
                    if($value -cnotmatch '^[1-9][0-9]?$' -or [int]$value -gt $count -or !$indices.Add([int]$value)){
                        throw 'Index'
                    }
                }
            }
        } finally {$reader.Dispose()}
    } catch {throw 'Invalid Windows RE WIM catalog.'}
    if($indices.Count -ne $count){throw 'WIM image count differs from its catalog.'}
    [pscustomobject][ordered]@{Format='MSWIM';Images=$count;BootIndex=$bootIndex;Resources=$ranges.Count;CatalogMatched=$true}
}
function Read-IntegrityResource($Volume,[string]$Relative,[string]$Label,[string]$Magic,[long]$Limit) {
    $handle=$Volume.OpenFile($Relative,'Open','Read')
    try{
        $length=$handle.Length
        $first=[byte[]]::new($Magic.Length)
        if($handle.CanWrite -or $length -lt 4096 -or $length -gt $Limit -or
           $handle.Read($first,0,$first.Length) -ne $first.Length -or
           [Text.Encoding]::ASCII.GetString($first) -cne $Magic){
            throw "Unexpected Windows resource $Label."
        }
        $shape=switch -CaseSensitive ($Label) {
            'Windows Boot Manager' {Get-RecoveryEfi $handle}
            'BCD' {Get-RecoveryBcd $handle}
            'Windows RE' {Get-RecoveryWim $handle}
        }
        $handle.Position=0
        $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($handle))
        if($handle.Position -ne $length){throw 'Incomplete recovery file read.'}
        $result=[pscustomobject]@{Resource=$Label;Bytes=$length;SHA256=$digest}
        if($null -ne $shape){$result | Add-Member -NotePropertyName Structure -NotePropertyValue $shape}
        $result
    }finally{$handle.Dispose()}
}
function Get-IntegrityResources([string]$Base,$Snapshot) {
    $opened=[Collections.Generic.List[IDisposable]]::new()
    $images=[Collections.Generic.List[DiscUtils.Vhdx.DiskImageFile]]::new()
    $folder="$Base\KernAid-LAB\Virtual Hard Disks"
    $diskPath="$folder\$($Snapshot.Leaf)"
    try{
        for($i=0;$i -lt 3;$i++) {
            if([IO.Path]::GetDirectoryName($diskPath) -cne $folder){throw 'Invalid layer.'}
            Assert-LabPath $diskPath
            $record=@($Snapshot.Files | Where-Object {"$Base\$($_.File)" -ceq $diskPath})
            if($record.Count -ne 1){throw 'Missing layer in verified image.'}
            $h=[IO.File]::Open($diskPath,'Open','Read','Read')
            $opened.Add($h)
            # Authenticate exactly the stream the library will read and retain
            # every parent until all resource reads are complete.
            if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($h)) -cne $record[0].Hash){throw 'Changed layer.'}
            $h.Position=0
            $layer=[DiscUtils.Vhdx.DiskImageFile]::new($h,'None')
            $images.Add($layer)
            $opened.Add($layer)
            $diskPath=(Get-VHD -Path $diskPath).ParentPath
        }
        if($diskPath){throw 'Unexpected fourth layer.'}
        $disk=[DiscUtils.Vhdx.Disk]::new($images,'None')
        $opened.Add($disk)
        if($disk.Capacity -ne $size -or $disk.Content.CanWrite){throw 'Unexpected disk view.'}
        $table=[DiscUtils.Partitions.GuidPartitionTable]::new($disk)
        $expected=@('c12a7328-f81f-11d2-ba4b-00a0c93ec93b','e3c9e316-0b5c-4db8-817d-f92df00215ae',
                    'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7','de94bba4-06d1-4d40-a16a-bfd50179d6ac')
        if($table.Partitions.Count -ne 4){throw 'Unexpected Windows GPT.'}
        $last=0L
        for($i=0;$i -lt 4;$i++) {
            $p=$table.Partitions[$i]
            if($p.GuidType -ne [guid]$expected[$i] -or $p.FirstSector -le $last -or
               $p.LastSector -le $p.FirstSector -or $p.LastSector -ge $disk.Capacity/$disk.SectorSize){
                throw 'Unexpected partition layout.'
            }
            $last=$p.LastSector
        }
        $boot=$table.Partitions[0].Open()
        $opened.Add($boot)
        $fat=[DiscUtils.Fat.FatFileSystem]::new($boot)
        $opened.Add($fat)
        # DiscUtils.Fat exposes short names. Resolve the unique candidate.
        $dirs=@($fat.GetDirectories('EFI')|Where-Object {$_ -match '^EFI\\MICROS~[1-9]$'})
        if($dirs.Count -ne 1){throw 'Ambiguous boot directory.'}
        $resources=@(
            Read-IntegrityResource $fat "$($dirs[0])\Boot\bootmgfw.efi" 'Windows Boot Manager' 'MZ' 32MB
            Read-IntegrityResource $fat "$($dirs[0])\Boot\BCD" 'BCD' 'regf' 32MB
        )
        $volume=$table.Partitions[2].Open()
        $opened.Add($volume)
        $sector=[byte[]]::new(512)
        if($volume.Read($sector,0,512) -ne 512){throw 'Short volume header.'}
        $marker=[Text.Encoding]::ASCII.GetString($sector,3,8)
        $os=if($marker -ceq '-FVE-FS-'){'BitLocker'}elseif($marker -ceq 'NTFS    '){'NTFS'}else{throw 'Unexpected Windows volume.'}
        if($os -ceq 'NTFS'){
            $volume.Position=0
            $ntfs=[DiscUtils.Ntfs.NtfsFileSystem]::new($volume)
            $opened.Add($ntfs)
            foreach($file in 'sfc.exe','Dism.exe','Dism\DismCore.dll','winload.efi','ntoskrnl.exe','wbadmin.exe'){
                $resources+=Read-IntegrityResource $ntfs "Windows\System32\$file" $file 'MZ' 256MB
            }
        }
        $re=$table.Partitions[3].Open()
        $opened.Add($re)
        $rescue=[DiscUtils.Ntfs.NtfsFileSystem]::new($re)
        $opened.Add($rescue)
        $resources+=Read-IntegrityResource $rescue 'Recovery\WindowsRE\Winre.wim' 'Windows RE' 'MSWIM' 4GB
        [pscustomobject][ordered]@{WindowsVolume=$os;SystemFilesRead=($os -ceq 'NTFS');Files=$resources}
    }finally{
        for($i=$opened.Count-1;$i -ge 0;$i--){$opened[$i].Dispose()}
    }
}
