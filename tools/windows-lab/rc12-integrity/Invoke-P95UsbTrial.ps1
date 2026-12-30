#Requires -Version 7.2
#Requires -Modules Hyper-V
# Fixed, operator-authorized QA only. No shell is exposed to the assistant.
# Requires a pre-staged disposable CP06 child and a dedicated encrypted test disk.
# No provisioning, credential generation, checkpoint changes or power controls.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet("Inspect","Repair","Resume","RecoverFiles")][string]$Action)

$ErrorActionPreference="Stop"
$lab='D:\ailab'
$road="$lab\TestData\KernAid-0.2.0\Roadmap"
$rc="$lab\KernAid-RC10-Lab"
$vmid=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$vm=Get-VM -Id $vmid
if($vm.Name -cne "KernAid-LAB" -or
    $vm.Generation -ne 2 -or
    $vm.Path -ine "$lab\VMs\KernAid-LAB\Config\KernAid-LAB" -or
    ($vm.NetworkAdapters|Where-Object SwitchName)){throw 'unexpected VM or online'}
$iso="$lab\ISO\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_it-it.iso"
$z="$lab\KernAid-RC12-Lab"
if((Get-Item $z).LinkType -or !(Get-Acl $z).AreAccessRulesProtected){throw 'bad RC12 location'}
$new="$lab\KernAid-RC14-Lab"
if((Get-Item -LiteralPath $new).LinkType -or !(Get-Acl -LiteralPath $new).AreAccessRulesProtected){throw 'bad RC14 path'}
$ns='root\virtualization\v2'
if((Get-Item -LiteralPath $rc).LinkType -or !(Get-Acl -LiteralPath $rc).AreAccessRulesProtected){throw 'private only'}
$lock=[IO.File]::Open("$road\lab-kvp.lock",'Open','ReadWrite','None')
try{
    if((Get-Process -Name vmconnect -ErrorAction SilentlyContinue) -or
        $vm.NetworkAdapters.Count -ne 1 -or
        $vm.NetworkAdapters[0].SwitchName -or
        $vm.NetworkAdapters[0].MacAddress -ne '00155DB27703'){throw 'unexpected console or adapter'}
    $settings=Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemSettingData -Filter "InstanceID='Microsoft:$vmid'"
    if($settings.BiosGuid -ne '06946421-77DB-4B33-9942-639E7FFD9AEB' -or
        $settings.VirtualSystemType -ne 'Microsoft:Hyper-V:System:Realized'){throw 'firmware identity mismatch'}
    $snapshots=Get-VMSnapshot -VM $vm
    foreach($id in @('489661fe-c7d0-4a55-9a63-ddc31323b949','87704b83-ab55-4eb9-ac8c-e5b9a37788ca','5ba83db9-80cd-48db-9409-96eb1bc616e7')){if($id -notin $snapshots.Id){throw 'missing original snapshot'}}
    $hd=@(Get-VMHardDiskDrive -VM $vm | Sort-Object ControllerLocation)
    if($hd.Count -ne 2 -or
        $hd[0].ControllerType -ne 'SCSI' -or
        $hd[0].ControllerNumber -ne 0 -or
        $hd[0].ControllerLocation -ne 0){throw 'disk count changed'}
    $dvd=@(Get-VMDvdDrive -VM $vm|Sort-Object ControllerLocation)
    if($dvd.Count -ne 3 -or ($dvd.ControllerLocation -join ',') -ne '1,2,3' -or $dvd[2].Path){throw 'unexpected dvd'}

    $pin=Get-Content -Raw -LiteralPath "$new\Prove\guest14.json"|ConvertFrom-Json
    $meta=Get-VHD $hd[0].Path
    if($vm.ParentSnapshotId -ne 'c857446e-5fad-448e-a59c-d14c706ed712' -or
        $hd[1].Path -ne "$new\Media\Backup.vhdx" -or
        $hd[1].ControllerType -ne 'SCSI' -or
        $hd[1].ControllerNumber -ne 0 -or
        $hd[1].ControllerLocation -ne 4 -or
        (Get-VHD $hd[1].Path).DiskIdentifier -ne '3BF39BF6-41DC-4AC6-B47E-A2FF017D7328' -or
        $meta.ParentPath -ne "$z\Integrity.vhdx" -or
        $meta.Path -ne $pin.OS -or
        $dvd[0].Path -ne $iso -or
        $dvd[1].Path -or
        $meta.DiskIdentifier -ne '4633B91D-BCB8-4B20-8B05-0DE4DA1F3336'){throw 'unexpected disks'}
    $cred=Import-Clixml -LiteralPath "$rc\Setup\AiAgent.dpapi.xml"
    if($cred.UserName -cne 'KERNAID-RC10\AiAgent' -or
        $cred.Password.Length -ne 32 -or
        $vm.State -ne 'Running' -or
        $vm.Heartbeat -notlike 'Ok*'){throw 'wrong session target'}
    $guest=New-PSSession -VMId $vmid -Credential $cred -ErrorAction Stop
    try{
        if($guest.State -ne 'Opened' -or $guest.VMId -ne $vmid){throw 'session mismatch'}
        $exe="$lab\KernAid-Windows-P95\Privata\KernAid.Maintenance.exe"
        $sha='FCB230CB97DEB8717A9ED4C623DF230D19D916290120D8D46AF8FCB9A64683F8'
        if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid'){throw 'invalid signature'}
        $readings=Invoke-Command -Session $guest -ScriptBlock {
            $ErrorActionPreference='Stop'
            $info=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
            $paths=@(
                'C:\Windows\System32\it-IT\charmap.exe.mui',
                'C:\Windows\WinSxS\amd64_microsoft-windows-charmap.resources_31bf3856ad364e35_10.0.26100.8457_it-it_0fb00c1871fb24c0\charmap.exe.mui',
                'C:\Windows\WinSxS\amd64_microsoft-windows-cleanmgr.resources_31bf3856ad364e35_10.0.26100.8115_it-it_866423c812bfa29e\cleanmgr.exe.mui',
                'C:\Windows\System32\it-IT\cleanmgr.exe.mui'
            )
            $hashes=foreach($p in $paths){
                if(Test-Path -LiteralPath $p -PathType Leaf){(Get-FileHash -LiteralPath $p).Hash}else{'ABSENT'}
            }
            [pscustomobject]@{Version=$info.BuildNumber;Boot=$info.LastBootUpTime.ToUniversalTime().ToString('o');SFC=$hashes[0];SFCsource=$hashes[1];DISM=$hashes[2];DISMpeer=$hashes[3];Pending=(Test-Path -LiteralPath C:\Windows\WinSxS\pending.xml)}
        }
        if($readings.Version -ne '26300' -or
            $readings.SFCsource -ne '38e0ce94344094b1c6608e41148acd5f4cb54c7572896527ea5fc79f3145bc55' -or
            $readings.DISMpeer -ne '2086678b2db1ef601eb1b2e0bb409ce10247b2314780ae6bbdb352ab0786cc6b'){throw 'unexpected reference'}

        $readings | Select-Object Boot,Version,SFC,SFCsource,DISM,DISMpeer,Pending
        if($Action -eq 'Inspect'){return}
        if($Action -eq 'RecoverFiles'){
            if($readings.Pending -or $readings.SFC -ne $readings.SFCsource -or $readings.DISM -ne $readings.DISMpeer){throw 'unexpected initial state'}
            Invoke-Command -Session $guest -ScriptBlock {
                $ErrorActionPreference='Stop'
                if($env:COMPUTERNAME -ne 'KERNAID-RC10' -or
                    (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '06946421-77DB-4B33-9942-639E7FFD9AEB'){throw 'wrong guest'}
                $os=Get-Disk -Number 0
                $v=Get-Disk -Number 1
                if(@(Get-Disk).Count -ne 2 -or
                    !$os.IsBoot -or
                    !$os.IsSystem -or
                    $os.UniqueId -ne '600224801DB93346B8BC0DE4DA1F3336' -or
                    $v.UniqueId -ne '60022480F69BF33BDC41A2FF017D7328' -or
                    $v.Location -notlike '*LUN 4' -or
                    $v.Size -ne 126GB -or
                    $v.IsSystem -or
                    $v.IsBoot -or
                    $v.FriendlyName -ne 'Msft Virtual Disk' -or
                    $v.BusType -ne 'SAS' -or
                    (Get-Volume -DriveLetter D).FileSystemLabel -ne 'CENA_X64FREE_IT-IT_DV9'){throw 'bad guest disks'}

                if($v.Guid -ne '{c59584e5-6343-4a74-a531-f1bbc1eb2446}' -or
                    (Get-Partition -DriveLetter G).DiskNumber -ne 1 -or
                    $os.Guid -ne '{c6ff65b5-ab6e-49a2-9e7a-0564e81ffeae}'){throw 'partition drift'}

                if((Get-BitLockerVolume -MountPoint G:).LockStatus -ne 'Unlocked' -or
                    (Get-Volume -DriveLetter G).FileSystemLabel -ne 'KERNAIDIMAGE' -or
                    (Get-Process wbadmin,wbengine,sfc,dism -ErrorAction SilentlyContinue|Where-Object {$_.ProcessName -ne 'wbengine'})){throw 'image occupied'}
                $root='G:\WindowsImageBackup\KERNAID-RC10'
                $set=@(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object Name -match '^Backup [\d -]+$')
                if($set.Count -ne 1 -or $set[0].LinkType -or (Get-Item -LiteralPath $root -Force).LinkType){throw 'bad set'}
                $all=@(Get-ChildItem -LiteralPath $set[0].FullName -File -Force|Where-Object Extension -eq '.vhdx')
                $osImage=@($all|Where-Object Length -gt 4GB)
                if($all.Count -lt 2 -or $osImage.Count -ne 1 -or $osImage[0].LinkType){throw 'ambiguous OS image'}
                $path=$osImage[0].FullName
                if((Get-DiskImage -ImagePath $path).Attached -or !$path.StartsWith('G:\WindowsImageBackup\KERNAID-RC10\Backup ')){throw 'image already mounted'}
                $before=(Get-FileHash -LiteralPath $path).Hash
                $mounted=Mount-DiskImage -ImagePath $path -Access ReadOnly -NoDriveLetter -PassThru
                try{
                    $read=Get-Disk -Number $mounted.Number
                    if(!$read.IsReadOnly -or $read.Number -lt 2 -or $read.IsBoot -or $read.IsSystem){throw 'unexpected disk'}
                    $parts=@(Get-Partition -DiskNumber $read.Number |Where-Object {$_.Size -gt 60GB -and !$_.DriveLetter})
                    if($parts.Count -ne 1){throw 'bad partition'}
                    $volume=Get-Volume -Partition $parts[0]
                    if($volume.FileSystem -ne 'NTFS' -or
                        $volume.Path -notmatch '^\\\\\?\\Volume\{[a-fA-F0-9-]{36}\}\\$' -or
                        $volume.Path -eq (Get-Volume -DriveLetter C).Path){throw 'bad image volume'}
                    $win=$volume.Path+'Windows\'
                    $source=$win+'System32\it-IT\cleanmgr.exe.mui'
                    $ref=$win+'WinSxS\amd64_microsoft-windows-charmap.resources_31bf3856ad364e35_10.0.26100.8457_it-it_0fb00c1871fb24c0\charmap.exe.mui'
                    if(![IO.File]::Exists($source) -or
                        ![IO.File]::Exists($ref) -or
                        [IO.File]::Exists($win+'System32\it-IT\charmap.exe.mui') -or
                        [IO.File]::Exists($win+'WinSxS\amd64_microsoft-windows-cleanmgr.resources_31bf3856ad364e35_10.0.26100.8115_it-it_866423c812bfa29e\cleanmgr.exe.mui')){throw 'unexpected pre-repair image'}
                    $dir='C:\ProgramData\KernAid-P95-restore-'+[guid]::NewGuid().ToString('N')
                    $null=[IO.Directory]::CreateDirectory($dir)
                    [IO.File]::Copy($source,$dir+'\cleanmgr.exe.mui',$false)
                    [IO.File]::Copy($ref,$dir+'\charmap.exe.mui',$false)
                    $first=(Get-FileHash -LiteralPath "$dir\cleanmgr.exe.mui").Hash
                    $second=(Get-FileHash -LiteralPath "$dir\charmap.exe.mui").Hash
                    if($first -ne '2086678B2DB1EF601EB1B2E0BB409CE10247B2314780AE6BBDB352AB0786CC6B' -or
                        $second -ne '38E0CE94344094B1C6608E41148ACD5F4CB54C7572896527EA5FC79F3145BC55'){throw 'restored hashes'}
                }finally{
                    $null=Dismount-DiskImage -ImagePath $path -ErrorAction Stop
                }
                if((Get-DiskImage -ImagePath $path).Attached -or (Get-FileHash -LiteralPath $path).Hash -ne $before){throw 'original drift'}
                [pscustomobject]@{Version=1;Images=$all.Count;Bytes=$osImage[0].Length;Source=$before;ReadOnly=$true;Unchanged=$true;PreImageFaults=2;Recovered=@($first,$second)}
            }
            return
        }
        if($Action -eq 'Repair'){
            if($readings.Pending -or
                $readings.SFC -ne 'ABSENT' -or
                $readings.DISM -ne 'ABSENT' -or
                (Get-PSDrive D).Free -lt 32GB -or
                !(Test-Path "$new\Media\Recovery.dpapi.xml")){throw 'bad trial state'}
        }
        if($Action -eq 'Resume'){

            $key=Import-Clixml -LiteralPath "$new\Media\Recovery.dpapi.xml"
            if($key -isnot [pscredential] -or
                $key.UserName -cne 'Backup.60022480F69BF33BDC41A2FF017D7328' -or
                $key.Password.Length -ne 55){throw 'wrong protector'}
            Invoke-Command -Session $guest -ArgumentList $key -ScriptBlock {param($key)

                $ErrorActionPreference='Stop'
                if($env:COMPUTERNAME -ne 'KERNAID-RC10' -or
                    (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '06946421-77DB-4B33-9942-639E7FFD9AEB'){throw 'wrong guest'}
                $os=Get-Disk -Number 0
                $v=Get-Disk -Number 1
                if(@(Get-Disk).Count -ne 2 -or
                    !$os.IsBoot -or
                    !$os.IsSystem -or
                    $os.UniqueId -ne '600224801DB93346B8BC0DE4DA1F3336' -or
                    $v.UniqueId -ne '60022480F69BF33BDC41A2FF017D7328' -or
                    $v.Location -notlike '*LUN 4' -or
                    $v.Size -ne 126GB -or
                    $v.IsSystem -or
                    $v.IsBoot -or
                    $v.FriendlyName -ne 'Msft Virtual Disk' -or
                    $v.BusType -ne 'SAS' -or
                    (Get-Volume -DriveLetter D).FileSystemLabel -ne 'CENA_X64FREE_IT-IT_DV9'){throw 'bad guest disks'}

                if($v.Guid -ne '{c59584e5-6343-4a74-a531-f1bbc1eb2446}' -or
                    (Get-Partition -DriveLetter G).DiskNumber -ne 1 -or
                    $os.Guid -ne '{c6ff65b5-ab6e-49a2-9e7a-0564e81ffeae}'){throw 'partition drift'}

                $volume=Get-BitLockerVolume -MountPoint 'G:'
                if($volume.LockStatus -eq 'Locked'){
                    try{$null=Unlock-BitLocker -MountPoint 'G:' -RecoveryPassword $key.GetNetworkCredential().Password -ErrorAction Stop}catch{throw 'could not unlock test backup'}
                }
                $volume=Get-BitLockerVolume -MountPoint 'G:'
                if($volume.ProtectionStatus -ne 'On' -or
                    $volume.LockStatus -ne 'Unlocked' -or
                    $volume.VolumeStatus -ne 'FullyEncrypted' -or
                    (Get-Volume -DriveLetter G).FileSystemLabel -ne 'KERNAIDIMAGE'){throw 'media unavailable'}
                'PASS backup unlocked with separate recovery password'
            }
        }

        if((Get-FileHash -LiteralPath $exe).Hash -ne $sha){throw 'bad source'}
        $target="C:\ProgramData\P95-$sha.exe"
        if(!(Invoke-Command -Session $guest -ArgumentList $target -ScriptBlock {param($p) Test-Path -LiteralPath $p})){
            Copy-Item -LiteralPath $exe -Destination $target -ToSession $guest
        }
        Invoke-Command -Session $guest -ArgumentList $target,$sha,$Action -ScriptBlock {param($file,$hash,$action)

            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne 'KERNAID-RC10' -or
                (Get-CimInstance Win32_ComputerSystemProduct).UUID -ne '06946421-77DB-4B33-9942-639E7FFD9AEB'){throw 'wrong guest'}
            $os=Get-Disk -Number 0
            $v=Get-Disk -Number 1
            if(@(Get-Disk).Count -ne 2 -or
                !$os.IsBoot -or
                !$os.IsSystem -or
                $os.UniqueId -ne '600224801DB93346B8BC0DE4DA1F3336' -or
                $v.UniqueId -ne '60022480F69BF33BDC41A2FF017D7328' -or
                $v.Location -notlike '*LUN 4' -or
                $v.Size -ne 126GB -or
                $v.IsSystem -or
                $v.IsBoot -or
                $v.FriendlyName -ne 'Msft Virtual Disk' -or
                $v.BusType -ne 'SAS' -or
                (Get-Volume -DriveLetter D).FileSystemLabel -ne 'CENA_X64FREE_IT-IT_DV9'){throw 'bad guest disks'}

            if($v.Guid -ne '{c59584e5-6343-4a74-a531-f1bbc1eb2446}' -or
                (Get-Partition -DriveLetter G).DiskNumber -ne 1 -or
                $os.Guid -ne '{c6ff65b5-ab6e-49a2-9e7a-0564e81ffeae}'){throw 'partition drift'}

            if($file -cne "C:\ProgramData\P95-$hash.exe" -or
                (Get-FileHash -LiteralPath $file).Hash -ne $hash -or
                ![Environment]::Is64BitProcess){throw 'guest package mismatch'}
            $a=[Reflection.Assembly]::LoadFrom($file)
            $stat=[Reflection.BindingFlags]'Static,Public,NonPublic'
            $inst=[Reflection.BindingFlags]'Instance,Public,NonPublic'
            $ns='KernAid.Maintenance.'
            $lease=$a.GetType($ns+'Store').GetMethod('Lock',$stat).Invoke($null,$null)
            try{
                if($action -eq "Repair"){

                    $r=$a.GetType($ns+'IntegrityRepair')
                    $both=[Enum]::Parse($r.GetNestedType('Scope',[Reflection.BindingFlags]'NonPublic'),'Both')
                    $plan=$r.GetMethod('Prepare',$stat).Invoke($null,@($both,[char]'G',[char]'D'))
                    $review=$r.GetField('Review',$inst).GetValue($plan)
                    if(!$r.GetProperty('Ready',$inst).GetValue($plan,$null)){$review;throw 'preflight inconclusive'}
                    foreach($expected in @(
                        'DISM',
                        '/RestoreHealth /Source:WIM:D:\sources\install.wim:1 /LimitAccess /NoRestart',
                        '/scannow','45d0a6aa3901230affd7e931c00b6d2251e5541841ae0990b7c42fdfa14d301e',
                        'Destinazione   G:', 'Windows   C:'
                    )
                    ){
                        if(!$review.ToLowerInvariant().Contains($expected.ToLowerInvariant())){throw ("missing plan condition "+$expected)}
                    }
                    $image=$r.GetField('image',$inst).GetValue($plan)
                    $targetVolume=(Get-Volume -DriveLetter G).Path.TrimEnd('\')
                    if($targetVolume.Length -ne 48 -or
                        $image.GetType().GetField('arguments',$inst).GetValue($image) -ine "start backup -backupTarget:$targetVolume -include:C: -allCritical -vssCopy -quiet"){throw 'backup plan'}
                    $digest=$r.GetField('Digest',$inst).GetValue($plan)
                    if($digest -notmatch '^[a-f0-9]{64}$'){throw 'plan identity'}
                    "PLAN $digest"
                    $result=$r.GetMethod('Apply',$inst).Invoke($plan,@($digest))
                }elseif($action -eq "Resume"){

                    $r=$a.GetType($ns+'IntegrityRepair')
                    $result=$r.GetMethod('Resume',$stat).Invoke($null,@([char]'G'))
                }else{throw "wrong mode"}

                $type=$result.GetType()
                $type.GetField('State',$inst).GetValue($result)
                $type.GetField('Receipt',$inst).GetValue($result)
                $type.GetField('Summary',$inst).GetValue($result)

            }catch{
                $err=$_.Exception.GetBaseException()
                $err.GetType().FullName
                $err.Message
                $err.StackTrace -split '\r?\n' | Select-Object -First 4
                throw 'prova non riuscita'
            }finally{$lease.Dispose()}
        }

    }finally{Remove-PSSession -Session $guest}

}finally{$lock.Dispose()}
