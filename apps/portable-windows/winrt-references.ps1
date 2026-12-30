$ErrorActionPreference='Stop'
'/r:System.Windows.Forms.dll'
$root=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\UnionMetadata'
$metadata=Get-ChildItem -Path "$root\10.*\Windows.winmd" -File | Sort-Object -Property @{Expression={[version]$_.Directory.Name}} -Descending | Select-Object -First 1
if(!$metadata){throw 'Windows SDK metadata required to compile the local reader.'}
"/r:$($metadata.FullName)"
$framework=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
foreach($name in 'System.Runtime.WindowsRuntime','System.Runtime','System.Runtime.InteropServices.WindowsRuntime','System.Threading.Tasks','System.IO'){
    "/r:$framework\$name.dll"
}
