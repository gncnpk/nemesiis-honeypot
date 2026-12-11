$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$url = 'https://github.com/gncnpk/nemesiis-honeypot/releases/download/v1.0.1/iis-honeypot-windows.zip'
$checksum = '9a0ccc346eaa3bb94864f24d7545517c732b70479f720d7edcf60c85cbadd38a'
$packageArgs = @{
  packageName   = $env:ChocolateyPackageName
  unzipLocation = $toolsDir
  url           = $url
  checksum      = $checksum
  checksumType  = 'sha256'
}
Install-ChocolateyZipPackage @packageArgs
$exe = Join-Path $toolsDir 'iis-honeypot.exe'
Install-BinFile -Name 'iis-honeypot' -Path $exe
Write-Host 'Run: iis-honeypot --port 8081'
Write-Host 'Set log_path in your config to a writable Windows path. Reporting is off by default.'
