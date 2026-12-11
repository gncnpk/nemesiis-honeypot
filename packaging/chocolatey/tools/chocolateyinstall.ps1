$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$url = 'https://github.com/gncnpk/nemesiis-honeypot/archive/refs/tags/v1.0.1.zip'
$checksum = '21a98b24009fee7d5467cccffd7c95c90473d4b175314d2e06d78e4615c28e32'
$packageArgs = @{
  packageName   = $env:ChocolateyPackageName
  unzipLocation = $toolsDir
  url           = $url
  checksum      = $checksum
  checksumType  = 'sha256'
}
Install-ChocolateyZipPackage @packageArgs
$extracted = Join-Path $toolsDir 'nemesiis-honeypot-1.0.1'
$bat = Join-Path $extracted 'packaging\windows\iis-honeypot.bat'
Install-BinFile -Name 'iis-honeypot' -Path $bat
Write-Host 'Run: iis-honeypot --port 8081'
Write-Host 'Set log_path in your config to a writable Windows path. Reporting is off by default.'
