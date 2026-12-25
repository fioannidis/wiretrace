$installDir = Join-Path $env:LOCALAPPDATA "Programs\WireTrace"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot "target\release\wiretrace.exe") (Join-Path $installDir "wiretrace.exe") -Force
Copy-Item (Join-Path $PSScriptRoot "assets\wiretrace.ico") (Join-Path $installDir "wiretrace.ico") -Force

$exePath = Join-Path $installDir "wiretrace.exe"
$icoPath = Join-Path $installDir "wiretrace.ico"

$ws = New-Object -ComObject WScript.Shell

$startMenuLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\WireTrace.lnk"
$s1 = $ws.CreateShortcut($startMenuLnk)
$s1.TargetPath = $exePath
$s1.WorkingDirectory = $installDir
$s1.IconLocation = $icoPath
$s1.Description = "WireTrace Network Mapper & UT683KIT"
$s1.Save()

$desktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) "WireTrace.lnk"
$s2 = $ws.CreateShortcut($desktopLnk)
$s2.TargetPath = $exePath
$s2.WorkingDirectory = $installDir
$s2.IconLocation = $icoPath
$s2.Description = "WireTrace Network Mapper & UT683KIT"
$s2.Save()

$appPathKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\wiretrace.exe"
New-Item -Path $appPathKey -Force | Out-Null
Set-ItemProperty -Path $appPathKey -Name "(Default)" -Value $exePath
Set-ItemProperty -Path $appPathKey -Name "Path" -Value $installDir

$uninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WireTrace"
New-Item -Path $uninstKey -Force | Out-Null
Set-ItemProperty -Path $uninstKey -Name "DisplayName" -Value "WireTrace"
Set-ItemProperty -Path $uninstKey -Name "DisplayVersion" -Value "0.2.0"
Set-ItemProperty -Path $uninstKey -Name "Publisher" -Value "WireTrace"
Set-ItemProperty -Path $uninstKey -Name "DisplayIcon" -Value $icoPath
Set-ItemProperty -Path $uninstKey -Name "InstallLocation" -Value $installDir

Write-Output "WireTrace installed to $installDir and added to Windows Start Menu Search."
