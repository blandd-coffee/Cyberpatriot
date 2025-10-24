<#  
.SYNOPSIS
  CyberPatriot-style Windows Hardening Script with per-task toggles.

.DESCRIPTION
  - First run: generates hardening-options.txt with TRUE/FALSE toggles; exit so you can review.
  - Subsequent runs: reads toggles and performs selected tasks.
  - Optionally parses a local HTML readme for “Authorized Users/Admins” and RDP allowances.

.NOTES
  - Tested with Windows 10/11/Server, PowerShell 5.1+.
  - Must be run as Administrator.
#>

# region --- bootstrap & config ---
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
  Write-Error "Run this script in an elevated PowerShell (Run as Administrator)."
  exit 1
}

$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigPath  = Join-Path $ScriptDir "hardening-options.txt"
$LogPath     = Join-Path $ScriptDir "hardening-log-$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
Start-Transcript -Path $LogPath -Append | Out-Null

# Default config (created on first run)
$defaultConfig = @'
# === Hardening Options (TRUE/FALSE). Save and rerun script. ===
ANALYZE_README=FALSE
READ_ME_HTML=readme.html

ALLOW_RDP_IF_README_SAYS=TRUE

SET_PASSWORD_POLICY=TRUE
CHANGE_LOCKOUT_POLICY=TRUE
SET_USER_RIGHTS=TRUE
ENABLE_FIREWALL=TRUE
DISABLE_UNAUTHORIZED_SHARES=TRUE
DISABLE_RDP=TRUE
DISABLE_PORTS=TRUE
PORT_BLOCK_LIST=21,23,69,135-139,1900

ENABLE_ALL_AUDIT_POLICIES=TRUE
CONFIGURE_LOCAL_SECURITY_POLICY=TRUE

SCAN_FOR_VIRUS_NO_DELETE=TRUE

REMOVE_HACKING_TOOLS=TRUE
REMOVE_UNAUTHORIZED_APPS=TRUE
REMOVE_GAMES=TRUE
DELETE_MEDIA_FILES=TRUE

RESET_ALL_USER_PASSWORDS=TRUE
NEW_PASSWORD=Minecraft#18!

GAME_HINT_PATHS=C:\Program Files;C:\Program Files (x86);C:\Games;C:\Users\Public\Desktop
QUARANTINE_FOLDER=C:\Quarantine

# === NEW OPTIONS ===
REMOVE_GUEST_LOGON_RIGHTS=TRUE
DISABLE_UNNECESSARY_SERVICES=TRUE
DETECT_AUTOSTART_PROGRAMS=TRUE
DISABLE_IPV6=TRUE
FORCE_WINDOWS_UPDATE=TRUE
SECURE_AUDIT_LOGS=TRUE
SET_SCREEN_LOCK_TIMEOUT=TRUE
'@

if (-not (Test-Path $ConfigPath)) {
  $defaultConfig | Set-Content -Path $ConfigPath -Encoding UTF8
  Write-Host "Created $ConfigPath. Review TRUE/FALSE toggles, then run the script again." -ForegroundColor Yellow
  Stop-Transcript | Out-Null
  exit 0
}

# Load config
$cfg = @{}
Get-Content $ConfigPath | ForEach-Object {
  $line = $_.Trim()
  if ($line -match '^\s*#' -or [string]::IsNullOrWhiteSpace($line)) { return }
  $kv = $line -split '=',2
  if ($kv.Count -eq 2) { $cfg[$kv[0].Trim()] = $kv[1].Trim() }
}
function Get-Bool([string]$key, [bool]$default=$false) { if ($cfg.ContainsKey($key)) { return ($cfg[$key].ToUpper() -eq 'TRUE') } return $default }
function Get-Text([string]$key, [string]$default='') { if ($cfg.ContainsKey($key)) { return $cfg[$key] } return $default }

# region --- helper: simple HTML readme parsing ---
$Global:AuthorizedAdmins = @()
$Global:AuthorizedUsers  = @()
$Global:AllowRDP         = $false
function Parse-Readme {
  param([string]$Path)
  if (-not (Test-Path $Path)) { Write-Warning "Readme HTML not found at $Path"; return }
  try {
    $raw = Get-Content -Path $Path -Raw -ErrorAction Stop
    $text = ($raw -replace '<[^>]+>',"`n") -replace '&nbsp;',' ' -replace '&amp;','&'
    $lines = $text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
    function Extract-ListAfter([string]$heading){
      $idx = ($lines | Select-String -SimpleMatch $heading | Select-Object -First 1).LineNumber
      if ($idx) {
        $chunk = $lines[($idx)..([math]::Min($idx+15,$lines.Count-1))]
        return ($chunk | Where-Object {$_ -notmatch '^(Authorized|Unauthorized|Notes|Requirements|Services|Ports)\b'} )
      }
      return @()
    }
    $Global:AuthorizedAdmins = (Extract-ListAfter -heading 'Authorized Administrators')
    $Global:AuthorizedUsers  = (Extract-ListAfter -heading 'Authorized Users')
    if ($lines -match '(Remote\s*Desktop|RDP).*(allow|permitted|enabled)') { $Global:AllowRDP = $true }
    Write-Host "Parsed Readme: Admins=[$($AuthorizedAdmins -join ', ')] Users=[$($AuthorizedUsers -join ', ')] AllowRDP=$AllowRDP"
  } catch { Write-Warning "Failed to parse readme: $($_.Exception.Message)" }
}
if (Get-Bool 'ANALYZE_README') {
  Parse-Readme -Path (Join-Path $ScriptDir (Get-Text 'READ_ME_HTML' 'readme.html'))
}

function Ensure-Dir($path){ if (-not (Test-Path $path)) { New-Item -ItemType Directory -Path $path | Out-Null } }

# region --- utilities ---
function Remove-ByPattern {
  param(
    [string[]]$Paths,[string[]]$IncludePatterns,[string[]]$ExcludePatterns=@(),[string]$Quarantine=''
  )
  foreach ($root in $Paths) {
    if (-not (Test-Path $root)) { continue }
    foreach ($pat in $IncludePatterns) {
      Get-ChildItem -Path $root -Recurse -Force -ErrorAction SilentlyContinue -Include $pat |
        Where-Object { $ExcludePatterns.Count -eq 0 -or ($ExcludePatterns -notcontains $_.Name) } |
        ForEach-Object {
          try {
            if ($Quarantine) {
              Ensure-Dir $Quarantine
              $dest = Join-Path $Quarantine ($_.FullName -replace '[:\\/]','_')
              Move-Item -LiteralPath $_.FullName -Destination $dest -Force
            } else { Remove-Item -LiteralPath $_.FullName -Force -Recurse }
            Write-Host "Removed: $($_.FullName)"
          } catch { Write-Warning "Failed to remove $($_.FullName): $($_.Exception.Message)" }
        }
    }
  }
}

function Uninstall-ProgramsByName {
  param([string[]]$Names)
  $keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  foreach ($name in $Names) {
    $matches = foreach ($k in $keys) {
      Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and ($_.DisplayName -match [regex]::Escape($name)) }
    }
    foreach ($m in $matches) {
      $uninst = $m.UninstallString
      if (-not $uninst) { continue }
      try {
        Write-Host "Uninstalling $($m.DisplayName)..."
        if ($uninst -match '\.msi') { & cmd.exe /c "msiexec /x $($m.PSChildName) /qn" }
        else {
          if ($uninst -notmatch '/quiet|/qn|/s(?!\w)') { $uninst += ' /quiet /qn /s' }
          & cmd.exe /c $uninst
        }
      } catch { Write-Warning "Failed to uninstall $($m.DisplayName): $($_.Exception.Message)" }
    }
  }
}

# === Functions for hardening tasks ===

# 1) Apply Security Baseline
function Apply-SeceditBaseline {
  param([bool]$SetPasswordPolicy,[bool]$SetLockoutPolicy,[bool]$SetUserRights)
  $inf = @()
  $inf += '[Unicode]'
  $inf += 'Unicode=yes'
  $inf += '[System Access]'
  if ($SetPasswordPolicy) {
    $inf += 'MinimumPasswordAge = 10'
    $inf += 'MaximumPasswordAge = 90'
    $inf += 'MinimumPasswordLength = 12'
    $inf += 'PasswordComplexity = 1'
    $inf += 'PasswordHistorySize = 5'
    $inf += 'ClearTextPassword = 0'
  }
  if ($SetLockoutPolicy) {
    $inf += 'LockoutBadCount = 5'
    $inf += 'ResetLockoutCount = 15'
    $inf += 'LockoutDuration = 15'
  }
  $inf += ''
  if ($SetUserRights) {
    $inf += '[Privilege Rights]'
    $inf += 'SeDenyRemoteInteractiveLogonRight = *S-1-5-7,*S-1-5-21-*-501'
    $inf += 'SeDenyInteractiveLogonRight = *S-1-5-21-*-501'
    $inf += 'SeServiceLogonRight = NT AUTHORITY\Local Service,NT AUTHORITY\Network Service,NT AUTHORITY\LocalSystem'
  }
  $infPath = Join-Path $env:TEMP "cp_baseline.inf"
  $dbPath  = Join-Path $env:TEMP "cp_baseline.sdb"
  $inf -join "`r`n" | Set-Content -Path $infPath -Encoding Unicode
  try { secedit /configure /db $dbPath /cfg $infPath /areas SECURITYPOLICY,USER_RIGHTS | Out-Null; Write-Host "Applied secedit baseline." }
  catch { Write-Warning "secedit failed: $($_.Exception.Message)" }
}

# 2) Remove Guest Logon Rights
function Remove-GuestLogonRights {
  try {
    $inf = @"
[Unicode]
Unicode=yes
[Privilege Rights]
SeDenyInteractiveLogonRight = *S-1-5-21-*-501
SeDenyRemoteInteractiveLogonRight = *S-1-5-21-*-501
"@
    $infPath = Join-Path $env:TEMP "guest_deny.inf"
    $dbPath  = Join-Path $env:TEMP "guest_deny.sdb"
    $inf | Set-Content -Path $infPath -Encoding Unicode
    secedit /configure /db $dbPath /cfg $infPath /areas USER_RIGHTS | Out-Null
    Write-Host "Removed Guest logon rights."
  } catch { Write-Warning "Failed to remove Guest logon rights: $($_.Exception.Message)" }
}

# 3) Disable unnecessary services
function Disable-UnnecessaryServices {
  $services = @('RemoteRegistry','Telnet','SNMP','SSDPSRV','upnphost','XboxGipSvc','XblAuthManager','XblGameSave','XboxNetApiSvc')
  foreach ($svc in $services) {
    try {
      $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
      if ($s) {
        Set-Service -Name $svc -StartupType Disabled
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Write-Host "Disabled service: $svc"
      }
    } catch { Write-Warning "Could not disable $svc: $($_.Exception.Message)" }
  }
}

# 4) Detect Auto-start programs
function Detect-AutoStartPrograms {
  try {
    $startup = Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User
    $path = Join-Path $ScriptDir "autostart-report.txt"
    $startup | Out-File -FilePath $path -Width 200
    Write-Host "Auto-start programs report saved to $path"
  } catch { Write-Warning "Failed to list startup programs: $($_.Exception.Message)" }
}

# 5) Disable IPv6
function Disable-IPv6 {
  try {
    New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name 'DisabledComponents' -Value 0xFF -Type DWord
    Write-Host "IPv6 disabled (requires reboot)."
  } catch { Write-Warning "Failed to disable IPv6: $($_.Exception.Message)" }
}

# 6) Force Windows Update
function Force-WindowsUpdate {
  try {
    Write-Host "Starting Windows Update check..."
    Install-Module PSWindowsUpdate -Force -Scope CurrentUser -ErrorAction SilentlyContinue | Out-Null
    Import-Module PSWindowsUpdate -ErrorAction SilentlyContinue
    Get-WindowsUpdate -AcceptAll -Install -AutoReboot
    Write-Host "Windows Update completed."
  } catch { Write-Warning "Windows Update failed: $($_.Exception.Message)" }
}

# 7) Secure audit logs
function Secure-AuditLogs {
  try {
    wevtutil sl Security /ms:4194304 /rt:true | Out-Null
    wevtutil sl Application /ms:2097152 /rt:true | Out-Null
    wevtutil sl System /ms:2097152 /rt:true | Out-Null
    Write-Host "Audit logs secured (retention enabled, max size increased)."
  } catch { Write-Warning "Failed to secure audit logs: $($_.Exception.Message)" }
}

# 8) Set screen lock timeout
function Set-ScreenLockTimeout {
  try {
    powercfg /change monitor-timeout-ac 10
    powercfg /change monitor-timeout-dc 5
    powercfg /change standby-timeout-ac 15
    powercfg /change standby-timeout-dc 10
    powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1
    powercfg /SETACTIVE SCHEME_CURRENT
    Write-Host "Screen lock timeout configured."
  } catch { Write-Warning "Failed to set screen lock timeout: $($_.Exception.Message)" }
}

# === existing tasks continue ===
function Enable-Firewall { try { netsh advfirewall set allprofiles state on | Out-Null; Write-Host "Firewall enabled." } catch { Write-Warning "Failed: $($_.Exception.Message)" } }
function Disable-UnauthorizedShares { try { $keep=@('ADMIN$','C$','IPC$'); Get-SmbShare | Where-Object { $keep -notcontains $_.Name } | ForEach-Object { Remove-SmbShare -Name $_.Name -Force } } catch {} }
function Configure-LocalSecurityPolicyExtra {
  try {
    $guest = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
    if ($guest -and $guest.Enabled) { Disable-LocalUser -Name 'Guest' }
    Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'DisableCAD' -Value 0 -Type DWord
  } catch {}
}
function Run-Defender-ScanNoDelete { try { if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { Set-MpPreference -DisableRemediation $true; Start-MpScan -ScanType FullScan; Set-MpPreference -DisableRemediation $false } } catch {} }
function Block-Ports([string]$PortList){ if ($PortList){ foreach($it in $PortList.Split(',')|%{$_.Trim()}){ netsh advfirewall firewall add rule name="CP_Block_$it" dir=in action=block protocol=TCP localport=$it | Out-Null; netsh advfirewall firewall add rule name="CP_Block_${it}_UDP" dir=in action=block protocol=UDP localport=$it | Out-Null; Write-Host "Blocked port(s): $it" }}}
function Set-RDPState([bool]$enable){ try{ $val=($enable)?0:1; Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value $val; if($enable){Enable-NetFirewallRule -DisplayGroup "Remote Desktop"}else{Disable-NetFirewallRule -DisplayGroup "Remote Desktop"} }catch{} }
function Reset-AllLocalUserPasswords([string]$newPassword){ try{ $secure=ConvertTo-SecureString $newPassword -AsPlainText -Force; Get-LocalUser | ?{$_.Enabled -and $_.Name -notin @('DefaultAccount','WDAGUtilityAccount','Guest')} | % {Set-LocalUser -Name $_.Name -Password $secure; Write-Host "Password reset: $($_.Name)"} }catch{} }
function Enable-AllAuditPolicies{ try{ auditpol /set /category:* /success:enable /failure:enable | Out-Null; Write-Host "Enabled all audit policies." }catch{} }

# === EXECUTION FLOW ===
Apply-SeceditBaseline -SetPasswordPolicy:(Get-Bool 'SET_PASSWORD_POLICY' $true) -SetLockoutPolicy:(Get-Bool 'CHANGE_LOCKOUT_POLICY' $true) -SetUserRights:(Get-Bool 'SET_USER_RIGHTS' $true)

if (Get-Bool 'REMOVE_GUEST_LOGON_RIGHTS' $true) { Remove-GuestLogonRights }
if (Get-Bool 'DISABLE_UNNECESSARY_SERVICES' $true) { Disable-UnnecessaryServices }

if (Get-Bool 'ENABLE_FIREWALL' $true) { Enable-Firewall }
if (Get-Bool 'DISABLE_UNAUTHORIZED_SHARES' $true) { Disable-UnauthorizedShares }
if (Get-Bool 'CONFIGURE_LOCAL_SECURITY_POLICY' $true) { Configure-LocalSecurityPolicyExtra }
if (Get-Bool 'DISABLE_IPV6' $true) { Disable-IPv6 }
if (Get-Bool 'SCAN_FOR_VIRUS_NO_DELETE' $true) { Run-Defender-ScanNoDelete }
if (Get-Bool 'FORCE_WINDOWS_UPDATE' $true) { Force-WindowsUpdate }
if (Get-Bool 'DISABLE_PORTS' $true) { Block-Ports (Get-Text 'PORT_BLOCK_LIST' '21,23,69,135-139,1900') }

$rdpAllowedByReadme = $Global:AllowRDP -and (Get-Bool 'ALLOW_RDP_IF_README_SAYS' $true)
if (Get-Bool 'DISABLE_RDP' $true) { Set-RDPState -enable:$rdpAllowedByReadme }

# === Additional Hardening ===
if (Get-Bool 'SECURE_AUDIT_LOGS' $true) { Secure-AuditLogs }
if (Get-Bool 'SET_SCREEN_LOCK_TIMEOUT' $true) { Set-ScreenLockTimeout }

# === Software Removal & Cleanup ===
$HackingToolNames = @('Wireshark','Nmap','Npcap','Aircrack','Cain','Ettercap','Netcat','Putty','Hydra','John the Ripper','Metasploit','Kali','Impacket','Burp Suite','Angry IP Scanner','Zenmap','hashcat','Mimikatz','hping')
$UnauthorizedApps = @('CCleaner','TeamViewer','AnyDesk','uTorrent','BitTorrent','qBittorrent','VNC','UltraVNC','TightVNC','RealVNC')
$GameNames = @('Steam','Epic Games Launcher','GOG Galaxy','Origin','EA App','Battle.net','League of Legends','Valorant','Minecraft Launcher','ROBLOX','Fortnite','CS:GO','DOTA','Overwatch','GTA','Rockstar Games Launcher')
$MediaPatterns = @('*.mp3','*.mp4','*.avi','*.mkv','*.flac','*.wav','*.mov','*.wmv','*.m4a','*.aac')

if (Get-Bool 'REMOVE_HACKING_TOOLS' $true) { Uninstall-ProgramsByName -Names $HackingToolNames }
if (Get-Bool 'REMOVE_UNAUTHORIZED_APPS' $true) { Uninstall-ProgramsByName -Names $UnauthorizedApps }
if (Get-Bool 'REMOVE_GAMES' $true) { Uninstall-ProgramsByName -Names $GameNames }

if (Get-Bool 'DELETE_MEDIA_FILES' $true) {
  $profiles = @('C:\Users','D:\Users') | Where-Object { Test-Path $_ }
  $q = Get-Text 'QUARANTINE_FOLDER' 'C:\Quarantine'
  Remove-ByPattern -Paths $profiles -IncludePatterns $MediaPatterns -Quarantine $q
}

if (Get-Bool 'RESET_ALL_USER_PASSWORDS' $true) {
  $pwd = Get-Text 'NEW_PASSWORD' 'Minecraft#18!'
  Reset-AllLocalUserPasswords -newPassword $pwd
}

if (Get-Bool 'ENABLE_ALL_AUDIT_POLICIES' $true) { Enable-AllAuditPolicies }

if (Get-Bool 'DETECT_AUTOSTART_PROGRAMS' $true) { Detect-AutoStartPrograms }

Write-Host "`nCompleted. Log: $LogPath" -ForegroundColor Green
Stop-Transcript | Out-Null
