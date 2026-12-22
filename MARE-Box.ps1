<#
.SYNOPSIS
    Builds a FLARE-VM style Malware Analysis and Reverse Engineering (MARE) VM without Chocolatey
.DESCRIPTION
    Opens an installer window where you pick the tools and settings (like FLARE-VM), then installs
    with winget, official GitHub releases and vendor downloads. Tools go to C:\Tools, are callable
    from any prompt (C:\Tools\bin shims plus PATH), and get a categorised "MARE" Start Menu folder,
    a Desktop "Tools" shortcut and left-aligned taskbar pins. Also applies a red-and-black dark
    theme and wallpaper, debloats Windows 11, removes Edge, sets the classic right-click menu and
    optional auto-logon. Run it in an isolated VM and take a snapshot first.

    The console output is styled like FLARE-VM's installer: a startup banner with host, user, OS,
    memory, CPU, GPU and VM evidence, then pre-flight checks (admin rights, winget, disk space)
    that gate the install, and a colorised phase log. Every "MARE Prompt" shortcut runs a matching
    banner with system info and lab warnings, like FLARE-VM's flarevm.prompt.
.PARAMETER NoGui
    Do not open the installer window; use the parameters / -Config / defaults.
.PARAMETER Config
    JSON file saved from the installer window ("Save config"). Loads the selection and settings.
.PARAMETER DryRun
    Checks that every selected winget ID and download exists. Installs and changes nothing.
    The pre-flight checks still run, but only report; nothing is installed either way.
.PARAMETER Lite
    Unselects the heavy developer toolchains (VS Build Tools, .NET SDK, LLVM, MinGW, Rust, Go, Node).
.PARAMETER DefenderExclusions
    Add the tools and downloads folders to Microsoft Defender's exclusion list, so Defender does not
    quarantine tools while they are installed. MARE-Box never turns Defender off or changes its policies.
.PARAMETER SkipDebloat
    Keep all Windows apps and settings (also skips Edge removal).
.PARAMETER KeepEdge
    Debloat but leave Microsoft Edge alone.
.PARAMETER SkipTheme
    Keep the current light/dark setting and accent colour.
.PARAMETER SkipBanner
    Skip the console startup banner and pre-flight checks (for short logs and CI).
.PARAMETER WallpaperMode
    Generated (default: red-and-black MARE-Box wallpaper made for your screen), Url, File or None.
.PARAMETER WallpaperStyle
    Look of the generated wallpaper (any of the eight lab styles):
      HexWall  - wall of white hex bytes filling the complete right half of the screen, wordmark at
                 the center of the screen with two rules aligned to the wordmark itself
      Terminal - terminal-window frame over a hex wall: caption bar, host rows, C:\Tools> prompt
      Minimal  - dark gradient, small wordmark and host info only, no hex text
      Matrix   - columns of falling hex characters (white code rain), wordmark on a dark panel
      Circuit  - PCB traces with vias and pads routed over the right half, wordmark on the left
      Glitch   - the wordmark with RGB-split ghosts, torn slices and a bright hex strip
      Hive     - a honeycomb of hexagon outlines with a scattering of filled red cells
      Assembly - a fake disassembly listing (address, bytes, mnemonics) beside the wordmark (default)
    Ignored when -WallpaperMode is not Generated.
.PARAMETER WallpaperUrl
    Image to download when -WallpaperMode Url.
.PARAMETER WallpaperFile
    Local image when -WallpaperMode File.
.PARAMETER SkipShortcuts
    No Start Menu folder, Desktop shortcuts, shims or PATH changes.
.PARAMETER WallpaperOnly
    Redraw only the generated wallpaper for the current screen size, then exit (no install, no
    admin rights needed). The scheduled task 'MARE-Box Wallpaper' runs this at every sign-in.

.PARAMETER SignOut
    Sign out at the end of the run without asking, so the taskbar pins and wallpaper apply.
    Without it the script asks (unless -NoPause).

.PARAMETER SkipTaskbar
    Leave the taskbar alone (no left alignment, no pinned tools).
.PARAMETER SkipAutoLogon
    Do not configure automatic sign-in.
.PARAMETER AutoLogonUser
    Account to sign in automatically. Default: the current user.
.PARAMETER AutoLogonPassword
    SecureString password. If omitted you are asked in the window or the console.
.PARAMETER AutoLogonEncrypted
    Use Sysinternals Autologon (password kept as an encrypted LSA secret) instead of the
    plain-text Winlogon registry values.
.PARAMETER SkipClassicMenu
    Keep the Windows 11 compact right-click menu.
.PARAMETER SkipRestorePoint
    Do not create a System Restore point before debloating.
.PARAMETER LabProfile
    Which tools are ticked by default: Minimal, Standard (default), Full, DotNet, MalDev or Mobile.
    Alias: -Profile. Combine with -Lite, -Config or the installer window.
.PARAMETER Packages
    JSON file that adds your own packages to the catalog (see packages.example.json).
.PARAMETER Verify
    Do not install anything: check which tools are present, run the Python import check and
    write a report to <ToolsDir>\verify.txt. Needs no administrator rights. Prints the same
    startup banner and pre-flight checks as a real run, in read-only mode.
.PARAMETER Resume
    Install again only the packages that failed in the last run (state file in <ToolsDir>), and skip
    debloat, theme and auto-logon.
.PARAMETER AllowPhysical
    Run even if the machine does not look like a VM. MARE-Box installs reverse-engineering and malware
    analysis tools and is meant for a disposable VM with a snapshot; this override exists for CI and
    testing, not for running it on a day-to-day machine.
.PARAMETER MalBoxRepo
    Your MalBox fork on GitHub, e.g. 'yourname/MalBox'. Skipped if empty.
.EXAMPLE
    .\MARE-Box.ps1
.EXAMPLE
    .\MARE-Box.ps1 -NoGui -Config .\my-lab.json
.NOTES
    Original author: @malwarekid
    Requires: Windows 11 (23H2 or 24H2; Windows 10 22H2 is best-effort), PowerShell 5.1+, Administrator, Internet

    Edge removal: Microsoft supports uninstalling Edge only in the EEA. Outside it this script
    uses Edge's own installer with --force-uninstall and, if that fails, deletes the Edge
    program folder. WebView2 and Edge Update (which keeps WebView2 patched) are kept, and
    policies block Edge from being reinstalled. A Windows feature update can still bring it back;
    run the script again (it is safe to re-run) or untick "Remove Edge" if anything breaks.

    Taskbar pins use Microsoft's taskbar layout XML through the Start Layout policy. They appear
    after the next sign-in, and while the policy is set the Start menu uses the default layout.
#>

#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$LogPath = (Join-Path ([Environment]::GetFolderPath('Desktop')) "tools_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"),
    [string]$ToolsDir = 'C:\Tools',
    [switch]$NoGui,
    [string]$Config = '',
    [switch]$Lite,
    [switch]$DefenderExclusions,
    [switch]$SkipDebloat,
    [switch]$KeepEdge,
    [switch]$SkipTheme,
    [switch]$SkipBanner,
    [ValidateSet('Generated', 'Url', 'File', 'None')][string]$WallpaperMode = 'Generated',
    # Look of the generated wallpaper: one of the eight styles below
    [ValidateSet('HexWall', 'Terminal', 'Minimal', 'Matrix', 'Circuit', 'Glitch', 'Hive', 'Assembly')][string]$WallpaperStyle = 'Assembly',
    [string]$WallpaperUrl = '',
    [string]$WallpaperFile = '',
    # Blood red lab accent; the wallpaper and installer window use the same colour
    [ValidatePattern('^[0-9A-Fa-f]{6}$')][string]$AccentColor = 'A41420',
    [switch]$SkipShortcuts,
    [switch]$SkipTaskbar,
    [switch]$SignOut,
    [switch]$WallpaperOnly,
    [switch]$SkipAutoLogon,
    [string]$AutoLogonUser = $env:USERNAME,
    [securestring]$AutoLogonPassword,
    [switch]$AutoLogonEncrypted,
    [switch]$SkipClassicMenu,
    [switch]$SkipRestorePoint,
    [switch]$AllowPhysical,
    [switch]$NoPause,
    [Alias('WhatIf')][switch]$DryRun,
    [Alias('Profile')][ValidateSet('Minimal', 'Standard', 'Full', 'DotNet', 'MalDev', 'Mobile')][string]$LabProfile = 'Standard',
    [string]$Packages = '',
    [switch]$Verify,
    [switch]$Resume,
    # Your MalBox fork on GitHub, e.g. 'yourname/MalBox'. Skipped if empty.
    [string]$MalBoxRepo = ''
)

# ---------------------------------------------------------------- theme
# The one lab palette, used by the console banner, installer window, theme and wallpaper:
# black backgrounds, blood-red accents, white text. Darker() keeps it inside the red family.
$Theme = @{
    Black      = [ConsoleColor]::Black
    Red        = [ConsoleColor]::DarkRed
    BrightRed  = [ConsoleColor]::Red
    White      = [ConsoleColor]::White
    Grey       = [ConsoleColor]::DarkGray
    DarkGrey   = [ConsoleColor]::Black
    AccentHex  = $AccentColor.ToUpper()
}

# Captured at script scope: inside a function $PSBoundParameters is the function's own
$Script:BoundParams = $PSBoundParameters
$Script:StartTime = Get-Date
$Script:Succeeded = [System.Collections.ArrayList]::new()
$Script:Failed = [System.Collections.ArrayList]::new()
$Script:Notes = [System.Collections.ArrayList]::new()
$Script:Phases = [System.Collections.ArrayList]::new()
$Script:RestartRequired = $false
$Script:AutoLogonSecret = $null
$Script:WallpaperFile = $null
$Script:Selected = $null
$Script:FailedKeys = [System.Collections.ArrayList]::new()
$Script:ToolsDirPinned = $PSBoundParameters.ContainsKey('ToolsDir')
$Script:Pins = @()
$Script:SignOutNeeded = $false
$Script:ShortcutIndex = @{}
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$LogPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
# The elevated window starts in System32, so pass it full paths
foreach ($name in 'Config', 'WallpaperFile', 'LogPath', 'Packages') {
    $value = Get-Variable $name -ValueOnly
    if ($value) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($value)
        Set-Variable $name $full
        if ($Script:BoundParams.ContainsKey($name)) { $Script:BoundParams[$name] = $full }
    }
}

$BrowserUserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
$EdgeAppGuid = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}'
$DefaultHive = 'MARE_DEFAULT'
$Curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$DownloadDir = Join-Path $env:TEMP 'mare_downloads'
$ShortcutRoot = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'MARE'

# ---------------------------------------------------------------- package catalog
# Everything the installer window offers, in install order. K = winget ID or tool name,
# Src = winget | direct | github | pip | psmodule, Def = ticked by default,
# Heavy = large download (unticked by -Lite), Req = keys installed along with it.

$Catalog = @(
    @{ K = 'Mozilla.Firefox'; Src = 'winget'; Cat = 'Browsers'; N = 'Firefox'; D = 'Browser that replaces Edge'; Def = $true }
    @{ K = 'Brave.Brave'; Src = 'winget'; Cat = 'Browsers'; N = 'Brave'; D = 'Chromium-based browser; tick it instead of, or next to, Firefox'; Def = $false }

    @{ K = '7zip.7zip'; Src = 'winget'; Cat = 'Utilities'; N = '7-Zip'; D = 'Archives (also speeds up the other installs)'; Def = $true }
    @{ K = 'voidtools.Everything'; Src = 'winget'; Cat = 'Utilities'; N = 'Everything'; D = 'Instant file search'; Def = $true }
    @{ K = 'Notepad++.Notepad++'; Src = 'winget'; Cat = 'Utilities'; N = 'Notepad++'; D = 'Text editor'; Def = $true }
    @{ K = 'Microsoft.VisualStudioCode'; Src = 'winget'; Cat = 'Utilities'; N = 'Visual Studio Code'; D = 'Code editor'; Def = $true }
    @{ K = 'Git.Git'; Src = 'winget'; Cat = 'Utilities'; N = 'Git'; D = 'Git and Git Bash'; Def = $true }
    @{ K = 'cyberchef'; Src = 'github'; Cat = 'Utilities'; N = 'CyberChef'; D = 'Decode, decrypt and transform data offline'; Def = $true }

    @{ K = 'x64dbg.x64dbg'; Src = 'winget'; Cat = 'Debuggers'; N = 'x64dbg / x32dbg'; D = 'User-mode debugger'; Def = $true }

    @{ K = 'ghidra'; Src = 'github'; Cat = 'Disassemblers & Decompilers'; N = 'Ghidra'; D = 'NSA disassembler/decompiler (adds Java 21)'; Def = $true; Req = @('EclipseAdoptium.Temurin.21.JDK') }
    @{ K = 'Rizin.Cutter'; Src = 'winget'; Cat = 'Disassemblers & Decompilers'; N = 'Cutter'; D = 'Rizin GUI disassembler'; Def = $true }
    @{ K = 'icsharpcode.ILSpy'; Src = 'winget'; Cat = 'Disassemblers & Decompilers'; N = 'ILSpy'; D = '.NET decompiler'; Def = $true }
    @{ K = 'dnSpyEx'; Src = 'github'; Cat = 'Disassemblers & Decompilers'; N = 'dnSpyEx'; D = '.NET debugger and decompiler'; Def = $true }

    @{ K = 'PeStudio'; Src = 'direct'; Cat = 'PE & Static Analysis'; N = 'PeStudio'; D = 'First look at a PE file'; Def = $true }
    @{ K = 'horsicq.DIE-engine'; Src = 'winget'; Cat = 'PE & Static Analysis'; N = 'Detect It Easy'; D = 'Packer/compiler identification'; Def = $true }
    @{ K = 'pe-bear'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'PE-bear'; D = 'PE structure viewer/editor'; Def = $true }
    @{ K = 'Resource Hacker'; Src = 'direct'; Cat = 'PE & Static Analysis'; N = 'Resource Hacker'; D = 'View/extract PE resources'; Def = $true }
    @{ K = 'UPX.UPX'; Src = 'winget'; Cat = 'PE & Static Analysis'; N = 'UPX'; D = 'Unpack UPX-packed files'; Def = $true }
    @{ K = 'capa'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'capa'; D = 'Capability detection (Mandiant)'; Def = $true }
    @{ K = 'floss'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'FLOSS'; D = 'Obfuscated string extraction (Mandiant)'; Def = $true }
    @{ K = 'yara'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'YARA'; D = 'Pattern matching rules'; Def = $true }

    @{ K = 'pe-sieve'; Src = 'github'; Cat = 'Memory Scanners'; N = 'PE-sieve'; D = 'Find implants in a process'; Def = $true }
    @{ K = 'hollowshunter'; Src = 'github'; Cat = 'Memory Scanners'; N = 'HollowsHunter'; D = 'PE-sieve across all processes'; Def = $true }
    @{ K = 'memprocfs'; Src = 'github'; Cat = 'Memory Scanners'; N = 'MemProcFS'; D = 'Virtual memory filesystem over a live process or dump (vmm.dll, vmm.exe)'; Def = $false }

    @{ K = 'HxD'; Src = 'direct'; Cat = 'Hex Editors'; N = 'HxD'; D = 'Hex, disk and memory editor'; Def = $true }
    @{ K = 'WerWolv.ImHex'; Src = 'winget'; Cat = 'Hex Editors'; N = 'ImHex'; D = 'Hex editor with pattern language'; Def = $false }

    @{ K = 'Wireshark'; Src = 'direct'; Cat = 'Networking'; N = 'Wireshark'; D = 'Packet analysis (Npcap installed separately)'; Def = $true; Req = @('Microsoft.VCRedist.2015+.x64') }
    @{ K = 'Telerik.Fiddler.Classic'; Src = 'winget'; Cat = 'Networking'; N = 'Fiddler Classic'; D = 'HTTP(S) proxy'; Def = $true }
    @{ K = 'Insecure.Nmap'; Src = 'winget'; Cat = 'Networking'; N = 'Nmap'; D = 'Network scanner'; Def = $true }

    @{ K = 'Sysinternals Suite'; Src = 'direct'; Cat = 'System Monitoring'; N = 'Sysinternals Suite'; D = 'Procmon, Process Explorer, Autoruns, TCPView...'; Def = $true }
    @{ K = 'WinsiderSS.SystemInformer'; Src = 'winget'; Cat = 'System Monitoring'; N = 'System Informer'; D = 'Process Hacker successor'; Def = $true }

    @{ K = 'Python.Python.3.13'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'Python 3.13'; D = 'Python and the py launcher'; Def = $true }
    @{ K = 'EclipseAdoptium.Temurin.21.JDK'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'Java 21 (Temurin)'; D = 'Needed by Ghidra'; Def = $true }
    @{ K = 'Microsoft.VCRedist.2015+.x64'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'VC++ Redistributable x64'; D = 'Runtime many tools need'; Def = $true }
    @{ K = 'GoLang.Go'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'Go'; D = 'Go toolchain'; Def = $false; Heavy = $true }
    @{ K = 'Rustlang.Rustup'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'Rust (rustup)'; D = 'Rust toolchain'; Def = $false; Heavy = $true }
    @{ K = 'OpenJS.NodeJS.LTS'; Src = 'winget'; Cat = 'Languages & Runtimes'; N = 'Node.js LTS'; D = 'JavaScript runtime'; Def = $false; Heavy = $true }

    @{ K = 'Microsoft.VisualStudio.BuildTools'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = 'VS Build Tools'; D = 'MSVC, Windows SDK, MSBuild - several GB, the slowest item'; Def = $true; Heavy = $true }
    @{ K = 'Microsoft.DotNet.SDK.10'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = '.NET 10 SDK'; D = 'C# command-line builds'; Def = $true; Heavy = $true }
    @{ K = 'LLVM.LLVM'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = 'LLVM / Clang'; D = 'Clang compiler'; Def = $false; Heavy = $true }
    @{ K = 'BrechtSanders.WinLibs.POSIX.UCRT'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = 'MinGW-w64 (WinLibs)'; D = 'GCC for Windows'; Def = $false; Heavy = $true }
    @{ K = 'Kitware.CMake'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = 'CMake'; D = 'Build system'; Def = $true }
    @{ K = 'NASM.NASM'; Src = 'winget'; Cat = 'Build Tools (C / C++ / C# / ASM)'; N = 'NASM'; D = 'Assembler'; Def = $true }

    @{ K = 'Microsoft.WinDbg'; Src = 'winget'; Cat = 'Debuggers'; N = 'WinDbg'; D = 'Microsoft debugger with Time Travel Debugging'; Def = $true }
    @{ K = 'goresym'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'GoReSym'; D = 'Go binary symbol and type recovery (Mandiant)'; Def = $true }
    @{ K = 'gocheck'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'gocheck'; D = 'Find the exact bytes that trigger AV signatures (Defender/AMSI/Kaspersky)'; Def = $true }
    @{ K = 'al-khaser'; Src = 'github'; Cat = 'PE & Static Analysis'; N = 'al-khaser'; D = 'Anti-analysis, anti-debug and anti-VM checks to validate the lab itself'; Def = $true }
    @{ K = 'dependencywalker'; Src = 'direct'; Cat = 'PE & Static Analysis'; N = 'Dependency Walker'; D = 'DLL dependency tree (x64)'; Def = $true }
    @{ K = 'Didier Stevens Suite'; Src = 'direct'; Cat = 'PE & Static Analysis'; N = 'Didier Stevens Suite'; D = 'pdfid, pdf-parser, oledump, base64dump, 1768 and more'; Def = $true }
    @{ K = 'fakenet-ng'; Src = 'github'; Cat = 'Networking'; N = 'FakeNet-NG'; D = 'Fake network services for dynamic analysis (Mandiant)'; Def = $true }
    @{ K = 'sysmon'; Src = 'post'; Cat = 'System Monitoring'; N = 'Sysmon + config'; D = 'Installs Sysmon with the SwiftOnSecurity config (MalBox replaces it with its own)'; Def = $false; Req = @('Sysinternals Suite') }
    @{ K = 'jadx'; Src = 'github'; Cat = 'Disassemblers & Decompilers'; N = 'jadx'; D = 'Android / Java decompiler (GUI with bundled Java)'; Def = $false }
    @{ K = 'de4dot'; Src = 'github'; Cat = 'Disassemblers & Decompilers'; N = 'de4dot (cex)'; D = '.NET deobfuscator and unpacker'; Def = $false }
    @{ K = 'mitmproxy.mitmproxy'; Src = 'winget'; Cat = 'Networking'; N = 'mitmproxy'; D = 'Scriptable HTTP(S) proxy'; Def = $false }
    @{ K = 'Hex-Rays.IDA.Free'; Src = 'winget'; Cat = 'Disassemblers & Decompilers'; N = 'IDA Free'; D = 'Hex-Rays free disassembler (check its licence; ID unverified: run -DryRun)'; Def = $false }
    @{ K = 'JetBrains.dotPeek'; Src = 'winget'; Cat = 'Disassemblers & Decompilers'; N = 'dotPeek'; D = '.NET decompiler (free)'; Def = $false }
    @{ K = 'python-heavy'; Src = 'pip'; Cat = 'Python & PowerShell'; N = 'angr and Qiling'; D = 'Symbolic execution and emulation frameworks (large)'; Def = $false; Heavy = $true; Req = @('Python.Python.3.13') }
    @{ K = 'python-libs'; Src = 'pip'; Cat = 'Python & PowerShell'; N = 'Python analysis libraries'; D = 'pefile, yara-python, oletools, lief, capstone, dnfile, flask, volatility3, frida-tools, unicorn, keystone, speakeasy and more'; Def = $true; Req = @('Python.Python.3.13') }
    @{ K = 'ps2exe'; Src = 'psmodule'; Cat = 'Python & PowerShell'; N = 'PS2EXE / Win-PS2EXE'; D = 'Compile PowerShell scripts to EXE'; Def = $true }
)

# ---------------------------------------------------------------- profiles
# Standard = every package marked Def. The others start from a list or a rule.
$ProfileKeys = @{
    Minimal = @('Mozilla.Firefox', '7zip.7zip', 'Notepad++.Notepad++', 'Git.Git', 'x64dbg.x64dbg', 'ghidra',
                'EclipseAdoptium.Temurin.21.JDK', 'PeStudio', 'horsicq.DIE-engine', 'capa', 'floss', 'yara',
                'Sysinternals Suite', 'Wireshark', 'Microsoft.VCRedist.2015+.x64', 'Python.Python.3.13', 'python-libs')
    DotNet  = @('Mozilla.Firefox', '7zip.7zip', 'Notepad++.Notepad++', 'Git.Git', 'x64dbg.x64dbg', 'dnSpyEx',
                'icsharpcode.ILSpy', 'JetBrains.dotPeek', 'de4dot', 'horsicq.DIE-engine', 'PeStudio', 'pe-bear',
                'Sysinternals Suite', 'WinsiderSS.SystemInformer', 'Python.Python.3.13', 'python-libs',
                'Microsoft.DotNet.SDK.10', 'Microsoft.VCRedist.2015+.x64', 'Wireshark')
    Mobile  = @('Mozilla.Firefox', '7zip.7zip', 'Notepad++.Notepad++', 'Git.Git', 'jadx', 'ghidra',
                'EclipseAdoptium.Temurin.21.JDK', 'Python.Python.3.13', 'python-libs', 'mitmproxy.mitmproxy',
                'Wireshark', 'Microsoft.VCRedist.2015+.x64', 'yara', 'cyberchef')
}

function Get-ProfileKeys {
    param([string]$Name, [object[]]$Items)
    switch ($Name) {
        'Full'     { return @($Items | Where-Object { -not ($Lite -and $_.Heavy) } | ForEach-Object { $_.K }) }
        'MalDev'   { return @($Items | Where-Object { $_.Def -or $_.Cat -like 'Build Tools*' -or $_.Cat -eq 'Languages & Runtimes' } |
                         ForEach-Object { $_.K }) }
        'Standard' { return @($Items | Where-Object { $_.Def -and -not ($Lite -and $_.Heavy) } | ForEach-Object { $_.K }) }
        default    { return @($ProfileKeys[$Name]) }
    }
}

# Adds your own packages from a JSON file. Each entry: Src (winget | github | direct | pip), K, Cat, N, D, Def
#   github: Repo, Asset (release file pattern), Folder   direct: Urls (https), Kind (zip | file), Magic (PK | MZ), Folder
#   pip: Pip (list of package names)   Every entry is shown in the installer window like a built-in one.
function Import-ExtraPackages {
    param([string]$Path)
    $added = 0
    foreach ($e in @(Get-Content $Path -Raw | ConvertFrom-Json)) {
        try {
            if (-not $e.K -or -not $e.Src) { throw 'K and Src are required' }
            if ($e.Src -notin 'winget', 'github', 'direct', 'pip') { throw "Src '$($e.Src)' is not supported" }
            if ($Script:Catalog | Where-Object { $_.K -eq $e.K }) { throw "$($e.K) is already in the catalog" }
            $item = @{ K = [string]$e.K; Src = [string]$e.Src; Cat = $(if ($e.Cat) { [string]$e.Cat } else { 'Custom' })
                       N = $(if ($e.N) { [string]$e.N } else { [string]$e.K }); D = [string]$e.D; Def = [bool]$e.Def }
            if ($e.Heavy) { $item.Heavy = $true }
            if ($e.Req) { $item.Req = @($e.Req) }
            switch ($e.Src) {
                'github' {
                    if ($e.Repo -notmatch '^[\w.-]+/[\w.-]+$') { throw 'Repo must look like owner/name' }
                    if (-not $e.Asset) { throw 'Asset is required' }
                    $Script:GitHubTools += @{ Name = $item.K; Repo = [string]$e.Repo; Asset = [string]$e.Asset
                                              Folder = $(if ($e.Folder) { [string]$e.Folder } else { $item.K }) }
                }
                'direct' {
                    $urls = @($e.Urls | ForEach-Object { [string]$_ })
                    if (-not $urls -or ($urls | Where-Object { $_ -notmatch '^https://' })) { throw 'Urls must all be https://' }
                    $kind = if ($e.Kind) { [string]$e.Kind } else { 'zip' }
                    if ($kind -notin 'zip', 'file') { throw "Kind '$kind' is not supported (zip or file)" }
                    $Script:DirectTools += @{ Name = $item.K; Folder = $(if ($e.Folder) { [string]$e.Folder } else { $item.K })
                                              Kind = $kind; Magic = $(if ($e.Magic) { [string]$e.Magic } else { '' }); Urls = $urls }
                }
                'pip' {
                    if (-not $e.Pip) { throw 'Pip (package names) is required' }
                    foreach ($lib in @($e.Pip)) {
                        if ($lib -notmatch '^[A-Za-z0-9][A-Za-z0-9._\-]*(\[[A-Za-z0-9,]+\])?(==[A-Za-z0-9.*+!-]+)?$') { throw "bad pip name '$lib'" }
                    }
                    $item.Pip = @($e.Pip)
                    $item.Req = @('Python.Python.3.13')
                }
            }
            $Script:Catalog += $item
            $added++
        }
        catch { Add-Note "Package entry '$($e.K)' in $Path skipped: $($_.Exception.Message)" }
    }
    Write-Log "$added extra packages loaded from $Path"
}

# Taskbar pins offered, left to right; ticked ones are the default
$PinCandidates = 'File Explorer', 'Terminal', 'Firefox', 'Brave', 'MARE Prompt', 'x64dbg', 'x32dbg', 'Ghidra', 'Cutter',
                 'dnSpyEx', 'PeStudio', 'Detect It Easy', 'PE-bear', 'HxD', 'ImHex', 'Process Monitor',
                 'Process Explorer', 'System Informer', 'Wireshark', 'Fiddler Classic', 'CyberChef',
                 'Notepad++', 'Visual Studio Code'
$DefaultPins = 'File Explorer', 'Terminal', 'Firefox', 'Brave', 'MARE Prompt', 'x64dbg', 'Ghidra', 'PeStudio',
               'Detect It Easy', 'HxD', 'Process Monitor', 'System Informer', 'Wireshark', 'CyberChef', 'Notepad++'

# Extra installer arguments for specific packages
$InstallerOverrides = @{
    # MSVC C/C++ compiler and Windows SDK, plus MSBuild for C# / .NET desktop
    'Microsoft.VisualStudio.BuildTools' = '--quiet --wait --norestart --includeRecommended ' +
        '--add Microsoft.VisualStudio.Workload.VCTools ' +
        '--add Microsoft.VisualStudio.Workload.ManagedDesktopBuildTools'
}

# winget errors worth retrying: HTTP 502, WinHTTP invalid response, download failed, HTTP 403
$WingetTransientCodes = -2145844746, -2147012744, -1978335224, -2145844845

# Downloaded straight from the vendor, in parallel while winget runs.
#   Kind: zip = portable, extracted to <ToolsDir>\<Folder>; installer = run with Args;
#   zip-installer = zip containing Installer, run with Args
#   Magic: expected file type, so an HTML error page is never treated as the tool
$DirectTools = @(
    # The winget manifest goes stale whenever Microsoft republishes the zip (hash mismatch)
    @{ Name = 'Sysinternals Suite'; Folder = 'sysinternals'; Kind = 'zip'; Magic = 'PK'
       Urls = @('https://download.sysinternals.com/files/SysinternalsSuite.zip') }
    # Not in winget
    @{ Name = 'PeStudio'; Folder = 'pestudio'; Kind = 'zip'; Magic = 'PK'; Browser = $true
       Urls = @('https://www.winitor.com/tools/pestudio/current/pestudio.zip',
                'https://winitor.com/tools/pestudio/current/pestudio.zip') }
    # angusj.com refuses non-browser clients (HTTP 403)
    @{ Name = 'Resource Hacker'; Folder = 'resourcehacker'; Kind = 'zip'; Magic = 'PK'; Browser = $true
       Urls = @('https://www.angusj.com/resourcehacker/resource_hacker.zip',
                'https://angusj.com/resourcehacker/resource_hacker.zip') }
    @{ Name = 'dependencywalker'; Folder = 'dependencywalker'; Kind = 'zip'; Magic = 'PK'; Browser = $true
       Urls = @('https://www.dependencywalker.com/depends22_x64.zip') }
    @{ Name = 'Didier Stevens Suite'; Folder = 'didier-stevens-suite'; Kind = 'zip'; Magic = 'PK'
       Urls = @('https://github.com/DidierStevens/DidierStevensSuite/archive/refs/heads/master.zip') }
    # Several official mirrors, EU and Asia first. Silent NSIS install; Npcap is not included.
    @{ Name = 'Wireshark'; Kind = 'installer'; Magic = 'MZ'; Args = '/S'
       Check = "$env:ProgramFiles\Wireshark\Wireshark.exe"; FallbackWinget = 'WiresharkFoundation.Wireshark'
       Urls = @('https://1.eu.dl.wireshark.org/win64/Wireshark-latest-x64.exe',
                'https://1.as.dl.wireshark.org/win64/Wireshark-latest-x64.exe',
                'https://www.wireshark.org/download/win64/Wireshark-latest-x64.exe',
                'https://2.na.dl.wireshark.org/win64/Wireshark-latest-x64.exe') }
    # mh-nexus.de is often down (HTTP 502 in winget too). The Internet Archive copy is the
    # backup; ImHex (winget) is installed instead if every HxD source fails.
    @{ Name = 'HxD'; Kind = 'zip-installer'; Magic = 'PK'; Browser = $true; Installer = 'HxDSetup.exe'
       Args = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'; Check = "$env:ProgramFiles\HxD\HxD.exe"
       FallbackWinget = 'WerWolv.ImHex'
       Urls = @('https://mh-nexus.de/downloads/HxDSetup.zip',
                'https://web.archive.org/web/2025id_/https://mh-nexus.de/downloads/HxDSetup.zip') }
)

# Used only when winget still fails after retries
$WingetFallbacks = @{}

$GitHubTools = @(
    @{ Name = 'ghidra';        Repo = 'NationalSecurityAgency/ghidra'; Asset = 'ghidra_*_PUBLIC_*.zip' }
    @{ Name = 'dnSpyEx';       Repo = 'dnSpyEx/dnSpy';                 Asset = 'dnSpy-net-win64.zip' }
    @{ Name = 'capa';          Repo = 'mandiant/capa';                 Asset = '*windows.zip' }
    @{ Name = 'floss';         Repo = 'mandiant/flare-floss';          Asset = '*windows.zip' }
    @{ Name = 'pe-bear';       Repo = 'hasherezade/pe-bear';           Asset = '*x64_win*.zip' }
    @{ Name = 'pe-sieve';      Repo = 'hasherezade/pe-sieve';          Asset = 'pe-sieve64.exe' }
    @{ Name = 'hollowshunter'; Repo = 'hasherezade/hollows_hunter';    Asset = 'hollows_hunter64.exe' }
    @{ Name = 'yara';          Repo = 'VirusTotal/yara';               Asset = '*win64.zip' }
    @{ Name = 'cyberchef';     Repo = 'gchq/CyberChef';                Asset = 'CyberChef*.zip' }
    @{ Name = 'goresym';       Repo = 'mandiant/GoReSym';              Asset = 'GoReSym*.zip' }
    @{ Name = 'fakenet-ng';    Repo = 'mandiant/flare-fakenet-ng';     Asset = 'fakenet*.zip' }
    @{ Name = 'jadx';          Repo = 'skylot/jadx';                   Asset = 'jadx-gui-*-with-jre-win.zip' }
    @{ Name = 'de4dot';        Repo = 'ViRb3/de4dot-cex';              Asset = 'de4dot-cex.zip' }
    @{ Name = 'gocheck';       Repo = 'gatariee/gocheck';              Asset = 'gocheck64.exe' }
    # The al-khaser release archives are encrypted (7z -mhe=on) with the password the project publishes in its
    # own release workflow (.github/workflows/release.yml); without it 7-Zip reports "Headers Error"
    @{ Name = 'al-khaser';     Repo = 'ayoubfaouzi/al-khaser';         Asset = 'al-khaser_x64.7z'; Password = 'yug69gG89T98HGUY8y' }
    @{ Name = 'memprocfs';     Repo = 'ufrisk/MemProcFS';              Asset = 'MemProcFS_files_and_binaries_*-win_x64-*.zip' }
)

$PythonLibraries = 'pefile', 'yara-python', 'oletools', 'lief', 'capstone', 'dnfile', 'flask',
                   'volatility3', 'frida-tools', 'unicorn', 'keystone-engine', 'speakeasy-emulator', 'jsbeautifier',
                   'ipython', 'uncompyle6', 'autoit-ripper', 'magika', 'rat-king-parser', 'peepdf-3', 'minidump'
$PythonHeavyLibraries = 'angr', 'qiling'

# ps2exe includes the Win-PS2EXE GUI
$PowerShellModules = @('ps2exe')


# ---------------------------------------------------------------- shortcuts and PATH (FLARE-VM style)
# Like FLARE-VM: tools live in RAW_TOOLS_DIR (C:\Tools), shortcuts in TOOL_LIST_DIR\<category>
# (Start Menu > MARE, opened by the Desktop "Tools" shortcut), and every tool can be started
# by a short name from any prompt. FLARE-VM uses Chocolatey shims for that; here they are small
# .cmd files in C:\Tools\bin, and command-line tool folders also go on PATH (DLLs next to them load).
#   Exe: file to find (wildcards allowed); Roots: where to look (wildcards allowed, 3 levels deep)
#   Cli: shortcut opens a prompt in the tool's folder; Path: add its folder to PATH
#   Shim: command name created in C:\Tools\bin
function Get-WingetRoots([string]$Id) {
    "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\$Id*", "$env:ProgramFiles\WinGet\Packages\$Id*"
}
function Get-ToolCatalog {
    $PF = $env:ProgramFiles; $PF86 = ${env:ProgramFiles(x86)}; $LAP = "$env:LOCALAPPDATA\Programs"; $T = $ToolsDir
    @(
        @{ C = 'Browsers'; N = 'Firefox'; Exe = 'firefox.exe'; Roots = @("$PF\Mozilla Firefox") }
        @{ C = 'Browsers'; N = 'Brave'; Exe = 'brave.exe'; Roots = @("$PF\BraveSoftware\Brave-Browser\Application", "$PF86\BraveSoftware\Brave-Browser\Application", "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application") }
        @{ C = 'Debuggers'; N = 'x64dbg'; Exe = 'x64dbg.exe'; Roots = (Get-WingetRoots 'x64dbg.x64dbg'); Shim = 'x64dbg' }
        @{ C = 'Debuggers'; N = 'x32dbg'; Exe = 'x32dbg.exe'; Roots = (Get-WingetRoots 'x64dbg.x64dbg'); Shim = 'x32dbg' }
        @{ C = 'Disassemblers'; N = 'Ghidra'; Exe = 'ghidraRun.bat'; Roots = @("$T\ghidra"); Icon = 'support\ghidra.ico'; Shim = 'ghidra' }
        @{ C = 'Disassemblers'; N = 'Cutter'; Exe = 'cutter.exe'; Roots = @((Get-WingetRoots 'Rizin.Cutter') + "$PF\Cutter" + "$LAP\Cutter"); Shim = 'cutter' }
        @{ C = 'dotNet'; N = 'dnSpyEx'; Exe = 'dnSpy.exe'; Roots = @("$T\dnSpyEx"); Shim = 'dnspy' }
        @{ C = 'dotNet'; N = 'ILSpy'; Exe = 'ILSpy.exe'; Roots = @((Get-WingetRoots 'icsharpcode.ILSpy') + "$PF\ILSpy" + "$LAP\ILSpy"); Shim = 'ilspy' }
        @{ C = 'PE'; N = 'PE-bear'; Exe = 'PE-bear.exe'; Roots = @("$T\pe-bear"); Shim = 'pebear' }
        @{ C = 'PE'; N = 'PeStudio'; Exe = 'pestudio.exe'; Roots = @("$T\pestudio"); Shim = 'pestudio' }
        @{ C = 'PE'; N = 'Detect It Easy'; Exe = 'die.exe'; Roots = @((Get-WingetRoots 'horsicq.DIE-engine') + "$PF\DIE-engine" + "$T\die"); Path = $true; Shim = 'die' }
        @{ C = 'PE'; N = 'Resource Hacker'; Exe = 'ResourceHacker.exe'; Roots = @("$T\resourcehacker"); Shim = 'reshacker' }
        @{ C = 'PE'; N = 'UPX'; Exe = 'upx.exe'; Roots = (Get-WingetRoots 'UPX.UPX'); Cli = $true; Path = $true }
        @{ C = 'PE'; N = 'capa'; Exe = 'capa.exe'; Roots = @("$T\capa"); Cli = $true; Path = $true }
        @{ C = 'PE'; N = 'FLOSS'; Exe = 'floss.exe'; Roots = @("$T\floss"); Cli = $true; Path = $true }
        @{ C = 'PE'; N = 'YARA'; Exe = 'yara64.exe'; Roots = @("$T\yara"); Cli = $true; Path = $true; Shim = 'yara' }
        @{ C = 'Debuggers'; N = 'WinDbg'; Exe = 'DbgX.Shell.exe'; Roots = @("$env:LOCALAPPDATA\Microsoft\WindowsApps", "$PF\WindowsApps\Microsoft.WinDbg*"); Shim = 'windbg' }
        @{ C = 'PE'; N = 'GoReSym'; Exe = 'GoReSym*.exe'; Roots = @("$T\goresym"); Cli = $true; Path = $true; Shim = 'goresym' }
        @{ C = 'PE'; N = 'gocheck'; Exe = 'gocheck*.exe'; Roots = @("$T\gocheck"); Cli = $true; Path = $true; Shim = 'gocheck' }
        @{ C = 'PE'; N = 'al-khaser'; Exe = 'al-khaser*.exe'; Roots = @("$T\al-khaser"); Cli = $true; Path = $true; Shim = 'al-khaser' }
        @{ C = 'PE'; N = 'Dependency Walker'; Exe = 'depends.exe'; Roots = @("$T\dependencywalker"); Shim = 'depends' }
        @{ C = 'PE'; N = 'Didier Stevens Suite'; Exe = 'pdfid.py'; Roots = @("$T\didier-stevens-suite"); Cli = $true; Path = $true }
        @{ C = 'Networking'; N = 'FakeNet-NG'; Exe = 'fakenet.exe'; Roots = @("$T\fakenet-ng"); Cli = $true; Path = $true; Shim = 'fakenet' }
        @{ C = 'Networking'; N = 'mitmproxy'; Exe = 'mitmweb.exe'; Roots = @("$PF\mitmproxy", "$PF\mitmproxy\bin"); Shim = 'mitmweb' }
        @{ C = 'Disassemblers'; N = 'jadx'; Exe = 'jadx-gui.exe'; Roots = @("$T\jadx"); Shim = 'jadx' }
        @{ C = 'dotNet'; N = 'de4dot'; Exe = 'de4dot*.exe'; Roots = @("$T\de4dot"); Cli = $true; Path = $true; Shim = 'de4dot' }
        @{ C = 'dotNet'; N = 'dotPeek'; Exe = 'dotPeek64.exe'; Roots = @("$LAP\JetBrains\dotPeek*", "$PF\JetBrains\dotPeek*") }
        @{ C = 'Disassemblers'; N = 'IDA Free'; Exe = 'ida.exe'; Roots = @("$PF\IDA Free*", "$PF\IDA*") }
        @{ C = 'System Monitoring'; N = 'Sysmon'; Exe = 'Sysmon64.exe'; Roots = @("$T\sysinternals"); Cli = $true }
        @{ C = 'Memory'; N = 'PE-sieve'; Exe = 'pe-sieve64.exe'; Roots = @("$T\pe-sieve"); Cli = $true; Path = $true; Shim = 'pe-sieve' }
        @{ C = 'Memory'; N = 'HollowsHunter'; Exe = 'hollows_hunter64.exe'; Roots = @("$T\hollowshunter"); Cli = $true; Path = $true; Shim = 'hollows_hunter' }
        @{ C = 'Memory'; N = 'MemProcFS'; Exe = 'vmm.exe'; Roots = @("$T\memprocfs"); Cli = $true; Path = $true; Shim = 'vmm' }
        @{ C = 'Hex Editors'; N = 'HxD'; Exe = 'HxD.exe'; Roots = @("$PF\HxD", "$PF86\HxD"); Shim = 'hxd' }
        @{ C = 'Hex Editors'; N = 'ImHex'; Exe = 'imhex-gui.exe'; Roots = @("$PF\ImHex"); Shim = 'imhex' }
        @{ C = 'Networking'; N = 'Wireshark'; Exe = 'Wireshark.exe'; Roots = @("$PF\Wireshark"); Path = $true }
        @{ C = 'Networking'; N = 'Fiddler Classic'; Exe = 'Fiddler.exe'; Roots = @("$LAP\Fiddler", "$PF\Fiddler", "$PF86\Fiddler"); Shim = 'fiddler' }
        @{ C = 'Networking'; N = 'Nmap'; Exe = 'nmap.exe'; Roots = @("$PF86\Nmap", "$PF\Nmap"); Cli = $true; Path = $true }
        @{ C = 'Networking'; N = 'Zenmap'; Exe = 'zenmap.exe'; Roots = @("$PF86\Nmap", "$PF\Nmap") }
        @{ C = 'System Monitoring'; N = 'Process Monitor'; Exe = 'Procmon64.exe'; Roots = @("$T\sysinternals"); Path = $true }
        @{ C = 'System Monitoring'; N = 'Process Explorer'; Exe = 'procexp64.exe'; Roots = @("$T\sysinternals") }
        @{ C = 'System Monitoring'; N = 'Autoruns'; Exe = 'Autoruns64.exe'; Roots = @("$T\sysinternals") }
        @{ C = 'System Monitoring'; N = 'TCPView'; Exe = 'tcpview64.exe'; Roots = @("$T\sysinternals") }
        @{ C = 'System Monitoring'; N = 'System Informer'; Exe = 'SystemInformer.exe'; Roots = @("$PF\SystemInformer"); Shim = 'systeminformer' }
        @{ C = 'Utilities'; N = 'CyberChef'; Exe = 'CyberChef*.html'; Roots = @("$T\cyberchef"); Shim = 'cyberchef' }
        @{ C = 'Utilities'; N = '7-Zip'; Exe = '7zFM.exe'; Roots = @("$PF\7-Zip"); Path = $true }
        @{ C = 'Utilities'; N = 'Everything'; Exe = 'Everything.exe'; Roots = @("$PF\Everything"); Shim = 'everything' }
        @{ C = 'Utilities'; N = 'Notepad++'; Exe = 'notepad++.exe'; Roots = @("$PF\Notepad++"); Path = $true }
        @{ C = 'Utilities'; N = 'Visual Studio Code'; Exe = 'Code.exe'; Roots = @("$PF\Microsoft VS Code", "$LAP\Microsoft VS Code") }
        @{ C = 'Developer'; N = 'Git Bash'; Exe = 'git-bash.exe'; Roots = @("$PF\Git") }
    )
}

# Kept on purpose: Store, winget (DesktopAppInstaller), Terminal, Notepad, Calculator, Snipping Tool,
# WebView2, VCLibs/.NET/UI.Xaml frameworks, and the Win32 Paint (mspaint.exe) that analysts use for
# screenshots. The modern Paint Store app (Microsoft.MSPaint) IS removed below; classic Paint stays.
# Wildcards are allowed.
$BloatApps = @(
    # Microsoft consumer apps
    'Clipchamp.Clipchamp', 'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingSearch',
    'Microsoft.BingFinance', 'Microsoft.BingSports', 'Microsoft.BingTranslator', 'Microsoft.News',
    'Microsoft.GetHelp', 'Microsoft.Getstarted', 'Microsoft.MicrosoftOfficeHub', 'Microsoft.Office.OneNote',
    'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.MicrosoftStickyNotes', 'Microsoft.People',
    'Microsoft.PowerAutomateDesktop', 'Microsoft.Todos', 'Microsoft.WindowsFeedbackHub', 'Microsoft.WindowsMaps',
    'Microsoft.ZuneMusic', 'Microsoft.ZuneVideo', 'Microsoft.YourPhone', 'MicrosoftWindows.CrossDevice',
    'Microsoft.OutlookForWindows', 'microsoft.windowscommunicationsapps', 'MicrosoftTeams', 'MSTeams',
    'Microsoft.Windows.DevHome', 'MicrosoftCorporationII.QuickAssist', 'MicrosoftCorporationII.MicrosoftFamily',
    'Microsoft.WindowsAlarms', 'Microsoft.WindowsCamera', 'Microsoft.WindowsSoundRecorder',
    'Microsoft.MixedReality.Portal', 'Microsoft.Microsoft3DViewer', 'Microsoft.SkypeApp',
    'Microsoft.Wallet', 'Microsoft.549981C3F5F10', 'Microsoft.StartExperiencesApp', 'Microsoft.Edge.GameAssist',
    'Microsoft.MSPaint',
    # Copilot and Widgets
    'Microsoft.Copilot', 'Microsoft.Windows.Ai.Copilot.Provider', 'MicrosoftWindows.Client.WebExperience',
    # Xbox
    'Microsoft.GamingApp', 'Microsoft.XboxApp', 'Microsoft.XboxGamingOverlay', 'Microsoft.XboxGameOverlay',
    'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.Xbox.TCUI', 'Microsoft.XboxIdentityProvider',
    # Sponsored apps
    '*CandyCrush*', '*BubbleWitch*', 'king.com.*', 'SpotifyAB.SpotifyMusic', 'Disney.*', 'Facebook.*',
    '*.Instagram*', 'BytedancePte.Ltd.TikTok', 'AmazonVideo.PrimeVideo', '*LinkedIn*', '*.Netflix'
)

# Machine-wide policies (HKLM). Windows Update and Microsoft Defender are deliberately not touched.
$MachineTweaks = @(
    # Consumer content, sponsored apps, suggestions
    ,@('SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableSoftLanding', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableCloudOptimizedContent', 1)
    # Telemetry (Home/Pro still send the minimum "Required" level)
    ,@('SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'DoNotShowFeedbackNotifications', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowDeviceNameInTelemetry', 0)
    # Activity history and advertising ID
    ,@('SOFTWARE\Policies\Microsoft\Windows\System', 'EnableActivityFeed', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\System', 'PublishUserActivities', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\System', 'UploadUserActivities', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo', 'DisabledByGroupPolicy', 1)
    # Copilot, Recall, Click to Do
    ,@('SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'DisableAIDataAnalysis', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'AllowRecallEnablement', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'DisableClickToDo', 1)
    # Widgets and Teams chat icon
    ,@('SOFTWARE\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\Windows Chat', 'ChatIcon', 3)
    # Search: no Bing/web results, no Cortana
    ,@('SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'DisableWebSearch', 1)
    ,@('SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'ConnectedSearchUseWeb', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'AllowCloudSearch', 0)
    # Start menu "Recommended" section (honoured on Education/Enterprise; harmless elsewhere)
    ,@('SOFTWARE\Policies\Microsoft\Windows\Explorer', 'HideRecommendedSection', 1)
    # Game DVR, background apps, OneDrive sync
    ,@('SOFTWARE\Policies\Microsoft\Windows\GameDVR', 'AllowGameDVR', 0)
    ,@('SOFTWARE\Policies\Microsoft\Windows\AppPrivacy', 'LetAppsRunInBackground', 2)
    ,@('SOFTWARE\Policies\Microsoft\Windows\OneDrive', 'DisableFileSyncNGSC', 1)
    # Allow restore points more often than once a day (used before debloat)
    ,@('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore', 'SystemRestorePointCreationFrequency', 0)
)

# Per-user settings: applied to the current user and to the Default profile (new users)
$Cdm = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
$Adv = 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
$UserTweaks = @(
    # Suggestions, tips, silent app installs, lock screen ads
    @($Cdm, 'ContentDeliveryAllowed', 0), @($Cdm, 'FeatureManagementEnabled', 0),
    @($Cdm, 'OemPreInstalledAppsEnabled', 0), @($Cdm, 'PreInstalledAppsEnabled', 0),
    @($Cdm, 'PreInstalledAppsEverEnabled', 0), @($Cdm, 'SilentInstalledAppsEnabled', 0),
    @($Cdm, 'SoftLandingEnabled', 0), @($Cdm, 'SystemPaneSuggestionsEnabled', 0),
    @($Cdm, 'RotatingLockScreenEnabled', 0), @($Cdm, 'RotatingLockScreenOverlayEnabled', 0),
    @($Cdm, 'SubscribedContent-310093Enabled', 0), @($Cdm, 'SubscribedContent-338388Enabled', 0),
    @($Cdm, 'SubscribedContent-338389Enabled', 0), @($Cdm, 'SubscribedContent-338393Enabled', 0),
    @($Cdm, 'SubscribedContent-353694Enabled', 0), @($Cdm, 'SubscribedContent-353696Enabled', 0),
    @($Cdm, 'SubscribedContent-353698Enabled', 0),
    @('Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement', 'ScoobeSystemSettingEnabled', 0),
    @('Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.Suggested', 'Enabled', 0),
    @('Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo', 'Enabled', 0),
    @('Software\Microsoft\Windows\CurrentVersion\Privacy', 'TailoredExperiencesWithDiagnosticDataEnabled', 0),
    @('Software\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsSpotlightFeatures', 1),
    @('Software\Policies\Microsoft\Windows\CloudContent', 'DisableTailoredExperiencesWithDiagnosticData', 1),
    @('Software\Policies\Microsoft\Windows\CloudContent', 'DisableThirdPartySuggestions', 1),
    @('Software\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 1),
    @('Software\Policies\Microsoft\Windows\WindowsAI', 'DisableAIDataAnalysis', 1),
    @('Software\Policies\Microsoft\Windows\Explorer', 'DisableSearchBoxSuggestions', 1),
    # Start menu and taskbar
    @($Adv, 'Start_IrisRecommendations', 0), @($Adv, 'Start_TrackDocs', 0),
    @($Adv, 'Start_AccountNotifications', 0), @($Adv, 'ShowTaskViewButton', 0),
    @($Adv, 'ShowCopilotButton', 0), @($Adv, 'TaskbarMn', 0), @($Adv, 'TaskbarDa', 0),
    @('Software\Microsoft\Windows\CurrentVersion\Search', 'SearchboxTaskbarMode', 0),
    @('Software\Microsoft\Windows\CurrentVersion\Search', 'BingSearchEnabled', 0),
    # Analyst-friendly Explorer: extensions, hidden and protected OS files, open "This PC"
    @($Adv, 'HideFileExt', 0), @($Adv, 'Hidden', 1), @($Adv, 'ShowSuperHidden', 1),
    @($Adv, 'LaunchTo', 1), @($Adv, 'ShowSyncProviderNotifications', 0),
    @('System\GameConfigStore', 'GameDVR_Enabled', 0),
    @('Software\Sysinternals', 'EulaAccepted', 1)
)

$DisabledServices = 'DiagTrack', 'dmwappushservice', 'RetailDemo', 'MapsBroker',
                    'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc'

$DisabledTasks = @(
    '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
    '\Microsoft\Windows\Application Experience\ProgramDataUpdater',
    '\Microsoft\Windows\Application Experience\MareBackup',
    '\Microsoft\Windows\Autochk\Proxy',
    '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
    '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector',
    '\Microsoft\Windows\Feedback\Siuf\DmClient',
    '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload'
)

# ---------------------------------------------------------------- helpers

function Write-Log {
    param(
        [Parameter(Position = 0)][string]$Message,
        [Parameter(Position = 1)][string]$Type = 'INFO'
    )
    # Exception messages often end in CRLF, which left blank lines in the v5.2 log
    $Message = ($Message -replace '\s*[\r\n]+\s*', ' ').Trim()
    $colors = @{ INFO = 'Cyan'; SUCCESS = 'Green'; WARNING = 'Yellow'; ERROR = 'Red'; HEADER = 'Magenta' }
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Type] $Message"
    Write-Host $entry -ForegroundColor $colors[$Type]
    try { $entry | Out-File -FilePath $LogPath -Append -Encoding UTF8 }
    catch { Write-Warning "Failed to write to log file: $_" }
}

function Add-Result {
    param([string]$Name, [string]$ErrorText)
    if ($ErrorText) {
        Write-Log "$Name failed: $ErrorText" 'ERROR'
        [void]$Script:Failed.Add("$Name - $(($ErrorText -replace '\s+', ' ').Trim())")
        [void]$Script:FailedKeys.Add(($Name -replace ' \(.*$', ''))
    }
    else {
        Write-Log "$Name OK" 'SUCCESS'
        [void]$Script:Succeeded.Add($Name)
    }
}

function Add-Note {
    param([string]$Text)
    Write-Log $Text 'WARNING'
    [void]$Script:Notes.Add($Text)
}

# Runs a block in the caller's scope, times it and records it for the summary.
# Failed phase = typed error caught by the main try/catch; warnings do not stop the run.
function Invoke-Phase {
    param([string]$Name, [scriptblock]$Block)
    Write-Host ''
    Write-Host ("  | {0}" -f $Name) -ForegroundColor White -BackgroundColor DarkRed
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        . $Block
        [void]$Script:Phases.Add(('{0,-34} {1:mm\:ss}' -f $Name, $sw.Elapsed))
    }
    catch {
        [void]$Script:Phases.Add(('{0,-34} FAILED' -f $Name))
        throw
    }
}

# ---------------------------------------------------------------- banner and pre-flight checks

# The ASCII wordmark shared by the console banner and the MARE Prompt. "MARE" is drawn in
# red, "-Box" in white, so the two halves of the name stand apart, like the wallpaper wordmark.
# Rendered separately and concatenated, so the two colours never overlap mid-glyph.
function Get-MareBannerLines {
    @(
        @(' __  __   _   ___ ___ ', '     ___          '),
        @('|  \/  | /_\ | _ \ __|', ' ___| _ ) _____ __'),
        @('| |\/| |/ _ \|   / _| ', '|___| _ \/ _ \ \ /'),
        @('|_|  |_/_/ \_\_|_\___|', '    |___/\___/_\_\')
    )
}

function Write-MareWordmark {
    param([int]$Indent = 3)
    foreach ($pair in Get-MareBannerLines) {
        Write-Host (' ' * $Indent + $pair[0]) -ForegroundColor Red -NoNewline
        Write-Host $pair[1] -ForegroundColor White
    }
}

# Random hex bytes printed as one line that fades out: bright red, dim red, then into the
# background. New bytes and a new fade position on every run, like a hex dump dissolving.
function Write-HexLine {
    param([int]$Indent = 3, [int]$Length = 56)
    $rng = New-Object System.Random
    $bytes = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) { [void]$bytes.Append('{0:X2} ' -f $rng.Next(256)) }
    $text = $bytes.ToString()
    $chunk = [Math]::Ceiling($text.Length / 6.0)
    $colors = 'Red', 'Red', 'DarkRed', 'DarkRed', 'Black', 'Black'
    Write-Host (' ' * $Indent) -NoNewline
    for ($c = 0; $c -lt 6; $c++) {
        $start = $c * $chunk
        if ($start -ge $text.Length) { break }
        $len = [Math]::Min($chunk, $text.Length - $start)
        Write-Host $text.Substring($start, $len) -ForegroundColor $colors[$c] -NoNewline
    }
    Write-Host ''
}

# The FLARE-VM-style startup banner: two-tone wordmark, faded random hex bytes, system info,
# VM evidence and the lab warning, all in the red/black/white palette.
function Show-MareBanner {
    param([string]$Title = 'MARE-Box Setup')
    $vm = @(Get-VmEvidence)
    Write-Host ''
    Write-MareWordmark
    Write-Host ''
    Write-Host ' MALWARE ANALYSIS & REVERSE ENGINEERING LAB' -ForegroundColor DarkRed
    Write-Host ''
    Write-Host " $Title" -ForegroundColor White
    Write-Host ''
    Write-HexLine
    Write-HexLine
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $gpu = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1
    $memGb = if ($cs) { [Math]::Round($cs.TotalPhysicalMemory / 1GB, 1) } else { '?' }
    $osName = if ($os) { ($os.Caption -replace 'Microsoft Windows ', '') } else { '?' }
    Write-Host (" Host name : {0}" -f $env:COMPUTERNAME) -ForegroundColor White
    Write-Host (" User      : {0}" -f $env:USERNAME) -ForegroundColor White
    Write-Host (" OS        : {0} (build {1})" -f $osName, $(if ($os) { $os.BuildNumber } else { '?' })) -ForegroundColor White
    Write-Host (" Memory    : {0} GB" -f $memGb) -ForegroundColor White
    Write-Host (" CPU       : {0}" -f $(if ($cpu) { $cpu.Name.Trim() } else { '?' })) -ForegroundColor White
    Write-Host (" GPU       : {0}" -f $(if ($gpu) { $gpu.Name } else { '?' })) -ForegroundColor White
    Write-Host (" Tools dir : {0}" -f $ToolsDir) -ForegroundColor White
    if ($vm) {
        Write-Host (" VM        : {0}" -f ($vm -join '; ')) -ForegroundColor Green
    }
    else {
        Write-Host ' VM        : not detected' -ForegroundColor Yellow
        Write-Host '             This does not look like a virtual machine. MARE-Box refuses to run outside a' -ForegroundColor Yellow
        Write-Host '             throw-away lab VM unless you pass -AllowPhysical (CI/testing override).' -ForegroundColor Yellow
    }
    Write-Host ''
    Write-Host ' Isolated lab only: keep this VM off production networks and take a snapshot before running' -ForegroundColor DarkRed
    Write-Host ' any sample. Defender is never turned off by this script.' -ForegroundColor DarkRed
    Write-Host ''
}

# Pre-flight checks, FLARE-VM style: each line is OK, a warning, or a typed error that stops the run.
function Invoke-PreFlightChecks {
    param([switch]$ReadOnly)
    $issues = @()
    $check = {
        param([string]$Label, [scriptblock]$Test, [string]$BadText, [switch]$Fatal)
        if (& $Test) {
            Write-Host (" [ OK ] {0}" -f $Label) -ForegroundColor Green
        }
        elseif ($Fatal -and -not $ReadOnly) {
            Write-Host (" [FAIL] {0}" -f $Label) -ForegroundColor Red
            throw $BadText
        }
        else {
            Write-Host (" [WARN] {0}" -f $Label) -ForegroundColor Yellow
            if ($BadText) { Write-Host ("        {0}" -f $BadText) -ForegroundColor DarkYellow }
            $issues += $Label
        }
    }
    & $check 'Administrator rights' { Test-Administrator } 'Run an elevated PowerShell (or let the script elevate itself).' -Fatal
    & $check 'winget present (or installable)' { Get-Command winget -ErrorAction SilentlyContinue } 'winget was not found and will be installed; if that fails the run stops here.' 
    & $check "Disk space on $env:SystemDrive (40 GB free)" {
        (Get-PSDrive -Name $env:SystemDrive[0]).Free -ge 40GB
    } 'Less than 40 GB free; large profiles can fail mid-install.'
    & $check 'PowerShell 5.1+' { $PSVersionTable.PSVersion.Major -ge 5 } 'Ancient PowerShell; some calls may fail.'
    & $check 'Internet reachability (api.github.com)' {
        try { Invoke-WebRequest 'https://api.github.com' -Method Head -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop | Out-Null; $true }
        catch { $false }
    } 'No internet: winget and every download will fail.'
    return $issues
}

# A click inside a classic console window starts QuickEdit "select" mode, which freezes the script
# (and winget) until a key press or right-click. Turn that mode off for this console.
function Disable-ConsoleQuickEdit {
    try {
        if (-not ('MareBox.ConsoleMode' -as [type])) {
            Add-Type -Namespace MareBox -Name ConsoleMode -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@
        }
        $handle = [MareBox.ConsoleMode]::GetStdHandle(-10)        # STD_INPUT_HANDLE
        [uint32]$mode = 0
        if ([MareBox.ConsoleMode]::GetConsoleMode($handle, [ref]$mode)) {
            # clear ENABLE_QUICK_EDIT_MODE (0x40), set ENABLE_EXTENDED_FLAGS (0x80) so the change sticks
            $new = ([int64]$mode -band (-bnot [int64]0x40)) -bor 0x80
            [void][MareBox.ConsoleMode]::SetConsoleMode($handle, [uint32]$new)
        }
    }
    catch { }     # redirected input (CI) or a non-Windows host: nothing to do
}

function Test-Administrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Request-AdminElevation {
    Write-Log 'Administrator privileges required. Attempting elevation...' 'WARNING'
    $arguments = "-NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    foreach ($param in $Script:BoundParams.GetEnumerator()) {
        # A SecureString cannot cross processes; the elevated window asks for it again
        if ($param.Value -is [securestring]) { continue }
        if ($param.Value -is [switch]) {
            if ($param.Value) { $arguments += " -$($param.Key)" }
        }
        else { $arguments += " -$($param.Key) `"$($param.Value)`"" }
    }
    $process = Start-Process powershell.exe -ArgumentList $arguments -Verb RunAs -PassThru -Wait
    exit $process.ExitCode
}

# Returns what says "virtual machine" (empty = looks physical). Several independent signals are checked, because
# HypervisorPresent alone is also true on a physical PC that runs Hyper-V or Windows virtualisation-based security.
function Get-VmEvidence {
    $found = @()
    $pattern = 'Virtual|VMware|VMW|innotek|VirtualBox|VBOX|KVM|QEMU|Xen|Parallels|Hyper-V|Bochs|Red Hat|Nutanix|Amazon EC2|Google Compute'
    try {
        $cs = Get-CimInstance Win32_ComputerSystem
        if ("$($cs.Manufacturer) $($cs.Model)" -match $pattern) { $found += "system: $($cs.Manufacturer) $($cs.Model)" }
    } catch { }
    try {
        $bios = Get-CimInstance Win32_BIOS
        $text = "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) $($bios.SerialNumber) $($bios.Version)"
        if ($text -match $pattern) { $found += "BIOS: $($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)".Trim() }
    } catch { }
    try {
        $board = Get-CimInstance Win32_BaseBoard
        if ("$($board.Manufacturer) $($board.Product)" -match $pattern) { $found += "board: $($board.Manufacturer) $($board.Product)" }
    } catch { }
    try {
        $disk = @(Get-CimInstance Win32_DiskDrive | Where-Object { "$($_.Model) $($_.PNPDeviceID)" -match 'VMware|VBOX|QEMU|Virtual|Msft' })
        if ($disk) { $found += "disk: $($disk[0].Model)" }
    } catch { }
    try {
        $nic = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.MACAddress -match '^(00:05:69|00:0C:29|00:1C:14|00:50:56|08:00:27|00:15:5D|52:54:00|00:16:3E)' })
        if ($nic) { $found += "network adapter MAC vendor: $($nic[0].MACAddress.Substring(0, 8))" }
    } catch { }
    return $found
}

function Test-VirtualMachine { return (@(Get-VmEvidence).Count -gt 0) }

function Update-SessionPath {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}

function Add-MachinePath {
    param([string[]]$Dirs)
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $current = @($machinePath -split ';' | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
    $added = @($Dirs | Where-Object { $_ -and (Test-Path $_) } | ForEach-Object { $_.TrimEnd('\') } |
               Select-Object -Unique | Where-Object { $current -notcontains $_ })
    if ($added) {
        [Environment]::SetEnvironmentVariable('Path', (($current + $added) -join ';'), 'Machine')
        Update-SessionPath
    }
    return $added
}

# Native tools write to stderr; with EAP=Stop, PowerShell 5.1 would treat that as fatal
function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $output = & $Exe @Arguments 2>&1 | ForEach-Object { "$_" }
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($output) }
}

# Keeps winget's spinner and progress-bar lines out of the log
function Get-CleanOutput {
    param([string[]]$Lines, [int]$Last = 15)
    $Lines | Where-Object { $_ -match '[A-Za-z]' -and $_ -notmatch '[\u2588\u2592]' } |
        ForEach-Object { $_.Trim() } | Select-Object -Last $Last
}

function Set-RegistryValue {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

# ---------------------------------------------------------------- downloads

# Checks the first bytes, so a 200 OK HTML error page is not mistaken for the file
function Test-FileMagic {
    param([string]$Path, [string]$Magic)
    if (-not (Test-Path $Path) -or (Get-Item $Path).Length -lt 1024) { return $false }
    $b = New-Object byte[] 12
    $fs = [IO.File]::OpenRead($Path)
    try { [void]$fs.Read($b, 0, 12) } finally { $fs.Close() }
    $ok = switch ($Magic) {
        'PK'  { $b[0] -eq 0x50 -and $b[1] -eq 0x4B }
        'MZ'  { $b[0] -eq 0x4D -and $b[1] -eq 0x5A }
        '7Z'  { $b[0] -eq 0x37 -and $b[1] -eq 0x7A }
        'IMG' { ($b[0] -eq 0xFF -and $b[1] -eq 0xD8 -and $b[2] -eq 0xFF) -or          # JPEG
                ($b[0] -eq 0x89 -and $b[1] -eq 0x50 -and $b[2] -eq 0x4E -and $b[3] -eq 0x47) -or  # PNG
                ($b[0] -eq 0x42 -and $b[1] -eq 0x4D) }                                 # BMP
        default { $true }
    }
    return [bool]$ok
}

function Get-CurlArguments {
    param([string]$Url, [string]$OutFile, [bool]$Browser, [string]$Referer)
    $agent = if ($Browser) { $BrowserUserAgent } else { 'MARE-Box' }
    # --retry covers timeouts and 5xx (e.g. the 502s in the v5.2 log)
    $a = @('-L', '--fail', '--silent', '--show-error', '--retry', '3', '--retry-delay', '5',
           '--connect-timeout', '30', '--ssl-revoke-best-effort', '-A', "`"$agent`"", '-o', "`"$OutFile`"")
    if ($Referer) { $a += @('-e', "`"$Referer`"") }
    return $a + "`"$Url`""
}

# Starts a download in the background and returns the curl process (or $null without curl)
function Start-CurlDownload {
    param([string]$Url, [string]$OutFile, [bool]$Browser, [string]$Referer)
    if (-not (Test-Path $Curl)) { return $null }
    Remove-Item $OutFile, "$OutFile.err" -Force -ErrorAction SilentlyContinue
    $proc = Start-Process $Curl -ArgumentList (Get-CurlArguments $Url $OutFile $Browser $Referer) `
        -NoNewWindow -PassThru -RedirectStandardError "$OutFile.err"
    # Without this the process object forgets its exit code ("curl exit :" with nothing after it) and
    # every download looked failed and was fetched a second time with Invoke-WebRequest
    [void]$proc.Handle
    return $proc
}

function Invoke-SingleDownload {
    param([string]$Url, [string]$OutFile, [bool]$Browser, [string]$Referer)
    if (Test-Path $Curl) {
        $p = Start-CurlDownload $Url $OutFile $Browser $Referer
        $p.WaitForExit()
        if ($p.ExitCode -eq 0) { return }
        $curlError = "curl exit $($p.ExitCode): $(Get-Content "$OutFile.err" -Raw -ErrorAction SilentlyContinue)"
        # 22 = the server answered with an HTTP error; PowerShell would get the same answer
        if ($p.ExitCode -eq 22) { throw $curlError }
        Write-Log "$curlError; retrying with PowerShell" 'WARNING'
    }
    $headers = @{}; if ($Referer) { $headers.Referer = $Referer }
    $agent = if ($Browser) { $BrowserUserAgent } else { 'MARE-Box' }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -UserAgent $agent -Headers $headers -TimeoutSec 900
}

# A download job: one file with one or more source URLs
function New-DownloadJob {
    param([hashtable]$Tool, [string[]]$Urls, [string]$FileName)
    New-Item -ItemType Directory -Path $DownloadDir -Force | Out-Null
    [pscustomobject]@{
        Tool = $Tool; Name = $Tool.Name; Urls = $Urls; Browser = [bool]$Tool.Browser; Referer = $Tool.Referer
        Magic = $Tool.Magic; OutFile = Join-Path $DownloadDir $FileName; Process = $null; StartedUrl = 0
    }
}

function Start-DownloadJobs {
    param([object[]]$Jobs)
    foreach ($job in $Jobs) {
        $job.Process = Start-CurlDownload $job.Urls[0] $job.OutFile $job.Browser $job.Referer
    }
    Write-Log "$(@($Jobs).Count) downloads started in the background"
}

# Waits for the background download; falls back to the job's other URLs. Returns $null or error text.
function Complete-DownloadJob {
    param($Job)
    $errors = @()
    $startAt = 0
    if ($Job.Process) {
        $Job.Process.WaitForExit()
        if ($Job.Process.ExitCode -eq 0 -and (Test-FileMagic $Job.OutFile $Job.Magic)) { $startAt = -1 }
        else {
            $errors += "$($Job.Urls[0]): $(if ($Job.Process.ExitCode) { "curl exit $($Job.Process.ExitCode)" } else { 'not the expected file type' })"
            # Retry the first URL only for network/TLS problems, not for HTTP errors or wrong content
            $startAt = if ($Job.Process.ExitCode -in 0, 22) { 1 } else { 0 }
        }
    }
    if ($startAt -ge 0) {
        for ($i = $startAt; $i -lt $Job.Urls.Count; $i++) {
            try {
                Invoke-SingleDownload $Job.Urls[$i] $Job.OutFile $Job.Browser $Job.Referer
                if (Test-FileMagic $Job.OutFile $Job.Magic) { $startAt = -1; break }
                $errors += "$($Job.Urls[$i]): not the expected file type"
            }
            catch { $errors += "$($Job.Urls[$i]): $($_.Exception.Message)" }
        }
    }
    Remove-Item "$($Job.OutFile).err" -Force -ErrorAction SilentlyContinue
    if ($startAt -ne -1) { return ($errors -join ' | ') }
    Write-Log "$($Job.Name): $(Split-Path $Job.OutFile -Leaf) SHA256 $((Get-FileHash $Job.OutFile -Algorithm SHA256).Hash)"
    return $null
}

# 7-Zip (installed by winget earlier) or Windows' tar are many times faster than Expand-Archive
# for big archives such as Ghidra
function Expand-Fast {
    param([string]$Archive, [string]$Destination, [string]$Password = '')
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    $is7z = $Archive -like '*.7z'
    if (Test-Path $sevenZip) {
        $szArgs = @('x', '-y', '-bso0', '-bsp0', "-o$Destination")
        if ($Password) { $szArgs += "-p$Password" }
        $r = Invoke-Native $sevenZip ($szArgs + $Archive)
        if ($r.ExitCode -eq 0) { return }
        # tar and Expand-Archive cannot open .7z, so say what 7-Zip said instead of their message
        if ($is7z) { throw "7-Zip could not extract $([IO.Path]::GetFileName($Archive)) (exit code $($r.ExitCode)): $((Get-CleanOutput $r.Output -Last 3) -join ' | ')$(if (-not $Password) { ' (an encrypted archive reports Headers Error or Wrong password when it is opened without its password)' })" }
    }
    elseif ($is7z) { throw '7-Zip is not installed, and only 7-Zip can open .7z archives. Select 7-Zip in the installer and run again with -Resume.' }
    if (Test-Path $tar) {
        $r = Invoke-Native $tar @('-xf', $Archive, '-C', $Destination)
        if ($r.ExitCode -eq 0) { return }
    }
    Expand-Archive $Archive -DestinationPath $Destination -Force
}

function Test-DownloadUrl {
    param([string[]]$Urls, [switch]$Browser)
    $agent = if ($Browser) { $BrowserUserAgent } else { 'MARE-Box' }
    foreach ($url in $Urls) {
        try {
            Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing -UserAgent $agent -TimeoutSec 60 | Out-Null
            return $url
        }
        catch { Write-Log "$url not reachable: $($_.Exception.Message)" 'WARNING' }
    }
    throw 'no download URL reachable'
}

# ---------------------------------------------------------------- installers

function Initialize-Winget {
    if (Get-Command winget -ErrorAction SilentlyContinue) { return }
    if ($DryRun) { throw 'winget is not installed. A real run would install it.' }

    Write-Log 'winget not found, installing it with Microsoft''s repair module...'
    Install-PackageProvider -Name NuGet -Force | Out-Null
    Install-Module Microsoft.WinGet.Client -Force -Repository PSGallery
    Repair-WinGetPackageManager -AllUsers
    Update-SessionPath
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw 'winget still not available. Sign out and in, then run again.'
    }
}

# One 'winget export' instead of a slow 'winget list' per package
function Get-InstalledWingetIds {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $file = Join-Path $env:TEMP 'mare_winget_export.json'
    Remove-Item $file -Force -ErrorAction SilentlyContinue
    $null = Invoke-Native 'winget' @('export', '-o', $file, '--source', 'winget', '--accept-source-agreements', '--disable-interactivity')
    if (Test-Path $file) {
        try {
            foreach ($id in (Get-Content $file -Raw | ConvertFrom-Json).Sources.Packages.PackageIdentifier) { [void]$set.Add($id) }
            Remove-Item $file -Force
            return ,$set
        }
        catch { }
    }
    return $null
}

function Install-WingetPackage {
    param([string]$Id, $Installed)
    try {
        $base = @('--id', $Id, '--exact', '--source', 'winget', '--accept-source-agreements', '--disable-interactivity')

        if ($DryRun) {
            $check = Invoke-Native 'winget' (@('show') + $base)
            if ($check.ExitCode -ne 0) { throw 'ID not found in winget' }
            Add-Result $Id
            return
        }
        $already = if ($null -ne $Installed) { $Installed.Contains($Id) }
                   else { (Invoke-Native 'winget' (@('list') + $base)).ExitCode -eq 0 }
        if ($already) { Add-Result "$Id (already installed)"; return }

        $arguments = @('install') + $base + @('--silent', '--accept-package-agreements')
        if ($InstallerOverrides.ContainsKey($Id)) { $arguments += @('--override', $InstallerOverrides[$Id]) }

        $sw = [Diagnostics.Stopwatch]::StartNew()
        $code = $null
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            Write-Log "Installing $Id$(if ($attempt -gt 1) { " (attempt $attempt)" })..."
            $result = Invoke-Native 'winget' $arguments
            $code = $result.ExitCode
            # -1978334967 = installed, reboot needed to finish
            if ($code -in 0, 3010, -1978334967) { break }
            Get-CleanOutput $result.Output | Out-File $LogPath -Append -Encoding UTF8
            if ($code -notin $WingetTransientCodes -or $attempt -eq 3) { break }
            Write-Log "Transient download error ($code), retrying in $(20 * $attempt)s" 'WARNING'
            Start-Sleep -Seconds (20 * $attempt)
        }
        Write-Log ("{0} took {1:mm\:ss}" -f $Id, $sw.Elapsed)

        if ($code -in 3010, -1978334967) { $Script:RestartRequired = $true }
        if ($code -in 0, 3010, -1978334967) { Add-Result $Id; return }

        if ($WingetFallbacks.ContainsKey($Id)) {
            Write-Log "winget failed for $Id (exit code $code); trying the vendor download" 'WARNING'
            $tool = $WingetFallbacks[$Id]
            $job = New-DownloadJob $tool $tool.Urls "fallback_$(Split-Path ([uri]$tool.Urls[0]).AbsolutePath -Leaf)"
            $err = Complete-DownloadJob $job
            if (-not $err) { $err = Install-DownloadedTool $job }
            if (-not $err) { Add-Result "$Id (vendor download)"; return }
            throw "winget exit code $code; vendor download: $err"
        }
        throw "winget exit code $code"
    }
    catch { Add-Result $Id $_.Exception.Message }
}

# Turns GitHub release lookups into download jobs (the API calls are quick; the downloads run in the background)
function Get-GitHubJobs {
    $jobs = @()
    foreach ($t in $GitHubTools) {
        if (-not (Test-Selected $t.Name)) { continue }
        $target = Join-Path $ToolsDir $t.Name
        if (-not $DryRun -and (Test-Path (Join-Path $target '*'))) { Add-Result "$($t.Name) (already installed)"; continue }
        try {
            $release = Invoke-RestMethod "https://api.github.com/repos/$($t.Repo)/releases/latest" -Headers @{ 'User-Agent' = 'MARE-Box' }
            $asset = $release.assets | Where-Object { $_.name -like $t.Asset } | Select-Object -First 1
            if (-not $asset) { throw "no release file matching $($t.Asset)" }
            if ($DryRun) { Add-Result "$($t.Name) ($($asset.name))"; continue }
            $ext = [IO.Path]::GetExtension($asset.name).ToLower()
            $isArchive = $ext -in '.zip', '.7z'
            $magic = switch ($ext) { '.zip' { 'PK' } '.jar' { 'PK' } '.7z' { '7Z' } '.exe' { 'MZ' } default { '' } }
            $tool = @{ Name = $t.Name; Folder = $(if ($t.Folder) { $t.Folder } else { $t.Name })
                       Kind = $(if ($isArchive) { 'zip' } else { 'file' }); Magic = $magic; Password = $t.Password }
            $jobs += New-DownloadJob $tool @($asset.browser_download_url) $asset.name
        }
        catch { Add-Result $t.Name $_.Exception.Message }
    }
    return $jobs
}

function Get-DirectJobs {
    $jobs = @()
    foreach ($t in $DirectTools) {
        if (-not (Test-Selected $t.Name)) { continue }
        if ($DryRun) {
            try { $url = Test-DownloadUrl -Urls $t.Urls -Browser:([bool]$t.Browser); Add-Result "$($t.Name) ($url)" }
            catch { Add-Result $t.Name $_.Exception.Message }
            continue
        }
        $done = if ($t.Check) { Test-Path $t.Check } else { Test-Path (Join-Path (Join-Path $ToolsDir $t.Folder) '*') }
        if ($done) { Add-Result "$($t.Name) (already installed)"; continue }
        $jobs += New-DownloadJob $t $t.Urls (Split-Path ([uri]$t.Urls[0]).AbsolutePath -Leaf)
    }
    return $jobs
}

# Extracts or installs a finished download. Returns $null or error text.
function Install-DownloadedTool {
    param($Job)
    $tool = $Job.Tool
    try {
        switch ($tool.Kind) {
            'zip'  { Expand-Fast $Job.OutFile (Join-Path $ToolsDir $tool.Folder) $tool.Password }
            'file' {
                $target = Join-Path $ToolsDir $tool.Folder
                New-Item -ItemType Directory -Path $target -Force | Out-Null
                Copy-Item $Job.OutFile $target -Force
            }
            'installer' {
                $p = Start-Process $Job.OutFile -ArgumentList $tool.Args -Wait -PassThru
                if ($p.ExitCode -notin 0, 3010) { throw "installer exit code $($p.ExitCode)" }
            }
            'zip-installer' {
                $extract = Join-Path $DownloadDir "x_$($tool.Name)"
                Expand-Fast $Job.OutFile $extract
                $setup = Get-ChildItem $extract -Recurse -Filter $tool.Installer | Select-Object -First 1
                if (-not $setup) { throw "$($tool.Installer) not found in the archive" }
                $p = Start-Process $setup.FullName -ArgumentList $tool.Args -Wait -PassThru
                Remove-Item $extract -Recurse -Force -ErrorAction SilentlyContinue
                if ($p.ExitCode -notin 0, 3010) { throw "installer exit code $($p.ExitCode)" }
            }
        }
        return $null
    }
    catch { return $_.Exception.Message }
    finally { Remove-Item $Job.OutFile -Force -ErrorAction SilentlyContinue }
}

function Complete-AllDownloads {
    param([object[]]$Jobs)
    foreach ($job in $Jobs) {
        if ($job.Tool.Kind -eq 'wallpaper') { continue }
        $err = Complete-DownloadJob $job
        if (-not $err) { $err = Install-DownloadedTool $job }
        if ($err -and $job.Tool.FallbackWinget) {
            Write-Log "$($job.Name) failed ($err); installing $($job.Tool.FallbackWinget) instead" 'WARNING'
            Install-WingetPackage $job.Tool.FallbackWinget $null
            Add-Note "$($job.Name) could not be downloaded, so $($job.Tool.FallbackWinget) was installed instead. Details: $err"
            continue
        }
        Add-Result $job.Name $err
    }
    if ($Jobs | Where-Object { $_.Name -eq 'Sysinternals Suite' }) {
        Set-RegistryValue 'HKCU:\Software\Sysinternals' 'EulaAccepted' 1
    }
}

function Install-PythonLibraries {
    if ($DryRun) { return }
    Update-SessionPath
    # One pip call resolves and installs everything together
    $result = Invoke-Native 'py' (@('-3.13', '-m', 'pip', 'install', '--upgrade', '--disable-pip-version-check') + $PythonLibraries)
    if ($result.ExitCode -eq 0) { Add-Result "Python libraries ($($PythonLibraries -join ', '))"; return }
    Get-CleanOutput $result.Output 20 | Out-File $LogPath -Append -Encoding UTF8
    # Retry one by one so a single bad package does not hide the rest
    foreach ($lib in $PythonLibraries) {
        $r = Invoke-Native 'py' @('-3.13', '-m', 'pip', 'install', '--upgrade', '--disable-pip-version-check', $lib)
        Add-Result $lib $(if ($r.ExitCode -ne 0) { "pip exit code $($r.ExitCode)" })
    }
}

# Optional pip groups: the heavy frameworks and any pip packages from -Packages
function Install-ExtraPythonPackages {
    if ($DryRun) { return }
    Update-SessionPath
    $libs = @()
    if (Test-Selected 'python-heavy') { $libs += $PythonHeavyLibraries }
    foreach ($item in $Catalog | Where-Object { $_.Src -eq 'pip' -and $_.Pip -and (Test-Selected $_.K) }) { $libs += $item.Pip }
    foreach ($lib in $libs) {
        $r = Invoke-Native 'py' @('-3.13', '-m', 'pip', 'install', '--upgrade', '--disable-pip-version-check', $lib)
        if ($r.ExitCode -ne 0) { Get-CleanOutput $r.Output 20 | Out-File $LogPath -Append -Encoding UTF8 }
        Add-Result $lib $(if ($r.ExitCode -ne 0) { "pip exit code $($r.ExitCode)" })
    }
}

function Install-PowerShellModules {
    foreach ($module in $PowerShellModules) {
        if ($DryRun) {
            try {
                if (-not (Find-Module $module -Repository PSGallery)) { throw 'not found on PSGallery' }
                Add-Result "$module (PowerShell module)"
            }
            catch { Add-Result $module $_.Exception.Message }
            continue
        }
        try {
            if (Get-Module -ListAvailable $module) { Add-Result "$module (already installed)"; continue }
            if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                Install-PackageProvider -Name NuGet -Force | Out-Null
            }
            Install-Module $module -Scope AllUsers -Force -Repository PSGallery
            Add-Result "$module (PowerShell module)"
        }
        catch { Add-Result $module $_.Exception.Message }
    }
}

# Sysmon with the community config. Installed only when ticked; MalBox's own sensor script
# (scripts\install_sensors.ps1) can replace the config later.
function Install-Sysmon {
    $name = 'Sysmon'
    $exe = Get-ChildItem (Join-Path $ToolsDir 'sysinternals') -Filter 'Sysmon64.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($DryRun) { Write-Log '[DRY RUN] would install Sysmon with the SwiftOnSecurity config' 'WARNING'; return }
    try {
        if (-not $exe) { throw 'Sysmon64.exe not found (Sysinternals Suite must install first)' }
        $cfg = Join-Path $ToolsDir 'sysmon-config.xml'
        Invoke-WebRequest 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' `
            -OutFile $cfg -UseBasicParsing -UserAgent 'MARE-Box'
        if ((Get-Item $cfg).Length -lt 2048 -or -not ((Get-Content $cfg -TotalCount 1) -match '<')) { throw 'config download is not XML' }
        $mode = if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { '-c' } else { '-i' }
        $r = Invoke-Native $exe.FullName @('-accepteula', $mode, $cfg)
        if ($r.ExitCode -ne 0) { throw "Sysmon exit code $($r.ExitCode)" }
        Add-Result $name
    }
    catch { Add-Result $name $_.Exception.Message }
}

# ---------------------------------------------------------------- verify and resume

# Checks every tool Get-ToolCatalog knows about, plus services and Python imports, and writes verify.txt
function Test-MareBox {
    $rows = @()
    foreach ($e in Get-ToolCatalog) {
        $f = Find-ToolFile $e
        $rows += [pscustomobject]@{ Check = $e.N; Group = $e.C; Result = $(if ($f) { 'OK' } else { 'MISSING' }); Detail = $(if ($f) { $f.FullName } else { '' }) }
    }
    $py = Get-Command py -ErrorAction SilentlyContinue
    $modules = @{ pefile = 'pefile'; yara = 'yara'; oletools = 'oletools'; lief = 'lief'; capstone = 'capstone'; dnfile = 'dnfile'; flask = 'flask' }
    foreach ($m in $modules.GetEnumerator() | Sort-Object Name) {
        $ok = $false
        if ($py) { $r = Invoke-Native 'py' @('-3.13', '-c', "import $($m.Key)"); $ok = ($r.ExitCode -eq 0) }
        $rows += [pscustomobject]@{ Check = "python: $($m.Value)"; Group = 'Python'; Result = $(if ($ok) { 'OK' } else { 'MISSING' }); Detail = '' }
    }
    $sysmon = Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
    $rows += [pscustomobject]@{ Check = 'Sysmon service'; Group = 'System Monitoring'; Result = $(if ($sysmon -and $sysmon.Status -eq 'Running') { 'OK' } else { 'OPTIONAL' }); Detail = '' }
    $pinDir = Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'
    $pinned = @(Get-ChildItem -LiteralPath $pinDir -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object { $_.BaseName })
    $rows += [pscustomobject]@{ Check = 'Taskbar pins'; Group = 'Look and feel'; Result = $(if ($pinned) { 'OK' } else { 'OPTIONAL' }); Detail = $(if ($pinned) { "$($pinned.Count) pinned: $($pinned -join ', ')" } else { 'none yet (applied at sign-in)' }) }
    $rows += [pscustomobject]@{ Check = 'Virtual machine'; Group = 'Lab safety'; Result = $(if (Test-VirtualMachine) { 'YES' } else { 'NO' }); Detail = 'Samples must only ever run in a VM with a snapshot' }
    return $rows
}

function Show-VerifyReport {
    $rows = Test-MareBox
    $text = ($rows | Format-Table Check, Group, Result, Detail -AutoSize | Out-String -Width 200).TrimEnd()
    Write-Host $text
    $missing = @($rows | Where-Object { $_.Result -in 'MISSING', 'NOT OFF' })
    New-Item -ItemType Directory -Path $ToolsDir -Force -ErrorAction SilentlyContinue | Out-Null
    try { $text | Out-File (Join-Path $ToolsDir 'verify.txt') -Encoding UTF8 } catch { Write-Log "Could not write verify.txt: $($_.Exception.Message)" 'WARNING' }
    Write-Log "Verify: $(@($rows | Where-Object { $_.Result -in 'OK', 'ON', 'YES' }).Count) present, $($missing.Count) missing"
    return $missing.Count
}

$StateFileName = '.mare-state.json'

function Save-MareState {
    param($Cfg)
    try {
        New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
        [ordered]@{ Date = (Get-Date).ToString('s'); Profile = $LabProfile
                    Selected = @($Script:Selected); Failed = @($Script:FailedKeys | Select-Object -Unique)
                    WallpaperMode = $WallpaperMode; WallpaperStyle = $(if ($Script:WallpaperStyle) { $Script:WallpaperStyle } else { 'Assembly' }) } |
            ConvertTo-Json | Out-File (Join-Path $ToolsDir $StateFileName) -Encoding UTF8
    }
    catch { Write-Log "Could not save the resume state: $($_.Exception.Message)" 'WARNING' }
}

# Narrows the config to the packages that failed last time
function Use-ResumeState {
    param($Cfg)
    $file = Join-Path $(if ($Cfg.ToolsDir) { $Cfg.ToolsDir } else { 'C:\Tools' }) $StateFileName
    if (-not (Test-Path $file)) { throw "No resume state at $file. Run the installer once first." }
    $state = Get-Content $file -Raw | ConvertFrom-Json
    $failed = @($state.Failed)
    if ($failed | Where-Object { $_ -in $PythonLibraries }) { $failed += 'python-libs' }
    $keys = @($Catalog | Where-Object { $_.K -in @($state.Selected) -and ($_.K -in $failed -or $_.N -in $failed) } | ForEach-Object { $_.K })
    if (-not $keys) { throw 'The last run had no failed packages to retry.' }
    Write-Log "Resume: retrying $($keys -join ', ')" 'WARNING'
    $Cfg.Packages = $keys
    $Cfg.Debloat = $false; $Cfg.DarkTheme = $false; $Cfg.AutoLogon = $false; $Cfg.RestorePoint = $false
    $Cfg.Taskbar = $true
    return $Cfg
}

# Clones MalBox, installs its Python requirements in a venv, downloads capa/FLOSS/DIE,
# and adds shortcuts. The detonation VM is set up separately with agent\install_agent.ps1.
function Install-MalBox {
    if (-not $MalBoxRepo) { return }
    $name = 'MalBox'
    $target = Join-Path $ToolsDir ($MalBoxRepo -split '/')[-1]
    if ($DryRun) {
        Write-Log "[DRY RUN] would clone github.com/$MalBoxRepo to $target" 'WARNING'
        return
    }
    try {
        Update-SessionPath
        if (Test-Path $target) { $r = Invoke-Native 'git' @('-C', $target, 'pull') }
        else { $r = Invoke-Native 'git' @('clone', '--depth', '1', "https://github.com/$MalBoxRepo.git", $target) }
        if ($r.ExitCode -ne 0) { throw "git exit code $($r.ExitCode)" }

        $venv = Join-Path $target '.venv'
        if (-not (Test-Path $venv)) { Invoke-Native 'py' @('-3.13', '-m', 'venv', $venv) | Out-Null }
        $requirements = Join-Path $target 'requirements.txt'
        if (Test-Path $requirements) {
            $r = Invoke-Native "$venv\Scripts\python.exe" @('-m', 'pip', 'install', '--disable-pip-version-check', '-r', $requirements)
            if ($r.ExitCode -ne 0) { throw "pip exit code $($r.ExitCode)" }
        }

        $getTools = Join-Path $target 'scripts\get_tools.ps1'
        if (Test-Path $getTools) {
            $r = Invoke-Native 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $getTools)
            if ($r.ExitCode -ne 0) { Write-Log 'get_tools.ps1 reported a problem; see the log' 'WARNING' }
            Get-CleanOutput $r.Output 200 | Out-File $LogPath -Append -Encoding UTF8
        }
        Add-Result $name
    }
    catch { Add-Result $name $_.Exception.Message }
}

# ---------------------------------------------------------------- debloat

function New-RestorePoint {
    try {
        Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' 'SystemRestorePointCreationFrequency' 0
        Enable-ComputerRestore -Drive "$env:SystemDrive\"
        Checkpoint-Computer -Description 'MARE-Box before debloat' -RestorePointType MODIFY_SETTINGS
        Write-Log 'System Restore point created' 'SUCCESS'
    }
    catch { Write-Log "No restore point ($($_.Exception.Message)). Rely on your VM snapshot." 'WARNING' }
}

# Windows 11 24H2+ often fails 'Get-AppxPackage -AllUsers | Remove-AppxPackage -AllUsers' with
# "The system cannot find the path specified". Removing each package by its full name, falling
# back to the current user, and removing the provisioned copy works around it.
function Remove-Bloatware {
    Write-Log 'Removing Windows bloatware' 'HEADER'
    $provisioned = @(Get-AppxProvisionedPackage -Online)
    $removed = 0; $failed = 0

    foreach ($app in $BloatApps) {
        foreach ($pkg in @(Get-AppxPackage -AllUsers -Name $app -ErrorAction SilentlyContinue)) {
            $ok = $false
            foreach ($allUsers in $true, $false) {
                try {
                    if ($allUsers) { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop }
                    else { Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop }
                    $ok = $true; break
                }
                catch { $lastError = $_.Exception.Message }
            }
            if ($ok) { $removed++; Write-Log "Removed $($pkg.Name)" 'SUCCESS' }
            else { $failed++; Write-Log "Could not remove $($pkg.Name): $lastError" 'WARNING' }
        }
        # The staged copy reinstalls the app for every new user
        foreach ($prov in $provisioned | Where-Object { $_.DisplayName -like $app }) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName -AllUsers -ErrorAction Stop | Out-Null
                Write-Log "Deprovisioned $($prov.DisplayName)" 'SUCCESS'
            }
            catch { Write-Log "Could not deprovision $($prov.DisplayName): $($_.Exception.Message)" 'WARNING' }
        }
    }
    Write-Log "Appx packages removed: $removed, failed: $failed"
    if ($failed) { Add-Note "$failed app(s) could not be removed; they are listed as warnings in the log." }

    # OneDrive: winget, then the built-in uninstaller, then stop it coming back for new users
    Get-Process OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $r = Invoke-Native 'winget' @('uninstall', '--id', 'Microsoft.OneDrive', '--exact', '--silent',
                                  '--accept-source-agreements', '--disable-interactivity')
    Write-Log "OneDrive winget uninstall exit code: $($r.ExitCode)"
    foreach ($setup in "$env:SystemRoot\System32\OneDriveSetup.exe", "$env:SystemRoot\SysWOW64\OneDriveSetup.exe") {
        if (Test-Path $setup) { Start-Process $setup -ArgumentList '/uninstall' -Wait -ErrorAction SilentlyContinue }
    }
}

function Set-MachineTweaks {
    $bad = 0
    foreach ($t in $MachineTweaks) {
        try { Set-RegistryValue "HKLM:\$($t[0])" $t[1] $t[2] }
        catch { $bad++; Write-Log "HKLM\$($t[0])\$($t[1]): $($_.Exception.Message)" 'WARNING' }
    }
    Write-Log "Machine policies applied ($($MachineTweaks.Count - $bad)/$($MachineTweaks.Count))" 'SUCCESS'

    foreach ($svc in $DisabledServices) {
        $s = Get-Service $svc -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        try {
            Stop-Service $svc -Force -ErrorAction SilentlyContinue
            Set-Service $svc -StartupType Disabled
            Write-Log "Service $svc disabled" 'SUCCESS'
        }
        catch { Write-Log "Service ${svc}: $($_.Exception.Message)" 'WARNING' }
    }

    foreach ($task in $DisabledTasks) {
        $path = ($task -replace '[^\\]+$', '')
        $name = Split-Path $task -Leaf
        $t = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction SilentlyContinue
        if ($t) {
            try { $t | Disable-ScheduledTask | Out-Null; Write-Log "Task $name disabled" 'SUCCESS' }
            catch { Write-Log "Task ${name}: $($_.Exception.Message)" 'WARNING' }
        }
    }

    # Recall is an optional feature on Copilot+ PCs
    try {
        $recall = Get-WindowsOptionalFeature -Online -FeatureName Recall -ErrorAction SilentlyContinue
        if ($recall -and $recall.State -eq 'Enabled') {
            Disable-WindowsOptionalFeature -Online -FeatureName Recall -NoRestart | Out-Null
            Write-Log 'Recall feature disabled' 'SUCCESS'
        }
    }
    catch { Write-Log "Recall: $($_.Exception.Message)" 'WARNING' }

    # Lab VM: never sleep or hibernate in the middle of an analysis
    Invoke-Native 'powercfg' @('/hibernate', 'off') | Out-Null
    foreach ($setting in 'standby-timeout-ac', 'monitor-timeout-ac', 'hibernate-timeout-ac') {
        Invoke-Native 'powercfg' @('/change', $setting, '0') | Out-Null
    }
    Write-Log 'Sleep, hibernate and screen timeout turned off' 'SUCCESS'
}

# Runs $Action once with 'HKCU:' and once with the Default profile's hive, so the
# same settings apply to the current user and to every user created later.
function Invoke-ForUserHives {
    param([scriptblock]$Action)
    & $Action 'HKCU:'

    $ntuser = "$env:SystemDrive\Users\Default\NTUSER.DAT"
    if (-not (Test-Path $ntuser)) { return }
    $load = Invoke-Native 'reg.exe' @('load', "HKU\$DefaultHive", $ntuser)
    if ($load.ExitCode -ne 0) { Write-Log 'Could not load the Default user profile; new users keep stock settings' 'WARNING'; return }
    try { & $Action "Registry::HKEY_USERS\$DefaultHive" }
    finally {
        [gc]::Collect(); [gc]::WaitForPendingFinalizers(); Start-Sleep -Seconds 1
        Invoke-Native 'reg.exe' @('unload', "HKU\$DefaultHive") | Out-Null
    }
}

function Set-UserTweaks {
    Invoke-ForUserHives {
        param($Root)
        $bad = 0
        foreach ($t in $UserTweaks) {
            # Windows 11 24H2+ blocks writing some taskbar values (e.g. TaskbarDa); the
            # matching machine policy above covers those
            try { Set-RegistryValue "$Root\$($t[0])" $t[1] $t[2] }
            catch { $bad++ }
        }
        # Stops OneDrive installing itself at first sign-in for new users
        Remove-ItemProperty -Path "$Root\Software\Microsoft\Windows\CurrentVersion\Run" -Name 'OneDriveSetup' -ErrorAction SilentlyContinue
        Write-Log "User settings applied to $Root ($($UserTweaks.Count - $bad)/$($UserTweaks.Count); refused values are covered by policy)" 'SUCCESS'
    }
    # Remove OneDrive from the Explorer navigation pane
    foreach ($view in 'Registry::HKEY_CLASSES_ROOT\CLSID', 'Registry::HKEY_CLASSES_ROOT\WOW6432Node\CLSID') {
        $key = "$view\{018D5C66-4533-4307-9B53-224DE2ED1FE6}"
        if (Test-Path -LiteralPath $key) {
            try { Set-RegistryValue $key 'System.IsPinnedToNameSpaceTree' 0 } catch { }
        }
    }
}

# Windows 11 'Show more options' menu becomes the default right-click menu
function Set-ClassicContextMenu {
    Invoke-ForUserHives {
        param($Root)
        try {
            $key = "$Root\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32"
            if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
            # Same as: reg add "...\InprocServer32" /f /ve  (empty default value)
            Set-Item -LiteralPath $key -Value ''
            Write-Log "Classic right-click menu set for $Root" 'SUCCESS'
        }
        catch { Write-Log "Classic right-click menu ($Root): $($_.Exception.Message)" 'WARNING' }
    }
}

# ---------------------------------------------------------------- Edge

function Get-EdgeExe {
    foreach ($base in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
        $exe = Join-Path $base 'Microsoft\Edge\Application\msedge.exe'
        if (Test-Path $exe) { return $exe }
    }
    return $null
}

function Stop-EdgeProcesses {
    # msedgewebview2 is left running; it belongs to WebView2
    foreach ($name in 'msedge', 'MicrosoftEdgeUpdate', 'identity_helper', 'elevation_service') {
        Get-Process $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-EdgeUninstaller {
    $uninstallKey = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge'
    $setup = $null; $arguments = '--uninstall --msedge --channel=stable --system-level --verbose-logging'
    $entry = Get-ItemProperty $uninstallKey -ErrorAction SilentlyContinue
    if ($entry -and $entry.UninstallString -match '^"([^"]+)"\s*(.*)$') {
        $setup = $Matches[1]; $arguments = $Matches[2]
    }
    if (-not $setup -or -not (Test-Path $setup)) {
        $setup = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\*\Installer\setup.exe" -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $setup) { return 'setup.exe not found' }
    Stop-EdgeProcesses
    $p = Start-Process $setup -ArgumentList "$arguments --force-uninstall" -Wait -PassThru -WindowStyle Hidden
    return "setup.exe exit code $($p.ExitCode)"
}

function Remove-Edge {
    Write-Log 'Removing Microsoft Edge (WebView2 is kept)' 'HEADER'
    $edgePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    Set-RegistryValue $edgePolicy 'StartupBoostEnabled' 0
    Set-RegistryValue $edgePolicy 'BackgroundModeEnabled' 0

    # Block reinstallation through Edge Update and Windows Update. WebView2 updates still work.
    Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate' 'DoNotUpdateToEdgeWithChromium' 1
    Set-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' "Install$EdgeAppGuid" 0
    Set-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate' 'CreateDesktopShortcutDefault' 0

    if (-not (Get-EdgeExe)) {
        Write-Log 'Edge is not installed' 'SUCCESS'
    }
    else {
        # Lets Edge's own installer uninstall outside the EEA
        Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\EdgeUpdateDev' 'AllowUninstall' '' 'String'
        Remove-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\ClientState\$EdgeAppGuid" `
            -Name 'experiment_control_labels' -ErrorAction SilentlyContinue

        # Attempt 1: installer as-is.  Attempt 2: with the legacy-Edge stub folder present,
        # which the installer treats as "another Edge is available" and stops refusing.
        $stubDir = Join-Path $env:SystemRoot 'SystemApps\Microsoft.MicrosoftEdge_8wekyb3d8bbwe'
        foreach ($attempt in 1, 2) {
            $createdStub = $false
            if ($attempt -eq 2 -and -not (Test-Path "$stubDir\MicrosoftEdge.exe")) {
                New-Item -ItemType Directory -Path $stubDir -Force | Out-Null
                New-Item -ItemType File -Path "$stubDir\MicrosoftEdge.exe" -Force | Out-Null
                $createdStub = $true
            }
            $outcome = Invoke-EdgeUninstaller
            if ($createdStub) { Remove-Item $stubDir -Recurse -Force -ErrorAction SilentlyContinue }
            Write-Log "Edge uninstaller attempt $attempt`: $outcome"
            Start-Sleep -Seconds 3
            if (-not (Get-EdgeExe)) { break }
        }

        # Last resort: delete the program folder. EdgeWebView, EdgeCore and EdgeUpdate stay.
        if (Get-EdgeExe) {
            Write-Log 'Edge uninstaller refused; deleting the Edge program folder' 'WARNING'
            Stop-EdgeProcesses
            foreach ($base in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
                $dir = Join-Path $base 'Microsoft\Edge'
                if (-not (Test-Path $dir)) { continue }
                Invoke-Native 'takeown.exe' @('/F', $dir, '/R', '/A', '/D', 'Y') | Out-Null
                Invoke-Native 'icacls.exe' @($dir, '/grant', '*S-1-5-32-544:F', '/T', '/C', '/Q') | Out-Null
                Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            }
            Remove-Item 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge' -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Edge Appx stubs (not WebView2). Marked end-of-life so Windows allows removal, and
    # deprovisioned so they do not return.
    $appxStore = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore'
    $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    foreach ($pkg in @(Get-AppxPackage -AllUsers -Name 'Microsoft.MicrosoftEdge*' -ErrorAction SilentlyContinue |
                       Where-Object { $_.Name -notlike '*WebView*' })) {
        $eol = "$appxStore\EndOfLife\$sid\$($pkg.PackageFullName)"
        try {
            New-Item -Path $eol -Force | Out-Null
            New-Item -Path "$appxStore\Deprovisioned\$($pkg.PackageFamilyName)" -Force | Out-Null
            Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
            Write-Log "Removed $($pkg.Name)" 'SUCCESS'
        }
        catch { Write-Log "Could not remove $($pkg.Name): $($_.Exception.Message)" 'WARNING' }
        finally { Remove-Item $eol -Force -ErrorAction SilentlyContinue }
    }

    # Shortcuts left behind
    $shortcuts = @(
        (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Microsoft Edge.lnk'),
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Microsoft Edge.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Microsoft Edge.lnk'),
        "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\Microsoft Edge.lnk",
        "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\Microsoft Edge.lnk"
    )
    $shortcuts | Where-Object { Test-Path $_ } | Remove-Item -Force -ErrorAction SilentlyContinue

    if (Get-EdgeExe) { Add-Note 'Edge is still installed; reinstall is blocked and it cannot run in the background. See the log.' }
    else {
        Write-Log 'Edge removed' 'SUCCESS'
        $browsers = @(@('Mozilla.Firefox', 'Firefox'), @('Brave.Brave', 'Brave') | Where-Object { Test-Selected $_[0] } | ForEach-Object { $_[1] })
        if ($browsers) { Add-Note "Edge removed. Set $($browsers -join ' or ') as the default browser in Settings > Apps > Default apps (Windows does not allow scripts to do it)." }
        else { Add-Note 'Edge removed and no other browser is selected. Tick Firefox or Brave in the installer (Browsers) and run again, or install one by hand.' }
    }
    $webview = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe" -ErrorAction SilentlyContinue
    if (-not $webview) { Add-Note 'WebView2 runtime not found; apps that need it will offer to install it.' }
}

# ---------------------------------------------------------------- auto-logon

function ConvertTo-PlainText {
    param([securestring]$Secure)
    if (-not $Secure) { return '' }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# Asked at the start so the hour-long install can then run unattended
function Request-AutoLogonPassword {
    $user = $AutoLogonUser
    $isLocal = $user -notmatch '[@\\]'
    $secure = $AutoLogonPassword
    for ($try = 1; $try -le 3; $try++) {
        if (-not $secure) {
            $secure = Read-Host -AsSecureString "Auto-logon: password for '$user' (Enter if it has none)"
        }
        $plain = ConvertTo-PlainText $secure
        # Blank passwords and Microsoft/domain accounts cannot be checked here
        if (-not $plain -or -not $isLocal) { return $secure }
        try {
            Add-Type -AssemblyName System.DirectoryServices.AccountManagement
            $ctx = [System.DirectoryServices.AccountManagement.PrincipalContext]::new('Machine', $env:COMPUTERNAME)
            if ($ctx.ValidateCredentials($user, $plain)) { return $secure }
        }
        catch { Write-Log "Could not verify the password: $($_.Exception.Message)" 'WARNING'; return $secure }
        finally { $plain = $null }
        Write-Log "Wrong password for '$user'" 'WARNING'
        $secure = $null
    }
    Add-Note 'Auto-logon skipped: password was not confirmed after 3 tries.'
    return $null
}

function Set-AutoLogon {
    param([securestring]$Secure)
    $user = $AutoLogonUser
    $domain = $env:COMPUTERNAME
    if ($user -match '^(.+)\\(.+)$') { $domain = $Matches[1]; $user = $Matches[2] }
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

    # Windows 11 "only allow Windows Hello sign-in" hides password sign-in and blocks auto-logon
    Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device' 'DevicePasswordLessBuildVersion' 0
    Remove-ItemProperty $winlogon -Name 'AutoLogonCount' -ErrorAction SilentlyContinue

    $plain = ConvertTo-PlainText $Secure
    try {
        $autologon = Get-ChildItem (Join-Path $ToolsDir 'sysinternals') -Filter 'Autologon64.exe' -Recurse -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($AutoLogonEncrypted -and $autologon) {
            $p = Start-Process $autologon.FullName -ArgumentList @('/accepteula', $user, $domain, "`"$plain`"") -Wait -PassThru -WindowStyle Hidden
            if ($p.ExitCode -ne 0) { throw "Autologon64 exit code $($p.ExitCode)" }
            Remove-ItemProperty $winlogon -Name 'DefaultPassword' -ErrorAction SilentlyContinue
            Add-Result "Auto-logon for $domain\$user (encrypted LSA secret)"
        }
        else {
            if ($AutoLogonEncrypted) { Write-Log 'Autologon64.exe not found; using the registry method' 'WARNING' }
            Set-RegistryValue $winlogon 'AutoAdminLogon' '1' 'String'
            Set-RegistryValue $winlogon 'DefaultUserName' $user 'String'
            Set-RegistryValue $winlogon 'DefaultDomainName' $domain 'String'
            Set-RegistryValue $winlogon 'DefaultPassword' $plain 'String'
            Add-Result "Auto-logon for $domain\$user"
            Add-Note 'Auto-logon password is stored in plain text under HKLM\...\Winlogon\DefaultPassword. Any admin process in this VM, including a sample you run, can read it. Use a password unique to this VM, or re-run with -AutoLogonEncrypted.'
        }
    }
    catch { Add-Result 'Auto-logon' $_.Exception.Message }
    finally { $plain = $null }
}



# ---------------------------------------------------------------- configuration

function Get-DefaultConfig {
    $packages = Get-ProfileKeys $LabProfile $Catalog
    [ordered]@{
        ToolsDir = $ToolsDir; Packages = $packages
        Debloat = -not $SkipDebloat; RemoveEdge = -not $KeepEdge; RestorePoint = -not $SkipRestorePoint
        ClassicMenu = -not $SkipClassicMenu; DefenderExclusions = [bool]$DefenderExclusions
        DarkTheme = -not $SkipTheme; WallpaperMode = $WallpaperMode; WallpaperStyle = $WallpaperStyle
        WallpaperValue = $(switch ($WallpaperMode) { 'Url' { $WallpaperUrl } 'File' { $WallpaperFile } default { '' } })
        Shortcuts = -not $SkipShortcuts; Taskbar = -not $SkipTaskbar; TaskbarPins = @($DefaultPins)
        AutoLogon = -not $SkipAutoLogon; AutoLogonUser = $AutoLogonUser; AutoLogonEncrypted = [bool]$AutoLogonEncrypted
        MalBoxRepo = $MalBoxRepo
    }
}

# Loads a saved JSON config over the defaults (unknown keys are ignored)
function Import-MareConfig {
    param($Base, [string]$Path)
    $json = Get-Content $Path -Raw | ConvertFrom-Json
    foreach ($p in $json.PSObject.Properties) {
        if ($Base.Contains($p.Name)) { $Base[$p.Name] = $(if ($p.Value -is [array]) { @($p.Value) } else { $p.Value }) }
    }
    return $Base
}

# Turns the chosen config into the script variables the install steps use
function Use-MareConfig {
    param($Cfg)
    $Script:ToolsDir = $(if ($Cfg.ToolsDir) { $Cfg.ToolsDir } else { 'C:\Tools' })
    $Script:SkipDebloat = -not $Cfg.Debloat
    $Script:KeepEdge = -not $Cfg.RemoveEdge
    $Script:SkipRestorePoint = -not $Cfg.RestorePoint
    $Script:SkipClassicMenu = -not $Cfg.ClassicMenu
    $Script:DefenderExclusions = [bool]$Cfg.DefenderExclusions
    $Script:SkipTheme = -not $Cfg.DarkTheme
    $Script:WallpaperMode = $Cfg.WallpaperMode
    if ($Cfg.WallpaperMode -eq 'Url') { $Script:WallpaperUrl = $Cfg.WallpaperValue }
    if ($Cfg.WallpaperMode -eq 'File') { $Script:WallpaperFile = $Cfg.WallpaperValue }
    if ($Cfg.WallpaperStyle) { $Script:WallpaperStyle = $Cfg.WallpaperStyle }
    $Script:SkipShortcuts = -not $Cfg.Shortcuts
    $Script:SkipTaskbar = -not $Cfg.Taskbar
    $Script:Pins = @($Cfg.TaskbarPins)
    $Script:SkipAutoLogon = -not $Cfg.AutoLogon
    $Script:AutoLogonUser = $Cfg.AutoLogonUser
    $Script:AutoLogonEncrypted = [bool]$Cfg.AutoLogonEncrypted
    $Script:MalBoxRepo = $Cfg.MalBoxRepo

    # Selected packages plus whatever they need
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $Cfg.Packages) { [void]$set.Add($k) }
    foreach ($item in $Catalog) {
        if ($set.Contains($item.K) -and $item.Req) {
            foreach ($r in $item.Req) { if ($set.Add($r)) { Write-Log "$r added (needed by $($item.N))" } }
        }
    }
    if ($Cfg.MalBoxRepo) { foreach ($r in 'Python.Python.3.13', 'Git.Git') { [void]$set.Add($r) } }
    $Script:Selected = $set
    Write-Log "$($set.Count) packages selected"
}

function Test-Selected([string]$Key) { return $null -ne $Script:Selected -and $Script:Selected.Contains($Key) }

# ---------------------------------------------------------------- installer window

function Show-InstallerGui {
    param($Cfg)
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()

    # Lab palette: black window, blood-red accents, white text - same colours as the wallpaper
    $bg = [Drawing.Color]::FromArgb(16, 16, 18); $panelBg = [Drawing.Color]::FromArgb(26, 26, 30)
    $fg = [Drawing.Color]::FromArgb(240, 242, 245); $muted = [Drawing.Color]::FromArgb(150, 152, 160)
    $accent = [Drawing.Color]::FromArgb(255, [Convert]::ToInt32($AccentColor.Substring(0, 2), 16),
                                              [Convert]::ToInt32($AccentColor.Substring(2, 2), 16),
                                              [Convert]::ToInt32($AccentColor.Substring(4, 2), 16))
    $inputBg = [Drawing.Color]::FromArgb(38, 38, 42); $accentDim = [Drawing.Color]::FromArgb(120, $accent.R, $accent.G, $accent.B)
    $font = New-Object Drawing.Font('Segoe UI', 9.5)
    $bold = New-Object Drawing.Font('Segoe UI Semibold', 10.5)

    function New-Btn([string]$Text, [int]$W = 110, [bool]$Primary = $false) {
        $b = New-Object Windows.Forms.Button
        $b.Text = $Text; $b.Width = $W; $b.Height = 32; $b.FlatStyle = 'Flat'
        $b.FlatAppearance.BorderColor = $(if ($Primary) { $accent } else { [Drawing.Color]::FromArgb(70, 72, 78) })
        $b.BackColor = $(if ($Primary) { $accent } else { $inputBg }); $b.ForeColor = $fg; $b.Cursor = [Windows.Forms.Cursors]::Hand
        return $b
    }
    function New-Check($Parent, [string]$Text, [bool]$Checked, [int]$X, [int]$Y) {
        $c = New-Object Windows.Forms.CheckBox
        $c.Text = $Text; $c.Checked = $Checked; $c.AutoSize = $true; $c.Location = New-Object Drawing.Point($X, $Y)
        $c.ForeColor = $fg; $Parent.Controls.Add($c); return $c
    }
    function New-Lbl($Parent, [string]$Text, [int]$X, [int]$Y, [bool]$Header = $false) {
        $l = New-Object Windows.Forms.Label
        $l.Text = $Text; $l.AutoSize = $true; $l.Location = New-Object Drawing.Point($X, $Y)
        $l.ForeColor = $(if ($Header) { $fg } else { $muted }); if ($Header) { $l.Font = $bold }
        $Parent.Controls.Add($l); return $l
    }
    function New-Txt($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W = 380) {
        $t = New-Object Windows.Forms.TextBox
        $t.Text = $Text; $t.Location = New-Object Drawing.Point($X, $Y); $t.Width = $W
        $t.BackColor = $inputBg; $t.ForeColor = $fg; $t.BorderStyle = 'FixedSingle'
        $Parent.Controls.Add($t); return $t
    }

    $form = New-Object Windows.Forms.Form
    $form.Text = 'MARE-Box Installer'; $form.Size = New-Object Drawing.Size(1080, 740)
    $form.MinimumSize = New-Object Drawing.Size(900, 600); $form.StartPosition = 'CenterScreen'
    $form.BackColor = $bg; $form.ForeColor = $fg; $form.Font = $font

    # ---- content pages
    $content = New-Object Windows.Forms.Panel; $content.Dock = 'Fill'; $content.Padding = New-Object Windows.Forms.Padding(16, 12, 16, 8)
    $pages = @{}
    foreach ($name in 'Packages', 'Settings', 'Taskbar') {
        $p = New-Object Windows.Forms.Panel; $p.Dock = 'Fill'; $p.Visible = ($name -eq 'Packages'); $p.BackColor = $bg
        $content.Controls.Add($p); $pages[$name] = $p
    }

    # Packages: tree with a checkbox per category and per tool
    $pk = $pages['Packages']
    $tree = New-Object Windows.Forms.TreeView
    $tree.Dock = 'Fill'; $tree.CheckBoxes = $true; $tree.BackColor = $panelBg; $tree.ForeColor = $fg
    $tree.BorderStyle = 'None'; $tree.ItemHeight = 24; $tree.ShowNodeToolTips = $true; $tree.FullRowSelect = $true
    $tree.ShowLines = $false; $tree.HideSelection = $true
    $bar = New-Object Windows.Forms.FlowLayoutPanel; $bar.Dock = 'Top'; $bar.Height = 44; $bar.BackColor = $bg
    $count = New-Object Windows.Forms.Label; $count.AutoSize = $true; $count.ForeColor = $muted; $count.Margin = New-Object Windows.Forms.Padding(12, 9, 0, 0)
    $catalogTotal = $Catalog.Count   # closures only see local variables
    $selectedNow = @{}; foreach ($k in $Cfg.Packages) { $selectedNow[$k] = $true }
    $catNodes = [ordered]@{}
    foreach ($item in $Catalog) {
        if (-not $catNodes.Contains($item.Cat)) {
            $cn = $tree.Nodes.Add("$($item.Cat)          "); $cn.NodeFont = $bold; $catNodes[$item.Cat] = $cn
        }
        $label = "{0}   -   {1}{2}" -f $item.N, $item.D, $(if ($item.Heavy) { '   [large]' } else { '' })
        $node = $catNodes[$item.Cat].Nodes.Add($label)
        $node.Tag = $item.K; $node.Checked = [bool]$selectedNow[$item.K]; $node.ToolTipText = $item.K
        if ($item.Heavy) { $node.ForeColor = [Drawing.Color]::FromArgb(230, 190, 120) }
    }
    $sync = @{ Busy = $false }
    $updateCount = {
        $n = 0; foreach ($cn in $tree.Nodes) { foreach ($c in $cn.Nodes) { if ($c.Checked) { $n++ } } }
        $count.Text = "$n of $catalogTotal selected"
        foreach ($cn in $tree.Nodes) {
            $all = @($cn.Nodes | Where-Object { -not $_.Checked }).Count -eq 0
            if ($cn.Checked -ne $all) { $sync.Busy = $true; $cn.Checked = $all; $sync.Busy = $false }
        }
    }.GetNewClosure()
    $tree.add_AfterCheck({
        param($s, $e)
        if ($sync.Busy) { return }
        if ($e.Node.Nodes.Count) {
            $sync.Busy = $true; foreach ($c in $e.Node.Nodes) { $c.Checked = $e.Node.Checked }; $sync.Busy = $false
        }
        & $updateCount
    }.GetNewClosure())
    $setAll = {
        param([scriptblock]$Rule)
        $sync.Busy = $true
        foreach ($cn in $tree.Nodes) { foreach ($c in $cn.Nodes) { $c.Checked = [bool](& $Rule $c.Tag) } }
        $sync.Busy = $false; & $updateCount
    }.GetNewClosure()
    $catalogCopy = $Catalog
    $bAll = New-Btn 'Select all' 100; $bAll.add_Click({ & $setAll { $true } }.GetNewClosure())
    $bNone = New-Btn 'Select none' 100; $bNone.add_Click({ & $setAll { $false } }.GetNewClosure())
    $bDef = New-Btn 'Recommended' 110
    $bDef.add_Click({ & $setAll { param($k) [bool]($catalogCopy | Where-Object { $_.K -eq $k -and $_.Def }) } }.GetNewClosure())
    $bLite = New-Btn 'Lite (fast)' 100
    $bLite.add_Click({ & $setAll { param($k) [bool]($catalogCopy | Where-Object { $_.K -eq $k -and $_.Def -and -not $_.Heavy }) } }.GetNewClosure())
    $bExpand = New-Btn 'Collapse' 90
    $bExpand.add_Click({ param($s) if ($s.Text -eq 'Collapse') { $tree.CollapseAll(); $s.Text = 'Expand' } else { $tree.ExpandAll(); $s.Text = 'Collapse' } }.GetNewClosure())
    $bar.Controls.AddRange(@($bAll, $bNone, $bDef, $bLite, $bExpand, $count))
    $pk.Controls.Add($tree); $pk.Controls.Add($bar)
    $tree.ExpandAll(); & $updateCount

    # Settings
    $st = $pages['Settings']; $st.AutoScroll = $true
    $y = 4
    New-Lbl $st 'Install folder' 0 $y $true | Out-Null; $y += 28
    $tTools = New-Txt $st $Cfg.ToolsDir 0 $y 300; $y += 40
    New-Lbl $st 'Windows' 0 $y $true | Out-Null; $y += 28
    $cDebloat = New-Check $st 'Debloat Windows 11 (apps, ads, Copilot/Recall, telemetry)' $Cfg.Debloat 0 $y; $y += 26
    $cEdge = New-Check $st 'Remove Microsoft Edge (WebView2 is kept)' $Cfg.RemoveEdge 20 $y; $y += 26
    $cRestore = New-Check $st 'Create a restore point first' $Cfg.RestorePoint 20 $y; $y += 26
    $cClassic = New-Check $st 'Classic right-click menu' $Cfg.ClassicMenu 0 $y; $y += 26
    $cDefender = New-Check $st 'Exclude the install folder from Defender scans' $Cfg.DefenderExclusions 0 $y; $y += 40
    $cDebloat.add_CheckedChanged({ $cEdge.Enabled = $cDebloat.Checked; $cRestore.Enabled = $cDebloat.Checked }.GetNewClosure())

    New-Lbl $st 'Look' 0 $y $true | Out-Null; $y += 28
    $cDark = New-Check $st 'Dark mode (red/black lab theme, blood-red accent)' $Cfg.DarkTheme 0 $y; $y += 30
    New-Lbl $st 'Wallpaper' 0 ($y + 3) | Out-Null
    $wMode = New-Object Windows.Forms.ComboBox; $wMode.DropDownStyle = 'DropDownList'; $wMode.Width = 250
    $wMode.Location = New-Object Drawing.Point(80, $y); $wMode.BackColor = $inputBg; $wMode.ForeColor = $fg; $wMode.FlatStyle = 'Flat'
    $modes = [ordered]@{ Generated = 'MARE-Box red & black (made for your screen)'; Url = 'Download from a link'; File = 'Image file on this PC'; None = "Don't change" }
    foreach ($m in $modes.Values) { [void]$wMode.Items.Add($m) }
    $wMode.SelectedIndex = [array]::IndexOf(@($modes.Keys), $Cfg.WallpaperMode)
    # Style of the generated wallpaper, next to the mode box (labels shown in the combo)
    New-Lbl $st 'Style' 340 ($y + 3) | Out-Null
    $wStyle = New-Object Windows.Forms.ComboBox; $wStyle.DropDownStyle = 'DropDownList'; $wStyle.Width = 160
    $wStyle.Location = New-Object Drawing.Point(380, $y); $wStyle.BackColor = $inputBg; $wStyle.ForeColor = $fg; $wStyle.FlatStyle = 'Flat'
    $styles = [ordered]@{
        Assembly = 'Disassembly (default)'
        HexWall  = 'Hex wall (right half)'
        Terminal = 'Terminal window'
        Minimal  = 'Minimal (no hex)'
        Matrix   = 'Matrix code rain'
        Circuit  = 'Circuit board'
        Glitch   = 'Glitch'
        Hive     = 'Hex hive'
    }
    foreach ($s in $styles.Values) { [void]$wStyle.Items.Add($s) }
    # A saved config naming a removed style (Centered/Dump in 8.3.6) falls back to the default, Assembly
    $wStyle.SelectedIndex = [Math]::Max(0, [array]::IndexOf(@($styles.Keys), $(if ($Cfg.WallpaperStyle) { $Cfg.WallpaperStyle } else { 'Assembly' })))
    $wStyleKeys = @($styles.Keys)
    $st.Controls.Add($wMode); $st.Controls.Add($wStyle)
    $y += 34
    # Small live preview box under the style combo, redrawn by the same code as the real wallpaper
    $stylePreview = New-Object Windows.Forms.PictureBox
    $stylePreview.BorderStyle = 'FixedSingle'
    $stylePreview.BackColor = [Drawing.Color]::FromArgb(16, 16, 18)
    $stylePreview.Size = New-Object Drawing.Size(232, 131)
    $stylePreview.Location = New-Object Drawing.Point(380, $y)
    $stylePreview.SizeMode = 'Zoom'
    $st.Controls.Add($stylePreview)
    # Redraws the preview from the chosen style. The image is copied into memory so no file stays
    # locked: the old code kept the PNG open, the next redraw could not overwrite it, the error was
    # swallowed and the box stayed on whatever style it showed first.
    $updatePreview = {
        try {
            $img = New-WallpaperPreviewImage $wStyleKeys[$wStyle.SelectedIndex]
            $old = $stylePreview.Image
            $stylePreview.Image = $img
            if ($old) { $old.Dispose() }
        }
        catch { Write-Log "Wallpaper preview: $($_.Exception.Message)" 'WARNING' }
    }.GetNewClosure()
    $wStyle.add_SelectedIndexChanged($updatePreview)
    $tWall = New-Txt $st $Cfg.WallpaperValue 80 $y 200
    $bBrowse = New-Btn 'Browse...' 90; $bBrowse.Height = 24; $bBrowse.Location = New-Object Drawing.Point(290, ($y - 1)); $st.Controls.Add($bBrowse)
    $bBrowse.add_Click({
        $dlg = New-Object Windows.Forms.OpenFileDialog; $dlg.Filter = 'Images|*.jpg;*.jpeg;*.png;*.bmp'
        if ($dlg.ShowDialog() -eq 'OK') { $tWall.Text = $dlg.FileName; $wMode.SelectedIndex = 2 }
    }.GetNewClosure())
    $wModeKeys = @($modes.Keys); $urlDefault = $WallpaperUrl
    $wMode.add_SelectedIndexChanged({
        $k = $wModeKeys[$wMode.SelectedIndex]
        $tWall.Enabled = $k -in 'Url', 'File'; $bBrowse.Enabled = $k -eq 'File'
        $wStyle.Enabled = $k -eq 'Generated'; $stylePreview.Visible = $k -eq 'Generated'
        if ($k -eq 'Url' -and -not $tWall.Text) { $tWall.Text = $urlDefault }
    }.GetNewClosure())
    $tWall.Enabled = $Cfg.WallpaperMode -in 'Url', 'File'; $bBrowse.Enabled = $Cfg.WallpaperMode -eq 'File'
    $wStyle.Enabled = $Cfg.WallpaperMode -eq 'Generated'; $stylePreview.Visible = $Cfg.WallpaperMode -eq 'Generated'
    # First preview once the form is shown (SelectedIndexChanged does not fire for the initial index)
    $form.add_Shown($updatePreview)
    # The preview box drops 131px below this row; the next section must clear it
    $y += 175

    New-Lbl $st 'Shortcuts' 0 $y $true | Out-Null; $y += 28
    $cShort = New-Check $st 'Start Menu > MARE folders, Desktop "Tools", command shims and PATH' $Cfg.Shortcuts 0 $y; $y += 26
    $cTask = New-Check $st 'Taskbar on the left with pinned tools (see the Taskbar page)' $Cfg.Taskbar 0 $y; $y += 40

    New-Lbl $st 'Auto-logon' 0 $y $true | Out-Null; $y += 28
    $cAuto = New-Check $st 'Sign in automatically' $Cfg.AutoLogon 0 $y; $y += 30
    New-Lbl $st 'User' 20 ($y + 3) | Out-Null; $tUser = New-Txt $st $Cfg.AutoLogonUser 100 $y 200; $y += 30
    New-Lbl $st 'Password' 20 ($y + 3) | Out-Null; $tPass = New-Txt $st '' 100 $y 200; $tPass.UseSystemPasswordChar = $true
    New-Lbl $st 'Leave empty if the account has no password' 310 ($y + 3) | Out-Null; $y += 30
    $cEnc = New-Check $st 'Store the password encrypted (Sysinternals Autologon) instead of plain text in the registry' $Cfg.AutoLogonEncrypted 20 $y; $y += 26
    $warn = New-Lbl $st 'Plain-text storage can be read by any admin program in this VM, including samples. Use a password unique to the VM.' 20 $y
    $warn.ForeColor = [Drawing.Color]::FromArgb(230, 190, 120); $y += 40
    $cAuto.add_CheckedChanged({ foreach ($c in $tUser, $tPass, $cEnc) { $c.Enabled = $cAuto.Checked } }.GetNewClosure())
    foreach ($c in $tUser, $tPass, $cEnc) { $c.Enabled = $cAuto.Checked }

    New-Lbl $st 'MalBox (optional)' 0 $y $true | Out-Null; $y += 28
    New-Lbl $st 'GitHub repo' 0 ($y + 3) | Out-Null; $tMal = New-Txt $st $Cfg.MalBoxRepo 100 $y 260
    New-Lbl $st 'e.g. yourname/MalBox' 370 ($y + 3) | Out-Null

    # Taskbar: ordered pin list
    $tb = $pages['Taskbar']
    $tbInfo = New-Object Windows.Forms.Label; $tbInfo.Dock = 'Top'; $tbInfo.Height = 46; $tbInfo.ForeColor = $muted
    $tbInfo.Text = "Ticked apps are pinned left to right after the next sign-in. Tools that are not installed are skipped.`nUse Up/Down to change the order."
    $pins = New-Object Windows.Forms.CheckedListBox; $pins.Dock = 'Fill'; $pins.BackColor = $panelBg; $pins.ForeColor = $fg
    $pins.BorderStyle = 'None'; $pins.CheckOnClick = $true; $pins.IntegralHeight = $false
    $ordered = @($Cfg.TaskbarPins) + @($PinCandidates | Where-Object { $Cfg.TaskbarPins -notcontains $_ })
    foreach ($p in $ordered) { [void]$pins.Items.Add($p, ($Cfg.TaskbarPins -contains $p)) }
    $side = New-Object Windows.Forms.FlowLayoutPanel; $side.Dock = 'Right'; $side.Width = 130; $side.FlowDirection = 'TopDown'; $side.Padding = New-Object Windows.Forms.Padding(10, 0, 0, 0)
    $move = {
        param([int]$Dir)
        $i = $pins.SelectedIndex; $j = $i + $Dir
        if ($i -lt 0 -or $j -lt 0 -or $j -ge $pins.Items.Count) { return }
        $item = $pins.Items[$i]; $chk = $pins.GetItemChecked($i)
        $pins.Items.RemoveAt($i); $pins.Items.Insert($j, $item); $pins.SetItemChecked($j, $chk); $pins.SelectedIndex = $j
    }.GetNewClosure()
    $bUp = New-Btn 'Up' 100; $bUp.add_Click({ & $move -1 }.GetNewClosure())
    $bDown = New-Btn 'Down' 100; $bDown.add_Click({ & $move 1 }.GetNewClosure())
    $side.Controls.AddRange(@($bUp, $bDown))
    $tb.Controls.Add($pins); $tb.Controls.Add($side); $tb.Controls.Add($tbInfo)

    # ---- read the window back into a config
    $readState = {
        $sel = @(); foreach ($cn in $tree.Nodes) { foreach ($c in $cn.Nodes) { if ($c.Checked) { $sel += $c.Tag } } }
        $pinList = @(); for ($i = 0; $i -lt $pins.Items.Count; $i++) { if ($pins.GetItemChecked($i)) { $pinList += [string]$pins.Items[$i] } }
        [ordered]@{
            ToolsDir = $tTools.Text.Trim(); Packages = $sel
            Debloat = $cDebloat.Checked; RemoveEdge = $cEdge.Checked; RestorePoint = $cRestore.Checked
            ClassicMenu = $cClassic.Checked; DefenderExclusions = $cDefender.Checked
            DarkTheme = $cDark.Checked; WallpaperMode = $wModeKeys[$wMode.SelectedIndex]; WallpaperValue = $tWall.Text.Trim()
            WallpaperStyle = $wStyleKeys[$wStyle.SelectedIndex]
            Shortcuts = $cShort.Checked; Taskbar = $cTask.Checked; TaskbarPins = $pinList
            AutoLogon = $cAuto.Checked; AutoLogonUser = $tUser.Text.Trim(); AutoLogonEncrypted = $cEnc.Checked
            MalBoxRepo = $tMal.Text.Trim()
        }
    }.GetNewClosure()

    # ---- left navigation
    $nav = New-Object Windows.Forms.FlowLayoutPanel; $nav.Dock = 'Left'; $nav.Width = 170; $nav.FlowDirection = 'TopDown'
    $nav.BackColor = $panelBg; $nav.Padding = New-Object Windows.Forms.Padding(8, 16, 8, 8)
    $navButtons = @()
    foreach ($name in 'Packages', 'Settings', 'Taskbar') {
        $b = New-Btn $name 150; $b.TextAlign = 'MiddleLeft'; $b.Height = 38; $b.FlatAppearance.BorderSize = 0
        $b.BackColor = $(if ($name -eq 'Packages') { $inputBg } else { $panelBg }); $b.Tag = $name
        $navButtons += $b; $nav.Controls.Add($b)
    }
    foreach ($b in $navButtons) {
        $b.add_Click({
            param($s)
            foreach ($k in @($pages.Keys)) { $pages[$k].Visible = ($k -eq $s.Tag) }
            foreach ($o in $navButtons) { $o.BackColor = $(if ($o -eq $s) { $inputBg } else { $panelBg }) }
        }.GetNewClosure())
    }

    # ---- header and footer
    $header = New-Object Windows.Forms.Panel; $header.Dock = 'Top'; $header.Height = 64; $header.BackColor = $bg
    # Two-tone title like the wallpaper: "MARE" in the red accent, "-Box" in white
    $title1 = New-Object Windows.Forms.Label; $title1.Text = 'MARE'; $title1.Font = New-Object Drawing.Font('Segoe UI Light', 20)
    $title1.ForeColor = $accent; $title1.AutoSize = $true; $title1.Location = New-Object Drawing.Point(18, 10); $header.Controls.Add($title1)
    $title2 = New-Object Windows.Forms.Label; $title2.Text = '-Box'; $title2.Font = New-Object Drawing.Font('Segoe UI Light', 20)
    $title2.ForeColor = $fg; $title2.AutoSize = $true; $title2.Location = New-Object Drawing.Point((18 + 78), 10); $header.Controls.Add($title2)
    $sub = New-Object Windows.Forms.Label; $sub.Text = 'Malware analysis & reverse engineering VM  -  choose what to install'
    $sub.ForeColor = $muted; $sub.AutoSize = $true; $sub.Location = New-Object Drawing.Point(180, 26); $header.Controls.Add($sub)
    # Red lab-safety strip across the header, like the warning line in the console banner
    $strip = New-Object Windows.Forms.Label; $strip.Dock = 'Bottom'; $strip.Height = 3; $strip.BackColor = $accentDim; $strip.Text = ''
    $header.Controls.Add($strip)
    # Host info in the header's right corner: the same nerd block as the wallpaper
    $hostInfo = New-Object Windows.Forms.Label; $hostInfo.AutoSize = $true; $hostInfo.ForeColor = $muted
    $hostInfo.Font = New-Object Drawing.Font('Consolas', 8.5)
    $hostInfo.Text = "{0}  |  {1}  |  {2}" -f $env:COMPUTERNAME, $env:USERNAME,
        ((Get-CimInstance Win32_OperatingSystem).Caption -replace 'Microsoft Windows ', 'Win ')
    $header.Controls.Add($hostInfo)
    # Right-align the info line and butt-join the two title labels, now that sizes are known
    $hostInfo.Location = New-Object Drawing.Point(($header.Width - $hostInfo.Width - 16), 8)
    $title2.Location = New-Object Drawing.Point((18 + $title1.Width + 2), 10)
    $header.add_Resize({
        $hostInfo.Location = New-Object Drawing.Point(($header.Width - $hostInfo.Width - 16), 8)
        $title2.Location = New-Object Drawing.Point((18 + $title1.Width + 2), 10)
    }.GetNewClosure())

    $footer = New-Object Windows.Forms.FlowLayoutPanel; $footer.Dock = 'Bottom'; $footer.Height = 54
    $footer.FlowDirection = 'RightToLeft'; $footer.Padding = New-Object Windows.Forms.Padding(12, 10, 12, 8); $footer.BackColor = $panelBg
    $bInstall = New-Btn $(if ($DryRun) { 'Check (dry run)' } else { 'Install' }) 140 $true
    $bCancel = New-Btn 'Cancel' 100
    $bSave = New-Btn 'Save config...' 120
    $bLoad = New-Btn 'Load config...' 120
    $footer.Controls.AddRange(@($bInstall, $bCancel, $bSave, $bLoad))

    $result = @{ Cfg = $null; Password = $null }
    $bInstall.add_Click({
      try {
        $state = & $readState
        if (-not $state.Packages.Count -and -not $state.Debloat) {
            [void][Windows.Forms.MessageBox]::Show('Nothing selected.', 'MARE-Box'); return
        }
        if ($state.WallpaperMode -in 'Url', 'File' -and -not $state.WallpaperValue) {
            [void][Windows.Forms.MessageBox]::Show('Enter a wallpaper link or file, or pick another wallpaper option.', 'MARE-Box'); return
        }
        $result.Cfg = $state
        # An empty box is normal (account without a password, or typing it in the console later);
        # ConvertTo-SecureString throws on an empty string, which broke the Install button in 8.5.0
        if ($state.AutoLogon -and $tPass.Text) { $result.Password = ConvertTo-SecureString $tPass.Text -AsPlainText -Force }
        $tPass.Text = ''
        $form.Close()
      }
      catch { [void][Windows.Forms.MessageBox]::Show("Could not start the install: $($_.Exception.Message)", 'MARE-Box') }
    }.GetNewClosure())
    $bCancel.add_Click({ $form.Close() }.GetNewClosure())
    $bSave.add_Click({
        $dlg = New-Object Windows.Forms.SaveFileDialog; $dlg.Filter = 'MARE-Box config|*.json'; $dlg.FileName = 'mare-box-config.json'
        if ($dlg.ShowDialog() -eq 'OK') { (& $readState) | ConvertTo-Json -Depth 4 | Set-Content $dlg.FileName -Encoding UTF8 }
    }.GetNewClosure())
    $bLoad.add_Click({
        $dlg = New-Object Windows.Forms.OpenFileDialog; $dlg.Filter = 'MARE-Box config|*.json'
        if ($dlg.ShowDialog() -ne 'OK') { return }
        try {
            $c = Get-Content $dlg.FileName -Raw | ConvertFrom-Json
            $sync.Busy = $true
            foreach ($cn in $tree.Nodes) { foreach ($n in $cn.Nodes) { $n.Checked = @($c.Packages) -contains $n.Tag } }
            $sync.Busy = $false; & $updateCount
            $tTools.Text = $c.ToolsDir; $cDebloat.Checked = $c.Debloat; $cEdge.Checked = $c.RemoveEdge
            $cRestore.Checked = $c.RestorePoint; $cClassic.Checked = $c.ClassicMenu; $cDefender.Checked = $c.DefenderExclusions
            $cDark.Checked = $c.DarkTheme; $wMode.SelectedIndex = [array]::IndexOf($wModeKeys, $c.WallpaperMode); $tWall.Text = $c.WallpaperValue
            if ($c.PSObject.Properties['WallpaperStyle'] -and $c.WallpaperStyle) { $wStyle.SelectedIndex = [array]::IndexOf($wStyleKeys, $c.WallpaperStyle) }
            $cShort.Checked = $c.Shortcuts; $cTask.Checked = $c.Taskbar; $cAuto.Checked = $c.AutoLogon
            $tUser.Text = $c.AutoLogonUser; $cEnc.Checked = $c.AutoLogonEncrypted; $tMal.Text = $c.MalBoxRepo
            for ($i = 0; $i -lt $pins.Items.Count; $i++) { $pins.SetItemChecked($i, (@($c.TaskbarPins) -contains [string]$pins.Items[$i])) }
        }
        catch { [void][Windows.Forms.MessageBox]::Show("Could not read the config: $($_.Exception.Message)", 'MARE-Box') }
    }.GetNewClosure())

    # Docking: Fill first, edges last
    $form.Controls.Add($content); $form.Controls.Add($nav); $form.Controls.Add($footer); $form.Controls.Add($header)
    $form.AcceptButton = $bInstall
    [void]$form.ShowDialog()
    $form.Dispose()
    return $result
}

# ---------------------------------------------------------------- shortcuts, shims and PATH

# Small dark tile with the tool's capital letters in white and a red frame, for tools that have no icon
# of their own (CyberChef is a single .html file). Returns the .ico path, or '' when it cannot be drawn.
function New-ToolIcon {
    param([string]$Path, [string]$Name)
    try {
        Add-Type -AssemblyName System.Drawing
        New-Item -ItemType Directory -Path (Split-Path $Path) -Force | Out-Null
        $letters = ($Name -creplace '[^A-Z]', '')
        if ($letters.Length -lt 2) { $letters = $Name.Substring(0, [Math]::Min(2, $Name.Length)).ToUpper() }
        $bmp = New-Object Drawing.Bitmap 64, 64
        $g = [Drawing.Graphics]::FromImage($bmp)
        try {
            $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
            $g.Clear([Drawing.Color]::FromArgb(24, 24, 28))
            $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(164, 20, 32)), ([float]4)
            $g.DrawRectangle($pen, 2, 2, 59, 59)
            $font = New-Object Drawing.Font('Segoe UI', [float]24, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
            $sf = New-Object Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
            $g.DrawString($letters, $font, [Drawing.Brushes]::White, (New-Object Drawing.RectangleF(0, 0, 64, 64)), $sf)
            $icon = [Drawing.Icon]::FromHandle($bmp.GetHicon())
            $fs = [IO.File]::Create($Path)
            try { $icon.Save($fs) } finally { $fs.Close() }
        }
        finally { $g.Dispose(); $bmp.Dispose() }
        return $Path
    }
    catch { return '' }
}

function New-Shortcut {
    param([string]$File, [string]$Target, [string]$Arguments = '', [string]$WorkDir = '', [string]$Icon = '', [switch]$Minimized)
    New-Item -ItemType Directory -Path (Split-Path $File) -Force | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($File)
    $lnk.TargetPath = $Target
    if ($Arguments) { $lnk.Arguments = $Arguments }
    $lnk.WorkingDirectory = if ($WorkDir) { $WorkDir } elseif (Test-Path $Target -PathType Leaf) { Split-Path $Target } else { $ToolsDir }
    if ($Icon) { $lnk.IconLocation = $Icon }
    if ($Minimized) { $lnk.WindowStyle = 7 }
    $lnk.Save()
}

function Find-ToolFile {
    param([hashtable]$Entry)
    foreach ($root in $Entry.Roots) {
        foreach ($dir in @(Resolve-Path $root -ErrorAction SilentlyContinue)) {
            $hit = Get-ChildItem -LiteralPath $dir.ProviderPath -Filter $Entry.Exe -Recurse -Depth 3 -File -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($hit) { return $hit }
        }
    }
    return $null
}

function Set-ToolShortcutsAndPath {
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $bin = Join-Path $ToolsDir 'bin'
    # Rebuilt every run so removed tools disappear; older MARE-Box folders are cleaned up too
    Remove-Item $ShortcutRoot, (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'MARE Tools'), $bin `
        -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    $pathDirs = @($bin); $made = 0; $shims = 0; $missing = @()

    foreach ($e in Get-ToolCatalog) {
        $file = Find-ToolFile $e
        if (-not $file) { $missing += $e.N; continue }
        $lnk = Join-Path $ShortcutRoot "$($e.C)\$($e.N).lnk"
        if ($e.Cli) {
            # Command-line tool: open a prompt in its folder and show its help, like FLARE-VM
            New-Shortcut $lnk $cmd "/K title $($e.N) & cd /d `"$($file.DirectoryName)`" & $($file.Name) -h" $file.DirectoryName "$($file.FullName),0"
        }
        else {
            $icon = if ($e.Icon -and (Test-Path (Join-Path $file.DirectoryName $e.Icon))) { Join-Path $file.DirectoryName $e.Icon }
                    elseif ($file.Extension -eq '.exe') { "$($file.FullName),0" } else { '' }
            if ($file.Extension -in '.html', '.htm') {
                # A web page cannot be pinned: open it through cmd.exe in the default browser
                $ico = New-ToolIcon (Join-Path $ToolsDir "icons\$($e.N).ico") $e.N
                New-Shortcut $lnk $cmd "/c start `"`" `"$($file.FullName)`"" $file.DirectoryName $(if ($ico) { $ico } else { "$cmd,0" }) -Minimized
            }
            elseif ($file.Extension -in '.bat', '.cmd') {
                # Windows will not pin a shortcut that points at a batch file (and the pins after it
                # in the layout were dropped): start it through cmd.exe, minimised, with its own icon
                New-Shortcut $lnk $cmd "/c start `"`" `"$($file.FullName)`"" $file.DirectoryName $icon -Minimized
            }
            else { New-Shortcut $lnk $file.FullName '' $file.DirectoryName $icon }
        }
        $Script:ShortcutIndex[$e.N] = $lnk
        $made++
        if ($e.Path) { $pathDirs += $file.DirectoryName }
        if ($e.Shim) {
            # GUI tools return the prompt immediately; command-line tools run in it
            $line = if ($e.Cli) { "@`"$($file.FullName)`" %*" } else { "@start `"`" `"$($file.FullName)`" %*" }
            Set-Content (Join-Path $bin "$($e.Shim).cmd") $line -Encoding ASCII
            $shims++
        }
    }

    # Developer and analyst prompts
    $dev = Join-Path $ShortcutRoot 'Developer'
    $vsDevCmd = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\Common7\Tools\VsDevCmd.bat", "$env:ProgramFiles\Microsoft Visual Studio\*\*\Common7\Tools\VsDevCmd.bat" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($vsDevCmd) { New-Shortcut "$dev\Developer Command Prompt (x64).lnk" $cmd "/K `"`"$($vsDevCmd.FullName)`" -arch=x64`"" $ToolsDir; $made++ }
    $py = Join-Path $env:SystemRoot 'py.exe'
    if (Test-Path $py) { New-Shortcut "$dev\Python 3.lnk" $py '-3.13' $ToolsDir; $made++ }
    if (Get-Module -ListAvailable ps2exe) {
        New-Shortcut "$dev\Win-PS2EXE.lnk" 'powershell.exe' '-NoProfile -WindowStyle Hidden -Command Win-PS2EXE' $ToolsDir; $made++
    }
    # The banner script every MARE prompt runs first: wordmark, host info, lab rules
    $banner = Join-Path $bin 'mare-banner.cmd'
    $bannerLines = @(
        '@echo off',
        'title MARE',
        'echo.',
        'echo  __  __   _   ___ ___      ___         ',
        'echo ^|  \/  ^| /_\ ^| _ \ __^| ___^| _ ) _____ __',
        'echo ^| ^|\/^| ^|/ _ \^|   / _^| ^|^|___^| _ \/ _ \ \ /',
        'echo ^|^|_^|  ^|^|_/_/ \_\_^|_\___^|    ^|___/\___/_\_\',
        'echo.',
        'echo   MALWARE ANALYSIS ^& REVERSE ENGINEERING LAB',
        'echo.',
        'echo   Host     : %COMPUTERNAME%',
        'echo   User     : %USERNAME%',
        "echo   Tools    : $ToolsDir",
        'echo   Date     : %DATE% %TIME%',
        'echo.',
        'echo   Isolated lab VM only. Take a snapshot before running any sample.',
        'echo.'
    )
    Set-Content $banner ($bannerLines -join "`r`n") -Encoding ASCII
    $promptLnk = Join-Path $ShortcutRoot 'MARE Prompt.lnk'
    New-Shortcut $promptLnk $cmd "/K `"$banner`" & cd /d `"$ToolsDir`"" $ToolsDir "$env:SystemRoot\System32\cmd.exe,0"
    $Script:ShortcutIndex['MARE Prompt'] = $promptLnk
    New-Shortcut (Join-Path $ShortcutRoot 'MARE PowerShell.lnk') 'powershell.exe' "-NoExit -Command Set-Location '$ToolsDir'" $ToolsDir

    if ($MalBoxRepo) {
        $start = Join-Path (Join-Path $ToolsDir ($MalBoxRepo -split '/')[-1]) 'start.ps1'
        if (Test-Path $start) {
            $malArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$start`""
            New-Shortcut (Join-Path $ShortcutRoot 'Malware Analysis\MalBox.lnk') 'powershell.exe' $malArgs (Split-Path $start)
            New-Shortcut (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'MalBox.lnk') 'powershell.exe' $malArgs (Split-Path $start)
            $made++
        }
    }

    # Desktop "Tools" opens the categorised folder, like FLARE-VM's TOOL_LIST_DIR
    $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
    New-Shortcut (Join-Path $desktop 'Tools.lnk') $ShortcutRoot '' $ShortcutRoot "$env:SystemRoot\System32\imageres.dll,-3"
    New-Shortcut (Join-Path $desktop 'MARE Prompt.lnk') $cmd "/K `"$banner`" & cd /d `"$ToolsDir`"" $ToolsDir "$env:SystemRoot\System32\cmd.exe,0"

    # Same variable names as FLARE-VM, so its scripts and habits carry over
    [Environment]::SetEnvironmentVariable('RAW_TOOLS_DIR', $ToolsDir, 'Machine')
    [Environment]::SetEnvironmentVariable('TOOL_LIST_DIR', $ShortcutRoot, 'Machine')

    $added = Add-MachinePath $pathDirs
    Write-Log "$made shortcuts in $ShortcutRoot, $shims commands in $bin, $(@($added).Count) folders added to PATH" 'SUCCESS'
    foreach ($d in $added) { Write-Log "  PATH + $d" }
    if ($missing) { Write-Log "Not installed (no shortcut): $($missing -join ', ')" }
}

# ---------------------------------------------------------------- taskbar

# Microsoft's taskbar layout XML, applied through the Start Layout policy. PinListPlacement
# Replace removes the default pins; the order in the file is the order on the taskbar.
# Why Windows would refuse to pin this shortcut (empty when it can be pinned): the target has to be
# an existing .exe. One unpinnable entry made Windows drop the rest of the list.
function Get-PinProblem {
    param([string]$Lnk)
    if (-not (Test-Path -LiteralPath $Lnk)) { return 'shortcut file missing' }
    try { $target = (New-Object -ComObject WScript.Shell).CreateShortcut($Lnk).TargetPath }
    catch { return "shortcut unreadable ($($_.Exception.Message))" }
    if (-not $target) { return 'shortcut has no target' }
    if ([IO.Path]::GetExtension($target) -ne '.exe') { return "target is not an .exe ($target)" }
    if (-not (Test-Path -LiteralPath $target)) { return "target not found ($target)" }
    return $null
}

function Set-TaskbarLayout {
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($pin in $Script:Pins) {
        switch ($pin) {
            'File Explorer' { $items.Add('        <taskbar:DesktopApp DesktopApplicationID="Microsoft.Windows.Explorer"/>') }
            'Terminal' {
                if (Get-AppxPackage -Name Microsoft.WindowsTerminal -ErrorAction SilentlyContinue) {
                    $items.Add('        <taskbar:UWA AppUserModelID="Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"/>')
                }
            }
            default {
                $lnk = $Script:ShortcutIndex[$pin]
                if (-not $lnk) { Write-Log "Taskbar: $pin is not installed (no shortcut), not pinned" }
                else {
                    $problem = Get-PinProblem $lnk
                    if ($problem) { Write-Log "Taskbar: $pin not pinned: $problem" 'WARNING' }
                    else {
                        $items.Add("        <taskbar:DesktopApp DesktopApplicationLinkPath=`"$([Security.SecurityElement]::Escape($lnk))`"/>")
                        Write-Log "Taskbar: pin $pin -> $lnk"
                    }
                }
            }
        }
    }
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<LayoutModificationTemplate
    xmlns="http://schemas.microsoft.com/Start/2014/LayoutModification"
    xmlns:defaultlayout="http://schemas.microsoft.com/Start/2014/FullDefaultLayout"
    xmlns:start="http://schemas.microsoft.com/Start/2014/StartLayout"
    xmlns:taskbar="http://schemas.microsoft.com/Start/2014/TaskbarLayout"
    Version="1">
  <CustomTaskbarLayoutCollection PinListPlacement="Replace">
    <defaultlayout:TaskbarLayout>
      <taskbar:TaskbarPinList>
$($items -join "`r`n")
      </taskbar:TaskbarPinList>
    </defaultlayout:TaskbarLayout>
  </CustomTaskbarLayoutCollection>
</LayoutModificationTemplate>
"@
    if ($items.Count -eq 0) { Write-Log 'Taskbar: none of the chosen apps could be pinned, taskbar left as it is' 'WARNING'; return }
    try { [void][xml]$xml } catch { Write-Log "Taskbar: the layout XML is not valid ($($_.Exception.Message)), taskbar left as it is" 'WARNING'; return }
    $folder = Join-Path $env:ProgramData 'MARE'
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $file = Join-Path $folder 'TaskbarLayout.xml'
    [IO.File]::WriteAllText($file, $xml, (New-Object Text.UTF8Encoding($false)))

    # Policy: applies to every user at sign-in. LayoutXMLPath: first sign-in of new users.
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    Set-RegistryValue $policy 'StartLayoutFile' $file 'ExpandString'
    Set-RegistryValue $policy 'LockedStartLayout' 1
    Set-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'LayoutXMLPath' $file 'ExpandString'

    # Windows reads a layout file once per profile and then remembers the pins, so a second run
    # with other pins changed nothing. Hand the file to the current user and to new users again,
    # and forget the pins Explorer has stored; Explorer is restarted at the end of the run.
    foreach ($shellDir in @((Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Shell'),
                            (Join-Path $env:SystemDrive 'Users\Default\AppData\Local\Microsoft\Windows\Shell'))) {
        try {
            New-Item -ItemType Directory -Path $shellDir -Force | Out-Null
            Copy-Item $file (Join-Path $shellDir 'LayoutModification.xml') -Force
        }
        catch { Write-Log "Taskbar layout copy ($shellDir): $($_.Exception.Message)" 'WARNING' }
    }
    try {
        Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband' -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\*') -Force -ErrorAction SilentlyContinue
    }
    catch { Write-Log "Taskbar reset: $($_.Exception.Message)" 'WARNING' }

    # Left-aligned taskbar, like Windows 10
    Invoke-ForUserHives {
        param($Root)
        try {
            Set-RegistryValue "$Root\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" 'TaskbarAl' 0
            # The same layout as a per-user policy too (the Start Layout policy exists in both hives)
            Set-RegistryValue "$Root\Software\Policies\Microsoft\Windows\Explorer" 'StartLayoutFile' $file 'ExpandString'
            Set-RegistryValue "$Root\Software\Policies\Microsoft\Windows\Explorer" 'LockedStartLayout' 1
        }
        catch { Write-Log "Taskbar alignment ($Root): $($_.Exception.Message)" 'WARNING' }
    }
    $Script:SignOutNeeded = $true
    Write-Log "Taskbar: left-aligned, $($items.Count) pins in $file. Windows applies a taskbar layout at SIGN-IN, so the pins show after you sign out and back in" 'SUCCESS'
}

# ---------------------------------------------------------------- theme and wallpaper

function ConvertTo-Dword([uint32]$Value) { [BitConverter]::ToInt32([BitConverter]::GetBytes($Value), 0) }

# Dark mode with the red lab accent from -AccentColor (default: blood red). The taskbar and
# title bars pick up the accent through the palette; everything else stays black/dark grey.
function Set-DarkTheme {
    $r = [Convert]::ToInt32($AccentColor.Substring(0, 2), 16)
    $g = [Convert]::ToInt32($AccentColor.Substring(2, 2), 16)
    $b = [Convert]::ToInt32($AccentColor.Substring(4, 2), 16)
    function Get-Abgr([double]$f) {
        $rr = [Math]::Min(255, [int]($r * $f)); $gg = [Math]::Min(255, [int]($g * $f)); $bb = [Math]::Min(255, [int]($b * $f))
        return ConvertTo-Dword ([uint32]4278190080 -bor ([uint32]$bb -shl 16) -bor ([uint32]$gg -shl 8) -bor [uint32]$rr)
    }
    $palette = New-Object byte[] 32
    $factors = 1.9, 1.55, 1.25, 1.0, 0.75, 0.55, 0.35, 0.75
    for ($i = 0; $i -lt 8; $i++) {
        $palette[$i * 4]     = [byte][Math]::Min(255, [int]($r * $factors[$i]))
        $palette[$i * 4 + 1] = [byte][Math]::Min(255, [int]($g * $factors[$i]))
        $palette[$i * 4 + 2] = [byte][Math]::Min(255, [int]($b * $factors[$i]))
    }
    $accent = Get-Abgr 1.0; $startColor = Get-Abgr 0.55
    $argb = ConvertTo-Dword ([uint32]3288334336 -bor ([uint32]$r -shl 16) -bor ([uint32]$g -shl 8) -bor [uint32]$b)

    Invoke-ForUserHives {
        param($Root)
        try {
            $personalize = "$Root\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            Set-RegistryValue $personalize 'AppsUseLightTheme' 0
            Set-RegistryValue $personalize 'SystemUsesLightTheme' 0
            Set-RegistryValue $personalize 'EnableTransparency' 1
            Set-RegistryValue $personalize 'ColorPrevalence' 0          # plain dark Start and taskbar
            $accentKey = "$Root\Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"
            Set-RegistryValue $accentKey 'AccentPalette' $palette 'Binary'
            Set-RegistryValue $accentKey 'AccentColorMenu' $accent
            Set-RegistryValue $accentKey 'StartColorMenu' $startColor
            $dwm = "$Root\Software\Microsoft\Windows\DWM"
            Set-RegistryValue $dwm 'AccentColor' $accent
            Set-RegistryValue $dwm 'ColorizationColor' $argb
            Set-RegistryValue $dwm 'ColorizationAfterglow' $argb
            Set-RegistryValue $dwm 'ColorPrevalence' 0                  # plain dark title bars
            Set-RegistryValue "$Root\Control Panel\Desktop" 'AutoColorization' '0' 'String'
            Write-Log "Dark mode set for $Root" 'SUCCESS'
        }
        catch { Write-Log "Dark mode ($Root): $($_.Exception.Message)" 'WARNING' }
    }
}

# Renders one style small and returns an Image that is independent of any file or stream, for the
# installer window's preview box.
function New-WallpaperPreviewImage {
    param([string]$Style, [int]$W = 400, [int]$H = 225)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('mare-preview-{0}.png' -f [guid]::NewGuid().ToString('N'))
    $ms = $null; $img = $null
    try {
        New-MareWallpaper $tmp $Style $W $H
        $ms = New-Object IO.MemoryStream (, [IO.File]::ReadAllBytes($tmp))
        $img = [Drawing.Image]::FromStream($ms)
        return (New-Object Drawing.Bitmap $img)
    }
    finally {
        if ($img) { $img.Dispose() }
        if ($ms) { $ms.Dispose() }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

# Dark MARE-Box wallpaper drawn at the screen's resolution: charcoal gradient, faint hex dump,
# hexagon mark, title, and a small info block (host, user, tools folder)
function Get-FirstInstalledFont([string[]]$Names) {
    $installed = (New-Object Drawing.Text.InstalledFontCollection).Families | ForEach-Object Name
    foreach ($n in $Names) { if ($installed -contains $n) { return $n } }
    return 'Segoe UI'
}

# Generated wallpaper, eight looks (styles) in the red/black lab palette:
#   HexWall  - a wall of WHITE hex bytes filling the COMPLETE right half of the screen, bright at
#              the wall's left edge and fading to the right; the split-tone wordmark sits at the
#              CENTER of the screen with two red rules aligned to the letters' real ink edges
#              (8.3.4: glyph-path bounds, equal gaps, 26pt white subtitle, Bahnschrift)
#   Terminal - a terminal-window frame over the hex wall: caption bar with dots, wordmark inside
#              in split tone, host block and a C:\Tools> prompt line
#   Minimal  - dark gradient, small split-tone wordmark, rules and host info only, no hex text
# Hex bytes are WHITE since 8.3.5 (the accent red stays for the rules and branding); the
# draw at clearly readable alpha (peaking ~230, not the old faint 210 ceiling) so the bytes read,
# then fade. The host block signs the work with an AUTHOR row; the VM note is gone.
function New-MareWallpaper {
    param([string]$OutFile, [string]$Style = $WallpaperStyle, [int]$PreviewW = 0, [int]$PreviewH = 0)
    Add-Type -AssemblyName System.Drawing, System.Windows.Forms
    $screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    # Draw at the screen's own aspect ratio (scaled up to at least 1080p). The old code forced 16:9,
    # and Windows' Fill style then cropped the top and bottom of a wider VM window, which pushed
    # the host block under the taskbar.
    $phys = Get-PhysicalScreenSize
    $up = [Math]::Max(1.0, [Math]::Max(1920.0 / [Math]::Max(1, $phys[0]), 1080.0 / [Math]::Max(1, $phys[1])))
    $w = [int][Math]::Round($phys[0] * $up); $h = [int][Math]::Round($phys[1] * $up)
    if ($PreviewW -gt 0) { $w = $PreviewW; $h = $(if ($PreviewH -gt 0) { $PreviewH } else { [int]($PreviewW * 9 / 16) }) }
    $k = $h / 1080.0
    # Space Windows covers: the taskbar along the bottom edge, desktop icons down the left edge
    $work = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $tbFrac = [Math]::Max(0.06, ($screen.Height - $work.Height) / [double][Math]::Max(1, $screen.Height))
    $infoBlockH = [float](4 * 30 * $k)
    $infoX = [float]($w * 0.12)       # clear of the desktop-icon columns, still the left side
    $infoY = [float]($h * (1.0 - $tbFrac) - 30 * $k - $infoBlockH)
    if ($Style -notin 'HexWall', 'Terminal', 'Minimal', 'Matrix', 'Circuit', 'Glitch', 'Hive', 'Assembly') { $Style = 'Assembly' }
    # Bahnschrift (the DIN-style grotesque that ships with Windows 10+) gives the lab a more
    # technical face than Segoe; every chain falls back to the old Segoe families if absent.
    $titleFamily = Get-FirstInstalledFont @('Bahnschrift SemiBold Condensed', 'Bahnschrift SemiBold', 'Bahnschrift', 'Segoe UI Variable Display', 'Segoe UI Semibold', 'Segoe UI')
    $subFamily = Get-FirstInstalledFont @('Bahnschrift SemiBold', 'Bahnschrift', 'Segoe UI Variable Display', 'Segoe UI')
    $bodyFamily = Get-FirstInstalledFont @('Bahnschrift', 'Segoe UI Variable Text', 'Segoe UI')
    $monoFamily = Get-FirstInstalledFont @('Cascadia Mono', 'Consolas', 'Courier New')
    if ($PreviewW -le 0) { Write-Log "Wallpaper: drawing ${w}x${h} for a $($phys[0])x$($phys[1]) screen, style $Style, fonts: title '$titleFamily', body '$bodyFamily', mono '$monoFamily'" }
    $accent = [Drawing.Color]::FromArgb(255, [Convert]::ToInt32($AccentColor.Substring(0, 2), 16),
                                                 [Convert]::ToInt32($AccentColor.Substring(2, 2), 16),
                                                 [Convert]::ToInt32($AccentColor.Substring(4, 2), 16))
    $bmp = New-Object Drawing.Bitmap $w, $h
    $gfx = [Drawing.Graphics]::FromImage($bmp)
    # Fixed seed: a style always draws the same picture, so the installer preview and the real
    # wallpaper match and the preview no longer changes every time it is redrawn.
    $rng = New-Object System.Random 20260101
    try {
        $gfx.SmoothingMode = 'AntiAlias'; $gfx.TextRenderingHint = 'ClearTypeGridFit'; $gfx.InterpolationMode = 'HighQualityBicubic'
        $rect = New-Object Drawing.Rectangle 0, 0, $w, $h

        # Background: near-black in the top-left corner, glowing dark red in the bottom-right
        $bg = New-Object Drawing.Drawing2D.LinearGradientBrush($rect,
            [Drawing.Color]::FromArgb(16, 16, 18),      # top-left black
            [Drawing.Color]::FromArgb(64, 10, 14),      # bottom-right dark red
            35.0)
        $gfx.FillRectangle($bg, $rect)

        # Faint diagonal red streaks from the red corner, like a badlog with failing disks.
        # Not drawn for HexWall: its hex wall wants a clean background.
        if ($Style -ne 'HexWall') {
            $streakPen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(18, 180, 40, 50)), ([float](40 * $k))
            for ($i = 0; $i -lt 5; $i++) {
                $offset = ($i * 340 - 700) * $k
                $gfx.DrawLine($streakPen, [float]($w * 0.55 + $offset), [float]($h + 100),
                                         [float]($w + 100), [float]($h * 0.35 + $offset))
            }
            $streakPen.Dispose()
        }

        $center = New-Object Drawing.StringFormat; $center.Alignment = 'Center'; $center.LineAlignment = 'Center'
        $cx = [float]($w / 2.0); $cy = [float]($h / 2.0)

        # Shared fonts and brushes
        $titleFont = New-Object Drawing.Font($titleFamily, [float](96 * $k), [Drawing.FontStyle]::Regular)
        $redBrush = New-Object Drawing.SolidBrush $accent
        $whiteBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(240, 242, 245))
        $hexFont = New-Object Drawing.Font($monoFamily, [float](11 * $k), [Drawing.FontStyle]::Regular)
        $infoFont = New-Object Drawing.Font($monoFamily, [float](15 * $k), [Drawing.FontStyle]::Regular)
        $labelBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(150, 210, 55, 65))
        $valueBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(205, 208, 216))

        # Draws the split-tone wordmark: every letter's UPPER half red and LOWER half white
        # (8.3.6 request - like the MARE-Box logo, half red on top, half white below). The
        # whole string goes into one glyph path; the path is filled twice with a clip rect
        # limited to the upper / lower half of the glyph box, so the split is a clean
        # horizontal line through the wordmark at any size. Left-aligned at x,y; returns width.
        $drawSplitWordmark = {
            param([string]$Text = 'MARE-Box', [float]$X, [float]$Y, [float]$Scale = 1.0)
            $f = if ($Scale -eq 1.0) { $titleFont }
                 else { New-Object Drawing.Font($titleFamily, [float](96 * $k * $Scale), [Drawing.FontStyle]::Regular) }
            $emPx = [float]($f.Size * $gfx.DpiY / 72.0)
            $fmt = New-Object Drawing.StringFormat
            $fmt.Alignment = 'Near'; $fmt.LineAlignment = 'Near'
            $fmt.FormatFlags = [Drawing.StringFormatFlags]::NoClip
            $p = New-Object Drawing.Drawing2D.GraphicsPath
            $p.FillMode = [Drawing.Drawing2D.FillMode]::Winding
            $p.AddString($Text, $f.FontFamily, [int]$f.Style, $emPx, (New-Object Drawing.PointF($X, $Y)), $fmt)
            $b = $p.GetBounds()
            if ($b.Height -gt 0) {
                $half = [float]($b.Y + $b.Height / 2.0)
                $topClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]$b.X, [float]$b.Y, [float]$b.Width, [float]($half - $b.Y)))
                $botClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]$b.X, $half, [float]$b.Width, [float]($b.Bottom - $half)))
                $state = $gfx.Save()
                $gfx.Clip = $topClip; $gfx.FillPath($redBrush, $p)
                $gfx.Clip = $botClip; $gfx.FillPath($whiteBrush, $p)
                $gfx.Restore($state)
                $topClip.Dispose(); $botClip.Dispose()
            }
            $p.Dispose()
            return [float]$gfx.MeasureString($Text, $f).Width
        }

        # Centred brand block: the split-tone wordmark placed by its real INK bounds (not by
        # MeasureString, which pads every box), shrunk to MaxW if it would not fit, with two rules
        # flush to the ink edges and the subtitle centred under it. Returns the ink rectangle's
        # left, top, width, height and the y where the subtitle ends.
        $drawBrand = {
            param([float]$CX, [float]$CY, [float]$Scale, [float]$MaxW)
            $f = New-Object Drawing.Font($titleFamily, [float](96 * $k * $Scale), [Drawing.FontStyle]::Regular)
            $emPx = [float]($f.Size * $gfx.DpiY / 72.0)
            $fmt = New-Object Drawing.StringFormat
            $fmt.Alignment = 'Near'; $fmt.LineAlignment = 'Near'
            $fmt.FormatFlags = [Drawing.StringFormatFlags]::NoClip
            $p = New-Object Drawing.Drawing2D.GraphicsPath
            $p.FillMode = [Drawing.Drawing2D.FillMode]::Winding
            $p.AddString('MARE-Box', $f.FontFamily, [int]$f.Style, $emPx, (New-Object Drawing.PointF(0, 0)), $fmt)
            $b0 = $p.GetBounds()
            $fit = [float]1.0
            if ($MaxW -gt 0 -and $b0.Width -gt $MaxW) { $fit = [float]($MaxW / $b0.Width) }
            $mx = New-Object Drawing.Drawing2D.Matrix
            $mx.Translate([float](-$b0.X), [float](-$b0.Y))
            $mx.Scale($fit, $fit, [Drawing.Drawing2D.MatrixOrder]::Append)
            $mx.Translate([float]($CX - $b0.Width * $fit / 2.0), [float]($CY - $b0.Height * $fit / 2.0), [Drawing.Drawing2D.MatrixOrder]::Append)
            $p.Transform($mx)
            $b = $p.GetBounds()
            $half = [float]($b.Y + $b.Height / 2.0)
            $topClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]($b.X - 10), [float]($b.Y - 10), [float]($b.Width + 20), [float]($half - $b.Y + 10)))
            $botClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]($b.X - 10), $half, [float]($b.Width + 20), [float]($b.Bottom - $half + 10)))
            $state = $gfx.Save()
            $gfx.Clip = $topClip; $gfx.FillPath($redBrush, $p)
            $gfx.Clip = $botClip; $gfx.FillPath($whiteBrush, $p)
            $gfx.Restore($state)
            $topClip.Dispose(); $botClip.Dispose(); $p.Dispose(); $mx.Dispose()
            $ruleBr = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(190, 210, 50, 60))
            $gap = [float](30 * $k)
            $gfx.FillRectangle($ruleBr, [float]$b.X, [float]($b.Y - $gap), [float]$b.Width, [float](2 * $k))
            $gfx.FillRectangle($ruleBr, [float]$b.X, [float]($b.Bottom + $gap), [float]$b.Width, [float](2 * $k))
            $ruleBr.Dispose()
            $sf = New-Object Drawing.Font($subFamily, [float](16 * $k), [Drawing.FontStyle]::Regular)
            $sb = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(210, 214, 222))
            $st = 'MALWARE ANALYSIS & REVERSE ENGINEERING'
            $sz = $gfx.MeasureString($st, $sf)
            $subTop = [float]($b.Bottom + $gap + 24 * $k)
            $gfx.DrawString($st, $sf, $sb, [float]($CX - $sz.Width / 2.0), $subTop)
            $sf.Dispose(); $sb.Dispose(); $f.Dispose()
            return @([float]$b.X, [float]$b.Y, [float]$b.Width, [float]$b.Height, [float]($subTop + $sz.Height))
        }

        # Old two-tone helper (MARE red, -Box white), kept for callers that still want it
        $drawWordmark = {
            param([float]$X, [float]$Y, [float]$Scale = 1.0)
            $f = if ($Scale -eq 1.0) { $titleFont }
                 else { New-Object Drawing.Font($titleFamily, [float](96 * $k * $Scale), [Drawing.FontStyle]::Regular) }
            $m = $gfx.MeasureString('MARE', $f); $b = $gfx.MeasureString('-Box', $f)
            $gfx.DrawString('MARE', $f, $redBrush, $X, $Y)
            $gfx.DrawString('-Box', $f, $whiteBrush, [float]($X + $m.Width), $Y)
            return [float]($m.Width + $b.Width)
        }

        # Host info block, bottom-left corner (shared by every style): 15pt mono rows with
        # wider line spacing. 8.3.5: the old grey VM-isolation note is gone; the block now
        # signs the work with an AUTHOR row instead.
        $drawHostInfo = {
            param([float]$X, [float]$Y)
            $rows = @(
                @('HOST', $env:COMPUTERNAME),
                @('USER', $env:USERNAME),
                @('TOOLS', $ToolsDir),
                @('AUTHOR', 'Malwarekid')
            )
            $rowH = [float](30 * $k)
            # Dark translucent panel with a red bar on its left edge, so the block reads on any style
            $panelBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(120, 8, 8, 10))
            $gfx.FillRectangle($panelBrush, [float]($X - 16 * $k), [float]($Y - 12 * $k), [float](430 * $k), [float]($rows.Count * $rowH + 14 * $k))
            $panelBrush.Dispose()
            $barBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(230, $accent))
            $gfx.FillRectangle($barBrush, [float]($X - 16 * $k), [float]($Y - 12 * $k), [float](3 * $k), [float]($rows.Count * $rowH + 14 * $k))
            $barBrush.Dispose()
            foreach ($r in $rows) {
                $gfx.DrawString(('{0,-6}' -f $r[0]), $infoFont, $labelBrush, $X, $Y)
                $gfx.DrawString($r[1], $infoFont, $valueBrush, [float]($X + 120 * $k), $Y)
                $Y += $rowH
            }
        }

        # ---------------------------------------------------------------- style: HexWall / Terminal
        # A dense wall of hex bytes covering the right half: 16 bytes per line, line after line,
        # brightest at the wall's left edge and fading to ~35% alpha at the right edge. 8.3.5:
        # the bytes are WHITE now (the accent red stays for rules/wordmark/branding), keeping
        # the fade and drawing at readable alpha first and fading last, per earlier requests.
        $drawHexWall = {
            param([float]$FadeFrom = 0.0)
            $lineH = [float](22 * $k)
            $hexW = [float]($w * 0.5)
            $startX = [float]($w - $hexW)
            # bytes per row: enough to cover the COMPLETE half, measured from the font
            $probeW = $gfx.MeasureString('FF FF FF FF FF FF FF FF', $hexFont).Width
            $perRow = [Math]::Max(16, [int][Math]::Ceiling($hexW / ($probeW / 8.0)))
            $y = [float](26 * $k)
            while ($y -lt ($h - 30 * $k)) {
                $row = New-Object System.Text.StringBuilder
                for ($i = 0; $i -lt $perRow; $i++) { [void]$row.Append('{0:X2} ' -f $rng.Next(256)) }
                $text = $row.ToString().TrimEnd()
                $textW = $gfx.MeasureString($text, $hexFont).Width
                if ($textW -gt 0) {
                    $steps = 12
                    $stepW = $textW / $steps
                    for ($s = 0; $s -lt $steps; $s++) {
                        # alpha: 230 at the wall's left edge -> 80 at the right screen edge
                        $t = ($s / ($steps - 1.0) * $hexW + $FadeFrom * $hexW) / ($hexW + $FadeFrom * $hexW)
                        $t = [Math]::Min(1.0, $t)
                        $alpha = [byte][int](230 - (230 - 80) * $t)
                        $segStart = [int]([Math]::Floor($s / $steps * $text.Length))
                        $segEnd = [int]([Math]::Floor(($s + 1) / $steps * $text.Length))
                        if ($segEnd -gt $segStart) {
                            $segBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb($alpha, 208, 212, 220))
                            $gfx.DrawString($text.Substring($segStart, $segEnd - $segStart), $hexFont, $segBrush,
                                            [float]($startX + $s * $stepW), $y)
                            $segBrush.Dispose()
                        }
                    }
                }
                $y += $lineH
            }
        }

        switch ($Style) {
            'HexWall' {
                $drawHexWall.Invoke(0.0)
                # Big two-tone wordmark at the CENTER OF THE SCREEN, over the wall's left edge.
                # Drawn as glyph PATHS, not DrawString: MeasureString pads every box with side
                # bearings and internal leading, which is what threw the old rules off. Path
                # GetBounds() returns the letters' real ink edges, so the rules below align
                # exactly to the wordmark and the gaps above/below it are equal by construction.
                $wmScale = 1.25
                $wmFont = New-Object Drawing.Font($titleFamily, [float](96 * $k * $wmScale), [Drawing.FontStyle]::Regular)
                $emPx = [float]($wmFont.Size * $gfx.DpiY / 72.0)
                $wmFmt = New-Object Drawing.StringFormat
                $wmFmt.Alignment = 'Near'; $wmFmt.LineAlignment = 'Near'
                $wmFmt.FormatFlags = [Drawing.StringFormatFlags]::NoClip
                $mPath = New-Object Drawing.Drawing2D.GraphicsPath
                $mPath.FillMode = [Drawing.Drawing2D.FillMode]::Winding
                $mPath.AddString('MARE', $wmFont.FontFamily, [int]$wmFont.Style, $emPx, (New-Object Drawing.PointF(0, 0)), $wmFmt)
                $bPath = New-Object Drawing.Drawing2D.GraphicsPath
                $bPath.FillMode = [Drawing.Drawing2D.FillMode]::Winding
                $bPath.AddString('-Box', $wmFont.FontFamily, [int]$wmFont.Style, $emPx, (New-Object Drawing.PointF(0, 0)), $wmFmt)
                $mB = $mPath.GetBounds(); $bB = $bPath.GetBounds()
                $kern = [float]($emPx * 0.08)
                $inkW = [float]($mB.Width + $kern + $bB.Width)
                $inkTop = [float]([Math]::Min($mB.Y, $bB.Y))
                $inkBot = [float]([Math]::Max($mB.Bottom, $bB.Bottom))
                $inkH = [float]($inkBot - $inkTop)
                $inkL = [float]($cx - $inkW / 2)
                $baseY = [float]($cy - $inkH / 2 - $inkTop)
                $mMat = New-Object Drawing.Drawing2D.Matrix
                $mMat.Translate([float]($inkL - $mB.X), $baseY)
                $mPath.Transform($mMat)
                $bMat = New-Object Drawing.Drawing2D.Matrix
                $bMat.Translate([float]($inkL + $mB.Width + $kern - $bB.X), $baseY)
                $bPath.Transform($bMat)
                # Split-tone fill: upper half of every letter red, lower half white
                $splitY = [float]$cy                                # wordmark is centered on cy
                $topClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]($inkL - 10), [float]($cy - $inkH / 2 - 10), [float]($inkW + 20), [float]($inkH / 2 + 10)))
                $botClip = New-Object Drawing.Region (New-Object Drawing.RectangleF([float]($inkL - 10), $splitY, [float]($inkW + 20), [float]($inkH / 2 + 10)))
                $state = $gfx.Save()
                $gfx.Clip = $topClip; $gfx.FillPath($redBrush, $mPath); $gfx.FillPath($redBrush, $bPath)
                $gfx.Clip = $botClip; $gfx.FillPath($whiteBrush, $mPath); $gfx.FillPath($whiteBrush, $bPath)
                $gfx.Restore($state)
                $topClip.Dispose(); $botClip.Dispose()
                $mPath.Dispose(); $bPath.Dispose(); $mMat.Dispose(); $bMat.Dispose()
                # Two rules flush with the wordmark's ink edges, equal gaps above and below
                $ruleBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(190, 210, 50, 60))
                $ruleGap = [float](30 * $k)
                $gfx.FillRectangle($ruleBrush, $inkL, [float]($cy - $inkH / 2 - $ruleGap), $inkW, [float](2 * $k))
                $gfx.FillRectangle($ruleBrush, $inkL, [float]($cy + $inkH / 2 + $ruleGap), $inkW, [float](2 * $k))
                # Subtitle: bigger (26pt semibold) and white
                $subFont = New-Object Drawing.Font($subFamily, [float](26 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(242, 244, 248))
                $subText = 'MALWARE ANALYSIS & REVERSE ENGINEERING'
                $subW = $gfx.MeasureString($subText, $subFont).Width
                $gfx.DrawString($subText, $subFont, $subBrush, [float]($cx - $subW / 2),
                                [float]($cy + $inkH / 2 + $ruleGap + 30 * $k))
                & $drawHostInfo $infoX $infoY
            }
            'Terminal' {
                $drawHexWall.Invoke(0.25)
                # Terminal window frame over the wall, centered, 760x520 at 1080p scaled
                $tw = [float](760 * $k); $th = [float](520 * $k)
                $tx = [float]($cx - $tw / 2); $ty = [float]($cy - $th / 2)
                $frameBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(235, 18, 18, 22))
                $gfx.FillRectangle($frameBrush, $tx, $ty, $tw, $th)
                $borderPen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(200, $accent)), ([float](1.4 * $k))
                $gfx.DrawRectangle($borderPen, $tx, $ty, $tw, $th)
                # Caption bar with the three dots (red, amber, grey) and a title
                $capH = [float](38 * $k)
                $capBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(245, 34, 30, 36))
                $gfx.FillRectangle($capBrush, $tx, $ty, $tw, $capH)
                $dotY = [float]($ty + $capH / 2)
                foreach ($pair in @(@(22, 210, 60, 68), @(46, 225, 160, 90), @(70, 150, 150, 158))) {
                    $dotBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, $pair[1], $pair[2], $pair[3]))
                    $gfx.FillEllipse($dotBrush, [float]($tx + $pair[0] * $k - 5 * $k), [float]($dotY - 5 * $k), [float](10 * $k), [float](10 * $k))
                    $dotBrush.Dispose()
                }
                $capFont = New-Object Drawing.Font($monoFamily, [float](12 * $k), [Drawing.FontStyle]::Regular)
                $capTextBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(190, 192, 200))
                $gfx.DrawString('MARE-Box  -  C:\Tools', $capFont, $capTextBrush, [float]($tx + 100 * $k), [float]($ty + 11 * $k))
                # Wordmark inside the terminal (split-tone: top red / bottom white)
                $wmScale = 0.62
                $wmFont = New-Object Drawing.Font($titleFamily, [float](96 * $k * $wmScale), [Drawing.FontStyle]::Regular)
                $mW = $gfx.MeasureString('MARE', $wmFont).Width; $bW = $gfx.MeasureString('-Box', $wmFont).Width
                $total = $mW + $bW
                $wmX = [float]($tx + ($tw - $total) / 2)
                $wmY = [float]($ty + $capH + 40 * $k)
                [void]$drawSplitWordmark.Invoke('MARE-Box', $wmX, $wmY, $wmScale)
                $tagFont = New-Object Drawing.Font($bodyFamily, [float](13 * $k), [Drawing.FontStyle]::Regular)
                $tagBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(160, 162, 170))
                $tag = 'MALWARE ANALYSIS & REVERSE ENGINEERING'
                $tagW = $gfx.MeasureString($tag, $tagFont).Width
                $gfx.DrawString($tag, $tagFont, $tagBrush, [float]($tx + ($tw - $tagW) / 2), [float]($wmY + $wmFont.Height + 14 * $k))
                # Host rows inside the frame, monospace, then a fake prompt line
                $inY = [float]($wmY + $wmFont.Height + 52 * $k)
                $inX = [float]($tx + 70 * $k)
                foreach ($r in @(@('HOST', $env:COMPUTERNAME), @('USER', $env:USERNAME), @('TOOLS', $ToolsDir))) {
                    $gfx.DrawString(('{0,-6}' -f $r[0]), $infoFont, $labelBrush, $inX, $inY)
                    $gfx.DrawString($r[1], $infoFont, $valueBrush, [float]($inX + 100 * $k), $inY)
                    $inY += [float](26 * $k)
                }
                $promptBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(225, 228, 236))
                $gfx.DrawString('C:\Tools>', $infoFont, $promptBrush, $inX, [float]($inY + 14 * $k))
                $cursorBrush = New-Object Drawing.SolidBrush $accent
                $gfx.FillRectangle($cursorBrush, [float]($inX + 92 * $k), [float]($inY + 16 * $k), [float](9 * $k), [float](16 * $k))
                & $drawHostInfo $infoX $infoY
            }
            'Minimal' {
                # Small centered wordmark, rules, subtitle, host info - no hex text at all
                $wmScale = 0.45
                $wmFont = New-Object Drawing.Font($titleFamily, [float](96 * $k * $wmScale), [Drawing.FontStyle]::Regular)
                $mW = $gfx.MeasureString('MARE', $wmFont).Width; $bW = $gfx.MeasureString('-Box', $wmFont).Width
                $total = $mW + $bW
                $wmX = [float]($cx - $total / 2); $wmY = [float]($cy - $wmFont.Height / 2)
                [void]$drawSplitWordmark.Invoke('MARE-Box', $wmX, $wmY, $wmScale)
                $ruleBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(170, 210, 50, 60))
                $ruleW3 = [float](300 * $k)
                $gfx.FillRectangle($ruleBrush, [float]($cx - $ruleW3 / 2), [float]($cy - 52 * $k), $ruleW3, [float](2 * $k))
                $gfx.FillRectangle($ruleBrush, [float]($cx - $ruleW3 / 2), [float]($cy + 38 * $k), $ruleW3, [float](2 * $k))
                $subFont = New-Object Drawing.Font($bodyFamily, [float](14 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(160, 162, 170))
                $subRect = [Drawing.RectangleF]::new(0, [float]($cy + 50 * $k), $w, [float](30 * $k))
                $gfx.DrawString('MALWARE ANALYSIS & REVERSE ENGINEERING', $subFont, $subBrush, $subRect, $center)
                & $drawHostInfo $infoX $infoY
            }
            'Matrix' {
                # Falling hex "code rain": 46 columns of random bytes with bright heads, dimming
                # tails, drawn over the whole screen; the wordmark sits on a dark panel so it
                # stays readable, with the subtitle under it.
                $rainFont = New-Object Drawing.Font($monoFamily, [float](13 * $k), [Drawing.FontStyle]::Regular)
                $charH = [float](22 * $k)
                $cols = 46
                $colW = $w / $cols
                for ($c = 0; $c -lt $cols; $c++) {
                    $colX = [float]($c * $colW + 4 * $k)
                    # each column gets its own drop length, start height and speed feel
                    $dropLen = $rng.Next(10, 26)
                    $startRow = $rng.Next(-30, 40)
                    for ($i = 0; $i -lt $dropLen; $i++) {
                        $y = [float](($startRow + $i) * $charH)
                        if ($y -lt -$charH -or $y -gt $h) { continue }
                        $byte = '{0:X2}' -f $rng.Next(256)
                        $t = $i / ($dropLen - 1.0)          # 0 = head, 1 = tail end
                        if ($i -eq 0) { $a = 255; $gv = 230 }                   # bright head
                        else { $a = [int](210 * (1.0 - $t)); $gv = [int](40 + 150 * (1.0 - $t)) }
                        $rainBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb([byte]$a, [byte]$gv, [byte]$gv, [byte]([Math]::Min(255, $gv + 8))))
                        $gfx.DrawString($byte, $rainFont, $rainBrush, $colX, $y)
                        $rainBrush.Dispose()
                    }
                }
                # Dark panel behind the wordmark so the rain never fights the title
                $panelW = [float](760 * $k); $panelH = [float](250 * $k)
                $panelBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(225, 12, 12, 15))
                $gfx.FillRectangle($panelBrush, [float]($cx - $panelW / 2), [float]($cy - $panelH / 2), $panelW, $panelH)
                $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(120, $accent)), ([float](1.2 * $k))
                $gfx.DrawRectangle($pen, [float]($cx - $panelW / 2), [float]($cy - $panelH / 2), $panelW, $panelH)
                $mW = $gfx.MeasureString('MARE', $titleFont).Width; $bW = $gfx.MeasureString('-Box', $titleFont).Width
                $titleY = [float]($cy - $titleFont.Height / 2 - [float](16 * $k))
                [void]$drawSplitWordmark.Invoke('MARE-Box', [float]($cx - ($mW + $bW) / 2), $titleY, 1.0)
                $subFont = New-Object Drawing.Font($bodyFamily, [float](15 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(178, 180, 188))
                $subRect = [Drawing.RectangleF]::new(0, [float]($cy + 52 * $k), $w, [float](30 * $k))
                $gfx.DrawString('MALWARE ANALYSIS & REVERSE ENGINEERING', $subFont, $subBrush, $subRect, $center)
                & $drawHostInfo $infoX $infoY
            }
            'Circuit' {
                # PCB traces over the right half: horizontal runs with 45-degree bends, via
                # dots at the ends, plus a few square pads; the wordmark sits on the left half
                # like HexWall, and thin red rules frame it.
                $tracePen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(150, 196, 60, 70)), ([float](2.2 * $k))
                $glowPen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(60, 210, 55, 65)), ([float](7 * $k))
                $viaBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(215, 230, 90, 100))
                $padBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(90, 150, 45, 55))
                $startX = [float]($w * 0.52)
                for ($t = 0; $t -lt 26; $t++) {
                    $x = [float]($startX + $rng.NextDouble() * ($w - $startX) * 0.95)
                    $y = [float]($rng.NextDouble() * $h)
                    $dx = [float](60 * $k + $rng.NextDouble() * 260 * $k)
                    $bend = [float](30 * $k + $rng.NextDouble() * 90 * $k)
                    $down = ($rng.Next(2) -eq 0)
                    $p1 = [Drawing.PointF]::new($x, $y)
                    $p2 = [Drawing.PointF]::new([float]($x + $dx), $y)
                    $p3x = [float]($x + $dx + $bend)
                    $p3y = [float]($y + $(if ($down) { $bend } else { -$bend }))
                    $p4x = $p3x
                    $p4y = [float]($p3y + $(if ($down) { 40 * $k + $rng.NextDouble() * 200 * $k } else { -(40 * $k + $rng.NextDouble() * 200 * $k) }))
                    $gfx.DrawLines($glowPen, [Drawing.PointF[]]@($p1, $p2, [Drawing.PointF]::new($p3x, $p3y), [Drawing.PointF]::new($p4x, $p4y)))
                    $gfx.DrawLines($tracePen, [Drawing.PointF[]]@($p1, $p2, [Drawing.PointF]::new($p3x, $p3y), [Drawing.PointF]::new($p4x, $p4y)))
                    $gfx.FillEllipse($viaBrush, [float]($x - 5 * $k), [float]($y - 5 * $k), [float](10 * $k), [float](10 * $k))
                    $gfx.FillEllipse($viaBrush, [float]($p4x - 5 * $k), [float]($p4y - 5 * $k), [float](10 * $k), [float](10 * $k))
                }
                for ($s = 0; $s -lt 14; $s++) {
                    $px = [float]($startX + $rng.NextDouble() * ($w - $startX) * 0.95)
                    $py = [float]($rng.NextDouble() * $h)
                    $gfx.FillRectangle($padBrush, $px, $py, [float](14 * $k), [float](14 * $k))
                }
                $tracePen.Dispose(); $glowPen.Dispose()
                # Wordmark + rules + subtitle on the left half (same layout as HexWall)
                $wmFont = New-Object Drawing.Font($titleFamily, [float](96 * $k * 1.25), [Drawing.FontStyle]::Regular)
                $mW = $gfx.MeasureString('MARE', $wmFont).Width; $bW = $gfx.MeasureString('-Box', $wmFont).Width
                $total = $mW + $bW
                $leftW = [float]($w * 0.5 - 60 * $k)
                $wmX = [float](($leftW - $total) / 2)
                $wmY = [float]($cy - $wmFont.Height / 2)
                [void]$drawSplitWordmark.Invoke('MARE-Box', $wmX, $wmY, 1.25)
                $ruleBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(190, 210, 50, 60))
                $ruleW2 = [float](320 * $k)
                $gfx.FillRectangle($ruleBrush, [float]($wmX + ($total - $ruleW2) / 2), [float]($cy - 130 * $k), $ruleW2, [float](2 * $k))
                $gfx.FillRectangle($ruleBrush, [float]($wmX + ($total - $ruleW2) / 2), [float]($cy + 78 * $k), $ruleW2, [float](2 * $k))
                $subFont = New-Object Drawing.Font($bodyFamily, [float](16 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(188, 190, 198))
                $subText = 'MALWARE ANALYSIS & REVERSE ENGINEERING'
                $subW = $gfx.MeasureString($subText, $subFont).Width
                $gfx.DrawString($subText, $subFont, $subBrush, [float](($leftW - $subW) / 2), [float]($cy + 100 * $k))
                & $drawHostInfo $infoX $infoY
            }
            'Glitch' {
                # The centered layout, corrupted: RGB-split ghost copies of the wordmark offset
                # by a few pixels, two horizontal tear slices where bands of the image repeat,
                # scanline noise over the top half, and a bright hex strip under the subtitle.
                $mareSize = $gfx.MeasureString('MARE', $titleFont)
                $boxSize = $gfx.MeasureString('-Box', $titleFont)
                $totalW = $mareSize.Width + $boxSize.Width
                $titleY = $cy - $titleFont.Height / 2 - [float](30 * $k)
                $gx = [float]($cx - $totalW / 2)
                # cyan and magenta ghosts behind the real wordmark
                $ghostC = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(110, 60, 220, 210))
                $ghostM = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(110, 220, 60, 150))
                $gfx.DrawString('MARE', $titleFont, $ghostC, [float]($gx - 10 * $k), $titleY)
                $gfx.DrawString('-Box', $titleFont, $ghostC, [float]($gx + $mareSize.Width - 10 * $k), $titleY)
                $gfx.DrawString('MARE', $titleFont, $ghostM, [float]($gx + 8 * $k), [float]($titleY + 4 * $k))
                $gfx.DrawString('-Box', $titleFont, $ghostM, [float]($gx + $mareSize.Width + 8 * $k), [float]($titleY + 4 * $k))
                # Core wordmark in the new split tone (top red / bottom white)
                [void]$drawSplitWordmark.Invoke('MARE-Box', $gx, $titleY, 1.0)
                # Tear slices: copy a band of what was just drawn and stamp it over, shifted
                $tearFont = New-Object Drawing.Font($monoFamily, [float](12 * $k), [Drawing.FontStyle]::Regular)
                foreach ($band in @(@(0.38, 60), @(0.46, -90), @(0.58, 45))) {
                    $by = [float]($cy + $band[0] * 120 * $k)
                    $srcRect = New-Object Drawing.Rectangle ([int]($gx - 200 * $k), [int]($by), [int]($totalW + 400 * $k), [int](14 * $k))
                    if ($srcRect.X -ge 0 -and $srcRect.Y -ge 0 -and ($srcRect.X + $srcRect.Width) -le $w -and ($srcRect.Y + $srcRect.Height) -le $h) {
                        $gfx.DrawImage($bmp, [float]($srcRect.X + $band[1] * $k), [float]($srcRect.Y), $srcRect, [Drawing.GraphicsUnit]::Pixel)
                    }
                    $tearBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(150, 255, 90, 100))
                    $gfx.FillRectangle($tearBrush, [float]($gx - 60 * $k + $band[1] * $k), [float]($by + 14 * $k), [float]($totalW + 120 * $k), [float](2 * $k))
                    $tearBrush.Dispose()
                }
                # Scanline noise: 60 short dim lines scattered over the upper half
                $scanBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(70, 200, 210, 220))
                for ($i = 0; $i -lt 60; $i++) {
                    $sx = [float]($rng.NextDouble() * $w)
                    $sy = [float]($rng.NextDouble() * $h * 0.5)
                    $gfx.FillRectangle($scanBrush, $sx, $sy, [float](30 * $k + $rng.NextDouble() * 90 * $k), [float](1.2 * $k))
                }
                $scanBrush.Dispose()
                $ruleBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(160, 210, 50, 60))
                $ruleW = [float](360 * $k)
                $gfx.FillRectangle($ruleBrush, [float]($cx - $ruleW / 2), [float]($cy - 84 * $k), $ruleW, [float](2 * $k))
                $gfx.FillRectangle($ruleBrush, [float]($cx - $ruleW / 2), [float]($cy + 34 * $k), $ruleW, [float](2 * $k))
                $subFont = New-Object Drawing.Font($bodyFamily, [float](17 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(168, 168, 178))
                $subRect = [Drawing.RectangleF]::new(0, [float]($cy + 44 * $k), $w, [float](36 * $k))
                $gfx.DrawString('MALWARE ANALYSIS & REVERSE ENGINEERING', $subFont, $subBrush, $subRect, $center)
                # Bright hex strip, brighter than the old Centered style: alpha 255 fading to 60
                $hexRow = New-Object System.Text.StringBuilder
                for ($i = 0; $i -lt 72; $i++) { [void]$hexRow.Append('{0:X2} ' -f $rng.Next(256)) }
                $hexText = $hexRow.ToString().TrimEnd()
                $hexSize = $gfx.MeasureString($hexText, $hexFont)
                $hexStart = [float]($cx - $hexSize.Width / 2)
                $hexY = [float]($cy + 88 * $k)
                $stops = 60
                for ($i = 0; $i -lt $stops; $i++) {
                    $t = $i / ($stops - 1.0)
                    $alpha = [byte]([Math]::Max(0, [int](255 * (1.0 - $t) + 60 * $t)))
                    $stopBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb($alpha, 208, 212, 220))
                    $stopW = $hexSize.Width / $stops
                    $charStart = [int]([Math]::Floor($t * $hexText.Length)); $charEnd = [int]([Math]::Floor(($t + 1.0 / $stops) * $hexText.Length))
                    if ($charEnd -gt $charStart -and $charEnd -le $hexText.Length) {
                        $gfx.DrawString($hexText.Substring($charStart, $charEnd - $charStart), $hexFont, $stopBrush,
                                        [float]($hexStart + $i * $stopW), $hexY)
                    }
                    $stopBrush.Dispose()
                }
                & $drawHostInfo $infoX $infoY
            }
            'Hive' {
                # Honeycomb of hexagon outlines covering the right two-thirds, with a random
                # scattering of filled accent cells; the wordmark sits left-of-center clean.
                $hexR = [float](34 * $k)                 # hexagon radius
                $hexH = [float]($hexR * 2)               # point height
                $dx = [float]($hexR * 1.5)               # horizontal pitch (flat-top grid)
                $dy = [float]($hexR * [Math]::Sqrt(3))   # vertical pitch
                $outlinePen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(120, 190, 55, 65)), ([float](1.6 * $k))
                $fillBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(170, $accent))
                $fillBright = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(230, $accent))
                $col0 = [int](($w * 0.36) / $dx) - 1
                $colN = [int]($w / $dx) + 1
                for ($col = $col0; $col -le $colN; $col++) {
                    for ($row = -1; $row -le [int]($h / $dy) + 1; $row++) {
                        $hx = [float]($col * $dx)
                        $hy = [float]($row * $dy + $(if ($col % 2) { $dy / 2 } else { 0 }))
                        if ($hx -lt -$dx -or $hx -gt $w + $dx) { continue }
                        $pts = New-Object 'System.Collections.Generic.List[Drawing.PointF]'
                        for ($v = 0; $v -lt 6; $v++) {
                            $ang = [Math]::PI / 6 + $v * [Math]::PI / 3      # flat-top hexagon
                            [void]$pts.Add([Drawing.PointF]::new([float]($hx + $hexR * [Math]::Cos($ang)), [float]($hy + $hexR * [Math]::Sin($ang))))
                        }
                        $roll = $rng.Next(100)
                        if ($roll -lt 8) { $gfx.FillPolygon($fillBright, $pts.ToArray()) }
                        elseif ($roll -lt 24) { $gfx.FillPolygon($fillBrush, $pts.ToArray()) }
                        else { $gfx.DrawPolygon($outlinePen, $pts.ToArray()) }
                    }
                }
                $outlinePen.Dispose()
                # Wordmark on the left, over the clean area
                $wmFont = New-Object Drawing.Font($titleFamily, [float](96 * $k * 1.15), [Drawing.FontStyle]::Regular)
                $mW = $gfx.MeasureString('MARE', $wmFont).Width; $bW = $gfx.MeasureString('-Box', $wmFont).Width
                $total = $mW + $bW
                $wmX = [float]($w * 0.10)
                $wmY = [float]($cy - $wmFont.Height / 2)
                [void]$drawSplitWordmark.Invoke('MARE-Box', $wmX, $wmY, 1.15)
                $ruleBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(190, 210, 50, 60))
                $ruleW2 = [float]($total * 0.9)
                $gfx.FillRectangle($ruleBrush, [float]($wmX + ($total - $ruleW2) / 2), [float]($cy - 120 * $k), $ruleW2, [float](2 * $k))
                $gfx.FillRectangle($ruleBrush, [float]($wmX + ($total - $ruleW2) / 2), [float]($cy + 74 * $k), $ruleW2, [float](2 * $k))
                $subFont = New-Object Drawing.Font($bodyFamily, [float](15 * $k), [Drawing.FontStyle]::Regular)
                $subBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(188, 190, 198))
                $subText = 'MALWARE ANALYSIS & REVERSE ENGINEERING'
                $gfx.DrawString($subText, $subFont, $subBrush, [float]($wmX + 2 * $k), [float]($cy + 96 * $k))
                & $drawHostInfo $infoX $infoY
            }
            'Assembly' {
                # Fake disassembly listing down the right side: address column, opcode bytes,
                # mnemonic column, comment column; the wordmark sits on the left.
                $asmFont = New-Object Drawing.Font($monoFamily, [float](12.5 * $k), [Drawing.FontStyle]::Regular)
                $lineH = [float](22 * $k)
                $addr = [long](0x140001000)   # int64: 0x140001000 overflows int32
                $mnemonics = @('mov', 'lea', 'call', 'push', 'pop', 'xor', 'cmp', 'jne', 'test', 'nop', 'int3', 'add', 'sub', 'jmp')
                $regs = @('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11')
                $asmBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(150, 205, 208, 216))
                $addrBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(150, 190, 55, 65))
                $byteBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(160, 208, 212, 220))
                $cmtBrush = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(110, 120, 125, 132))
                $startX = [float]($w * 0.52)
                $y = [float](30 * $k)
                while ($y -lt ($h - 40 * $k)) {
                    $mn = $mnemonics[$rng.Next($mnemonics.Count)]
                    $b1 = '{0:X2}' -f $rng.Next(256); $b2 = '{0:X2}' -f $rng.Next(256); $b3 = '{0:X2}' -f $rng.Next(256)
                    $bytes = "$b1 $b2 $b3"
                    $arg = switch ($mn) {
                        'call' { 'sub_{0:X4}' -f $rng.Next(65536) }
                        'jne'  { 'loc_{0:X4}' -f $rng.Next(65536) }
                        'int3' { '' }
                        'nop'  { '' }
                        default { '{0}, {1}' -f $regs[$rng.Next($regs.Count)], $regs[$rng.Next($regs.Count)] }
                    }
                    $cmt = $(if ($rng.Next(7) -eq 0) { '; sample callback' } elseif ($rng.Next(9) -eq 0) { '; anti-debug' } else { '' })
                    $gfx.DrawString(('0x{0:X8}' -f $addr), $asmFont, $addrBrush, $startX, $y)
                    $gfx.DrawString($bytes, $asmFont, $byteBrush, [float]($startX + 120 * $k), $y)
                    $gfx.DrawString(('{0,-8} {1}' -f $mn, $arg), $asmFont, $asmBrush, [float]($startX + 240 * $k), $y)
                    if ($cmt) { $gfx.DrawString($cmt, $asmFont, $cmtBrush, [float]($startX + 470 * $k), $y) }
                    $addr += $rng.Next(1, 12)
                    $y += $lineH
                }
                # Brand block, centred between the desktop-icon column (left ~16%) and the listing
                # (starts at 52%): wordmark, rules, subtitle. The host block is bottom-left, above
                # the taskbar and clear of the icon columns.
                $zoneL = [float]($w * 0.17); $zoneR = [float]($w * 0.50)
                $bcx = [float](($zoneL + $zoneR) / 2.0)
                $brandCy = [float]($cy - 30 * $k)
                $ink = & $drawBrand $bcx $brandCy 1.2 ([float](($zoneR - $zoneL) * 0.97))
                & $drawHostInfo $infoX $infoY
            }
        }

        $bmp.Save($OutFile, [Drawing.Imaging.ImageFormat]::Png)
    }
    finally { $gfx.Dispose(); $bmp.Dispose() }
}

# Background download of a wallpaper link (started with the tool downloads)
function Get-WallpaperJob {
    if ($WallpaperMode -ne 'Url' -or -not $WallpaperUrl -or $DryRun) { return @() }
    $tool = @{ Name = 'Wallpaper'; Kind = 'wallpaper'; Magic = 'IMG'; Browser = $true
               Referer = "$(([uri]$WallpaperUrl).GetLeftPart('Authority'))/" }
    return @(New-DownloadJob $tool @($WallpaperUrl) 'wallpaper_download')
}

# Real pixel size of the primary screen. Screen.Bounds is "virtualised" for a process that is not
# DPI-aware (125% scaling reports 1536x864 on a 1920x1080 panel), GetDeviceCaps is not.
function Get-PhysicalScreenSize {
    Add-Type -AssemblyName System.Windows.Forms
    try {
        if (-not ('MareBox.ScreenCaps' -as [type])) {
            Add-Type -Namespace MareBox -Name ScreenCaps -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr hWnd);
[DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
[DllImport("gdi32.dll")] public static extern int GetDeviceCaps(IntPtr hDC, int nIndex);
'@
        }
        $dc = [MareBox.ScreenCaps]::GetDC([IntPtr]::Zero)
        # DESKTOPVERTRES = 117, DESKTOPHORZRES = 118 (8.5.0 had them the other way round and drew a portrait picture)
        try { $pw = [MareBox.ScreenCaps]::GetDeviceCaps($dc, 118); $ph = [MareBox.ScreenCaps]::GetDeviceCaps($dc, 117) }
        finally { [void][MareBox.ScreenCaps]::ReleaseDC([IntPtr]::Zero, $dc) }
        # DPI scaling keeps the aspect ratio, so a different shape means the number cannot be trusted
        $bb = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        $shapeOk = ($pw -gt 0 -and $ph -gt 0 -and $bb.Width -gt 0 -and $bb.Height -gt 0 -and
                    [Math]::Abs(($pw / [double]$ph) / ($bb.Width / [double]$bb.Height) - 1.0) -lt 0.05)
        if ($pw -ge 640 -and $ph -ge 480 -and $shapeOk) { return @([int]$pw, [int]$ph) }
    }
    catch { }
    $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    return @([int]$b.Width, [int]$b.Height)
}

function Set-Wallpaper {
    param($Job, [switch]$CurrentUserOnly)
    if ($WallpaperMode -eq 'None') { return }
    $sig = $null
    $folder = Join-Path $ToolsDir 'Wallpaper'
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $file = $null
    # A new file name on every run. Windows keeps a cached copy of the wallpaper and does not
    # reload it when the same path is set again, so a second run with another style looked
    # unchanged.
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    if ($WallpaperMode -eq 'File') {
        if (Test-FileMagic $WallpaperFile 'IMG') {
            $file = Join-Path $folder ("custom-$stamp" + [IO.Path]::GetExtension($WallpaperFile)); Copy-Item $WallpaperFile $file -Force
        }
        else { Add-Note "Wallpaper file '$WallpaperFile' is missing or not a JPG/PNG/BMP; using the MARE-Box wallpaper." }
    }
    elseif ($WallpaperMode -eq 'Url' -and $Job) {
        $err = Complete-DownloadJob $Job
        if (-not $err) {
            $first = [IO.File]::ReadAllBytes($Job.OutFile)[0]
            $ext = switch ($first) { 0x89 { 'png' } 0x42 { 'bmp' } default { 'jpg' } }
            $file = Join-Path $folder "downloaded-$stamp.$ext"
            Move-Item $Job.OutFile $file -Force
        }
        else { Add-Note "Wallpaper download failed ($err); using the MARE-Box wallpaper. Save the image yourself and pick 'Image file on this PC'." }
    }
    if (-not $file) {
        $file = Join-Path $folder "mare-box-$stamp.png"
        $phys = Get-PhysicalScreenSize
        $sig = "$($phys[0])x$($phys[1]) $(if ($Script:WallpaperStyle) { $Script:WallpaperStyle } else { $WallpaperStyle })"
        try { New-MareWallpaper $file $(if ($Script:WallpaperStyle) { $Script:WallpaperStyle } else { $WallpaperStyle }) } catch { Write-Log "Could not draw the wallpaper: $($_.Exception.Message)" 'WARNING'; return }
    }

    # Current user: apply now. Fill keeps the aspect ratio and covers the screen.
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name WallpaperStyle -Value '10'
    Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name TileWallpaper -Value '0'
    # Full JPEG quality instead of Windows' default recompression to 85%
    Set-RegistryValue 'HKCU:\Control Panel\Desktop' 'JPEGImportQuality' 100
    if (-not ('Win32.WallpaperAPI' -as [type])) {
        Add-Type -Namespace Win32 -Name WallpaperAPI -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Auto)]
public static extern int SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);
'@
    }
    # Drop Windows' cached copy so the new image is read from disk
    $themes = Join-Path $env:APPDATA 'Microsoft\Windows\Themes'
    Remove-Item (Join-Path $themes 'TranscodedWallpaper') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $themes 'CachedFiles\*') -Force -ErrorAction SilentlyContinue
    Set-RegistryValue 'HKCU:\Control Panel\Desktop' 'Wallpaper' $file 'String'
    [Win32.WallpaperAPI]::SystemParametersInfo(0x0014, 0, $file, 0x03) | Out-Null

    if (-not $CurrentUserOnly) {
        # New users get it too
        $wallFile = $file
        Invoke-ForUserHives {
            param($Root)
            if ($Root -eq 'HKCU:') { return }
            Set-RegistryValue "$Root\Control Panel\Desktop" 'Wallpaper' $wallFile 'String'
            Set-RegistryValue "$Root\Control Panel\Desktop" 'WallpaperStyle' '10' 'String'
            Set-RegistryValue "$Root\Control Panel\Desktop" 'JPEGImportQuality' 100
        }

        # Lock screen (honoured on Pro, Enterprise and Education)
        $csp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP'
        Set-RegistryValue $csp 'LockScreenImagePath' $file 'String'
        Set-RegistryValue $csp 'LockScreenImageUrl' $file 'String'
        Set-RegistryValue $csp 'LockScreenImageStatus' 1
    }
    $Script:WallpaperFile = $file
    # Wallpapers of earlier runs are no longer referenced
    Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $file } | Remove-Item -Force -ErrorAction SilentlyContinue
    # Remember which screen size and style this picture was drawn for (the sign-in refresh compares it)
    if ($sig) { try { Set-Content -LiteralPath (Join-Path $folder 'last.txt') $sig -Encoding ASCII } catch { } }
    Write-Log "Wallpaper$(if (-not $CurrentUserOnly) { ' and lock screen' }) set: $file$(if ($sig) { " (drawn for $sig)" })" 'SUCCESS'
}

# Redraws the generated wallpaper when the screen size changed since it was drawn: a VM window that
# was resized (VMware/VirtualBox auto-fit) gets another resolution, and Windows then crops or scales
# the old picture, which looks stretched. Runs from the 'MARE-Box Wallpaper' task at every sign-in.
function Invoke-WallpaperRefresh {
    $style = $WallpaperStyle
    $stateFile = Join-Path $ToolsDir $StateFileName
    if (Test-Path -LiteralPath $stateFile) {
        try {
            $st = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
            if ($st.WallpaperMode -and $st.WallpaperMode -ne 'Generated') { Write-Log "Wallpaper refresh: wallpaper mode is $($st.WallpaperMode), nothing to redraw"; return 0 }
            if ($st.WallpaperStyle) { $style = [string]$st.WallpaperStyle }
        }
        catch { Write-Log "Wallpaper refresh: could not read $stateFile ($($_.Exception.Message)); using style $style" 'WARNING' }
    }
    $Script:WallpaperStyle = $style; $Script:WallpaperMode = 'Generated'
    $phys = Get-PhysicalScreenSize
    $sig = "$($phys[0])x$($phys[1]) $style"
    $sigFile = Join-Path (Join-Path $ToolsDir 'Wallpaper') 'last.txt'
    if ((Test-Path -LiteralPath $sigFile) -and ((Get-Content -LiteralPath $sigFile -Raw).Trim() -eq $sig)) {
        Write-Log "Wallpaper refresh: the screen is still $sig, nothing to do"
        return 0
    }
    Write-Log "Wallpaper refresh: redrawing for $sig"
    Set-Wallpaper $null -CurrentUserOnly
    return 0
}

# Keeps a copy of this script in the tools folder and registers the sign-in task that runs it with
# -WallpaperOnly (as the user, no elevation).
function Register-WallpaperRefresh {
    try {
        $dst = Join-Path $ToolsDir 'MARE-Box.ps1'
        if ($PSCommandPath -and ((Resolve-Path -LiteralPath $PSCommandPath).ProviderPath -ne $dst)) { Copy-Item -LiteralPath $PSCommandPath $dst -Force }
        if (-not (Test-Path -LiteralPath $dst)) { Write-Log 'Wallpaper refresh task: no script copy, not registered' 'WARNING'; return }
        $user = "$env:USERDOMAIN\$env:USERNAME"
        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $taskArgs = "-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$dst`" -WallpaperOnly -NoPause -SkipBanner -ToolsDir `"$ToolsDir`" -LogPath `"$(Join-Path $ToolsDir 'wallpaper-refresh.log')`""
        $action = New-ScheduledTaskAction -Execute $psExe -Argument $taskArgs
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $trigger.Delay = 'PT15S'                      # let Explorer and the VM tools settle the resolution first
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName 'MARE-Box Wallpaper' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        Write-Log "Wallpaper refresh task registered: redraws the wallpaper at sign-in when the screen size changed (log: $(Join-Path $ToolsDir 'wallpaper-refresh.log'))" 'SUCCESS'
    }
    catch { Write-Log "Wallpaper refresh task: $($_.Exception.Message)" 'WARNING' }
}

# ---------------------------------------------------------------- misc

function Restart-Explorer {
    Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    # Winlogon restarts Explorer at normal integrity; only start it if that did not happen
    Start-Sleep -Seconds 5
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
    Write-Log 'Explorer restarted' 'SUCCESS'
}

function Add-DefenderExclusion {
    try {
        New-Item -ItemType Directory -Path $ToolsDir, $DownloadDir -Force | Out-Null
        Add-MpPreference -ExclusionPath $ToolsDir, $DownloadDir
        Add-Note "Defender stays on but does not scan $ToolsDir. Do not keep samples you have not analysed there unless you mean to."
    }
    catch { Write-Log "Could not add Defender exclusions: $($_.Exception.Message)" 'WARNING' }
}

# ---------------------------------------------------------------- main

try {
    Disable-ConsoleQuickEdit
    if ($WallpaperOnly) {
        Write-Log 'MARE Box wallpaper refresh' 'HEADER'
        $code = [int](@(Invoke-WallpaperRefresh)[-1])
        exit $code
    }
    if (-not $SkipBanner) {
        Show-MareBanner $(if ($Verify) { 'MARE-Box Verify (read-only)' } elseif ($DryRun) { 'MARE-Box Dry Run (checks only)' } else { 'MARE-Box Setup' })
    }
    Write-Log 'MARE-Box' 'HEADER'

    # 1. Is this a VM? The tools this installs (debuggers, disassemblers, unpackers) belong in a
    # throw-away lab machine with a snapshot, not on a day-to-day computer.
    $vmEvidence = @(Get-VmEvidence)
    if ($vmEvidence) { Write-Log "Virtual machine detected ($($vmEvidence -join '; '))" 'SUCCESS' }
    elseif (-not $Verify) {
        if ($DryRun) { Write-Log 'This does not look like a VM. A real run would stop here.' 'WARNING' }
        elseif (-not $AllowPhysical) {
            throw 'This does not look like a virtual machine, and MARE-Box is meant for VMs. Run it inside a VM (take a snapshot first), or pass -AllowPhysical to continue anyway.'
        }
        else { Write-Log 'Physical machine (-AllowPhysical): continuing anyway.' 'WARNING' }
    }

    if ($Packages) { Import-ExtraPackages $Packages }

    if ($Verify) {
        if (-not $SkipBanner) { [void](Invoke-PreFlightChecks -ReadOnly) }
        $missing = Show-VerifyReport
        if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
        exit $(if ($missing) { 2 } else { 0 })
    }

    if (-not $DryRun) {
        if (-not (Test-Administrator)) { Request-AdminElevation }
    }

    # 2. Pre-flight checks: every [FAIL] stops the run before anything is touched. Skipped in
    # -DryRun mode only for the checks that would install something (winget, internet).
    if (-not $SkipBanner -and -not $DryRun) {
        $warnings = Invoke-PreFlightChecks
        if ($warnings) { Add-Note "Pre-flight warnings: $($warnings -join '; ')" }
    }

    # Choose: defaults from parameters, then a saved config, then the installer window
    $cfg = Get-DefaultConfig
    if ($Config) { $cfg = Import-MareConfig $cfg $Config; Write-Log "Config loaded: $Config" }
    if ($Resume) { $NoGui = [switch]$true; $cfg = Use-ResumeState $cfg }
    if (-not $NoGui -and [Environment]::UserInteractive) {
        $choice = Show-InstallerGui $cfg
        if (-not $choice.Cfg) { Write-Log 'Cancelled in the installer window' 'WARNING'; exit 0 }
        $cfg = $choice.Cfg
        if ($choice.Password) { $AutoLogonPassword = $choice.Password }
    }
    Use-MareConfig $cfg

    if (-not $DryRun) {
        if (-not $SkipAutoLogon) { $Script:AutoLogonSecret = Request-AutoLogonPassword }
        New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
    }
    # 2. Optional: exclude the tools folder from Defender scans so it does not quarantine tools as they arrive.
    # MARE-Box never disables Defender or changes its policies.
    if (-not $DryRun -and $DefenderExclusions) { Add-DefenderExclusion }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    Initialize-Winget

    # Portable tools, vendor downloads and the wallpaper download in parallel while winget works
    $Script:Jobs = @()
    Invoke-Phase 'Starting background downloads' {
        $Script:Jobs = @(Get-GitHubJobs) + @(Get-DirectJobs) + @(Get-WallpaperJob)
        if (-not $DryRun -and $Script:Jobs) { Start-DownloadJobs $Script:Jobs }
    }

    Invoke-Phase 'winget packages' {
        $installed = if (-not $DryRun) { Get-InstalledWingetIds }
        $lastCat = ''
        foreach ($item in $Catalog | Where-Object { $_.Src -eq 'winget' -and (Test-Selected $_.K) }) {
            if ($item.Cat -ne $lastCat) { Write-Log $item.Cat 'HEADER'; $lastCat = $item.Cat }
            Install-WingetPackage $item.K $installed
        }
    }

    if (-not $DryRun) {
        Invoke-Phase 'Portable tools and vendor downloads' { Complete-AllDownloads $Script:Jobs }
    }
    Invoke-Phase 'Python and PowerShell modules' {
        if (Test-Selected 'python-libs') { Install-PythonLibraries }
        if (Test-Selected 'ps2exe') { Install-PowerShellModules }
        Install-ExtraPythonPackages
        if (Test-Selected 'sysmon') { Install-Sysmon }
    }
    Invoke-Phase 'MalBox' { Install-MalBox }

    if (-not $DryRun) {
        if (-not (Test-Path "$env:SystemRoot\System32\Npcap") -and (Test-Path "$env:ProgramFiles\Wireshark\Wireshark.exe")) {
            Add-Note 'Npcap is not installed, so Wireshark can open captures but not capture live. Install it from https://npcap.com (its free edition has no silent install).'
        }

        if (-not $SkipDebloat) {
            Invoke-Phase 'Debloating Windows' {
                if (-not $SkipRestorePoint) { New-RestorePoint }
                Remove-Bloatware
                Set-MachineTweaks
                Set-UserTweaks
                if (-not $KeepEdge) { Remove-Edge }
            }
        }
        Invoke-Phase 'Look and feel' {
            if (-not $SkipTheme) { Set-DarkTheme }
            Set-Wallpaper ($Script:Jobs | Where-Object { $_.Tool.Kind -eq 'wallpaper' } | Select-Object -First 1)
            if ($WallpaperMode -eq 'Generated') { Register-WallpaperRefresh }
            if (-not $SkipClassicMenu) { Set-ClassicContextMenu }
        }
        if (-not $SkipShortcuts) {
            Invoke-Phase 'Shortcuts, commands and PATH' { Set-ToolShortcutsAndPath }
            if (-not $SkipTaskbar) { Invoke-Phase 'Taskbar' { Set-TaskbarLayout } }
        }
        if (-not $SkipAutoLogon -and $null -ne $Script:AutoLogonSecret) {
            Invoke-Phase 'Auto-logon' { Set-AutoLogon $Script:AutoLogonSecret }
        }
        Restart-Explorer
        Remove-Item $DownloadDir -Recurse -Force -ErrorAction SilentlyContinue
        Save-MareState $cfg
        $left = Show-VerifyReport
        if ($left) { Add-Note "$left expected tools are still missing (see $(Join-Path $ToolsDir 'verify.txt')). Run again with -Resume to retry the failed packages." }
    }

    Write-Log 'SUMMARY' 'HEADER'
    Write-Log "Total time: $(((Get-Date) - $Script:StartTime).ToString('hh\:mm\:ss'))"
    foreach ($p in $Script:Phases) { Write-Log "  $p" }
    Write-Log "OK: $($Script:Succeeded.Count)  Failed: $($Script:Failed.Count)"
    foreach ($item in $Script:Failed) { Write-Log "  - $item" 'WARNING' }
    foreach ($note in $Script:Notes) { Write-Log "  * $note" 'INFO' }
    Write-Log "Log file: $LogPath"
    if (-not $DryRun) {
        if ($Script:SignOutNeeded) { Write-Log 'Sign out and back in to finish: Windows applies the taskbar pins at sign-in (a restart also does it, and applies PATH and auto-logon).' 'WARNING' }
        else { Write-Log 'Restart the VM to finish (PATH and auto-logon apply after it).' 'WARNING' }
    }
    if ($Script:RestartRequired) { Write-Log 'At least one installer requires that restart.' 'WARNING' }

    $code = if ($Script:Failed.Count) { 2 } else { 0 }
}
catch {
    Write-Log "CRITICAL ERROR: $_" 'ERROR'
    Write-Log $_.ScriptStackTrace 'ERROR'
    $code = 1
}

if ($code -ne 1 -and -not $DryRun -and $Script:SignOutNeeded) {
    $doSignOut = [bool]$SignOut
    if (-not $doSignOut -and -not $NoPause) {
        $answer = Read-Host 'Sign out now so the taskbar pins apply? Save your work first. [Y/n]'
        $doSignOut = ($answer -eq '' -or $answer -match '^[Yy]')
    }
    if ($doSignOut) { Write-Log 'Signing out...'; & "$env:SystemRoot\System32\shutdown.exe" /l; Start-Sleep -Seconds 10 }
}
if (-not $NoPause) { Read-Host 'Press Enter to exit' | Out-Null }
exit $code
