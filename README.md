<div align="center">

# MARE-Box

**One PowerShell script that turns a fresh Windows 11 VM into a malware-analysis and reverse-engineering lab.**

[![Platform](https://img.shields.io/badge/platform-Windows%2011%2023H2%2B-0078D4)](https://www.microsoft.com/windows)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE)](https://learn.microsoft.com/powershell/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![CI](https://github.com/malwarekid/MARE-Box/actions/workflows/ci.yml/badge.svg)](https://github.com/malwarekid/MARE-Box/actions/workflows/ci.yml)

</div>

---

**MARE-Box** provisions a complete malware-analysis and reverse-engineering workstation on Windows 11 using `winget`, official GitHub releases, and vendor downloads instead of Chocolatey. It includes a themed installer GUI for selecting tools and tweaks, named profiles for unattended setups, a `-DryRun` validation mode, `-Verify` health checks, and `-Resume` support if an installation is interrupted.

![MARE-Box Disassembly Wallpaper](docs/img/wallpaper-style-assembly.png)

> [!CAUTION]
> **Run only inside a disposable VM and take a snapshot first.**
> MARE-Box checks for virtual machine evidence on startup and refuses to run on physical hardware unless `-AllowPhysical` is passed. Never connect an analysis VM to your primary network or store real credentials on it.

> [!NOTE]
> **Microsoft Defender is never disabled.**
> MARE-Box does not turn off real-time protection, alter Defender policies, or touch Tamper Protection. Because reverse-engineering tools frequently trigger heuristic/AMSI detections, you can optionally pass `-DefenderExclusions` to exclude `C:\Tools` via `Add-MpPreference`.

---

## Quick Start

Open an **elevated PowerShell** prompt inside a fresh Windows 11 VM (after taking a snapshot):

```powershell
git clone https://github.com/malwarekid/MARE-Box.git
cd MARE-Box
Get-ChildItem -Recurse | Unblock-File
Set-ExecutionPolicy -Scope Process Bypass -Force
.\MARE-Box.ps1
```

### Common Invocations

```powershell
.\MARE-Box.ps1 -DryRun                  # Validate every winget ID and download URL without installing
.\MARE-Box.ps1 -Profile Minimal -NoGui  # Unattended install using the Minimal profile
.\MARE-Box.ps1 -Verify                  # Check installed tools, Python modules, Sysmon, and taskbar pins
.\MARE-Box.ps1 -Resume                  # Retry only packages that failed in the previous run
.\MARE-Box.ps1 -SkipBanner              # Suppress startup banner and pre-flight table (useful for CI/logs)
```

### Requirements

- **OS:** Windows 11 23H2 / 24H2 (Windows 10 22H2 best-effort)
- **Shell:** PowerShell 5.1 or PowerShell 7+ (Administrator)
- **Network & Storage:** Internet access and ~40 GB free disk space for the `Full` profile

---

## Profiles

| Profile | Description |
|---|---|
| `Minimal` | Core debugger, Ghidra, PeStudio, DIE, capa/FLOSS/YARA, Sysinternals, Wireshark, Python analysis libraries |
| `Standard` *(default)* | All default-enabled tools in the catalog |
| `Full` | Every package, including heavy toolchains and optional utilities |
| `DotNet` | dnSpyEx, ILSpy, dotPeek, de4dot, DIE, PeStudio, .NET SDK, and core essentials |
| `MalDev` | `Standard` plus build tools and language runtimes |
| `Mobile` | jadx, Ghidra, Java 21, mitmproxy, Wireshark, and core essentials |

Pass `-Lite` to strip heavy toolchains from any profile. A saved `-Config` file or selections made in the GUI override the chosen profile.

---

## Parameters

| Parameter | Purpose |
|---|---|
| `-Profile` | Starting tool selection (`Minimal`, `Standard`, `Full`, `DotNet`, `MalDev`, `Mobile`) |
| `-NoGui`, `-Config <file.json>` | Run unattended using a saved GUI configuration |
| `-DryRun` (`-WhatIf`) | Resolve package IDs and URLs without making changes |
| `-Packages <file.json>` | Load custom packages (see [packages.example.json](packages.example.json)) |
| `-Verify` | Print tool/environment status and write `C:\Tools\verify.txt` (no admin required) |
| `-Resume` | Retry only failed packages recorded in `C:\Tools\.mare-state.json` |
| `-Lite` | Exclude heavy toolchains |
| `-SkipDebloat`, `-KeepEdge`, `-SkipTheme`, `-SkipClassicMenu`, `-SkipRestorePoint` | Skip specific Windows tweaks |
| `-SkipBanner` | Omit startup ASCII banner and pre-flight check table |
| `-SkipShortcuts`, `-SkipTaskbar`, `-SignOut` | Control Start Menu shortcuts, taskbar pins, and sign-out prompt |
| `-WallpaperOnly`, `-WallpaperMode`, `-WallpaperStyle`, `-WallpaperUrl`, `-WallpaperFile` | Customize or refresh the desktop wallpaper |
| `-SkipAutoLogon`, `-AutoLogonEncrypted` | Configure auto-logon (see [Safety](#safety)) |
| `-DefenderExclusions` | Add `C:\Tools` to Microsoft Defender exclusions |
| `-MalBoxRepo <owner/name>` | Also install [MalBox](https://github.com/Malwarekid/malbox) from the given GitHub repo |
| `-AccentColor <RRGGBB>` | Hex RGB accent color for theme, GUI, and wallpaper (default: `A41420`) |
| `-ToolsDir`, `-LogPath`, `-NoPause`, `-AllowPhysical` | Override paths, pause behavior, or VM check |

Run `Get-Help .\MARE-Box.ps1 -Full` for full parameter documentation.

---

## Tool Catalog

Tools are installed under `C:\Tools`, with command shims in `C:\Tools\bin` (added to `PATH`), a categorized Start Menu folder, a Desktop `Tools` shortcut, and left-aligned taskbar pins.

<details>
<summary><b>View full catalog by category</b></summary>

| Category | Tools |
|---|---|
| **Debuggers** | x64dbg / x32dbg, WinDbg (with Time Travel Debugging) |
| **Disassemblers & Decompilers** | Ghidra, Cutter, ILSpy, dnSpyEx, jadx, de4dot, dotPeek, IDA Free *(optional)* |
| **PE & Static Analysis** | PeStudio, Detect It Easy, PE-bear, Resource Hacker, UPX, capa, FLOSS, YARA, GoReSym, [gocheck](https://github.com/gatariee/gocheck), [al-khaser](https://github.com/LordNoteworthy/al-khaser), Dependency Walker, Didier Stevens Suite |
| **Memory Scanners** | PE-sieve, HollowsHunter, [MemProcFS](https://github.com/ufrisk/MemProcFS) *(optional)* |
| **Networking** | Wireshark, Fiddler Classic, Nmap / Zenmap, FakeNet-NG, mitmproxy *(optional)* |
| **System Monitoring** | Sysinternals Suite (Procmon, Process Explorer, Autoruns, TCPView), System Informer, Sysmon + config *(optional)* |
| **Hex Editors** | HxD, ImHex *(optional)* |
| **Utilities** | CyberChef, 7-Zip, Everything, Notepad++, VS Code, Git |
| **Python Analysis Set** | `pefile`, `yara-python`, `oletools`, `lief`, `capstone`, `dnfile`, `volatility3`, `frida-tools`, `unicorn`, `keystone-engine`, `speakeasy-emulator`, `angr` / `qiling` *(optional heavy)* |
| **Languages & Build Tools** | Python 3.13, Java 21 (Temurin), VC++ Redistributable, Go / Rust / Node.js *(optional)*, VS Build Tools, .NET SDK, CMake, NASM |

</details>

---

## Lab Theme & Wallpaper Styles

MARE-Box applies a dark red-and-black lab aesthetic (Windows dark mode, classic context menu, left-aligned taskbar pins, **MARE Prompt** shortcuts, and a generated desktop/lock-screen wallpaper). Choose from eight built-in styles via `-WallpaperStyle` or the GUI dropdown:

| Style | Description |
|---|---|
| `Assembly` *(default)* | Disassembly listing (addresses, hex bytes, mnemonics) beside the split-tone wordmark |
| `HexWall` | Full right-half hex-byte wall fading right with centered split-tone wordmark |
| `Terminal` | Terminal window frame over a hex wall with `C:\Tools>` prompt |
| `Minimal` | Clean dark gradient with wordmark, rules, and host info |
| `Matrix` | Falling white hex-code rain with wordmark on a dark panel |
| `Circuit` | Routed PCB traces, vias, and pads over the right half |
| `Glitch` | Wordmark with RGB-split ghosts, tear slices, and scanline noise |
| `Hive` | Hexagon honeycomb grid with scattered red accent cells |

- **Idempotent re-runs:** Already-installed tools are skipped; shortcuts and wallpapers are refreshed cleanly.
- **Resolution changes:** A `MARE-Box Wallpaper` sign-in scheduled task automatically redraws the wallpaper if your VM window resolution changes (or run `.\MARE-Box.ps1 -WallpaperOnly`).
- **Taskbar pins:** Windows applies taskbar layouts at **sign-in**. Use `-SignOut` or accept the end-of-run sign-out prompt for updated pins to appear.

---

## Custom Packages

Copy [packages.example.json](packages.example.json), add your own `winget`, `github`, `direct` (`https://`), or `pip` entries, and pass it with:

```powershell
.\MARE-Box.ps1 -Packages .\my-packages.json
```

---

## Safety & Antivirus False Positives

- **VM-only by design:** Checks system model, BIOS, baseboard, disk, and NIC vendors before making any changes.
- **HTTPS & logging:** Downloads use HTTPS with certificate verification and log the SHA-256 hash of each fetched file.
- **Auto-logon:** Stores the password in clear text in the registry unless `-AutoLogonEncrypted` (Sysinternals Autologon) is used. Use a disposable lab account.
- **Edge removal:** Supported by Microsoft only in the EEA; Windows feature updates may restore Edge.

If Windows Defender or AMSI blocks `MARE-Box.ps1` before execution:
1. Verify the script came directly from this repository without tampering.
2. Run `Get-ChildItem -Recurse | Unblock-File` inside the cloned/extracted folder.
3. If still flagged inside your isolated VM, add the folder to Defender exclusions (`Add-MpPreference -ExclusionPath <folder>`) or temporarily pause real-time protection during setup.

---

## Companion Project

[MalBox](https://github.com/Malwarekid/malbox) is an automated sample-analysis web lab that can be installed alongside MARE-Box using `-MalBoxRepo Malwarekid/malbox`.

---

## Contributing & Security

See [CONTRIBUTING.md](CONTRIBUTING.md) for pull request guidelines and [SECURITY.md](SECURITY.md) for reporting security issues.

## Author

**Nitin Sharma** (`Malwarekid` — [GitHub](https://github.com/Malwarekid))

## Credits

Inspired by Mandiant's [FLARE-VM](https://github.com/mandiant/flare-vm) and [REMnux](https://remnux.org). All installed tools remain the work of their respective authors and are fetched from official sources, including [gocheck](https://github.com/gatariee/gocheck), [al-khaser](https://github.com/LordNoteworthy/al-khaser), and [MemProcFS](https://github.com/ufrisk/MemProcFS).

## License

Licensed under the [MIT License](LICENSE).
