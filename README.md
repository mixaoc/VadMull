# VadMull

A security monitor for Windows that runs **next to your antivirus**, not instead of it.

VadMull keeps watching what actually happens on the PC (new files, running programs, network connections, Windows settings) and tells you about it in plain words. It never turns off Microsoft Defender or whatever antivirus you already use. Everything runs locally: no account, no cloud, no telemetry.

[Français](LISEZMOI.md) · [Download](https://github.com/mixaoc/VadMull/releases/latest)

![VadMull](docs/screenshots/scan.png)

## Why

Antiviruses are good at one thing: deciding whether a file is known to be bad. I wanted something that shows the rest. Which program just started, who it talks to and from which country, what it loaded, what changed in Windows since yesterday. And I wanted a second opinion from several open-source engines at once, with a local AI that explains things instead of a red popup.

## What it does

**Files**
- Every new file in Downloads, Desktop, Documents, USB drives and other disks is checked as soon as it's written, without being opened. Partial downloads wait until they're complete.
- Unsigned programs that land on the PC are looked at by capa right away (packing, anti-debug, injection, credential access…).
- Confirmed threats (ClamAV hit, known hash) go to quarantine. Anything only *suspicious* is never deleted: you get a notification with Quarantine / Deep scan / Allow / Details.
- Right-click menu in Explorer: scan, scan with every engine + AI, SHA-256, quarantine.

**Programs**
- Live process tree with signatures, publishers and real icons.
- Behaviour scoring, hidden processes, injected code, autostart entries, DLL hijacks, suspicious command lines.
- A suspicious program can be paused right after it starts while it gets analysed.
- Installed apps with their history and a full report per app.

**Network**
- Every connection classified (30 categories, 4 risk levels), live sites per app, Wi-Fi, DNS, Bluetooth, shares.
- Country and flag for each public IP from a local GeoIP database. Nothing is looked up online unless you click.
- World map of where the PC is talking to right now.
- Block a program's Internet access in one click (Windows Firewall rule, removable).

**Your data**
- Mass file reads, big uploads, USB copies, cloud sync folders, archives.
- Webcam and microphone access history.

**Windows security**
- 51 settings read exactly as Windows reports them (Defender, firewall, SmartScreen, Secure Boot, BitLocker, LSA protection, …). Fixes are reversible.
- The Windows Security Center list is shown as-is.

**VadMull AI**
- Runs locally through Ollama. It links events by program and parent, compares engines, notes contradictions and likely false positives, and writes a short explanation.
- The score is deterministic; the model explains but never raises the level and never blocks anything on its own. A correlated alert needs two independent engine families to agree.
- Your feedback creates a learning proposal that only applies after you confirm it with your password.

**Investigations**
- 14-day correlation, Windows event logs, Sigma rules through Hayabusa.
- Sealed reports you can export (PDF, JSON, text).
- Encrypted backups, self-diagnostics, built-in EICAR tests.

**The app itself**
- Password + 6-digit TOTP code for anything sensitive (stopping the engine, changing protections, uninstalling).
- Tamper-evident log, signed integrity list for its own files, service restarts on failure.
- Custom notifications with sounds, 14 languages (picked from the Windows display language), animated night-Earth background or your own 4K wallpaper.

## Engines

VadMull works on its own, and gets much better with the optional open-source engines. The installer offers to download them for you (about 0.7 GB): every file comes from its official release (GitHub, Microsoft Sysinternals, the Ollama registry) and is checked against a SHA-256 hash pinned in `tools\Install-Engines.ps1` before anything is installed. VadMull refuses to start an engine binary whose hash changed. Run the installer again any time to add or change them.

| Engine | Used for |
|---|---|
| ClamAV | Signature scan of every file VadMull reads, signatures updated 12×/day |
| YARA + community rules | Pattern rules (never quarantines on YARA alone) |
| capa | Capabilities of unsigned programs |
| Sysmon | Detailed system events |
| Fibratus | Behaviour rules (VadMull decides, Fibratus never kills) |
| Hayabusa | Sigma rules over Windows event logs |
| osquery | Inventory diffs |
| Velociraptor, Volatility 3 | Investigations on demand |
| Ollama + Qwen 3.5 | Local model for VadMull AI |

You pick the AI size at install, depending on your PC:

| Choice | Model | Download | For |
|---|---|---|---|
| Full | Qwen 3.5 9B | 6.1 GB | 16 GB of RAM or more |
| Balanced | Qwen 3.5 4B | 3.1 GB | 8 GB of RAM |
| Light | Qwen 3.5 0.8B | 1.2 GB | modest PCs, laptops |
| No AI | | | engines and rules still work |

Ollama itself adds 1.7 GB the first time. The installer suggests one based on your memory.

## Screenshots

| | |
|---|---|
| ![World map](docs/screenshots/map.png) | ![Tools](docs/screenshots/tools.png) |
| ![Settings](docs/screenshots/settings.png) | ![Appearance](docs/screenshots/appearance.png) |

The installer walks you through what VadMull does, the privacy policy, the install folder, and which engines and AI model to download:

| | |
|---|---|
| ![Installer](docs/screenshots/setup-welcome.png) | ![Features](docs/screenshots/setup-features.png) |
| ![Privacy](docs/screenshots/setup-privacy.png) | ![Folder](docs/screenshots/setup-folder.png) |
| ![Engines and AI](docs/screenshots/setup-engines.png) | |

## Install

Grab the installer from [Releases](https://github.com/mixaoc/VadMull/releases/latest):

- `VadMull-Setup-x64.exe` for 64-bit Windows (almost every PC)
- `VadMull-Setup-x86.exe` for 32-bit Windows

Requires Windows 10 or 11 and .NET Framework 4.8 (already part of Windows). The installer lets you pick the default folder or your own, then offers the engines and the AI model (64-bit only). Windows SmartScreen will say "unknown publisher" because the installer isn't signed with a paid certificate; the SHA-256 of each file is listed in the release notes.

After installing, set your password and 6-digit code (any TOTP app works). Uninstall from Windows Settings > Apps.

## Privacy

VadMull collects nothing. No account, no telemetry, no analytics, no ads. Scans, alerts, logs and quarantine stay in `C:\ProgramData\VadMull`.

The only network traffic is: the engines and AI model you choose at install (from their official sources); downloading public threat lists (abuse.ch) and engine signatures; online file lookup **if you turn it on** (only the SHA-256 is sent to CIRCL / MalwareBazaar, never the file or its name); and an IP owner lookup **when you click** it. The AI runs on your machine.

## Build

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

Needs Visual Studio Build Tools (for `csc.exe`). Nothing is downloaded. The script builds the 64-bit and 32-bit versions, runs the 86 tests (they use EICAR only, no real malware) and produces both installers in `dist\`.

The first build creates `keys\signing.private.json`, the key that signs the integrity list and rule updates. Keep it to yourself; it is ignored by git.

## Layout

| Path | |
|---|---|
| `src\Service` | Windows service, starts with the PC |
| `src\Core` | Engine: detection, scoring, response, network, posture, intel, DLP, correlation, engines, AI |
| `src\UI` | WPF interface (no admin rights), talks to the service over a secured pipe |
| `src\Setup` | Installer / uninstaller |
| `rules\default.json` | Built-in detection rules |
| `tests` | Test suite |
| `tools` | Engine installer, rule update script, icon generator |

## License

MIT. See [LICENSE](LICENSE). The optional engines keep their own licenses (GPL-2.0 for ClamAV, Apache-2.0 for capa/osquery, AGPL-3.0 for Velociraptor, etc.); they are downloaded from their official sources, not bundled.

---

Made by [mixaoc](https://github.com/mixaoc). Bug reports and ideas are welcome in [Issues](https://github.com/mixaoc/VadMull/issues).
