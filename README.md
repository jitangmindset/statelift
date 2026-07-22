# StateLift

StateLift is an open-source Windows CLI that moves **application settings**, not stale application binaries.

After a clean Windows install or a new PC, StateLift can detect supported apps, create one portable `.state` archive, reinstall fresh packages through WinGet, preview every target, restore settings, and roll the whole session back.

```text
old PC                           new PC
scan -> encrypted StatePack -> preview -> fresh install -> restore
                                               \-> rollback session
```

## Why it exists

WinGet can reinstall a list of packages, but it does not move their settings. Full backup products move far more data than many people want. StateLift fills the gap with small, reviewable community recipes and a local-first migration flow.

StateLift does **not** copy program binaries, licenses, browser profiles, passwords, cookies, tokens, wallets, or arbitrary user files.

## Current features

- `scan` finds supported settings from installed-app records, files, and HKCU registry keys;
- `pack` creates one atomic StatePack file;
- optional AES-256-GCM encryption with PBKDF2-HMAC-SHA-256;
- a SHA-256 integrity check for every entry;
- `inspect` shows the archive contents before restore;
- `restore --preview` performs a true no-write dry run;
- optional fresh application installation through WinGet;
- a durable rollback journal written before each mutation;
- global secret detection and recipe-specific exclusions;
- path, reparse-point, executable, Startup, and sensitive-registry guards;
- open JSON recipes with a built-in validator.

Built-in recipes currently cover 7-Zip, Audacity, Everything, Notepad++, OBS Studio, PowerToys, qBittorrent, SumatraPDF, and VLC. Settings files that look like they contain secrets are skipped even when a recipe names them.

## Quick start

Download the portable ZIP from Releases, extract it, and open a terminal in that folder.

```powershell
# See what StateLift can migrate
.\statelift.exe scan

# Create an encrypted archive
.\statelift.exe pack D:\My-PC.state --encrypt

# Inspect it on the new PC
.\statelift.exe inspect D:\My-PC.state

# Preview: no files, registry keys, or apps are changed
.\statelift.exe restore D:\My-PC.state --preview

# Optionally install fresh packages and restore settings
.\statelift.exe restore D:\My-PC.state --install

# Undo the complete restore session
.\statelift.exe rollback list
.\statelift.exe rollback 20260722-221500-a1b2c3d4
```

Passwords are requested in a hidden console prompt and never accepted as a command-line argument. For non-interactive automation, `STATELIFT_PASSWORD` is supported; clear it immediately after use.

## Safety model

StateLift assumes that settings archives may be damaged or malicious. A restore is rejected when it tries to:

- leave `%APPDATA%`, `%LOCALAPPDATA%`, `%DOCUMENTS%`, or `%PROGRAMDATA%`;
- cross a symbolic link or directory junction outside an allowed root;
- write executable/script/shortcut content;
- write to a Windows Startup directory;
- use path traversal, NTFS alternate streams, or reserved device names;
- modify autorun, policy, file-association, or other blocked registry branches.

Before every actual write, the previous state is copied into `%LOCALAPPDATA%\StateLift\rollbacks`. If a restore fails halfway, StateLift attempts an automatic rollback.

Do not restore an archive from an untrusted person. Encryption authenticates an archive only while its password remains secret; SHA-256 in an unencrypted archive detects accidental damage, not a deliberate rewrite.

## Recipes

Recipes live in [`recipes/`](recipes) and are deliberately boring JSON: package identity, detection names, safe setting paths, exclusions, and HKCU application keys. See [the recipe specification](docs/RECIPES.md) and [contribution guide](CONTRIBUTING.md).

```json
{
  "schemaVersion": 1,
  "id": "VideoLAN.VLC",
  "displayName": "VLC media player",
  "version": "1.0.0",
  "install": { "winget": "VideoLAN.VLC" },
  "detect": { "displayName": ["VLC media player*"] },
  "files": [
    { "path": "%APPDATA%/vlc", "recursive": true, "exclude": ["art/**", "*.log"] }
  ],
  "registry": []
}
```

Validate a custom recipe directory without migrating anything:

```powershell
.\statelift.exe recipes validate --recipes .\recipes
```

## Build

Requirements: Windows 10/11, CMake 3.24+, Ninja, MinGW 13.1, and Qt 6.10.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -QtDir C:\Qt\6.10.3\mingw_64
```

The script compiles the CLI, runs the isolated migration/crypto/registry tests, deploys the Qt runtime, and produces a portable ZIP plus `SHA256SUMS.txt` under `artifacts/`.

## Status

StateLift is an early public release. The StatePack schema is versioned, but compatibility guarantees start with v1.0. Please use `--preview`, keep the rollback folder until you have checked the restored apps, and report recipes that capture too much or too little.

License: [MIT](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
