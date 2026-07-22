# Recipe specification v1

A StateLift recipe declares the smallest safe set of settings needed to preserve an application's behavior. It is data, not executable code.

## Required fields

| Field | Meaning |
|---|---|
| `schemaVersion` | Must be `1`. |
| `id` | Stable recipe id, normally the exact WinGet package id. |
| `displayName` | Human-readable name. |
| `version` | Recipe version. Increment it when paths or exclusions change. |
| `install.winget` | Exact WinGet id used only with `restore --install`. |
| `detect.displayName` | One or more case-insensitive wildcard matches for Windows uninstall records. |
| `files` | Safe file/directory rules; may be empty if registry settings exist. |
| `registry` | HKCU application subtrees; may be empty if file settings exist. |

## File rules

```json
{
  "path": "%APPDATA%/Vendor/App",
  "recursive": true,
  "exclude": ["Cache/**", "*.log", "**/service.json"]
}
```

Supported placeholders are `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, `%DOCUMENTS%`, and `%PROGRAMDATA%`. Restores are limited to AppData, LocalAppData, Documents, and ProgramData; `%USERPROFILE%` is useful only when its expansion still falls inside an allowed root.

`*` matches within one path component, `**` crosses directories, and `?` matches one character. Symbolic links, executable content, files over 64 MiB, and globally sensitive names are skipped regardless of a recipe.

Prefer exact config files over an entire application directory. Exclude caches, logs, crash dumps, update downloads, histories, session data, account databases, and device-specific state.

## Registry rules

Only explicit application keys below `HKCU\Software\...` are accepted. Autorun, policies, file associations, and other security-sensitive branches are blocked in the engine even if a recipe lists them.

Never add a parent such as `HKCU\Software\Vendor` when a narrower `HKCU\Software\Vendor\Product` key exists.

## Review checklist

1. Install the app into a temporary Windows user profile.
2. Change one visible, non-sensitive setting.
3. Identify the exact file/value that changed.
4. Check the proposed files for tokens, passwords, account ids, history, and machine paths.
5. Run `statelift recipes validate --recipes <dir>`.
6. Test pack, preview, restore, launch the app, and rollback.
7. Include test evidence in the pull request, never a real captured config.
