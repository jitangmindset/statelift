# Architecture

StateLift is a Windows-only C++20 command-line application built on Qt Core and Windows CNG/Registry APIs.

## Data flow

1. `RecipeStore` validates built-in or external JSON recipes.
2. `scan` combines uninstall-registry detection with the existence of recipe paths and keys.
3. `pack` collects regular files and registry snapshots, applies exclusions, hashes each payload, and writes one StatePack through `QSaveFile`.
4. `inspect` authenticates and validates the complete archive before exposing its manifest.
5. `previewRestore` resolves every logical target and rejects the entire plan if any target is unsafe.
6. `restore` optionally invokes WinGet, journals old state before each mutation, then uses atomic file replacement and bounded registry merge.
7. `rollback` replays the journal in reverse order.

## StatePack v1

The container starts with the `SLSTATE1` magic, a version, flags, KDF parameters, salt, and entry count. Each length-prefixed entry stores a UTF-8 logical name, plaintext size, nonce, authentication tag, SHA-256 digest, and payload.

When encryption is enabled, every entry—including `_manifest.json`—is independently encrypted with AES-256-GCM and a fresh 96-bit nonce. The key is derived with PBKDF2-HMAC-SHA-256 and a random 128-bit salt. Unencrypted archives still verify every plaintext entry with SHA-256.

Readers cap entry names, counts, individual payload size, expanded size, registry depth, registry node count, and registry data volume before allocation or mutation.

## Transaction boundary

The rollback journal is itself atomically rewritten before each target mutation. A file action stores either the previous bytes or the fact that the target did not exist. A registry action stores the complete previous application subtree. Restore failure triggers the same rollback engine used by the public command.

WinGet runs before the first settings mutation, so an installation failure cannot leave a partial restore session.
