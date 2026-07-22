# Contributing

Contributions are welcome, especially small, well-tested application recipes.

## Recipe pull requests

- Use the exact WinGet package id as `id` whenever possible.
- Capture the narrowest settings path or registry key.
- Exclude logs, caches, histories, sessions, accounts, tokens, passwords, cookies, and machine-bound data.
- Never commit a config copied from your real profile.
- Increment the recipe version for behavioral changes.
- Run `statelift recipes validate --recipes recipes` and the complete test suite.
- Describe a visible setting that survived restore and confirm that rollback restored the previous value.

## Code changes

Build with `build.ps1`. Core changes need an isolated test that fails without the change. Tests may use a temporary filesystem profile and a unique `HKCU\Software\StateLiftTests\...` key; they must clean the key before returning.

Do not weaken a safety guard to support one unusual application. Propose a narrow, reviewable mechanism instead.

By contributing, you agree that your work is licensed under the MIT License.
