## What changed

Describe the behavior, not only the files.

## Safety

- [ ] No real application config, personal path, account id, or secret is committed.
- [ ] The change does not broaden file or registry access unnecessarily.
- [ ] A new recipe excludes caches, logs, history, sessions, credentials, and machine-bound data.

## Verification

- [ ] `recipes validate` passes.
- [ ] Automated tests pass.
- [ ] I tested pack → preview → restore → application launch → rollback with synthetic data.
