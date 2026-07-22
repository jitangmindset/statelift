# Security policy

Please do not publish vulnerabilities or archives containing personal settings in a public issue.

Report a vulnerability through GitHub's private vulnerability reporting for this repository. Include the affected version, the exact command, a minimal synthetic recipe/archive, and the observed impact. Remove passwords, usernames, computer names, tokens, paths, and application data.

Supported security fixes target the latest published StateLift release. There is no telemetry and no StateLift server to contact.

StateLift archives can contain private preferences even when secret filters work as designed. Use `--encrypt`, transfer the archive through a trusted channel, and delete it when migration is complete. Keep rollback data local and remove it manually only after checking the restored applications.

Do not restore an archive received from an untrusted person. Entry hashes in an unencrypted archive are integrity checks, not a digital signature. An encrypted archive is authenticated only while its password remains secret.
