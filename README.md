# fob

A small, self-hosted secret store, meant to replace HashiCorp Vault.

- OIDC login mapping for GitHub Actions workflows and Kubernetes service accounts
- Scheduled rotation, and alerts for secrets that are about to expire
- Arbitrary metadata on every secret
- One file in a repository that declares the secrets it needs, for local development and deployed environments
- Post-quantum encryption of stored secrets

Fob is in design. Nothing here runs yet. The [issues](https://github.com/autobutler-org/fob/issues) hold the build
order.
