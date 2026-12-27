# Security policy

## Report a vulnerability privately

Use [GitHub private vulnerability reporting](https://github.com/fogandfrog/abalone-gate/security/advisories/new) when available. If the form is unavailable, email [Fog&Frog](mailto:hello@fogandfrog.com) with the subject “Abalone Gate security contact”. Send only a request for a private channel to that general inbox.

Keep details out of public issues, pull requests and build logs. Once a private channel is established, include the affected tag or commit, deployment mode, expected and observed behavior, impact and a minimal reproduction with synthetic identities. Remove cookies, tokens, private keys, tenant names, client data and signing material. Test only in environments you control.

## Support and disclosure

During beta, fixes target the current development branch and the next release. Earlier betas have no guaranteed backports. Check [releases](https://github.com/fogandfrog/abalone-gate/releases) and [security advisories](https://github.com/fogandfrog/abalone-gate/security/advisories) before deploying. Maintainers coordinate disclosure with the reporter and publish affected versions, mitigations and upgrade instructions when a fix is ready.

## Deployment boundaries

Review the [threat model](docs/threat-model.md), [edge requirements](docs/security-requirements.md) and [deployment guide](docs/deployment.md). Isolate the gateway from direct public traffic and restrict the administrative listener. Verify assertions in each application and enforce its own authorization rules.
