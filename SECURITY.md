# Security policy

## Project status

Ghosts-I2P is experimental and **claims no anonymity protection**. It has not been
validated against Java I2P or public I2P peers, and independent production
security/anonymity review is still an external gate. Do not use Ghosts-I2P for
anonymity-sensitive traffic or with production identities you cannot afford to
lose.

## Reporting a vulnerability

Please report suspected security vulnerabilities privately through GitHub's
**Security → Report a vulnerability** (GitHub Security Advisories) for this
repository. Do not open a public issue containing exploit details until a fix
or mitigation has been discussed.

Include, when possible:

- affected version/commit and platform;
- minimal reproduction steps or test case;
- security impact and affected component;
- whether the issue involves secrets, identity files, parsing, TLS/reseed,
  transports, tunnels, local client interfaces or the control API.

Never include real private keys, passwords, identity files, production
captures or other users' data in reports, issues or test fixtures. Use fresh
throwaway identities and redacted logs.

## Scope and known limitations

- No anonymity protection is claimed; public-network interoperability and
  production deployment validation remain open.
- Security downgrades such as `reseed.verify=false` are intentionally rejected;
  online TLS certificate/hostname verification is mandatory.
- Dependency and cryptographic review notes, including residual risks, are in
  [docs/PURE_RUST.md](docs/PURE_RUST.md), [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)
  and [docs/development/security-model.md](docs/development/security-model.md).
- Reports about third-party crates should also follow those projects'
  disclosure policies.

This is a volunteer project; response times are best effort.
