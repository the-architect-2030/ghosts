# Packaging

Ghosts packages the daemon, Slint UI, user service files, desktop launcher,
icon and documentation using the Rust `xtask` crate. Package generation is
separate from the ordinary workspace build, and release artifacts should be
built deliberately by the operator.

## Commands

For build prerequisites, individual format commands, install steps and
reproducible build options, see
[Building and packaging](build-and-package.md) or the detailed
[PACKAGING.md](../PACKAGING.md) reference.

From the repository root:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Individual formats:

| Command | Output |
| --- | --- |
| `package-arch` | Arch/CachyOS `.pkg.tar.zst` |
| `package-deb` | Debian/Ubuntu `.deb` |
| `package-rpm` | Fedora/RHEL/openSUSE `.rpm` |
| `package-tar` | Generic glibc x86_64 `.tar.gz` |
| `package-all` | All formats |

Outputs are written under `target/package/`. The Arch package is installed with
`sudo pacman -U FILE`; Debian with `sudo apt install ./FILE`; RPM with
`sudo dnf install FILE` or `sudo zypper install FILE`.

## Included integration

Packages provide the systemd user service template, desktop autostart entry,
launcher and icon. On first start the packaged user service creates
`~/.config/ghosts/ghosts.conf` and the private store under
`~/.local/share/ghosts/router`. The config template enables built-in i2pd
reseed defaults, bundled signer certificates and UPnP discovery/mapping, so a
UPnP-capable gateway auto-publishes the external IPv4 as the NTCP2 address;
without UPnP the service stays unpublished/local UI. Add `--advertise` or
`--geoip` through a user service override when needed.

## Portability notes

Packages link the host glibc, so build on the oldest supported distribution to
maximize portability. The workspace enforces pure Rust application code; the
`xtask` tool may use Rust package-format crates such as the reviewed RPM writer,
but there is no native runtime fallback or C/C++ backend. Package signing and
repository publication are separate release operations and are not performed
by the test suite. See [PACKAGING.md](../PACKAGING.md) for the detailed
installation layout and release notes.
