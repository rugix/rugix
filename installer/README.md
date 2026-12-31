# Rugix Installers

This directory contains standalone installer scripts that set up Rugix
components on existing Linux systems for development and evaluation.

The installers are not intended for production systems. They install the
newest releases of Rugix and Docker without verifying their authenticity, and
they install Docker from its test channel. For production systems, install the
Rugix Ctrl Debian package from a
[verified release](../RELEASING.md#verify-a-release) as part of the system's
configuration management.

The installers must be run as root. Open an interactive root shell first, for
example with `sudo -i` or `su -`, and then run the commands below. The `#`
prompt in the examples indicates that the command is run as root.

## Rugix Apps

`install-rugix-apps.sh` installs:

- Docker, if it is not already available.
- `rugix-ctrl` from a Rugix GitHub release Debian package.
- Systemd units required by Rugix Apps:
  - `rugix-apps-restore-units.service`
  - `rugix-apps-recover.service`

Run it as root on an apt-based system with systemd, such as Debian or Ubuntu:

```sh
# bash installer/install-rugix-apps.sh
```

By default, `RUGIX_VERSION=v1` resolves to the latest stable `v1.x` release
from `rugix/rugix`. `latest` and `vN` selectors ignore prereleases. Pass an
exact tag or set `RUGIX_VERSION` to install that tag, including prerelease tags:

```sh
# bash installer/install-rugix-apps.sh v1.2.0
# RUGIX_VERSION=latest bash installer/install-rugix-apps.sh
# RUGIX_VERSION=v1.2.0 bash installer/install-rugix-apps.sh
# RUGIX_GITHUB_REPO=my-org/rugix RUGIX_VERSION=v1.2.0 bash installer/install-rugix-apps.sh
```

When installing directly from GitHub, pass the version to `bash`, not to
`curl`:

```sh
# curl -fsSL https://raw.githubusercontent.com/rugix/rugix/refs/heads/main/installer/install-rugix-apps.sh | bash
# curl -fsSL https://raw.githubusercontent.com/rugix/rugix/refs/heads/main/installer/install-rugix-apps.sh | bash -s -- v1.2.1-dev.2
```

Do not put `RUGIX_VERSION=...` before `curl` in a pipeline; that only sets the
variable for the `curl` process.

The installer uses the `rugix-ctrl-musl` Debian package by default. Set
`RUGIX_DEB_VARIANT=gnu` to install `rugix-ctrl-gnu` instead. Both packages now
include and enable the app restoration and recovery systemd units. For all
releases, the installer writes local copies in `/etc/systemd/system/` that
override the packaged units. This also supports older packages without units.
The local recovery unit waits for `rugix-docker-runtime-components.service`,
which publishes Docker runtime capabilities for app dependency checks. The service
writes them to the runtime component directory that Rugix Ctrl reads: by default
`/run/rugix/components`, or `/run/system-runtime/components` if
`/etc/rugix/ctrl.toml` sets `source = "system-runtime"` under `[compatibility]`.
