# Installing as a systemd service

The connector ships as a Debian package. It installs a bundled Python
environment, a dedicated unprivileged account, and a systemd unit — and it
starts working immediately.

## Build and install

```bash
sudo apt-get install -y make python3-venv     # build requirements
make deb                                      # -> dist/national-cyber-connector_<version>_<arch>.deb
sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

That is all. The service is enabled, started, and given a randomly generated
admin token.

```bash
systemctl status national-cyber-connector
sudo grep CONNECTOR_UI_TOKEN /etc/national-cyber-connector/connector.env
```

Open **http://127.0.0.1:8770/**, paste that token, and configure the platform
and your sources as the [main README](../README.md) describes.

> **Build on the same OS you install on.** The package carries a virtualenv
> containing a compiled extension, so it is tied to the Python version and CPU
> architecture of the machine that built it. The dependency is declared, and the
> install refuses with a clear message rather than leaving you a broken service.
> That is why `make deb` is the documented path rather than a prebuilt download.

## What gets installed where

| Path | What |
|---|---|
| `/opt/national-cyber-connector/venv/` | the bundled Python environment |
| `/etc/national-cyber-connector/connector.env` | bootstrap settings and the UI token, `0600` |
| `/var/lib/national-cyber-connector/` | the outbox and config databases, `0750` |
| `/lib/systemd/system/national-cyber-connector.service` | the unit |

Which connectors run is **not** in the unit file — it is configured in the UI and
stored in `connector-config.db`. Onboarding a new source needs no root, no unit
edit and no restart. The unit's `ExecStart` carries **no flags at all**, so
nothing in it has to be edited to change how the service runs.

## Reaching the admin UI

The service binds `127.0.0.1:8770` on purpose: the API returns stored
credentials, including the platform HMAC key. Do not expose the port — tunnel
instead:

```bash
ssh -L 8770:127.0.0.1:8770 connector-host
# then open http://127.0.0.1:8770/
```

### Changing the interface or port

Set either variable in `/etc/national-cyber-connector/connector.env` — the same
root-owned `0600` file that holds the token, which an upgrade never overwrites —
then restart. Do **not** edit the unit: a flag in `ExecStart` would override the
env file, and your edit would be lost on the next `dpkg` upgrade anyway.

```bash
sudo tee -a /etc/national-cyber-connector/connector.env >/dev/null <<'EOF'
CONNECTOR_UI_HOST=127.0.0.1
CONNECTOR_UI_PORT=9110
EOF
sudo systemctl restart national-cyber-connector
ss -ltnp | grep 9110
```

`CONNECTOR_UI_HOST` takes an IPv4 address — an interface's own address, or
`0.0.0.0` for all of them. An unset or empty value means loopback. A wrong
address fails at startup with one line saying why, rather than a traceback that
`Restart=always` repeats every five seconds.

Two things to know before leaving loopback:

- **It is the operator's explicit choice, and it is never silent.** Every
  non-loopback bind logs a warning at startup. The API serves source-tool and
  platform credentials in cleartext, over plain HTTP, behind a static token, and
  does not validate the `Host` header. Put a TLS reverse proxy in front of it, or
  use the tunnel above. The loopback bind is one of the three controls that make
  storing those credentials defensible at all.
- **A port below 1024** additionally needs `CAP_NET_BIND_SERVICE`; the service
  account is unprivileged. The unit ships the two lines commented out.

`GET /healthz` needs no token and touches no database, so it is safe for a
liveness probe even while the retention sweep holds the outbox.

## Day to day

```bash
make status                 # systemctl status + recent logs
journalctl -u national-cyber-connector -f
sudo systemctl restart national-cyber-connector
```

Stopping sends SIGTERM: the collector finishes its cycle, persists its
watermark, the HTTP server drains, and the process exits 0. `systemctl status`
should read `inactive (dead)`, never `failed`.

## Upgrading

```bash
make deb && sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

Your token, your configured sources and the outbox all survive: the env file is
only ever created if absent, and the databases live outside the package.

## Removing

```bash
sudo apt-get remove national-cyber-connector    # keeps /etc and /var/lib
sudo apt-get purge  national-cyber-connector    # DELETES them
```

`purge` removes the outbox — which holds the dedup keys of everything already
delivered — and the stored credentials for every source. Take a copy of
`/var/lib/national-cyber-connector/` first if you may want them back.

## Installing by hand

If you would rather not use the package:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin national-cyber-connector
sudo mkdir -p /var/lib/national-cyber-connector /etc/national-cyber-connector
sudo chown national-cyber-connector: /var/lib/national-cyber-connector

sudo python3 -m venv /opt/national-cyber-connector/venv
sudo /opt/national-cyber-connector/venv/bin/pip install .

sudo cp deploy/connector.env.example /etc/national-cyber-connector/connector.env
sudo chmod 600 /etc/national-cyber-connector/connector.env
sudo $EDITOR /etc/national-cyber-connector/connector.env   # set CONNECTOR_UI_TOKEN

sudo cp deploy/national-cyber-connector.service /lib/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now national-cyber-connector
```
