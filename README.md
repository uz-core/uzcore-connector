# National Cyber Reporting Connector

**English** · [O'zbekcha](README.uz.md)

A reference implementation of the reporting connector that an organisation
operates in order to submit standardised security findings to the national
cybersecurity platform (UzCORE).

> ### Reference implementation — please read Section 2
>
> This software exists primarily to **demonstrate how an organisation connects
> to UzCORE and delivers data to it**. It is provided as an example and as a
> working starting point, **without warranty of any kind**, and neither its
> authors nor UzCORE accept responsibility for delivery, for the accuracy or
> completeness of what is reported, or for any consequence of operating it.
> See [Section 2, Scope, status and disclaimer](#2-scope-status-and-disclaimer).

---

### Contents

1. [Overview](#1-overview)
2. [Scope, status and disclaimer](#2-scope-status-and-disclaimer)
3. [System design](#3-system-design)
4. [Terminology](#4-terminology)
5. [Installation](#5-installation)
6. [Initial configuration](#6-initial-configuration)
7. [Supported sources](#7-supported-sources)
8. [Operation](#8-operation)
9. [Diagnostics](#9-diagnostics)
10. [Security considerations](#10-security-considerations)
11. [Configuration reference](#11-configuration-reference)
12. [Development](#12-development)
13. [Licence](#13-licence)

---

## 1. Overview

The connector reads the security tools an organisation already operates,
converts their records into the finding formats defined by the national schemas,
and submits them to the platform's ingestion API. Which tools those are is a
per-organisation matter: several are supported out of the box and others can be
added without changing this code — see
[Section 7, Supported sources](#7-supported-sources).

Communication is **outbound only**. The platform does not connect to the
organisation's network and performs no scanning of its own; all information it
holds about an organisation is what that organisation reports through a
connector such as this one. The connector exposes a single administrative
interface, bound to the loopback address, through which it is configured.

**The platform.** Findings are delivered to the national cybersecurity
platform at **https://nsoc.csec.uz**. Its ingestion API — the endpoints, the
envelope, the HMAC signing scheme and the credentials an organisation is issued
— is documented at **https://nsoc.csec.uz/docs/**, and the telemetry contract
(UzCORE 1.0: the three request formats and their official JSON Schemas) is
published at **https://rakhmatillo.github.io/uzcore-docs/?lang=en**. That guide is
the authoritative description of the interface; this connector is one
implementation of it.

The design separates two concerns:

- a **core** that performs validation, queuing, authentication, retry and
  delivery, and is identical in every deployment;
- **adapters**, which are the only per-organisation component, and whose sole
  responsibility is to read a source tool and populate a finding body.

## 2. Scope, status and disclaimer

### 2.1 Intended purpose

This project is a **reference implementation**. Its primary purpose is
instructional and demonstrative: to show, in working code, how an organisation
connects to UzCORE and delivers data to it — the envelope structure, the schema
contract, the HMAC authentication scheme, and a durable delivery model that
tolerates network and platform outages.

Organisations may deploy it directly, adapt it, or use it as a specification by
example when implementing their own integration. All three uses are intended.

### 2.2 Disclaimer

**This software is provided "as is", without warranty of any kind, express or
implied.** In particular, and without limiting the generality of the foregoing:

- **Delivery is not guaranteed.** The connector implements at-least-once
  delivery from a durable queue, but it cannot guarantee that any given finding
  reaches the platform, nor that it does so within any period of time. Network
  conditions, platform availability, credential validity, source-tool behaviour
  and local configuration all affect the outcome.
- **The operating organisation is responsible for what it reports.** The
  accuracy, completeness, timeliness and lawfulness of reported data remain the
  responsibility of the organisation operating the connector. The software
  performs no verification of the content it forwards beyond schema validation.
- **The operating organisation is responsible for its own deployment.** This
  includes the security of the host, the protection of credentials, monitoring
  that the service is running, and confirming that data is in fact being
  delivered.
- **No liability is accepted** by the authors, contributors, or UzCORE for any
  loss or damage arising from use of this software, including but not limited to
  findings that are not delivered, delivered late, delivered more than once, or
  delivered incorrectly, and including any regulatory or contractual consequence
  of such an event.
- **This is not an official service of UzCORE**, and its use does not by itself
  discharge any reporting obligation an organisation may be under. Organisations
  should confirm independently that their obligations are met.

The legally binding terms are those of the Apache License 2.0 under which this
software is distributed, in particular **Section 7 (Disclaimer of Warranty)**
and **Section 8 (Limitation of Liability)**. The present section states the
authors' intent in plain language and does not modify those terms.

### 2.3 Status

The interfaces described in this document are in use, but the project should be
treated as a reference rather than as a supported product. The official UzCORE
1.2.0 schemas, vendored byte-identical into `connector/schemas/`, constitute the
contract with the platform; within a schema version, changes to them are
additive and backward compatible.

## 3. System design

Collection occurs on a fixed interval, by default every 60 seconds. Each finding
proceeds through four stages:

```
   source tools              connector                         platform
  ┌──────────┐   ┌──────────────────────────────────┐    ┌────────────────┐
  │  SIEM    │   │ ①adapter → ②validate → ③outbox   │ ④  │ /api/connector │
  │  SOAR    │──▶│  read &    against the  durable  │───▶│  bulk-alerts   │
  │  EDR ... │   │  convert   schemas      queue    │    │  bulk-incidents│
  └──────────┘   └──────────────────────────────────┘    └────────────────┘
```

**① Adaptation.** The adapter is the only component with knowledge of a
particular source tool. It reads records and populates a finding body.
Everything downstream is common to all sources, which is what allows a new
source to be added without affecting delivery.

**② Validation at the edge.** Each finding is validated against the national
JSON Schemas (Draft 2020-12) *before* it is queued. A defective mapping is
therefore rejected locally, immediately, with a message identifying the field,
rather than by the platform at some later point.

**③ Durable queuing.** Findings are written to a local SQLite queue before any
network operation is attempted. A platform outage, a network interruption or a
restart of the host consequently results in delayed delivery rather than data
loss. Delivery is retried with exponential backoff, and a circuit breaker
suspends attempts against an unresponsive endpoint.

**④ Submission.** Requests are signed with the organisation's HMAC credential.
Each finding carries an **idempotency key** derived deterministically from the
source record; the platform uses this key to recognise a repeated submission.
At-least-once delivery combined with server-side deduplication yields
effectively-once semantics, which is what makes interruption at any point safe.

The organisation is identified by the credential used to sign the request, and
never by any field within the message.

## 4. Terminology

The following terms appear throughout the administrative interface and the
service logs.

| Term | Definition |
|---|---|
| **finding** | A single unit of reported information; always one of the three types below. |
| **`alert`** | One detection produced by a source tool, expressed as an OCSF 1.9.0 Detection Finding. |
| **`incident_report`** | A triaged case together with its lifecycle; subsequent material changes are also reported. |
| **`asset_inventory`** | A point-in-time inventory of the organisation's estate: devices, software and known vulnerabilities. |
| **connector** | One configured source together with the organisation on whose behalf it reports. A single tool may be configured multiple times, once per organisation. |
| **telemetry** | One category of data obtainable from a source, enabled independently of the others. |
| **outbox** | The durable local queue of findings awaiting delivery. |
| **idempotency key** | A deterministic fingerprint of a source record, by which repeated submissions are recognised. |
| **watermark** | The position to which a source has been read, permitting collection to resume rather than restart. |

## 5. Installation

**Requirements.** A Debian or Ubuntu host and Python 3.11 or later.

```bash
sudo apt-get install -y make python3-venv
git clone <repository> && cd national-cyber-connector

make deb
sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

The package installs a systemd unit, a dedicated unprivileged service account,
and a self-contained Python environment; it requires no network access at
installation time. The service is enabled and started, and an administrative
token is generated:

```bash
systemctl status national-cyber-connector
sudo grep CONNECTOR_UI_TOKEN /etc/national-cyber-connector/connector.env
```

> The package embeds a Python environment and is therefore specific to the
> Python version and processor architecture of the machine on which it was
> built. This is verified during installation, which fails with a diagnostic
> message rather than producing a non-functional service. Build the package on
> the same operating system on which it is to be installed.

<details>
<summary>Evaluation without installing a service</summary>

```bash
pip install -e .
export CONNECTOR_UI_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
connector serve
```

Databases are created in the working directory.
</details>

## 6. Initial configuration

Configuration is performed entirely through the administrative interface at
**http://127.0.0.1:8770/**. Enter the token and select **Load**.

> The interface is bound to the loopback address deliberately (see
> [Section 10](#10-security-considerations)). For a remote host, forward the
> port rather than exposing it: `ssh -L 8770:127.0.0.1:8770 <host>`
>
> The address and port are set by `CONNECTOR_UI_HOST` and `CONNECTOR_UI_PORT` in
> `/etc/national-cyber-connector/connector.env`, and default to `127.0.0.1:8770`.
> They are the one part of the configuration that is **not** in this interface,
> because it is the socket the interface is reached through; see
> [deploy/README.md](deploy/README.md#changing-the-interface-or-port).

**6.1 Platform credentials — General.** Enter the three values issued by the
platform: **Platform URL** (`https://nsoc.csec.uz`), **Organization ID** and
**HMAC key**. The organisation identifier and key are issued to you; see
[https://nsoc.csec.uz/docs/](https://nsoc.csec.uz/docs/) for how to obtain them
and for the full ingestion API reference. Select **Save
settings**. Until this is done the service logs `waiting to be configured` and
collects nothing; this is the expected initial state and not an error condition.

**6.2 Adding a source — Connectors.** Select **+ Add connector**, choose the
tool, and optionally assign a descriptive name. An identifier is allocated
automatically (`wazuh`, `wazuh-2`, and so on); this identifier appears in
`connector status` and in the service logs, and is fixed for the life of the
connector.

**6.3 Configuring the source.** Complete the **Connection** fields. The
**Delivers to** section is left empty unless the connector reports on behalf of
an organisation other than the one configured in **General**; this is the
mechanism by which a single installation serves multiple organisations. Select
the required telemetries under **Collect from this tool**, then **Save**.

**6.4 Verification.** Select **Test connection**, which evaluates the values
currently entered in the form. A successful result is reported as
`OK — reachable; case list readable`. Enable the connector and select **Save**;
the status indicator should then read **enabled · verified**.

**6.5 Confirmation.** Delivery counts appear on the **Overview** page within
approximately one collection interval, and may also be inspected from the
command line:

```
$ connector status
Delivery
                         delivered  waiting  attention   today   last delivered
  Incidents                     34        0          0       2   4 minutes ago
  Alerts                     5,019        0          0      37   just now
```

The `waiting` column should tend to zero. Non-zero values under `attention`
indicate findings the platform rejected; see [Section 9](#9-diagnostics).

Configuration changes take effect on the following collection cycle. No restart
is required.

## 7. Supported sources

Three ways a tool can be connected. All three produce the same findings and go
through the same validation and delivery; they differ only in who supplies the
mapping.

| | Built-in | Declarative spec | Python plugin |
|---|---|---|---|
| What it is | ships with this connector | a JSON document | a `.py` file on the host |
| Who adds it | maintained here | anyone, in the admin UI | a system administrator |
| Needs code changes | no | no | no |

### 7.1 Built in

| Source | Telemetry | Finding type | Collection |
|---|---|---|---|
| Wazuh Indexer | Detections | `alert` | incremental, 60 s |
| Wazuh Indexer | Asset inventory | `asset_inventory` | daily snapshot |
| Updive SOAR | Incident reports | `incident_report` | full re-read, 60 s |
| Updive SOAR | Detections | `alert` | incremental with historical backfill |
| Updive SIEM | Detections | `alert` | incremental with historical backfill |
| Updive SIEM | Asset inventory | `asset_inventory` | daily snapshot |
| SOCFortress CoPilot | Incident reports | `incident_report` | full re-read, 60 s |
| SOCFortress CoPilot | Detections | `alert` | incremental, 60 s |
| SOCFortress CoPilot | Asset inventory | `asset_inventory` | daily snapshot |
| TheHive | Incident reports | `incident_report` | full re-read, 60 s |
| TheHive | Detections | `alert` | incremental, 60 s |
| FortiSIEM | Incident reports (cases) | `incident_report` | full re-read, 60 s |
| FortiSIEM | Detections (incidents) | `alert` | incremental, 60 s |
| FortiSIEM | Asset inventory (CMDB) | `asset_inventory` | daily snapshot |
| FortiSOAR | Incident reports | `incident_report` | full re-read, 60 s |
| FortiSOAR | Detections | `alert` | incremental, 60 s |

**Versions tested.** Each adapter was built and checked against the version
below. Other versions are not tested. A source whose API changed may still
answer **Test connection**, so check `connector status` after an upgrade of the
source.

| Source | Version tested | Against |
|---|---|---|
| Wazuh Indexer | Wazuh 4.8 or later (reads its state indices) | live deployment |
| Updive SOAR | `/cases/detailed` v2 (September 2026) | live deployment |
| Updive SIEM | not recorded | live deployment |
| SOCFortress CoPilot | not recorded | live deployment |
| TheHive | 5.7.6-1 (API v1; v0 is not used) | lab instance |
| FortiSIEM | 7.6 (agent 7.6.1) | lab instance |
| FortiSOAR | 7.6.1-5275 (API `/api/3`) | lab instance |

FortiSIEM cases have not yet been checked against a live record: the lab held
none.

Two of the collection modes above warrant explanation.

**Cases are re-read in full on each cycle.** A case is a mutable record: it is
reassigned, escalated and closed over its lifetime. Restricting collection to
records modified since the previous cycle would omit precisely those transitions
that the incident lifecycle is intended to convey. All records are therefore
read, and the idempotency key suppresses those that have not materially changed.

**The Updive SIEM URL is its API base, not its web interface.** Those are
separate services on separate ports, and the web interface answers every request
with its own page — so a connector pointed at it reads HTML and reports nothing.
The connector detects this and says so rather than failing obscurely.

**Asset inventories are collected daily, and only the first snapshot of each
calendar day is submitted.** A snapshot is a complete enumeration of the estate;
more frequent collection imposes load on the organisation's infrastructure
without improving the currency of the data.

**A SIEM and a SOAR from the same vendor report one detection once.** The SOAR
receives every alert the SIEM raises. When both connectors have detections
enabled, both send, but a SOAR alert that came from the SIEM is reported under
the **SIEM's alert id**, with the SIEM's content and the SOAR's triage status.
The platform therefore holds one alert, not two, and an incident's list of
alerts names the same ids. This applies to Updive SIEM with Updive SOAR, and to
FortiSIEM with FortiSOAR.

**Connection details that are easy to get wrong:**

- **FortiSIEM** — the user is written `<organisation>/<user>` (for example
  `super/admin`), because on a service-provider install the organisation part
  scopes the credential to one customer.
- **FortiSOAR** — the URL is the server root (`https://<host>`, without
  `/api/3`), and the credential is an **API key** created in FortiSOAR, not a
  user password.

### 7.2 Adding a source of your own

A tool for which no adapter ships here is integrated **without modifying this
codebase**:

- **A declarative spec** — a JSON mapping pasted into the **Custom adapters**
  page. Safe to accept from anyone, because a spec never becomes code: it can
  read the source you configure and fill in finding fields, and nothing else.
- **A Python plugin** — a file a system administrator installs in the configured
  plugins directory. It can express anything an adapter can, and it runs with
  the connector's privileges, which is why it is never pasted into a browser.

Either way the adapter is run against the same conformance checks the built-in
ones are. See [docs/adding-a-source.md](docs/adding-a-source.md).

## 8. Operation

```bash
systemctl status national-cyber-connector
journalctl -u national-cyber-connector -f
connector status
```

This repository carries the full command set, not only the ones a deployment
needs:

| Command | Purpose |
|---|---|
| `connector serve` | the deployment: collector and admin UI in one process |
| `connector ui` | the admin UI alone, with no collector |
| `connector status` | what has been collected and delivered |
| `connector run` | one collection cycle, for cron or a first backfill |
| `connector prune` | run the retention sweep by hand |
| `connector check-adapter` | the conformance harness, for a plugin or a spec |
| `connector preflight` | **the pre-deploy gate**: proves no idempotency key moved, against copies of the real databases. Sends nothing. Run it before any deploy that touched an adapter. |
| `connector version` | the schema version this build speaks |

| Path | Contents |
|---|---|
| `/etc/national-cyber-connector/connector.env` | Administrative token and database locations (mode `0600`) |
| `/var/lib/national-cyber-connector/` | Queue and configuration databases |
| `/opt/national-cyber-connector/venv/` | Bundled Python environment |

**Adding a source that already holds detections.** A new connector collects
detections from the moment it first runs; older ones are never read. To send
those as well, add the connector, then stop the service and run one backfill
cycle (only one process may deliver from the queue at a time):

```bash
sudo systemctl stop national-cyber-connector
connector run --instance <id> --since 2026-10-01T00:00:00Z
sudo systemctl start national-cyber-connector
```

`<id>` is the connector's identifier, shown by `connector status`. `--since`
takes precedence over the starting point a service cycle may already have
recorded, and the service then continues from the last detection the backfill
read. Incident
reports and asset inventories need no backfill: they are read in full on each
cycle.

**Upgrading** preserves the administrative token, the configured sources and the
contents of the queue:

```bash
make deb && sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

Deployment procedures, including removal, are documented in
[deploy/README.md](deploy/README.md).

## 9. Diagnostics

**The service does not start.** `CONNECTOR_UI_TOKEN` is absent from
`/etc/national-cyber-connector/connector.env`. The administrative interface
serves stored credentials and the service therefore declines to start without
one.

**The log records `waiting to be configured`.** Expected before the platform
credentials have been entered (Section 6.1). The service remains running and
begins collection once they are saved.

**Test connection reports missing fields.** The function evaluates the values
presently in the form rather than those stored, so mandatory fields must be
completed first. A result obtained from unsaved values does not alter the stored
verification status.

**The platform returns HTTP 401.** Two causes should be considered in order.
First, verify the host clock (`timedatectl`): requests carry a timestamp and are
rejected if it falls outside the accepted window. Second, verify the
**Organization ID** and **HMAC key** against the values issued by the platform.
The response body identifies which check failed.

**A source is unreachable.** Each source is isolated within the collection
cycle; a single unreachable source is logged by name and does not prevent
collection from the others.

**No findings are delivered.** Three conditions must hold simultaneously: the
connector is enabled, at least one telemetry is selected, and platform
credentials are saved. `connector status` reports the read position of each
source, indicating whether collection is occurring at all.

**Findings accumulate under `attention`.** These were permanently rejected by
the platform, typically owing to a malformed body or an authentication failure.
Their contents are retained; once the cause is addressed, **Retry all** on the
Overview page returns them to the queue.

## 10. Security considerations

- **The administrative interface is bound to `127.0.0.1` and requires a
  token.** It returns stored credentials and must not be exposed on a routable
  address; use port forwarding for remote administration. `CONNECTOR_UI_HOST`
  can move it, and doing so is the operator's explicit and deliberate choice:
  every non-loopback bind is logged as a warning at every startup, and the
  variable lives in a root-owned `0600` file rather than in the interface itself.
  Behind a TLS reverse proxy it is a reasonable configuration; exposed directly
  on a routable address it is not.
- **Source credentials are stored unencrypted** in `connector-config.db`. This
  is a deliberate design decision whose justification rests on the access path
  rather than on the storage: the database file is created with mode `0600`, the
  interface accepts connections only from the loopback address, and every
  request requires the administrative token. All three controls are load-bearing.
- **The service executes under a dedicated unprivileged account** with
  `NoNewPrivileges`, `ProtectSystem=strict` and `ProtectHome`, and holds write
  access to a single directory.
- **No finding contains a tenant identifier.** The platform derives the
  reporting organisation from the credential that signed the request. This is
  the isolation guarantee of the ingestion model, and the reason an HMAC key
  must be handled as a credential of equivalent sensitivity.

## 11. Configuration reference

Settings are maintained on the **General** page.

| Setting | Default | Effect |
|---|---|---|
| Poll interval (seconds) | `60` | Collection interval for detections and cases |
| Asset snapshot interval (seconds) | `86400` | Collection interval for asset inventories |
| Retention (days) | `30` | Period for which delivered payloads are retained |
| Max delivered rows kept | `1000` | Per connector and finding type; bounds the size of the queue database |
| Retention sweep interval (seconds) | `86400` | Frequency of the reclamation pass |

Both intervals may be overridden per connector in its **Delivers to** section.

## 12. Development

```bash
make install-dev
make test          # no network access; no contact with live sources
make run           # isolated instance using a separate database
```

- [https://nsoc.csec.uz/docs/](https://nsoc.csec.uz/docs/) — the platform's own
  Connector API Guide: endpoints, envelope, signing, and the credentials an
  organisation is issued. The authoritative description of the interface this
  connector implements.
- [docs/architecture.md](docs/architecture.md) — structure of the codebase and
  the constraints that govern it
- [docs/adding-a-source.md](docs/adding-a-source.md) — integrating an additional
  source
- [CONTRIBUTING.md](CONTRIBUTING.md) — conventions and invariants
- [docs/identity-standard.md](docs/identity-standard.md) — how stable
  identifiers (idempotency keys, asset and report ids) are derived
- `scripts/` — checks the packaged schemas against the published UzCORE release

`connector preflight` is the gate that matters before deploying an adapter
change: it collects one cycle against **copies** of the real databases and
requires `enqueued=0`, proving no idempotency key moved.

## 13. Licence

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Use of this software is subject to that licence, including its disclaimer of
warranty (Section 7) and limitation of liability (Section 8). See also
[Section 2](#2-scope-status-and-disclaimer).
