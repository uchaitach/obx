<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-light.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-dark.svg" />
  <img src="docs/assets/logo-dark.svg" alt="obx logo" width="88" />
</picture>

# obx

**Lightweight OceanBase Jumpbox Operations Workbench**

[![Release](https://img.shields.io/github/v/tag/uchaitach/obx?label=version&sort=semver&style=flat-square&color=38BDF8&labelColor=0F172A)](https://github.com/uchaitach/obx/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/uchaitach/obx/ci.yml?branch=main&label=CI&style=flat-square&labelColor=0F172A)](https://github.com/uchaitach/obx/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&logo=go&logoColor=white&labelColor=0F172A)](go.mod)
[![Zero CGO](https://img.shields.io/badge/CGO-0%20(Static)-22C55E?style=flat-square&labelColor=0F172A)](#quick-start)
[![OceanBase](https://img.shields.io/badge/OceanBase-2.x%20%7C%203.x%20%7C%204.x-64748B?style=flat-square&labelColor=0F172A)](#key-capabilities)
[![MIT License](https://img.shields.io/badge/license-MIT-22C55E?style=flat-square&labelColor=0F172A)](LICENSE)

[简体中文](README.md) · English · [Quick Start](#quick-start) · [Key Capabilities](#key-capabilities) · [Architecture](#architecture) · [CLI Reference](#cli-reference) · [Design Doc (zh-CN)](docs/DESIGN.md)

</div>

<br />

**`obx` / `obxd`** uses a dual-process isolation architecture combining an unprivileged CLI/TUI client (`obx`) and a privileged local daemon (`obxd`), statically compiled in pure Go with zero CGO dependencies. It closes the last-mile gap on OceanBase jumpboxes—delivering **standardized tenant provisioning, role-scoped passwordless connections, baseline drift inspection, and quota-guarded data transfer**—as a single security boundary that isolates high-privilege credentials and destructive operations.

| Runtime Dependencies | Credential Security | Compatibility | Interactive-First |
| :---: | :---: | :---: | :---: |
| **0**<br><sub>`CGO_ENABLED=0` static build · No OCI required</sub> | **Zero-Plaintext**<br><sub>`SO_PEERCRED` · AES-256-GCM · Anonymous fd wipe</sub> | **OB 2.x ~ 4.x**<br><sub>Transparent MySQL + Oracle dual-mode routing</sub> | **Run `obx`**<br><sub>Role-scoped TUI · Zero flags to memorize · CLI echo</sub> |

<p align="center">
  <img src="docs/assets/terminal-preview.svg" alt="obx role-scoped interactive workbench, fuzzy passwordless connect, and 30s burn-after-reading modal preview" width="100%" />
</p>

> [!NOTE]
> All `obx` subcommands, flags, and configuration keys use standard English CLI syntax. Interactive TUI prompts, architecture diagram labels, and the full design specification ([docs/DESIGN.md](docs/DESIGN.md)) are currently maintained in Simplified Chinese.

## Quick Start

### Prebuilt Offline Bundle (Linux x86_64)

Download `obx-<version>-linux-amd64.tar.gz` and its `.sha256` checksum from [GitHub Releases](https://github.com/uchaitach/obx/releases):

```bash
sha256sum -c obx-<version>-linux-amd64.tar.gz.sha256
tar -xzf obx-<version>-linux-amd64.tar.gz
```

Run the guided installer as `root` on the target jumpbox to install binaries, create the unprivileged `_obxrunner` account, initialize the master key and config, and start the `systemd` unit:

```bash
./obx init --env prod   # Production jumpbox
# or
./obx init --env test   # Test / staging jumpbox
```

### Daily Usage: Just Run `obx` (Recommended)

In day-to-day operations, you do not need to memorize `obclient`/`obdumper` options or long CLI flags—run `obx` directly to open your role-scoped interactive workbench:

```bash
obx           # Launch the role-tailored interactive workbench (1-9 / arrow keys, select-instead-of-type, Esc to step back)
obx tenant    # Any subcommand group (onboard / baseline / dump / etc.) also opens its interactive menu directly
```

After each interactive action, `obx` prints a sanitized `> 等效 CLI: ...` command hint so interactive workflows can be turned into repeatable scripts effortlessly.

> [!TIP]
> On legacy SSH clients or web bastion terminals, pass `obx --ui shell` or set `OBX_UI=shell` to fall back to a numbered paginated Shell menu. On production jumpboxes, mounting `/proc` with `hidepid=2` is recommended to hide subprocess command lines across OS users.

<details>
<summary>More deployment options (build from source, cross-compile, and atomic upgrade)</summary>

Requires Go 1.25+:

```bash
git clone git@github.com:uchaitach/obx.git
cd obx

# Build native binaries for the current platform (bin/obx, bin/obxd)
make build

# Cross-compile static linux/amd64 binaries (CGO_ENABLED=0)
make build-linux

# Build the linux/amd64 offline tarball and SHA256 checksum
make package-linux
```

To upgrade an existing jumpbox deployment without downtime risk (auto-backs up the SQLite metadata DB, swaps binaries atomically, verifies daemon health, and rolls back on failure):

```bash
obx upgrade --from /path/to/unpacked-dir
```

</details>

## Key Capabilities

| Area | Common Jumpbox Pain Points | How `obx` Solves It |
| :--- | :--- | :--- |
| **Security & Credential Vault** | Plaintext passwords in scripts or leftover `my.cnf`; coarse access control | `UDS + SO_PEERCRED` kernel auth with 3-tier OS RBAC (`admin` / `operator` / `viewer`); AES-256-GCM Vault + `obx key rotate`; `_obxrunner` isolation with anonymous `/dev/fd/3` wipe on first packet |
| **Zero-CGO Dual-Mode Access** | Oracle tenants often require heavy Oracle Instant Client packages | Supports OceanBase 2.x / 3.x / 4.x; MySQL mode uses `go-sql-driver/mysql`, Oracle mode transparently routes through local `obclient -B --quick` (`CGO_ENABLED=0`) |
| **Onboarding & Provisioning** | Legacy tenant accounts scattered in docs; inconsistent tenant initialization | Dual-slot OCP OpenAPI discovery; 3-layer fileless onboarding (`obx onboard`); standardized tenant creation with 4-guard resume safety; cluster/tenant parameter baseline diff & controlled dynamic remediation |
| **Guarded Dual-Engine Transfer** | Complex `obdumper`/`obloader` flags; risk of disk exhaustion or destructive overwrites | Pure Go WYSIWYG quick export + multi-version `obdumper`/`obloader` routing; dual preflight checks + 1.5s disk-watermark watchdog; permanently blocks destructive overwrite flags |
| **Physical Env Isolation** | Shared jumpbox scripts causing prod/test mix-ups without read-only guards | Separate `prod` / `test` deployments with zero shared state; red `[PROD]` banners; enforced read-only & weak-read for `viewer` and default weak-read for `readonly` accounts in `prod` |

> [!IMPORTANT]
> `obx` focuses on jumpbox-side **standardized delivery, passwordless access, baseline inspection, and general-purpose data transfer**. It complements rather than replaces OCP (cluster lifecycle, backup/restore, monitoring), ODC (web SQL IDE), or OMS (real-time replication).

## Architecture

The system follows a six-layer horizontal architecture flanked by two cross-cutting governance pillars: `obx` (`0755` unprivileged client) communicates with `obxd` (`root` daemon) over a Unix Domain Socket authenticated by kernel `SO_PEERCRED`, while all database traffic flows through `ob.OpenSession` and the `_obxrunner` sandbox.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-layered-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-layered.svg" />
    <img src="docs/assets/architecture-layered.svg" alt="obx / obxd Layered System Architecture (zh-CN labels)" width="100%" />
  </picture>
</p>

| Component | Privilege Identity | Responsibilities |
| :--- | :--- | :--- |
| **`obx`** | Regular OS user (`0755`) | Cobra CLI entry, Bubble Tea Inline TUI, `fzf` + Frecency tenant fuzzy finder, 30s Alternate-Screen secret reveal, and PTY bridge |
| **`obxd`** | `root` systemd service (`0700`) | `SO_PEERCRED` auth, Vault passphrase gates, concurrency & auth-cooldown guards (`obx guard`), OCP sync, baseline engine, transfer scheduler, and `audit_logs` |
| **`_obxrunner`** | Unprivileged `nologin` user | Runs interactive `obclient`, Oracle batch pipelines, and `obdumper`/`obloader` jobs with adaptive staging across `0700` user home directories |
| **`obx.db` + `master.key`** | `root`-only (`0750` / `0400`) | Local SQLite WAL single source of truth (18 tables) with detached master key; runtime policies hot-reloaded via `meta_kv` |

## CLI Reference

Interactive mode (`obx` or bare subcommand groups like `obx tenant` / `obx dump`) is recommended for daily work; full flags and `--non-interactive` mode are available below for direct shortcuts and automation:

Tenants are displayed as `tenant#cluster`, for example `obx conn 't_pay#ob_test_02'`. Tenant target arguments and typed confirmations also accept `ob_test_02/t_pay`.

| Frequent Command | Description | Allowed Roles |
| :--- | :--- | :--- |
| `obx [--ui auto\|tui\|shell]` | Launch the role-tailored interactive workbench (Inline TUI or pure Shell mode) | All roles |
| `obx conn [tenant#cluster] [-u role_or_user]` | Passwordless interactive DB session with fuzzy search and duplicate-name prompt | All roles |
| `obx exec <tenant#cluster> (-e sql \| -f file) [-o out]` | Run ad-hoc SQL or script files with `.xlsx`/`.csv`/`.sql`/`.md`/`.json` export | All roles (scoped by DB account) |
| `obx dump [tenant#cluster] [flags]` | Safe data/DDL export via pure Go quick export or `obdumper` | All roles (quota & weak-read enforced) |
| `obx load [tenant#cluster] [flags]` | Safe data/DDL import with `--remap-table` and typed target confirmation | `prod`: `admin`; `test`: `admin`/`operator` |
| `obx task [list \| logs \| cancel]` | Inspect transfer task progress/logs and cancel active jobs | All roles |

<details>
<summary>Full DBA & platform administration commands (tenants, onboarding, baselines, OCP, vault, guards, and audit)</summary>

| Command | Description | Allowed Roles |
| :--- | :--- | :--- |
| `obx tenant [list \| reconcile \| create \| resume \| close-job \| delete \| set-workload]` | List tenants (including missing filter), reconcile renames/deletions, standardize provisioning via OCP, resume jobs, set workload, or remove local records | Default list: all roles. Missing-tenant view, reconciliation, and mutations: `admin` |
| `obx onboard [pool \| rescan \| coverage \| run \| add-account \| scan \| apply]` | 3-layer fileless legacy tenant discovery, 5-role candidate pools, and progressive onboarding | `admin` |
| `obx filter [list \| add \| enable \| disable \| delete \| reset \| role \| reconcile]` | Manage global filter/role-matching rules online and reconcile existing inventory | `admin` |
| `obx baseline [list \| diff \| import \| export \| template \| delete]` | Manage cluster/tenant parameter baselines, Excel/CSV/SQL import-export, and drift remediation | `admin` |
| `obx template [roles \| validate]` | Manage DB-backed role templates (with per-role preset passwords) and zero-plaintext validation | `admin` |
| `obx ocp [add \| edit \| test \| sync \| list \| delete]` | Configure OCP endpoints, test read/write credentials, and sync selected clusters | `admin` |
| `obx cluster [add \| list \| set-endpoint \| set-sys \| probe-sys \| delete]` | Manage clusters, endpoint overrides, `sys` credential probing, and safe local removal | `admin` |
| `obx tool [register \| list \| check]` | Register and health-check multi-version `ob-loader-dumper` and `obclient` binaries | `admin` |
| `obx secret [reveal \| preset \| policy \| reset-passphrase]` | 30s burn-after-reading secret reveal, preset password pools, Vault gates, and offline reset | `admin` |
| `obx key rotate` | Online atomic `master.key` re-encryption rotation | `admin` |
| `obx guard [status \| policy \| unlock]` | Inspect active connection/transfer slots & cooldown circuit breakers, tune limits, or unlock | `admin` |
| `obx transfer-policy [show \| set \| reset]` | View and hot-update export root restrictions, disk watermarks, and role quotas | `show`: all roles; `set`/`reset`: `admin` |
| `obx audit [list]` | Query append-only operation audit logs filtered by action | `admin` |
| `obx init [--env prod\|test]` | Guided one-stop jumpbox environment initialization | `admin` |
| `obx upgrade \| update [--from dir]` | Atomic zero-downtime upgrade of `obx`/`obxd` with automatic DB backup and rollback | `admin` |

</details>

## Development & Verification

```bash
# Run pure Go unit tests (zero CGO)
CGO_ENABLED=0 go test ./...

# Run the 3-container Docker offline E2E simulation suite
make lab-e2e

# Tear down lab containers and networks
make lab-down
```

A Charm `vhs` recording template is available at [docs/assets/demo.tape](docs/assets/demo.tape) if you wish to record terminal demos locally.

## Related Documentation

- [Architecture & Detailed Design (zh-CN)](docs/DESIGN.md)
- [Example Jumpbox Config](configs/config.example.yaml)
- [systemd Service Unit](deploy/obxd.service)

## License

Released under the [MIT License](LICENSE).
