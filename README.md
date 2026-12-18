# sentinel-cfg

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![CI](https://github.com/Jpiecks/sentinel-cfg/actions/workflows/ci.yml/badge.svg)](https://github.com/Jpiecks/sentinel-cfg/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Showcase](https://img.shields.io/badge/showcase-live-72f5d8)](https://jpiecks.github.io/sentinel-cfg/)
[![Release](https://img.shields.io/github/v/release/Jpiecks/sentinel-cfg?color=72f5d8)](https://github.com/Jpiecks/sentinel-cfg/releases/tag/v1.0.0)

**Compliance-as-code for network device configurations: audit, diff, alert, and safely remediate.**

`sentinel-cfg` turns security baselines into versioned YAML rules and applies them to
Cisco IOS / IOS-XE / IOS-XR and Arista EOS running-configs. It works fully offline against
saved configs, or connects over SSH with Netmiko to collect, back up, audit, detect drift,
alert, and optionally push allowlisted fixes. Pipelines get clear exit codes; humans get
Rich tables plus JSON, Markdown, and SARIF reports.

<p align="center">
  <a href="https://jpiecks.github.io/sentinel-cfg/">
    <img src="docs/demo.svg" alt="Animated terminal demo: sentinel-cfg audits access-sw-01 (compliant) and core-rtr-01 (non-compliant), fails the gate with exit code 1, and writes JSON, Markdown and SARIF reports" width="880">
  </a>
</p>
<p align="center">
  <a href="https://jpiecks.github.io/sentinel-cfg/"><b>Live showcase →</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Jpiecks/sentinel-cfg/releases/tag/v1.0.0">Release v1.0.0</a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a>
</p>

---

## Features

- **Hierarchical, block-level parsing** - indentation-aware config tree with block scopes
  (`scope: '^line\\s+vty'`), `must_contain` / `must_not_contain` rules, and banner-safe
  global matching.
- **Per-device rule scoping** - restrict rules with `platform`, `role`, and `exclude`
  globs; non-matching devices get a visible `SKIP`, never a false finding.
- **Per-host overrides** - adjust a rule's pattern, severity, remediation or enablement
  for specific hosts without changing the rule ID (`configs/overrides.yaml`).
- **Expiring waivers** - accepted-risk exceptions with expiry dates, owners and reasons;
  expired waivers stop suppressing findings automatically (`configs/waivers.yaml`).
- **Config diff / drift detection** - compares each device's two most recent backups with
  line-ending-insensitive diffs and reports added/removed lines.
- **Discord and Telegram alerting** - HIGH-severity findings on failing hosts can notify
  Discord webhooks and/or a Telegram bot; tokens are redacted and alerting never crashes
  an audit.
- **Safe `--dry-run` / `--fix` auto-remediation** - default-deny allowlists per platform,
  destructive-command guard, placeholder detection, pre-change backups, and post-fix
  verification.
- **Offline demo mode** - audit bundled sample configs with no lab, no credentials, and
  no network access.
- **CI-ready reports** - JSON + Markdown + SARIF 2.1.0 (GitHub code scanning), stable exit
  codes, and a GitHub Actions workflow.

## Architecture

```text
 collect                  check                         report / act
 ───────                  ─────                         ────────────
 samples/*.cfg ──┐
                 ├──► ComplianceChecker ──► DeviceReport ──► Rich terminal
 SSH + Netmiko ──┘        ▲                    │
 (--live, parallel)       │                    ├──► JSON + Markdown + SARIF
                          │                    ├──► DriftDetector (previous backup)
     configs/rules.yaml ──┘                    ├──► Notifier ──► Discord / Telegram
     configs/waivers.yaml                      │                 (HIGH findings only)
     configs/overrides.yaml                    └──► Remediator ──► plan -> allowlist
     backups/<device>_<stamp>.cfg                                       -> push -> verify
                                                       (--fix, --dry-run preview)
```

| Module | Responsibility |
|--------|----------------|
| `src/parser.py` | Indentation-based config tree, banner handling |
| `src/checker.py` | Rule model, selectors, waivers, pure evaluation |
| `src/selectors.py` | Shared `platform` / `role` / `exclude` glob matching |
| `src/overrides.py` | Per-host rule parameter overrides |
| `src/waivers.py` | Time-boxed accepted-risk waivers |
| `src/collector.py` | Offline file source and live SSH collection (parallel) |
| `src/drift.py` | Backup comparison and drift detection |
| `src/reporter.py` | JSON, Markdown and SARIF 2.1.0 export |
| `src/notifier.py` | Discord webhook and Telegram bot alerts |
| `src/remediator.py` | Allowlist-gated, platform-aware remediation |
| `src/main.py` | CLI, Rich rendering, exit codes |

---

## Quick Start

### Offline Demo (no lab, no credentials)

```bash
git clone https://github.com/Jpiecks/sentinel-cfg.git
cd sentinel-cfg

python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
python -m src.main --offline samples/
```

`samples/` contains `access-sw-01` (compliant) and `core-rtr-01` (deliberately
non-compliant). The command exits `1` to demonstrate a failed compliance gate; exit `2`
means the tool itself hit a usage/config error. To generate reports as well:

```bash
python -m src.main --offline samples/ --report --sarif reports/audit.sarif
```

Prefer an installed command? From a clone, install in editable mode:

```bash
pip install -e ".[dev]"
sentinel-cfg --offline samples/
```

### Live Lab (SSH + Netmiko)

1. Copy the env template and fill in credentials. Never commit `.env`:

   ```bash
   cp .env.example .env
   ```

   ```dotenv
   NET_DEFAULT_USER=automation
   NET_DEFAULT_PASSWORD=change-me
   NET_DEFAULT_SECRET=            # only if the account needs `enable`
   DISCORD_WEBHOOK_URL=           # optional
   TELEGRAM_BOT_TOKEN=            # optional
   TELEGRAM_CHAT_ID=              # optional
   ```

2. Point `configs/inventory.yaml` at your devices (no secrets live in YAML):

   ```yaml
   devices:
     - name: core-rtr-01
       host: 192.0.2.1
       platform: cisco_ios
       role: core-router
       credential_profile: default
   ```

3. Run the audit:

   ```bash
   python -m src.main --live                          # collect, back up, audit
   python -m src.main --live --report --notify        # + JSON/MD + alerts
   python -m src.main --live --fix --dry-run          # preview safe fixes
   python -m src.main --live --fix                    # apply, verify, re-audit
   ```

`--live` collection and `--fix` run in parallel (`--workers N`, default `4`; use `1` for
strictly sequential). `--dry-run` performs no writes, writes no backups, and the fix
engine opens no connection.

### Sample CLI Output

```text
──────────────────────── sentinel-cfg · offline audit ────────────────────────
┌─  access-sw-01  COMPLIANT  ────────────────────────────────────────────────┐
│      Rule                              Severity  Result  Details          │
│ ✓    Telnet disabled                   HIGH      PASS    not present in 2  │
│      CISCO-TELNET-01                                     line vty block(s)│
│ ✓    NTP server configured             HIGH      PASS    found in <global> │
│      CISCO-NTP-01                                                         │
│ ✓    Enable secret set                 HIGH      PASS    found in <global> │
│      CISCO-ENABLE-SECRET-01                                               │
│ ✓    SSH version 2 only                HIGH      PASS    found in <global> │
│      CISCO-SSH-V2-01                                                      │
│ ✓    Password encryption service       MEDIUM    PASS    found in <global> │
│      enabled                                                              │
│      CISCO-PWD-ENCRYPT-01                                                 │
│ ·    Telnet server disabled (IOS XR)   HIGH      SKIP    not applicable    │
│      CISCO-XR-TELNET-01                                  (platform unknown)│
└─ score 100%  (5/5 rules passed, weighted 100%)  1 skipped ────────────────┘
┌─  core-rtr-01  NON-COMPLIANT (4 high)  ────────────────────────────────────┐
│      Rule                              Severity  Result  Details          │
│ ✗    Telnet disabled                   HIGH      FAIL    found in line vty │
│      CISCO-TELNET-01                                     0 4              │
│ ✗    NTP server configured             HIGH      FAIL    missing in       │
│      CISCO-NTP-01                                        top-level        │
│ ✗    Enable secret set                 HIGH      FAIL    missing in       │
│      CISCO-ENABLE-SECRET-01                              top-level        │
│ ✗    SSH version 2 only                HIGH      FAIL    missing in       │
│      CISCO-SSH-V2-01                                     top-level        │
│ ✗    Password encryption service       MEDIUM    FAIL    missing in       │
│      enabled                                             top-level        │
│      CISCO-PWD-ENCRYPT-01                                                 │
└─ score 0%  (0/5 rules passed, weighted 0%)  1 skipped ────────────────────┘
┌─ Audit summary ────────────────────────────────────────────────────────────┐
│ Devices: 1/2 compliant   Rules: 5 passed / 5 failed / 2 skipped           │
│ Scores: 50% (weighted 50%)                                                 │
│ Gate (--fail-on HIGH): FAILED - blocking findings present                 │
└────────────────────────────────────────────────────────────────────────────┘
```

Expected: exit code `1` with 4 HIGH and 1 MEDIUM finding on `core-rtr-01`, and a
remediation plan (including the manual-only `<TYPE9_HASH>` command).

Quiet mode for CI logs:

```text
$ python -m src.main --offline samples/ --quiet
1/2 compliant · 5/10 rules passed (2 skipped) · 50%
```

---

## CLI Reference

| Flag | Meaning |
|------|---------|
| `--offline DIR` | Audit `*.cfg`, `*.conf`, `*.txt` in `DIR` (non-recursive, no network) |
| `--live` | Collect configs over SSH with Netmiko, back up, then audit |
| `--inventory FILE` | Inventory YAML (default `configs/inventory.yaml`); narrows offline audits too |
| `--rules FILE` | Compliance rules YAML (default `configs/compliance_rules.yaml`) |
| `--waivers FILE` | Time-boxed waivers (default `configs/waivers.yaml` when present) |
| `--overrides FILE` | Per-host overrides (default `configs/overrides.yaml` when present) |
| `--report [PATH]` | Write JSON + Markdown into `PATH` (default `reports/`) |
| `--sarif [PATH]` | Write SARIF 2.1.0 (default `reports/audit_<stamp>.sarif`) |
| `--notify` | Send Discord/Telegram alerts for HIGH findings on a device |
| `--fix` | Push allowlisted remediation (requires `--live`) |
| `--dry-run` | No backups (`--live`); preview fixes without pushing (`--fix`) |
| `--no-diff` | Skip drift comparison |
| `--backup-dir DIR` | Backup directory for drift and history (default `backups/`) |
| `--command CMD` | Override the per-platform config command |
| `--timeout SECONDS` | Per-device SSH/read timeout (default `30`) |
| `--workers N` | Parallel SSH sessions for `--live` / `--fix` (default `4`) |
| `-v / --verbose` | Show evidence for passing rules too |
| `-q / --quiet` | One summary line |
| `--fail-on {HIGH,MEDIUM,LOW}` | Lowest severity that makes the exit code non-zero |
| `--no-color` | Disable ANSI colour (also honours `NO_COLOR`) |
| `--version` | Print the version and exit |

**Exit codes:** `0` compliant / below gate, `1` blocking findings, `2` usage, configuration,
or collection error.

## Reports

- `reports/audit_<YYYYMMDD_HHMMSS>.json` - schema-versioned machine-readable report with
  findings, evidence, remediation, collection failures, drift, waivers and exit code.
- `reports/audit_<YYYYMMDD_HHMMSS>.md` - human report with tables, fenced commands, waived
  findings, expired-waiver warnings and applied overrides.
- `reports/audit_<YYYYMMDD_HHMMSS>.sarif` (or `--sarif PATH`) - SARIF 2.1.0 for GitHub code
  scanning. Failures map to `error`/`warning`/`note`; waived findings carry an external
  `accepted` suppression; each result has a stable `partialFingerprints` entry.

Reports are git-ignored and never overwritten: two runs in the same second get a `-1`
suffix.

## Rules, Scoping and Waivers

```yaml
# configs/compliance_rules.yaml
rules:
  - id: CISCO-TELNET-01
    name: Telnet disabled
    description: VTY lines must never accept telnet.
    severity: HIGH
    type: must_not_contain
    pattern: '^\s*transport\s+input\s+[^\n]*\btelnet\b'
    scope: '^line\s+vty'          # evaluate inside matching blocks only
    require_block: true           # missing block is a FAIL
    platform: cisco_ios, cisco_xe # glob(s) or list; omit for all platforms
    role: access-*                # optional role glob
    exclude: lab-*                # optional exclusion globs
    remediation:
      - configure terminal
      - line vty 0 15
      - transport input ssh
      - end
      - write memory
```

- `scope: global` restricts matching to top-level (indent 0) lines.
- Skipped rules are visible but excluded from scoring, alerts and remediation; a device
  with no applicable rules reports `NO APPLICABLE RULES`.
- **Waivers** (`configs/waivers.yaml`) only convert an already-failing result into
  `WAIVED`. They are excluded from the gate, alerts, remediation and scoring denominator.
  Once `expires` passes, the finding returns and the CLI/report warns about the expired
  waiver. Rule/device values are case-insensitive globs; optional `platform`/`role`
  narrow them.
- **Overrides** (`configs/overrides.yaml`) change parameters (`severity`, `pattern`,
  `type`, `expects`, `scope`, `require_block`, `remediation`) or set `enabled: false` for
  devices matching a glob. Overrides apply in file order; later fields win; the rule ID
  never changes.

## Alerting

`--notify` sends alerts only when a device fails at least one HIGH-severity rule:

| Channel | Environment variables |
|---------|-----------------------|
| Discord | `DISCORD_WEBHOOK_URL` |
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |

Configure either or both. Messages include the per-device findings, evidence, remediation
commands, collection failures and drift summary. Delivery failures are reported as
`alert: failed` but never change the audit's exit code. Webhook URLs and bot tokens are
scrubbed from all error messages, and Discord mentions are disabled.

## Safe Auto-Remediation

Rules carry the exact CLI commands that fix them, but `--fix` is **default-deny**:

1. **Placeholder guard** - commands containing `<...>` (for example `enable secret 9
   <TYPE9_HASH>`) are marked `MANUAL` and never pushed.
2. **Platform allowlist** - each command must match a known-safe set for the device's
   platform: Cisco IOS/IOS-XE, Cisco IOS-XR (with `configure` / `commit`), or Arista EOS
   (`management ssh`, `no management telnet`, ...). Unknown platforms fall back to the IOS
   list.
3. **Destructive guard** - `reload`, `erase`, `no username`, `shutdown` and similar are
   refused on every platform.
4. **All-or-nothing blocks** - one rejected command rejects that rule's entire block.
5. **Backup, verify, re-audit** - a pre-change backup is written, changes are verified by
   re-reading the config, and the audit is re-run so reports reflect post-fix state.

Always run `--fix --dry-run` first; it prints the exact per-device commands and performs
no writes.

## Security Notice

- **Never commit `.env`.** It holds device credentials, webhook URLs and Telegram bot
  tokens. `.gitignore` excludes `.env`, `backups/*` and `reports/*`; keep it that way.
  Use `.env.example` as the template and prefer real CI/OS env vars in automation.
- **Use a dedicated least-privilege automation account** and confirm out-of-band access
  before any real `--fix` run. The allowlist prevents arbitrary YAML from running, but a
  plausible-looking change (for example shutting yourself out of VTY lines) can still
  lock you out.
- **Backups and reports are sensitive** - they contain configs, password hashes and
  topology details. Treat `backups/`, `reports/` and `.env` as confidential.
- **Webhook URLs and bot tokens are bearer credentials.** Rotate them if leaked; the tool
  redacts them from errors and never prints them in reprs.
- This is an auditing assistant, not a compliance certification. Regex-based checks can
  miss semantic issues; review findings and test rules against your own configs.

## CI and Testing

`.github/workflows/ci.yml` runs on every push and pull request:

- **Lint** - `ruff check .` (pinned version).
- **Tests** - `pytest` on Python 3.12 and 3.13, plus the mocked-SSH verification scripts.
- **Offline audit gate** - runs `sentinel-cfg` against `samples/`, asserts exit `1`
  (expected findings), validates the generated SARIF, and uploads report artifacts.

```bash
python -m ruff check .
python -m pytest tests -q
python tests/test_live_mock.py
python tests/drive_live_cli.py
python -m src.main --offline samples/ --quiet
```

No test requires a network device or real credentials; test fixtures use throwaway env
values and block `.env` loading.

## Limitations

- Config hierarchy is inferred from indentation; unindented exports degrade to flat
  matching. Regex rules are line-oriented and do not model device semantics.
- SARIF locations point to line 1 of the config artifact (or `device/<name>.cfg` for live
  audits); evidence and remediation live in result `properties`.
- Parallelism is a bounded thread pool (one SSH session per worker); there is no retry
  backoff or proxy/jump-host support beyond Netmiko's defaults.
- Remediation covers common IOS/IOS-XE, IOS-XR and Arista EOS lines only; everything else
  is safely rejected as manual. Aruba, NX-OS and JunOS command sets are not included.

## License

MIT - see [LICENSE](LICENSE).
