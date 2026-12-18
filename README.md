# net-compliance-bot

Audits Cisco IOS (and friends) running-configs against YAML-defined security rules,
then reports, diffs, alerts, and — only when you ask it to — fixes what it can prove is safe to fix.

```
┌───────────────────────────────────────────────────────────────────────────┐
│  collect              check                 report             act        │
├───────────────────────────────────────────────────────────────────────────┤
│  samples/*.cfg ──┐                                                        │
│                  ├─► ComplianceChecker ──► DeviceReport ──► Rich panels   │
│  SSH + Netmiko ──┘        ▲                    │              + JSON/MD   │
│  (--live)                 │                    │              report      │
│      │         configs/compliance_rules.yaml  │                           │
│      │              .yaml (rules as data)     ├─► DriftDetector ─► diff   │
│      ▼                    │                   │                           │
│  backups/<device>_<stamp>.cfg ◄───────────────┤                           │
│      │                                        ├─► Notifier ─────► Discord │
│      └──────────── previous backup ───────────┘   (HIGH findings only)    │
│                                                                           │
│  remediation: plan ─► allowlist ─► push ─► verify (--fix)                 │
└───────────────────────────────────────────────────────────────────────────┘
```

Every step is one module, and every module is testable without a network:

| Module | Responsibility |
|--------|----------------|
| `src/parser.py` | hierarchical config tree: blocks from indentation, banner-safe |
| `src/checker.py` | rule model + evaluation. Pure: text in, typed results out |
| `src/selectors.py` | `platform`/`role`/`exclude` glob selector shared by rules and waivers |
| `src/waivers.py` | time-boxed accepted-risk waivers loaded from `configs/waivers.yaml` |
| `src/overrides.py` | per-host rule parameter overrides from `configs/overrides.yaml` |
| `src/collector.py` | offline file source + live SSH collection (parallel workers), credentials, backups |
| `src/drift.py` | `difflib` comparison between a device's two most recent backups |
| `src/reporter.py` | JSON + Markdown export into `reports/`, plus SARIF 2.1.0 |
| `src/notifier.py` | Discord webhook alerts, HIGH severity only |
| `src/remediator.py` | platform-aware allowlist-gated `send_config_set()` pushes with verification |
| `src/main.py` | argparse CLI, Rich rendering, exit codes |

## Quick start

### Offline demo (no lab, no credentials)

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # macOS / Linux

pip install -r requirements.txt
python -m src.main --offline samples --report
```

`samples/` holds two mock configs: `access-sw-01` is fully compliant, `core-rtr-01`
deliberately breaks five rules. Nothing touches the network in this mode.

### Live lab (real devices over SSH)

1. Copy the env template and fill in the login:

   ```bash
   cp .env.example .env
   ```

   ```dotenv
   NET_DEFAULT_USER=automation
   NET_DEFAULT_PASSWORD=change-me
   NET_DEFAULT_SECRET=            # only if the account needs `enable`
   DISCORD_WEBHOOK_URL=           # optional, for --notify
   ```

2. Point `configs/inventory.yaml` at your devices (no secrets live there):

   ```yaml
   devices:
     - name: core-rtr-01
       host: 192.0.2.1
       platform: cisco_ios
       credential_profile: default
   ```

3. Run it:

   ```bash
   python -m src.main --live                       # collect, audit, back up
   python -m src.main --live --report --notify     # + files and a Discord alert
   python -m src.main --live --fix --dry-run       # show what a fix would change
   python -m src.main --live --fix                 # apply the safe subset
   ```

## Sample output

`python -m src.main --offline samples` on the bundled configs:

```
───────────── net-compliance-bot · offline audit ─────────────
┌─  access-sw-01  COMPLIANT  ─────────────────────────────────┐
│      Rule                 Severity  Result  Details         │
│ ✓    Telnet disabled      HIGH      PASS    not present     │
│      CISCO-TELNET-01                                        │
│ ✓    NTP server configured  HIGH    PASS    found `ntp server 192.0.2.10`
│ ✓    Enable secret set      HIGH    PASS    found `enable secret 9 $9$…`
│ ✓    SSH version 2 only     HIGH    PASS    found `ip ssh version 2`
│ ✓    Password encryption…   MEDIUM  PASS    found `service password-encryption`
└─ score 100%  (5/5 rules passed, weighted 100%) ─────────────┘
┌─  core-rtr-01  NON-COMPLIANT (4 high)  ─────────────────────┐
│ ✗    Telnet disabled        HIGH    FAIL    found `transport input telnet`
│ ✗    NTP server configured  HIGH    FAIL    no matching line (expected ntp server <ip>)
│ ✗    Enable secret set      HIGH    FAIL    no matching line (expected enable secret <hash>)
│ ✗    SSH version 2 only     HIGH    FAIL    no matching line (expected ip ssh version 2)
│ ✗    Password encryption…   MEDIUM  FAIL    no matching line (expected service password-encryption)
└─ score 0%  (0/5 rules passed, weighted 0%) ─────────────────┘
┌─ Audit summary ─────────────────────────────────────────────┐
│ Devices: 1/2 compliant   Rules: 5 passed / 5 failed / 2 skipped   Scores: 50% (weighted 50%)
│ Gate (--fail-on HIGH): FAILED — blocking findings present
└─────────────────────────────────────────────────────────────┘

Remediation plan
core-rtr-01 · HIGH · Telnet disabled (CISCO-TELNET-01)
  ▸ configure terminal
  ▸ line vty 0 15
  ▸ transport input ssh
```

With `--report` the same run also writes `reports/audit_<stamp>.json` and `.md`,
and prints a summary of the drift a previous backup revealed.

## CLI

| Flag | Meaning |
|------|---------|
| `--offline DIR` | audit `*.cfg`, `*.conf`, `*.txt` in `DIR` (non-recursive) |
| `--live` | collect over SSH with Netmiko, back up, then audit |
| `--inventory FILE` | inventory path; with `--offline` it narrows the audit to those device names |
| `--rules FILE` | alternative rules file |
| `--waivers FILE` | waiver file (default `configs/waivers.yaml` when present; an explicit path must exist) |
| `--overrides FILE` | per-host override file (default `configs/overrides.yaml` when present; an explicit path must exist) |
| `--backup-dir DIR` | backup/report input directory for drift (default `backups/`) |
| `--command CMD` | override the per-platform config command |
| `--report [PATH]` | write JSON + Markdown into `PATH` (default `reports/`); a `.json`/`.md` path writes one format |
| `--sarif [PATH]` | write SARIF 2.1.0 for GitHub code scanning (default `reports/audit_<stamp>.sarif`) |
| `--notify` | Discord alert when a device fails a HIGH rule (`DISCORD_WEBHOOK_URL`) |
| `--fix` | push allowlisted remediation (needs `--live`) |
| `--dry-run` | write no backups (`--live`) and print, not push, fixes (`--fix`) |
| `--no-diff` | skip drift comparison |
| `--timeout SECONDS` | per-device SSH/read timeout (default 30) |
| `--workers N` | parallel SSH sessions for `--live` and `--fix` (default 4; `1` = sequential) |
| `-v/--verbose` | show evidence for passing rules too |
| `-q/--quiet` | one summary line (CI logs) |
| `--fail-on {HIGH,MEDIUM,LOW}` | lowest severity that makes the exit non-zero |
| `--no-color` | disable ANSI colour (also honours `NO_COLOR`) |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | nothing at or above `--fail-on` |
| `1` | blocking findings |
| `2` | usage / rules / inventory error, nothing collectable, or `--fix` without `--live` |

## Reports

`--report` writes two files per run:

* `reports/audit_<YYYYMMDD_HHMMSS>.json` — schema-versioned, machine-readable:
  per-device findings with regex, evidence and remediation commands, plus
  collection failures, drift and the computed exit code.
* `reports/audit_<YYYYMMDD_HHMMSS>.md` — the same content as a human report with
  summary tables, per-finding sections and fenced copy-paste command blocks.

Reports are git-ignored and never overwritten: two runs inside the same second get
a `-1` suffix. Findings whose remediation contains a `<PLACEHOLDER>` are listed in
a **Manual fixes required** section, because no tool should invent an enable hash.
Waived findings get their own **Waived findings** section (rule, waiver id, expiry,
reason), and expired waivers are listed under **Expired waivers** so a forgotten
exception is visible instead of silently reused. Applied per-host rule overrides
are listed under **Rule overrides applied** so a host that is judged differently
is never a silent exception.

### SARIF for GitHub code scanning

`--sarif` (or `--sarif PATH`) writes a SARIF 2.1.0 document with one run:

* every failing rule result becomes a SARIF `result` (`ruleId`, `ruleIndex`,
  `level` `error`/`warning`/`note` from HIGH/MEDIUM/LOW), with the device in
  `message`, the config file (or `device/<name>.cfg` for live audits) as
  `artifactLocation.uri`, and evidence / remediation / override ids in
  `properties`;
* waived findings are still emitted, but carry an external `accepted`
  suppression with the waiver id, expiry and reason, so code scanning shows
  the accepted risk instead of hiding it;
* `partialFingerprints` is a stable hash of rule id + device, so GitHub tracks
  the same alert across runs;
* run-level `properties` carries the audit summary, `fail_on`, exit code and
  mode. The document contains ASCII-safe JSON and is written with the same
  stamped, no-overwrite naming as the JSON/Markdown report.

Upload it in a workflow with `github/codeql-action/upload-sarif@v3` and
`sarif_file:` pointing at the generated file.

## Configuration drift

When a device has two or more backups, the newest is diffed against the one before
it with `difflib`. Timestamps in the filename sort chronologically, so "previous"
and "latest" never depend on filesystem mtime. Line-ending and trailing-whitespace
noise is normalised away, so a CRLF change is not reported as drift.

```
┌─ Config drift ──────────────────────────────────────────────┐
│ +2 added / -2 removed lines across 1 device(s)              │
│ core-rtr-01 since 20261201_090000 +2 -2                     │
│   - ip ssh version 1                                        │
│   -  transport input telnet                                 │
│   + ip ssh version 2                                        │
│   +  transport input ssh                                    │
└─ latest backup vs the one before it ────────────────────────┘
```

Devices with only one backup are reported as "not enough history" rather than
silently skipped. Run `--no-diff` to skip the comparison entirely.

## Alerting

`--notify` sends one Discord message when a device fails at least one HIGH
severity rule, and skips silently otherwise (`DISCORD_WEBHOOK_URL` unset, blank,
or not a Discord webhook). The payload is one embed per affected device with a
field per finding, the evidence line, and the fix commands; a warning embed is
added for unreachable devices and for drifted configs.

Delivery never changes the audit's outcome: an HTTP error, timeout or bad URL is
reported as `alert: FAILED` and the run still exits on the compliance gate. The
webhook URL and token are redacted from every error message, and mentions are
disabled so a device name cannot ping a whole server.

## Auto-remediation (`--fix`)

`--fix` pushes the `remediation:` block of failing rules back to the device with
`send_config_set()`, then saves the config and re-reads it to confirm the rule
now passes.

Because rules are data, remediation is **default-deny**:

1. **Placeholder** — `enable secret 9 <TYPE9_HASH>` needs a human value, so that
   rule is marked `MANUAL` and never pushed.
2. **Allowlist** — every remaining command must match the allowlist for the
   device's platform:
   * **Cisco IOS / IOS-XE** — `line vty`, `transport input ssh`, `ip ssh version 2`,
     `ntp server`, `service password-encryption`, `enable secret`, ...;
   * **Cisco IOS-XR** — `telnet ipv4/ipv6 server max-servers 0`, `ssh server v2`,
     `ntp server`, `service timestamps`, `username ... secret/password`.
     `configure`/`commit`/`end` are boilerplate; after the push the Remediator
     commits via Netmiko's `commit()` because IOS-XR never uses `save_config()`;
   * **Arista EOS** — the IOS-style line set plus `management ssh` and
     `no management telnet`.
   An unknown platform falls back to the IOS allowlist, so XR-only commands are
   rejected when the platform is unknown.
3. **Destructive guard** — `reload`, `erase`, `no username`, `shutdown` and
   friends are refused on every platform even if the allowlist is later widened.
4. **All-or-nothing** — one bad command rejects the whole rule's block, so a
   device can never be left half-configured.

Before pushing, a pre-change backup is written. `--fix --dry-run` prints the exact
commands per device and never opens an SSH session.

```
┌─ Auto-remediation ─────────────────────────────────────────┐
│ dry run — nothing was pushed; the commands are listed below │
│ core-rtr-01   DRY_RUN   6 command(s) would be pushed        │
│               · manual: CISCO-ENABLE-SECRET-01 — needs a    │
│                 value: enable secret 9 <TYPE9_HASH>         │
└────────────────────────────────────────────────────────────┘
```

After a real `--fix` the audit is re-run against the device, so the report and
the exit code describe the **post-fix** state.

### Parallelism (`--workers`)

`--live` collection and `--fix` both accept `--workers N` (default `4`; `1` is
strictly sequential). A bounded thread pool runs one SSH session per device;
results, backups, failures and the progress display keep the inventory order,
and one device failing never aborts the rest of the batch. `--dry-run` never
opens a session regardless of worker count. For large inventories keep `N`
modest (the device or TACACS may rate-limit concurrent logins).

## Waivers (accepted risk)

Sometimes a finding is known, accepted and scheduled for a later change window. A
waiver records that decision with an expiry date in `configs/waivers.yaml`:

```yaml
waivers:
  - id: WAIVER-0001
    rule: CISCO-ENABLE-SECRET-01   # rule id or glob (e.g. CISCO-*)
    device: core-rtr-01            # device name or glob; * or omitted = all
    platform: cisco_ios            # optional selector (same globs as rules)
    role: access-*                 # optional selector
    reason: "Legacy enable secret migration tracked in CHG-1042"
    expires: 2027-03-31            # YYYY-MM-DD, inclusive
    approved_by: Security Architecture
```

The shipped `configs/waivers.yaml` is an empty list; `--waivers FILE` points at an
alternative file (a missing or malformed explicit file exits `2`).

* A waiver only turns an **already failing** rule into `WAIVED`; it never makes a
  failing check pass silently. The terminal table shows `~`/`WAIVED` with the
  waiver id, expiry and reason, and reports list it under **Waived findings**.
* Waived results are **not** findings: they are excluded from `rules_failed`, the
  `--fail-on` exit gate, Discord alerts and `--fix` remediation, and from the
  scoring denominator (like `SKIP`).
* Once `expires` has passed the waiver **stops suppressing** anything, the finding
  returns, and the terminal/report warns **Expired waivers** until it is removed
  or renewed. Expiry is inclusive: a waiver dated today still applies today.
* Rule and device values are case-insensitive globs; `platform`/`role` narrow the
  waiver the same way rule selectors do. An unknown platform/role never matches
  a narrowed waiver, so an offline sample cannot hide behind a platform-specific
  exception.

## Per-host overrides

Sometimes a rule is right for the fleet but wrong for one host: a legacy device
needs a different pattern, a migration window lowers a severity, or a rule does
not make sense on one box. Editing the rule would weaken it everywhere, and a
waiver would hide the finding entirely. A **per-host override** changes only the
parameters of one rule for devices matching a name glob, in `configs/overrides.yaml`:

```yaml
overrides:
  - id: OV-0001
    rule: CISCO-NTP-01            # rule id or glob (CISCO-*)
    device: legacy-branch-*       # device name or glob (default: *)
    pattern: '^\s*ntp\s+server\s+(?!127\.127\.1\.1\b)\S+'
    expects: 'ntp server <ip>'
  - id: OV-0002
    rule: CISCO-PWD-ENCRYPT-01
    device: core-rtr-01
    enabled: false                # SKIP this rule on this host, with a reason
    severity: MEDIUM              # or lower/raise severity for this host
    remediation:                  # or supply different fix commands
      - configure terminal
      - service password-encryption
      - end
      - write memory
```

* Overridable fields: `enabled`, `severity`, `type`, `pattern`, `expects`,
  `scope`, `require_block`, `remediation`. The rule `id` never changes, so
  waivers, reports and exemptions keep pointing at the same rule; `platform`/
  `role`/exclude selectors stay on the rule itself.
* Rule and device patterns are case-insensitive globs (comma-separated or a
  list). Matching overrides apply in file order; later ones win for the fields
  they set, and the merged ids appear together (`OV-0001, OV-0002`).
* Validation is fail-fast: unknown keys, an override that matches no rule,
  bad regex/severity/type or duplicate override ids exit `2` before anything is
  audited.
* `enabled: false` turns the rule into `SKIP` with `disabled by override <id>`
  as the reason — visible, never a pass or finding. Overridden results carry the
  override id in the terminal table, JSON and Markdown.
* The shipped `configs/overrides.yaml` is an empty list; `--overrides FILE`
  selects another file (explicit missing/malformed file exits `2`).

## Rule schema

```yaml
rules:
  - id: CISCO-TELNET-01          # stable ID used in reports and gates
    name: Telnet disabled
    description: VTY lines must never accept telnet.
    severity: HIGH               # HIGH | MEDIUM | LOW
    type: must_not_contain       # must_contain | must_not_contain
    pattern: '^\s*transport\s+input\s+[^\n]*\btelnet\b'   # Python regex, re.MULTILINE
    scope: '^line\s+vty'         # optional: only inside matching blocks
    require_block: true          # optional: a missing block is a FAIL
    platform: cisco_ios          # optional: only on these platforms (glob, or list)
    role: access-*               # optional: only on devices with this role
    exclude: lab-*               # optional: never on matching platform/role
    expects: 'transport input ssh (no telnet)'            # optional failure hint
    remediation:
      - configure terminal
      - line vty 0 15
      - transport input ssh
      - end
      - write memory
```

### Scoping a rule to a block

Without `scope`, a rule matches anywhere in the file. That is wrong for commands
that only mean something inside a block: `transport input telnet` under
`line vty 0 4` is a violation, but the same text in an interface description is
not.

`scope` is a case-insensitive regex matched against block headers, and the rule
is then evaluated **inside each matching block's subtree**:

* `scope: '^line\s+vty'` — every vty block must satisfy the rule. `must_contain`
  fails if *any* matching block lacks the pattern; `must_not_contain` fails if
  *any* block has it. Findings name the block: `found in line vty 0 4`.
* `scope: global` — top-level lines only (indent 0), so an indented copy nested
  inside an unrelated block cannot satisfy a global requirement.
* `require_block: true` — the block itself is mandatory. Without it, a device
  with no matching block is "not applicable" and passes.

Blocks are derived from indentation, so the same rules work for anything that
emits indented children (IOS, IOS-XE, Arista EOS, Aruba). `banner` bodies are
consumed whole, so banner text that looks like configuration can never satisfy a
rule or invent a block.

### Scoping a rule to devices (`platform` / `role`)

Not every rule applies to every device. `platform` and `role` restrict a rule to
matching devices, and the device's platform/role come from `inventory.yaml`
(offline mode uses it too when `--inventory` is given; live mode always has it).

```yaml
- id: CISCO-XR-TELNET-01
  platform: cisco_xr             # glob, comma-separated, or list
  role: access-*                 # role glob (e.g. access-switch)
  exclude: lab-*                 # never run on these
  # ...
```

* Values are case-insensitive globs (`fnmatch`); omit or use `*` for all devices.
* A device that does not match gets a **SKIP** result for that rule. A skip is
  visible in the terminal table, JSON and Markdown, but is never counted as a
  pass, a finding, a gate failure or a remediation (`--fix` ignores it).
* A narrowed selector needs a **known** attribute. An offline sample audited
  without `--inventory` has no platform/role, so platform-targeted rules show
  as SKIP instead of a false finding; unrestricted rules still run. Pass
  `--inventory configs/inventory.yaml` to attach platform/role to `samples/*.cfg`
  by filename.
* If no rule applies to a device at all, the verdict is `NO APPLICABLE RULES`
  and the device is excluded from the compliant/audited counts.
* Only rules with a matching selector appear in `ComplianceChecker.applicable_rules()`
  (`Selector.applies()`, `Rule.applies_to()` are public helpers).

Shipped rules:

| ID | Rule | Severity | Type | Scope | Applies to |
|----|------|----------|------|-------|------------|
| `CISCO-TELNET-01` | Telnet disabled | HIGH | must_not_contain | `line vty` (required) | all devices |
| `CISCO-NTP-01` | NTP server configured | HIGH | must_contain | global | all devices |
| `CISCO-ENABLE-SECRET-01` | Enable secret set | HIGH | must_contain | global | all devices |
| `CISCO-SSH-V2-01` | SSH version 2 only | HIGH | must_contain | global | all devices |
| `CISCO-PWD-ENCRYPT-01` | Password encryption enabled | MEDIUM | must_contain | global | all devices |
| `CISCO-XR-TELNET-01` | Telnet server disabled (IOS XR) | HIGH | must_contain | global | `platform: cisco_xr` |

Rules are validated at load time — unknown severity/type, missing keys, duplicate
IDs, invalid regexes and bad selector types fail fast with exit `2`. Scoring is
both rule-count (`score`) and severity-weighted (HIGH=3, MEDIUM=2, LOW=1);
skipped rules are excluded from both bases.

## Security disclaimer

This tool logs into network devices and can change their configuration. Read this
before pointing it at anything real.

* **`.env` holds live credentials — never commit it.** `.gitignore` already
  excludes `.env`, `*.env` and `backups/*`/`reports/*`; keep it that way. Use
  `chmod 600 .env` on Unix, and prefer a dedicated least-privilege automation
  account over a personal one.
* `python-dotenv` loads `.env` with `override=False`, so real environment
  variables (a CI secret store, a vault, systemd `EnvironmentFile`) always win.
  In CI, inject secrets as environment variables instead of shipping a `.env`.
* Secrets never enter `inventory.yaml`, dataclass reprs, failure reports or the
  rendered alerts. Error text is scrubbed of the password and secret before it is
  printed.
* **Backups and configs are sensitive**: a running-config contains password
  hashes, SNMP communities and your entire topology. Treat `backups/` and
  `reports/` as confidential and git-ignore them (already configured).
* **`--fix` edits production.** Always run `--fix --dry-run` first and review the
  commands. The allowlist protects against arbitrary YAML, not against a
  *plausible-but-wrong* change: pushing `transport input ssh` to a vty line with
  no RSA keys configured will lock you out. Confirm out-of-band access.
* The Discord webhook URL is a bearer credential: anyone holding it can post to
  the channel. Rotate it if it leaks — the tool redacts it from all output.
* This is an auditing assistant, not a compliance certification. Rules are
  regex-based and line-oriented; see the limitations below.

## CI

`.github/workflows/ci.yml` runs on every push and pull request:

* **Lint** — `ruff check .` (pinned version) against the config in `pyproject.toml`.
* **Tests** — `pytest tests` on Python 3.12 and 3.13, plus the two scripted
  verifications `tests/test_live_mock.py` (29 checks) and `tests/drive_live_cli.py`.
* **Audit gate** — runs `python -m src.main --offline samples/ --report
  --sarif reports/audit.sarif`, asserts the exit code is `1` (findings reported
  on the deliberately broken sample), and validates that the SARIF file parses
  with results. Exit `2` fails the build, which is what catches a bad rules
  file or a crash. The report and SARIF from that run are uploaded as artifacts.

Locally:

```bash
python -m ruff check .
python -m pytest tests -q
python tests/test_live_mock.py
python tests/drive_live_cli.py
```

## Verifying without a lab

Nothing in the test suite needs a switch:

* `tests/test_live_mock.py` — 29 checks covering success, auth failure, timeout,
  refused connection, empty output, missing credentials, unsupported platform,
  backup naming, password redaction and `.env` precedence.
* `tests/test_reporting.py` — JSON schema, Markdown content, no-overwrite naming,
  diff semantics, drift history, and every Discord path (sent, skipped, failed,
  token redaction, payload limits).
* `tests/test_parser.py` — indentation tree, banner safety, block-scoped
  matching and top-level-only rules.
* `tests/test_scoping.py` — `platform`/`role`/`exclude` selector matching, SKIP
  being visible but never a pass/finding/remediation, scoring exclusion, report
  fields and inventory filtering.
* `tests/test_waivers.py` — waiver parsing/validation, rule/device/platform
  matching, expiry (inclusive and expired), WAIVED status scoring, alert and
  remediation exclusion, report sections and CLI exit codes.
* `tests/test_overrides.py` — per-host override loading/validation, glob
  matching, parameter merge order, `enabled: false` skips, severity gate/report
  flow, waiver interaction and CLI exit codes.
* `tests/test_platform_fixes.py` — IOS-XR / Arista EOS allowlists, unknown
  platform fallback, XR `configure`/`commit` handling (no `save_config()`),
  commit failure surfacing and the shipped XR rule.
* `tests/test_concurrency.py` — parallel collection and remediation with a
  barrier-proven thread pool, order preservation, failure isolation, `--dry-run`
  never connecting, and `--workers 0` rejected by the CLI.
* `tests/test_sarif.py` — SARIF 2.1.0 shape, rule/result mapping, severity
  levels, locations, fingerprints, waiver suppressions, file naming and CLI.
* `tests/test_remediator.py` — allowlist accept/reject, destructive guard,
  placeholder handling, dry-run touching no network, apply → backup → verify,
  idempotency and credential scrubbing.
* `tests/drive_live_cli.py` — renders the real CLI against a fake transport.

## Limitations

* Non-recursive directory scan; offline mode uses the filename as the device name.
* **Hierarchy is inferred from indentation, not from IOS semantics.** A block's
  children are the lines indented beneath it, which is what `show running-config`
  emits, but `no shutdown` and `exit-address-family` are not modelled as special.
  A config exported with all indentation stripped parses as one flat level, so
  scoped rules degrade to the old flat behaviour rather than reporting wrong.
* Block matching is a regex on header text, so `scope: '^interface'` also matches
  `interface` sub-modes with unusual headers. Anchor patterns tightly.
* Parallelism is one thread per device, bounded by `--workers`; there is no
  retry backoff scheduler or per-device rate limit. SSH keys/host-key policy are
  whatever Netmiko defaults are for your install.
* The remediation allowlists cover common IOS/IOS-XE, IOS-XR and Arista EOS
  lines, not every command. Unknown platforms fall back to the IOS list, and
  anything not allowlisted is rejected as `MANUAL`/`REJECTED` rather than
  guessed. Aruba/other CLI dialects need their own command set before they are
  auto-fixable.
* **Device selectors are glob-only.** `platform` and `role` must both match
  (AND); platform/role strings are only as accurate as `inventory.yaml`. An
  offline sample without `--inventory` has no identity, so targeted rules skip
  cleanly rather than guess. Overrides change rule parameters per host (not
  selectors), and waivers are per rule/device with an expiry, not a replacement
  for fixing the config.
* SARIF locations are line 1 of the config artifact (or a synthetic
  `device/<name>.cfg` URI for live audits), not exact line numbers inside the
  config; evidence and remediation are in result `properties`.
* Napalm is installed but unused; Netmiko covers every supported platform.

## Roadmap

All four items from the v0.5 roadmap shipped in v0.6.0:

* ~~Per-host overrides for a rule's parameters.~~ (`configs/overrides.yaml`)
* ~~XR/EOS/Arista remediation command sets in the allowlist.~~ (`PLATFORM_ALLOWED_COMMANDS`)
* ~~Concurrency for large inventories.~~ (`--workers N`)
* ~~SARIF output for GitHub code scanning.~~ (`--sarif [PATH]`)

Possible next steps:

* Rule-level line numbers for SARIF regions (requires the checker to record the
  matching line number, not just its text).
* Inventory-level credential profiles and per-device SSH port/key settings.
* More platform command sets (Aruba AOS-CX, NX-OS, Juniper JunOS).
* Scheduled drift-only audits that compare backups without logging in again.
