# Operate

> **Scope:** day-2 operation (runs, snapshot gate, packs, troubleshooting). **Audience:** analysts and operators.

Day-2 operation of the WinRE lab. Install first: [`INSTALL.md`](INSTALL.md).

## Pipeline modes

| Mode | Command | What runs |
|---|---|---|
| **Agentic engine (default)** | `python -m winre.pipeline "C:\samples\s.exe" --driver remote --mode agentic` | intake → quick → deep (LangGraph and configured LLM) → YARA → report → audit → `logs/<sha>/agentic/` |
| **Deterministic engine** | add `--mode static` | same analysis stages; deep uses the fixed checklist and deterministic verdict without agentic calls; the report still receives claim-level evidence review → `logs/<sha>/static/` |
| **Debugger execution** | add `--agentic-dbg` to an agentic run from an active FlareVM desktop session | entry-point or packed-file OEP probe, up to 30 seconds of x64dbg execution, ETW process trace, and scoped cleanup → `logs/<sha>/dbg/` |
| **Dynamic capability** | add `--dynamic --max-seconds 150` to an agentic run | static stages first, then gated detonation → `logs/<sha>/dynamic/` |
| **Dry LLM** | add `--dry-llm` | no LLM calls; agentic deep stays `deterministic_fallback` and report review is not requested, so the audit is red |
| **Publish case** | add `--publish` | sanitized case → `docs/case-studies/<section>/<sha>/` (no binaries) |

The deterministic `static` engine cannot be combined with `--dynamic` or
`--agentic-dbg`. Dynamic and debugger capabilities have separate pack roots
and are separate gated executions. Debugger-assisted analysis can launch or
resume the target, so treat it as execution-consuming. Under the default
`enforce` gate, restore and attest a clean snapshot between them. Inspect the execution plan with
`python -m winre.snapshot_gate plan --dynamic --agentic-dbg` before a campaign.
Environment equivalents are `WINRE_ENABLE_DYNAMIC=1` and
`WINRE_AGENTIC_DBG=1`.
The UI (`python -m winre.ui.app` → `winre\ui\start_ui.ps1`, port 5001)
drives the same engine: a deep-mode selector on the Run page
(agentic/static + live engine preview), dynamic opt-in with a
**pe-sieve** toggle and an **adaptive-window** toggle (+ idle-stop seconds;
`--max-seconds` = cap, effective window lands in `META.window`), one row
per `(sha, mode section)` in Cases with S/A badges, a section switcher on
the pack page, manual stage control that writes into the viewed section,
and **fire-one-tool** on the pack page (a selected deterministic static tool,
optional raw-JSON args; result → `deep/01-manual-<tool>.json` +
`manual_runs.json` audit trail; x64dbg_* excluded — use deep +
agentic-dbg). Pack export zips the viewed section.

**UI operation.** The console is self-sufficient — no CLI
needed. Put `FLARE_*` + `WINRE_LLM_*` in the console host's repo `.env`,
start the console, open `http://127.0.0.1:5001`. From there: run the
pipeline (agentic/static, optional agentic-dbg, optional dynamic), watch
the live stage board, browse packs, rerun single stages, fire single
tools, attest the snapshot gate. Dry-LLM defaults to **off** when the LLM
endpoint answers (`/settings` shows reachability); it stays on when no LLM is
configured, so deterministic analysis remains usable while report review is
explicitly incomplete. Configured LLM calls, including the report claim review,
use `WINRE_LLM_TIMEOUT` (default 120 seconds). MCP badges: x64dbg
is probed directly (`:9094` binds `0.0.0.0`, restricted by a Windows Firewall
allow rule to `LocalSubnet` only), Malcat `:9009` and mcp-windbg `:9097` are
localhost-bound on the VM and probed over SSH.

**Invariants:** dynamic is opt-in and always LAST; `static_yara_wins` - dynamic corroborates, never clears a static verdict; every run is audited (`audit.json`, `truly_green`). The snapshot gate defaults to **`enforce`**. It requires both the guest marker and a clean ledger on the separate control plane: a marker can be recreated by code inside the guest, so it is not sufficient alone. After every restore, verify the marker and run `python -m winre.snapshot_gate attest --action verified_clean` from the control plane. The next dynamic/debug execution marks that ledger dirty; the product never restores snapshots automatically. Set `WINRE_SNAPSHOT_GATE=observe` only for intentional benign test loops. A refused dynamic run writes a fresh `dynamic/STAGE.json` (`ok=false`, "blocked by snapshot gate") and the audit records `dynamic_blocked: true` - stale evidence can never masquerade as this run's detonation. A run records its intent in `execution_plan.json` (how many VM executions it asked for vs what the gate allows; mirrored into `audit.json`), and a **verdict-less run is never green** - `audit.json → unmet_expectations` names the gap (`deep verdict missing`, `report verdict missing`) and `truly_green` is false. Dynamic-pack freshness is decided by the per-run nonce (`run_id`), never by comparing clocks; `clock_skew_s` (pack `META.json`, `dynamic/STAGE.json`, `/health`) is a diagnostic, and the VM publishes its own clock facts to `C:\WinRE\vm_clock.json` (w32time Automatic + resync in setup). On the offline FlareVM, `w32tm /query /status` may report `Source: Local CMOS Clock` / `not synchronized` because no upstream time peer is configured; the pipeline does not use clock comparison to decide evidence freshness.

RevAI supplies its parent run ID to the remote driver through `--run-id`; a
standalone WinRE run creates its own ID. WinRE records that ID in the root
metadata and generated stage evidence, and carries it into audit and case
exports. Consumers should use the ID together with the sample SHA and mode
section when joining reports or forensic evidence.

**Threat intel (triage):** the deterministic `threat_intel` tool identifies
known tools (Authenticode signer, VersionInfo, security-tool markers), and
the driver box adds a **VirusTotal HASH-ONLY** lookup (`WINRE_VT_API_KEY` in
the control-plane `.env`; only the SHA256 is sent - never a sample).
Evidence-only by policy: VT engines flag dual-use tooling constantly, so a
detection count never decides a verdict. **Kesakode is not available here**:
headless *offline* Kesakode is an OEM-license feature (this install is FULL,
and live-probed flavors are reported by `tools/malcat_kesakode.py`), and the
**online** lookup (`-k`, license quota) is deliberately **removed by policy**
- the VM holds no secrets. An OEM build auto-enables offline lookup through
the `kesakode_offline` evidence field.

## Where the LLM lives (driver owns the LLM)

The box that runs the driver owns the LLM calls — there is no LLM
negotiation with the VM. On import, `winre/envfile.py` loads *that box's*
`<repo>/.env` (override path via `WINRE_ENV`), and `llm_client` reads:

```
WINRE_LLM_BASE_URL=https://<your-provider>/v1
WINRE_LLM_MODEL=<model-name-your-provider-exposes>
WINRE_LLM_API_KEY=<key>
WINRE_LLM_REASONING=low          # provider-specific: Agnes enabled|disabled (Thinking switch); StepFun low|medium|high (reasoning_effort; step-5-preview defaults HIGH when unset)
WINRE_LLM_TIMEOUT=600             # per-request timeout in seconds (default 120)
WINRE_LLM_TEMPERATURE=<0.0-2.0>   # optional sampling temperature (default: provider default)
WINRE_VT_API_KEY=<virustotal-key>   # hash-only triage (optional; the legacy VT_API_KEY name is also honored)
WINRE_PIPELINE_LOGS=<dir>         # evidence-root override (default <repo>/logs; winre/paths.py is the single authority)
WINRE_LLM_CONTEXT_TOKENS=1000000     # generic context default; provider limits clamp the effective budget
WINRE_LLM_MAX_OUTPUT_TOKENS=32768    # assistant output cap (default; clamped to the provider/model limit)
# optional role pins (blank = use WINRE_LLM_MODEL for that role)
#WINRE_LLM_PLANNER_MODEL=            # agent tool loop
#WINRE_LLM_VERDICT_MODEL=            # final judge (verdict + finalize pass)
```

**Role routing (optional).** Two pins split the LLM roles so the expensive
model is paid for once: the **planner** runs the agent tool loop (the
token- and call-heavy part) and the **judgment** model produces the verdict,
its finalize pass, and the separate report-claim support review. Deterministic
triage, findings, and report rendering do not use the planner.

- Each pin defaults to `WINRE_LLM_MODEL`; a pin **never** moves another role.
  `WINRE_LLM_MODEL` is the default for every unpinned role and is resolved
  from that variable alone.
- The resolved routing is recorded **per run** in `deep.json → llm_roles`,
  `report.json` and `audit.json`, including the claim-review model, so the
  planner, verdict and report-review calls can be distinguished per case.
- `/settings` shows the pins verbatim, the resolved routing, and whether each
  pinned model actually answers — a pin to a model the provider does not
  serve shows as *no answer* instead of silently becoming a deterministic
  fallback mid-run.
- `python -m pytest tests/test_llm_roles.py -q` covers the resolution matrix
  and the "a pin must not move the pipeline" invariant.

Full-context policy: tool results are sized from the model window
(~3.6 chars/token, 30% reserved for prompt/history/answer; per-call cap up
to 240k chars) instead of a fixed small truncation - the interpreter sees
the raw tool data. Lower `WINRE_LLM_CONTEXT_TOKENS` only for small models.

WinRE is model-agnostic: any OpenAI-compatible endpoint works. Only the
variable names above are contractual — never a specific model or provider.

| Driver | LLM config lives on | VM needs |
|---|---|---|
| **Remote** (`--driver remote`, UI, RevAI-driven) | Driving box (host `.env`, RevAI box `.env`, or exported env). That box needs internet to the provider. | Nothing LLM-related — tools + MCP + SSH + snapshot marker only. `C:\WinRE\.env` is never read. |
| **Local** (`--driver local`) | `.env` on the process host | On the FlareVM, the pipeline cannot pass the independent control-plane ledger gate. Use `--driver remote` for Flare analysis and detonation. |

This keeps API keys on the control plane while the malware VM remains
isolated. For anything
RevAI-driven or detonation-adjacent, keys stay on the control plane.
Direct local orchestrator execution is collection-only; trusted post-run
analysis requires the remote driver and pulled artifacts.
The RevAI-side mapping (its config → `WINRE_LLM_*`) is specified in
[`REVAI-BRIDGE.md`](REVAI-BRIDGE.md).

## Evidence packs

`logs/<sha256>/<static|agentic|dbg|dynamic>/` per sample and producer
section: `intake/ quick/ deep/ dynamic/ yara/ report/` plus run metadata,
manifests, composition, and `audit.json`. The evidence section identifies the
producer; `META.json` records the engine separately. The optional
`snapshot.json` is a sample-level HITL record, not the authoritative VM-state
ledger. The latter lives in `internal/_vm_state.json` on the control plane.
Browse packs in the UI (Cases → pack — one row
per section) — verdicts, deep tool-call timeline (agentic) or checklist +
fired rules (static), dynamic artifacts (Frida traces, Procmon summaries +
persistence catalog + behavior timeline, beacon analysis, post-mortem
harvest + ntdll integrity, WinDbg dump analysis, emulation-vs-detonation
diff, pcaps, pe-sieve dumps), YARA rules, analyst-next report. The pack
view surfaces all of those in-page (not just raw JSON downloads).

## Corpus identity and staging

The operator workstation may be a sample transit point. Inventory extracted
corpora by content before staging; the registry preserves source aliases while
deduplicating identical bytes. The inventory reads files as data and does not
execute them. Its default output, `internal/sample-registry.json`, is local
operator state and is gitignored.

```powershell
python -m winre.corpus_registry inventory `
  --source-root D:\corpora\extracted `
  --source-label extracted-corpus-2026-10

python -m winre.corpus_registry stage `
  --source D:\corpora\extracted\sample.bin `
  --destination-root D:\WinRE-corpus-staging `
  --source-label virussign-2026-10
```

Staging copies into `<destination-root>\<sha256>\<sanitized-name>` and verifies
the copied bytes against SHA-256; the original filename remains an alias in the
registry. PE format, architecture and DLL/driver
candidates are header-derived; executability is never treated as permission to
run. Source and destination paths are local to the machine running the command;
this step does not transfer samples to Flare. Family remains `unknown` until an
operator records supporting evidence:

```powershell
python -m winre.corpus_registry classify-family `
  --sha256 "<sha256>" --family "<family>" --operator "<name>" `
  --basis "<why-this-classification-is-supported>" --evidence-ref "<path-or-citation>"
```

Record runs only after they finish, with their mode, run ID, code revision and
configuration digest. A repeat of the same sample and mode requires an
explicit reason in the registry; separate modes remain valid. The registry
accepts `static`, `agentic`, `agentic-dbg`, and `dynamic` (the detonation
capability is encoded as its own mode, 2026-11-08). This registry does
not gate the live pipeline. History attestations apply only to this registry
and cannot establish that a sample never ran elsewhere.

```powershell
python -m winre.corpus_registry record-run `
  --sha256 "<sha256>" --mode static --run-id "<32-hex-run-id>" `
  --code-revision "<commit-or-build-id>" --config-digest "<config-hash>" `
  --outcome completed
```

A history import must use the documented schema and cite the source record:

```powershell
python -m winre.corpus_registry attest-history `
  --sha256 "<sha256>" --status no_recorded_winre_run_in_this_registry `
  --operator "<name>" --basis "<what-was-reviewed>"
```

This attestation is limited to the current registry; it is not evidence that
the sample never ran on another system. An imported-history record requires an
evidence reference.

```powershell
python -m winre.corpus_registry import-history `
  --sha256 "<sha256>" --history-file .\history.json `
  --operator "<name>" --basis "<reviewed-source>" `
  --evidence-ref "<path-or-citation>"
```

The history file uses `winre-corpus-run-history/v1`, carries the same `sha256`,
and contains a `runs` array. Each run needs a supported mode and either its
32-character `run_id` or a stable `legacy_id`; missing historical revision or
time values stay null. The imported file's hash is stored with each imported
record. Example shape:

```json
{"schema":"winre-corpus-run-history/v1","sha256":"<64-hex-sha256>",
 "runs":[{"legacy_id":"<stable-record-id>","mode":"static",
          "outcome":"unknown","recorded_at":null}]}
```

## Sandbox realism (run BEFORE the first detonation)

The detonation VM must look like a real host, or modern malware exits before
behaving (Maldev 73/74 checks). On the VM:

```powershell
python -m winre.sandbox_realism check    # probe: CPU/RAM/USBSTOR/procs/boot/display
python -m winre.sandbox_realism apply    # seeds USBSTOR device history (registry)
```

Manual items the probe flags: display 1920x1080 (not headless), warm
snapshot (booted days ago), non-VMware-looking BIOS/MAC, VMware-tools
sanitization. `install/verify-flarevm.ps1` runs `python -m winre.sandbox_realism check`
automatically as diagnostic telemetry. Sample filenames: keep original
human-ish names — never a bare hash (intake records the policy note).

## Case pack (DFIR-Nexus ingest)

After any finalized run (`static`, `agentic`, `dbg` with `deep/x64dbg` dumps,
or `dynamic`) completes cleanly, the mode-section pack exports
`case-<sha16>-<mode>.7z` (or `.zip` fallback) with dynamic logs (when present),
static context, any PE-valid unpack dump (`deep/x64dbg/`), `case_manifest.json`
(file→sha256) + `case_timeline.json` (incident-style ordered events). DFIR-Nexus
consumes this for host+memory+behavior correlation; full-image memory analysis
is DFIR-Nexus-owned. (`dynamic` exports still require a completed
`dynamic/STAGE.json` bound to `run_id`.)

```powershell
python -m winre.casepack "<sha256>" [--mode static|agentic|dbg|dynamic]
```

## Snapshot gate

Before any guest-tool pipeline run the gate checks a clean-snapshot marker on
the VM and a global run ledger (`internal/_vm_state.json`) on the separate
control plane. This ignored directory is excluded from VM sync and is
independent of the configurable evidence root. The guest marker is writable by
guest code; the control-plane ledger prevents a recreated marker from
reopening a dirty VM.

- `enforce` (default): guest analysis is refused unless the marker is present
  and the control-plane ledger says `restored` or `verified_clean`. Dynamic or
  debug execution consumes the marker and marks the ledger dirty. A snapshot
  restore brings back the marker but does not reset the control-plane ledger;
  the operator must attest `verified_clean` after checking the restored VM. A
  refused run writes a non-green record and preserves prior evidence.
- `observe` (`WINRE_SNAPSHOT_GATE=observe`): everything is probed and recorded,
  the execution-budget gate is advisory. This does not bypass the separate
  guest-integrity check: the marker and clean control-plane ledger are still
  required for pipeline runs.
- `off`: disables the execution-budget gate only. The pipeline's independent
  guest-integrity check remains active.

### After a snapshot revert (baseline recovery)

A revert rolls the VM back to the snapshot's older state. Re-apply the
current repo + VM-side assets in one command from the control plane:

```powershell
powershell -ExecutionPolicy Bypass -File ops\reapply_after_revert.ps1
```

It syncs the repo, re-stages the gitignored `integrations/`, offline pip
wheels and rule-set backups (`internal\reapply\`), runs `setup-flarevm.ps1`
(which also auto-fixes the IDA license-shadowing trap) and the verify
battery, then prints the remaining operator steps (samples from the RevAI
box, `.env` removal/rotation, new snapshot).

CLI:

```powershell
python -m winre.snapshot_gate status
python -m winre.snapshot_gate attest --action verified_clean   # after restore, from the separate control plane
python -m winre.snapshot_gate marker-create                    # only when preparing a new clean baseline snapshot
```

The UI Run page shows the live gate card (mode, marker and control-plane
ledger) with attest buttons. Hypervisor variables are report-only; snapshot
restore remains an operator action. Admission is gate-bound (2026-11-08):
the dynamic and agentic-dbg stages are refused with HTTP 412 unless the
control-plane ledger is clean and the marker armed, and the Run button
disables while the gate is blocked — the UI cannot submit a run the driver
would abort. Pack views also render `previous_runs/` archives (prior
dynamic sections preserved under the mode section) and the effective
detonation window telemetry (`window`, `window_gate`, `window_stop_reason`
in the dynamic META) when a behaviour-gated or adaptive run recorded it.

### Golden image (before the first sample run)

Prepare a reusable baseline: deploy, verify, clean, snapshot.

1. Deploy: `ops\sync_to_flare.ps1` -> `ops\provision_tools.ps1` ->
   `ops\reapply_after_revert.ps1` (setup + verify battery). Expect
   `0 FAIL` in `verify-flarevm.ps1`.
2. Before taking the snapshot, confirm no sample-run artifacts remain under
   `C:\samples`, `C:\WinRE\logs` or `C:\WinRE\cache`, and no
   `__pycache__` directories remain under `C:\WinRE`. Perform this cleanup as
   an explicit operator step so existing evidence is not removed by a
   verification command.
   `ops\smoke_flare.py` uses a per-run compile helper and bytecode under
   `%TEMP%` and removes both. `install\verify-flarevm.ps1` uses benign SQL
   probe copies, caches and logs under `%TEMP%` and stops only SQL processes it
   started; neither command cleans existing samples or runtime state. Run
   verification while the VM is idle.
3. Confirm the clean marker is present (`python -m winre.snapshot_gate status`;
   create it only while preparing a new baseline) - the snapshot must contain
   it. From the separate control plane, attest `verified_clean` before the
   first run and again after every restore.
4. Shut down and snapshot. MCP servers do **not** need to be running in the
   snapshot: the `WinRE-MCP-Boot` scheduled task (AtStartup, SYSTEM) brings
   Malcat `:9009` / WinDbg `:9097` back after any reboot/restore (no logon
   required), and the x64dbg manager launches `:9094` on demand.

After restore, re-sync and verify the VM, then attest `verified_clean` from the
control plane. The first dynamic run consumes the marker and marks the external
ledger dirty; restore and attest again before another run.

## MCP plane

| Server | Port | Start | Notes |
|---|---|---|---|
| Malcat | 9009 | **boot task** `WinRE-MCP-Boot` (AtStartup, SYSTEM) + logon launcher + driver self-heal | localhost-bound; control plane uses the SSH-exec bridge; offline-only (no `-k`) |
| WinDbg | 9097 | **boot task** `WinRE-MCP-Boot` (AtStartup, SYSTEM) + self-heal (`windbg_post`) | localhost-bound; SSH port probe for health |
| x64dbg | 9094 | on demand only — scheduled-task launch via `x64dbg_manager` (agentic-dbg gate + dynamic OEP/dump heal); **not** auto-started at boot | binds all interfaces; GUI + plugin |

Restart everything on the VM console:
`powershell -File C:\WinRE\winre\mcp\start_servers.ps1` (idempotent).

**Self-healing.** `WinRE-MCP-Boot` (scheduled task, AtStartup, SYSTEM) is the
primary path and does **not** depend on an interactive logon. The logon
launcher remains available for interactive sessions. On top of both,
`remote_driver.ensure_mcp_servers()` (quick + deep stages) and
`windbg_post` (dynamic post-analysis) re-probe and, when a headless server
is down, run `start_servers.ps1 -NoX64dbg -Detach`. `-Detach` re-launches
the launcher via a one-shot scheduled task because Win32-OpenSSH kills the
connection's process tree on disconnect (servers started directly from the
SSH shell would die with it). Agentic-dbg heals x64dbg the same way through
`x64dbg_manager.ensure_mcp()` on the first debugger tool call, and the dynamic
OEP/dump step heals it VM-side via `ensure_mcp_local()` before it would skip.
Disable all driver-side healing with `WINRE_MCP_AUTOSTART=0` (driver box).
RevAI inherits this automatically — it runs the same `winre.remote_driver` code.

## Health & diagnostics

```powershell
python ops\smoke_flare.py          # PASS/FAIL battery (SSH, py_compile, layout, MCP, gate, LLM)
python -m winre.snapshot_gate status
```

On the VM: `C:\WinRE\install\verify-flarevm.ps1` (PASS/FAIL with isolated
temporary SQL probes; run while the VM is idle).

Common failures:

| Symptom | Fix |
|---|---|
| deep shows `deterministic_fallback` | LLM endpoint down / `.env` keys empty (`llm_client.available()`), or `--dry-llm` on agentic mode. Static mode (`--mode static`) uses `static_deterministic` for deep analysis and still needs the configured reviewer for a green report-quality gate |
| `snapshot gate` reports dirty or unattested | restore the known-clean snapshot, verify the marker, then attest `verified_clean` from the separate control plane |
| MCP x64dbg down | scheduled task `WinRE-X64dbg-Once`, or let the manager ensure it on demand |
| Malcat calls fail from host | expected — localhost-bound; the SSH bridge handles it. If the bridge fails, restart `start_servers.ps1` on the VM |
| `orchestrator lock held` | a run is live (check writer pid in the error) or break with `--force` |
| IDA queries flaky | the agent uses idasql HTTP-first with one-shot fallback; Ghidra+Malcat cover the rest |
| FakeNet drops dynamic SSH mid-window | `remote_driver` automatically polls guest `META.json` until `finished_at` lands before pulling the pack; prior `run_id` root artifacts are preserved under `previous_runs/` |

## Manual detonation (UI-free)

```powershell
python -m winre.orchestrator "C:\samples\sample.exe" --mode local --max-seconds 150 --pesieve
```

The pipeline-driven remote command is preferred because it records the
requested capability, run ID, manifests, and final audit. The standalone
orchestrator is a lower-level collection path; it does not replace the full
pipeline's run acceptance and reporting. Restore and attest the clean snapshot
after every dynamic or debugger execution. WinRE never restores it
automatically.

## Migration Guide (v1.x -> v2.0.0)

Breaking changes and module layout updates in WinRE `v2.0.0`:

- **Mode-keyed evidence packs required:** Legacy flat-pack read fallback in `winre.evidence.pack_sections()` and `winre.ui.app._section_root()` is retired. Packs must live under `logs/<sha>/<agentic|static>/`.
- **Archive layout cleanup:** `archive_root_provenance_for_new_run()` now preserves dynamic stage metadata under `previous_runs/<run>/dynamic/{META.json,META.job.json,STAGE.json}` instead of `dynamic_META.json` alias copies.
- **Retired CLI flags & env aliases:** `--adaptive`, `--idle-stop-seconds`, `orchestrator --mode ssh`, `REVENG_LOGS_DIR` (use `WINRE_PIPELINE_LOGS`), and `REVENG_SESSIONS_DIR` (use `WINRE_SESSIONS_DIR`) are removed. `WINRE_GATEWAY_*` remains unsupported.
- **Modular package layout (all 9 CLI entry points preserved):**
  - `winre/remote_driver.py` -> facade over `winre/transport/{_shared,ssh,mcp_health,stages}.py`
  - `winre/agentic.py` -> facade over `winre/tools_agent/{_shared,registry,heuristics,loop}.py`
  - `winre/debug_loops.py` -> facade over `winre/debug/{_shared,session,dumps,unpack}.py`
  - `winre/reporting.py` -> facade over `winre/report/{_shared,iocs,builder,publish}.py`
  - `winre/findings.py` -> facade over `winre/finding_parts/{_shared,dynamic,static_dbg}.py`
  - `winre/orchestrator.py` -> facade over `winre/orch/{_shared,helpers,runners}.py`
- **Format support:** Offline routing covers PE, `.NET`, DLL (`--dll-entry`), PDF, ELF, and scripts. Windows 11 guest detonation remains explicitly unsupported (Windows 10 FlareVM only).

## Migration Guide (v2.x -> v3.0.0)

Precision and final audit-blocker release notes for WinRE `v3.0.0`:

- **Benign-control & post-cert overlay precision:** Verified-clean Microsoft-signed / VT-clean (`0/N`) binaries no longer escalate to `suspicious` solely from everyday `capa` traits (`open clipboard`, `get disk size`, `check OS version`, `contain obfuscated stackstrings`), generic Malcat anomalies, or auto-generated `CADRE_v2_*` packer rules; `T1027.005` is suppressed on verified-clean OS binaries (remapped to `T1027` otherwise). `dynamic` preserves `deep=benign (high)` when no malicious dynamic behavior occurred and preserves `deep=malicious` / deterministic post-certificate PE overlays even if Frida attach fails.
- **`xor_string_search` quality filters:** Rejects `key=0x20` (32) on null-padded ASCII/PE section headers, skips PE header/section offsets `< 0x400` without a concrete indicator, and enforces word/path ratio, vowel ratio, and rare-punctuation ceilings across all keys (`0x01–0xFF`).
- **`memory_classifier` empty/unparseable artifact routing:** Empty/tiny files (`< 16` bytes), invalid/empty `.dmp` files, and unparseable `.exe`/`.dll` files are routed directly to `excluded_artifacts` (`empty_file`, `invalid_or_empty_minidump`, `unparseable_pe_needs_rebuild`) instead of `shellcode_blobs`.
- **YARA & `domains_guess` cleanup:** `winre/yara_gen.py` bans local lab paths (`C:\samples\`, `C:\WinRE\`), placeholder tokens (`[[UNIQUE]]`), format URLs (`ftp://%s`), MFC/CRT boilerplate, UPX/opcode garbage, and truncated URL/domain prefixes. `summarize_network()` filters `domains_guess` through `winre/noise.py` and drops strict truncated prefixes (e.g. `wecan.hasthe.techno` when `wecan.hasthe.technology` is present).

## Migration Guide (v3.x -> v4.0.0)

Track 1 & Track 2 hardening release notes for WinRE `v4.0.0`:

- **Static & commercial engine fidelity (38 static + 6 dynamic = 44 tools):** Fixed `threat_intel` structured matching, `diec -j` nested parser, `decrypt_gate` format gating + `gate_decision`, `goresym_analyze` CLI flags, `speakeasy_emulate` v2/3+ schema + API traces, built-in `peepdf_analyze` structural parser, `z3_solve` honest `not_applicable` default, `ghidra_sql_client` bounded retry/JDK auto-detect/teardown, cached `ghidra_decompile`, `ida_decompile` Hex-Rays `pseudocode` join (`funcs.addr`/`pseudocode.func_addr`), `MalcatClient.script_decompile`, `pe_parse` full imports/ordinals/exports/VersionInfo/overlays, `sink_sites` IAT+xref scan, and `xor_string_search` monotonic-octet rejection.
- **Dynamic, debugger & leads fidelity:** Host-side static compare on pulled `x64dbg_unpack` dumps (`vacuous_compare=false`), `hollows_hunter` banner-strip + BOM-free JSON + optional-subdir manifest handling, Frida suspended spawn + arch-aware hooks + expanded `-Apis`, Procmon PID-scoped persistence + `WER\ReportQueue`/`WER\ReportArchive`/`WER\Temp` approvelists + harness spoofing filter, `windbg_post` anchored `lm` table parser, strict mode-scoped `memory_classifier` (zero cross-mode leak), `debug_monitor` `services.exe` child attribution, and `revai_leads_v2` full drops/persistence/shellcode tiers.
- **Report quality, YARA/Sigma, IOCs & independent reviewer:** `yara_gen` rejects Go/x64 `REX.W` junk, UPX fragments, Borland CRT assertions, and emits benign Sigma stubs alongside benign YARA stubs; `iocs.py` rejects dotted version/float tuples lacking network context; `audit.py` accepts intentional benign stubs; `report/builder.py` renders dirty-guest-blocked `yarascan` honestly and surfaces notable imports; optional `WINRE_LLM_REVIEWER_{MODEL,BASE_URL,API_KEY}` (`WINRE_LLM_REVIEWER_API_URL` alias) enables genuinely independent claim review with honest `reviewer_is_independent`.
- **Console UI (`:5001`):** Clean `404` on missing valid SHAs, slim `/api/packs` summary, `/packs/<sha>` parity (`composite`, `revai_leads_v2`, `hollows_hunter`, `reviewer_is_independent`), mode-root file access, `?format=json` on `/packs/<sha>/export`, `x32dbg` `:9095` on `/mcp`, dynamic `WINRE_SNAPSHOT` (`GOLD-2026-12-28`) & `v4.0.0` badge, `/settings` masked reviewer card + test endpoint, and built-in Markdown fallback for `/help` (`Markdown` added to `requirements-host.txt` & `pyproject.toml`).
