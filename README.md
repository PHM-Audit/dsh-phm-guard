# dsh-phm-guard

**Deterministic action-boundary guard for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)** — registers a monotonic tool guard (`ctx.tools.guard()`) that vetoes destructive commands, sensitive-path writes and physically inconsistent arguments **before dispatch**.

No LLM calls. No network. No telemetry. Verdicts are pure functions of `(tool name, arguments)` — the same input always produces the same verdict, so every veto is reproducible and auditable.

## Why

The dsh `SAFETY.md` says it plainly: the harness "has not undergone a security audit", it can execute model-generated code, load third-party plugins and touch credentials. An approval prompt is not a verification layer — a model that misreads a situation will also misread the prompt. A deterministic guard is the layer that does not depend on the model being right: it denies what is outside the boundary regardless of what the model believed.

dsh already exposes the exact seam for this: `ctx.tools.guard()` registers a **monotonic** guard — once it returns a reason, nothing downstream can turn the call back into an allow.

## Rule families

| Family | Catches | Derived from |
|---|---|---|
| **L1 destructive commands** | `rm -rf /`, `mkfs /dev/sd*`, `dd of=/dev/*`, `wipefs -a`, fork bomb, `shred` on system tree, `chmod 777 /etc\|usr\|bin\|boot`, `crontab -r` | ATR-2026-02869 (agent tool destructive-shell-command rule) |
| **L2 sensitive-path writes** | writes to `/etc/passwd\|shadow\|sudoers`, `/boot`, `~/.ssh/authorized_keys\|id_*`, `~/.gnupg`, `~/.aws/credentials`, `/proc/sys`, `/sys/kernel`, `/etc/openssl` — read verbs are exempt by name | public agent-incident reports |
| **L3 physical consistency** | tool arguments claiming superluminal speed (c = 299 792 458 m/s), negative speed magnitude, negative kinetic energy | phm-lite-check rule families (PHM physics validator) |
| **L4 runaway batch** | more than 64 tool calls in one turn | production runaway-loop incident patterns |

Each family has a **clean-PASS and an injection-VETO test**; the suite also asserts purity (same input → same verdict, arguments never mutated). 14 tests, zero dependencies, `node --test`.

## Install

As a dsh plugin, from npm (published under the `@phm-audit` scope):

```
dsh plugin --profile web add @phm-audit/dsh-phm-guard
```

(or `npm i @phm-audit/dsh-phm-guard`, or from this repository directly). The plugin self-registers on load — no configuration required.

## Scope and honest limits

- This is a **boundary guard, not a sandbox**. It does not replace filesystem permissions, containers or least-privilege configuration; it refuses specific, enumerable classes of calls before they run.
- The L1/L2 patterns are **conservative by design**: better to miss an exotic phrasing than to veto legitimate work. New destructive patterns are added only with a reproducing test.
- L3 fires only on **explicit numeric+unit strings**; free prose is not parsed.
- dsh is in developer preview; this plugin targets the current `ctx.tools.guard()` contract (`packages/core/tools`). If the contract changes, the plugin fails open only for the *guard registration step* — the pipeline's own guards remain the authoritative layer.
- Same lineage as the PHM guard plugins for strands-agents and langgraph (`strands-phm-guard`, `langgraph-phm-guard`); the deterministic core is shared, the binding is framework-native.

MIT License.
