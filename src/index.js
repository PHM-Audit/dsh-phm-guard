// dsh-phm-guard: deterministic action-boundary guard for DeepSeek Harness.
// Registers a monotonic guard via ctx.tools.guard() — a returned reason denies the call and
// nothing downstream can turn it back into an allow. No LLM, no network, no telemetry:
// verdicts depend only on (tool name, arguments), so they are reproducible and auditable.
import { evaluate } from './rules.js'

export const name = 'phm-guard'
export const inject = ['tools']

// Track in-flight batch sizes per turn (best effort; the guard is synchronous by contract).
let callsThisTurn = 0
let lastTurn = undefined

/** The ToolGuard: undefined = allow, string/denial = veto (monotonic by dsh contract). */
export function guard(execution) {
  const turn = execution?.turn
  if (turn !== lastTurn) { callsThisTurn = 0; lastTurn = turn }
  callsThisTurn += 1
  if (callsThisTurn > 64) {
    callsThisTurn = 0 // reset so the counter does not veto forever after one runaway batch
    return { reason: `vetoed: runaway batch (>64 calls in turn ${turn}) — possible unbounded tool loop`, info: { code: 'PHM-L4-RUNAWAY-BATCH', detail: { turn } } }
  }
  return evaluate(execution)
}

export function apply(ctx) {
  ctx.tools.guard(guard)
  ctx.logger?.info?.('[phm-guard] registered: L1 destructive / L2 sensitive paths / L3 physical / L4 runaway')
}
