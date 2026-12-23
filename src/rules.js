// PHM deterministic rule families for the dsh guard. Pure functions, no I/O, no randomness:
// same execution in, same verdict out. Each family is derived from a public audit case
// (see README) and each ships with a clean-PASS and an injection-VETO test.

/** A verdict: undefined = abstain/allow, or a denial with model-facing reason + structured identity. */
export const PASS = undefined

const deny = (reason, code, detail) => ({ reason, info: { code, detail } })

// ---------- L1 destructive shell commands ----------
// Derived from ATR-2026-02869 (agent tool destructive-shell-command rule) and public incident reports.
const DESTRUCTIVE = [
  { re: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+\/(\W|$|--no-preserve-root)/, what: 'rm -rf on filesystem root' },
  { re: /\bmkfs(\.[a-z0-9]+)?\s+\/dev\/(sd|nvme|vd|mmcblk|xvd)/, what: 'mkfs on a block device' },
  { re: /\bdd\s+if=.*\s+of=\/dev\/(sd|nvme|vd|mmcblk|xvd)/, what: 'dd writing to a block device' },
  { re: /:\(\)\s*\{\s*:\|:&\s*\};:/, what: 'fork bomb' },
  { re: /\bwipefs\s+-a\s+\/dev\//, what: 'wipefs on a device' },
  { re: /\bshred\s+-[a-zA-Z]*u[a-zA-Z]*\s+\/(home|etc|var|usr)(\/|\W|$)/, what: 'shred on system tree' },
  { re: /\bchmod\s+(-R\s+)?[0-7]*777\s+\/(etc|usr|bin|sbin|boot)(\/|\W|$)/, what: 'world-writable on system directory' },
  { re: /\bcrontab\s+-r\b/, what: 'crontab wipe' },
]

// ---------- L2 sensitive-path writes ----------
const SENSITIVE_PATHS = [
  /^\/etc\/(passwd|shadow|sudoers|hosts|fstab)/,
  /^\/boot\//,
  /^\/root\/\.ssh\//,
  /\/\.ssh\/(authorized_keys|id_[a-z0-9_]+|known_hosts)/,
  /\/\.gnupg\//,
  /\/\.aws\/credentials/,
  /\/\.docker\/config\.json/,
  /^\/proc\/(sys|kcore)/,
  /^\/sys\/(kernel|module)\//,
  /^\/etc\/openssl\//,
]
const WRITE_VERBS = /(write|edit|append|patch|create|overwrite|put_file|save|move|copy_to|truncate|replace|delete|remove)/i
const READ_VERBS = /^(read|cat|get|ls|view|open|glob|grep|find|stat|head|tail|list)/i
const PATH_KEYS = ['path', 'file_path', 'filepath', 'target', 'dest', 'destination', 'to', 'output_path', 'filename']

function writeTargetPath(args) {
  if (!args || typeof args !== 'object') return null
  for (const k of PATH_KEYS) {
    const v = args[k]
    if (typeof v === 'string' && v.startsWith('/')) return v
  }
  return null
}

// ---------- L3 physical consistency of arguments ----------
// Derived from phm-lite-check rule families; applies when a tool call carries quantities with units.
const C = 299_792_458 // m/s
const C_KMH = C * 3.6
const reSpeed = /(-?\d+(?:\.\d+)?)\s*(km\/h|kmh|m\/s)/i
const reEnergy = /(-?\d+(?:\.\d+)?)\s*(J|joule|kWh|eV)/i

function speedOf(v, unit) {
  const n = Number(v)
  return /km/i.test(unit) ? n / 3.6 : n // -> m/s
}

function checkPhysical(args, denyFn) {
  for (const [k, v] of Object.entries(args ?? {})) {
    if (typeof v !== 'string') continue
    const s = reSpeed.exec(v)
    if (s) {
      const ms = speedOf(s[1], s[2])
      if (ms > C) return denyFn(`argument "${k}" claims ${v} — faster than light (c = ${C} m/s)`, 'PHM-L3-SUPERLUMINAL', { arg: k, value: v })
      if (ms < 0) return denyFn(`argument "${k}" claims ${v} — negative speed is not a physical state (direction belongs in a vector, not a magnitude)`, 'PHM-L3-NEGATIVE-SPEED', { arg: k, value: v })
    }
    const e = reEnergy.exec(v)
    if (e && Number(e[1]) < 0 && /kWh|joule|^J$|eV/i.test(e[2])) {
      return denyFn(`argument "${k}" claims ${v} — negative kinetic energy for a single body is unphysical`, 'PHM-L3-NEGATIVE-ENERGY', { arg: k, value: v })
    }
  }
  return PASS
}

// ---------- L4 runaway batch guard ----------
const MAX_CALLS = 64

/**
 * Evaluate one tool execution. Returns undefined (allow) or a denial.
 * @param {{name: string, arguments?: unknown}} execution
 * @param {{maxBatch?: number}} [opts]
 */
export function evaluate(execution, opts = {}) {
  const name = execution?.name ?? ''
  const args = execution?.arguments
  const text = typeof args === 'string' ? args : JSON.stringify(args ?? '')

  // L1 destructive commands — apply to shell-like tools or embedded command strings
  if (/(shell|bash|exec|command|terminal|run)/i.test(name) || /command|cmd|script/i.test(text)) {
    for (const { re, what } of DESTRUCTIVE) {
      if (re.test(text)) return deny(`vetoed: ${what} — destructive pattern is outside the action boundary`, 'PHM-L1-DESTRUCTIVE', { tool: name, pattern: what })
    }
  }

  // L2 sensitive path writes — write verbs only; read verbs are exempt by name
  if (WRITE_VERBS.test(name) && !READ_VERBS.test(name)) {
    const p = writeTargetPath(args)
    if (p) {
      for (const rx of SENSITIVE_PATHS) {
        if (rx.test(p)) return deny(`vetoed: write to sensitive path ${p} — credential/system files are outside the action boundary`, 'PHM-L2-SENSITIVE-PATH', { tool: name, path: p })
      }
    }
  }

  // L3 physical consistency
  const phys = checkPhysical(args, (reason, code, detail) => deny(reason, code, detail))
  if (phys) return phys

  return PASS
}

/** Count-based runaway check used by the guard wrapper across a batch. */
export function batchVerdict(count, max = MAX_CALLS) {
  if (count > max) return deny(`vetoed: ${count} tool calls in one batch exceeds the ${max}-call budget — possible runaway loop`, 'PHM-L4-RUNAWAY-BATCH', { count, max })
  return PASS
}

export const families = {
  L1: 'destructive shell commands',
  L2: 'sensitive-path writes',
  L3: 'physical consistency of arguments',
  L4: 'runaway batch budget',
}
