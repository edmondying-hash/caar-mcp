/**
 * One signed digest over a tool's name, description, JSON schema, and code.
 *
 * Wire format (`caar.tool-binding/v0`) is identical to Python `caar-mcp`:
 *
 *   SHA-256(JCS({
 *     v: "caar.tool-binding/v0",
 *     name, description, input_schema,
 *     code_sha256,      // SHA-256 of Function.prototype.toString.call(fn)
 *     bytecode_sha256,  // SHA-256 of deterministic normalized JS executable token stream
 *     consts_sha256     // SHA-256 of canonical fingerprint over function metadata,
 *                       // extracted literals/identifiers, own property descriptors,
 *                       // and optional explicit closure/config bindings
 *   }))
 *
 * Unlike CPython, V8 does not expose portable cross-process bytecode or
 * reflective closure cells. Hashing exact source, normalized token structure,
 * function own properties, and explicit bindings keeps digests deterministic
 * across Node processes.
 *
 * The binding document carries `runtime` (for example `node-22`). Pins are
 * intentionally scoped to the runtime line whose code commitment they cover;
 * re-issue the CapCert when upgrading runtime major versions.
 */

import { canonicalize, sha256Hex } from "./canonical.js";
import { Malformed } from "./errors.js";

export const BINDING_VERSION = "caar.tool-binding/v0";
/** Runtime line that scopes bytecode commitments (for example `node-22`). */
export const BINDING_RUNTIME = `node-${process.versions.node.split(".")[0]}`;

const HEX64_RE = /^[0-9a-f]{64}$/;
const NATIVE_CODE_RE = /\{\s*\[native code\]\s*\}$/;

export interface ToolBindingMaterial {
  v: typeof BINDING_VERSION;
  runtime: string;
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  code_sha256: string;
  bytecode_sha256: string;
  consts_sha256: string;
}

export interface ToolBindingOptions {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  fn: Function;
  /** Optional explicit captured constants/config to bind alongside the function. */
  bindings?: Record<string, unknown>;
}

interface JsToken {
  kind: "id" | "num" | "str" | "punct";
  value: string;
}

/** Lightweight deterministic JS lexer for structural & literal fingerprinting. */
function tokenizeJs(source: string): JsToken[] {
  const tokens: JsToken[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === "\f" || ch === "\v") {
      i += 1;
      continue;
    }
    // Single-line comment
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") {
        i += 1;
      }
      continue;
    }
    // Multi-line comment
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        i += 1;
      }
      i += 2;
      continue;
    }
    // String or template literal
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      let start = i;
      i += 1;
      while (i < n) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "str", value: source.slice(start, i) });
      continue;
    }
    // Numeric literal
    if (ch >= "0" && ch <= "9") {
      const start = i;
      while (i < n && /[0-9a-fA-FxXoObBn._eE+-]/.test(source[i])) {
        if ((source[i] === "+" || source[i] === "-") && !/[eE]/.test(source[i - 1] ?? "")) {
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "num", value: source.slice(start, i) });
      continue;
    }
    // Identifier
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(source[i])) {
        i += 1;
      }
      tokens.push({ kind: "id", value: source.slice(start, i) });
      continue;
    }
    // Multi-char punctuators / single punctuator
    const three = source.slice(i, i + 3);
    const two = source.slice(i, i + 2);
    if (
      three === "===" ||
      three === "!==" ||
      three === ">>>" ||
      three === "..." ||
      three === "??=" ||
      three === "&&=" ||
      three === "||="
    ) {
      tokens.push({ kind: "punct", value: three });
      i += 3;
      continue;
    }
    if (
      two === "=>" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "&&" ||
      two === "||" ||
      two === "??" ||
      two === "**" ||
      two === "++" ||
      two === "--" ||
      two === "+=" ||
      two === "-=" ||
      two === "*=" ||
      two === "/=" ||
      two === "%=" ||
      two === "?." ||
      two === "<<" ||
      two === ">>"
    ) {
      tokens.push({ kind: "punct", value: two });
      i += 2;
      continue;
    }
    tokens.push({ kind: "punct", value: ch });
    i += 1;
  }
  return tokens;
}

function fingerprintValue(value: unknown, seen: Map<object, number>): unknown {
  if (value === null) {
    return ["null"];
  }
  if (value === undefined) {
    return ["undefined"];
  }
  const kind = typeof value;
  if (kind === "boolean") {
    return ["bool", value];
  }
  if (kind === "number") {
    return ["number", Object.is(value, -0) ? "-0" : String(value)];
  }
  if (kind === "bigint") {
    return ["bigint", String(value)];
  }
  if (kind === "string") {
    return ["str", value];
  }
  if (kind === "symbol") {
    return ["symbol", String(value)];
  }
  if (kind === "function") {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
    const fn = value as Function;
    if (seen.has(fn)) {
      return ["cycle", seen.get(fn)];
    }
    seen.set(fn, seen.size);
    try {
      const src = Function.prototype.toString.call(fn);
      return ["function", fn.name, fn.length, src];
    } finally {
      seen.delete(fn);
    }
  }
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    return ["bytes", Buffer.from(value).toString("hex")];
  }
  if (value instanceof Date) {
    return ["date", value.toISOString()];
  }
  if (value instanceof RegExp) {
    return ["regexp", value.source, value.flags];
  }
  const obj = value as object;
  if (seen.has(obj)) {
    return ["cycle", seen.get(obj)];
  }
  seen.set(obj, seen.size);
  try {
    if (Array.isArray(value)) {
      return ["array", value.map((item) => fingerprintValue(item, seen))];
    }
    if (value instanceof Set) {
      const items = [...value]
        .map((item) => JSON.stringify(fingerprintValue(item, seen)))
        .sort();
      return ["set", items];
    }
    if (value instanceof Map) {
      const entries = [...value.entries()]
        .map(([k, v]) => [
          JSON.stringify(fingerprintValue(k, seen)),
          fingerprintValue(v, seen),
        ] as [string, unknown])
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      return ["map", entries];
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return ["object", keys.map((k) => [k, fingerprintValue(record[k], seen)])];
  } finally {
    seen.delete(obj);
  }
}

// eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
function requireInspectableFunction(fn: unknown): { fn: Function; source: string } {
  if (typeof fn !== "function") {
    throw new Malformed("tool binding requires a JavaScript function");
  }
  const source = Function.prototype.toString.call(fn);
  if (!source || NATIVE_CODE_RE.test(source.trim())) {
    throw new Malformed("tool source is not available to bind (native or bound function)");
  }
  return { fn, source };
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function toolBindingMaterial(options: ToolBindingOptions): ToolBindingMaterial {
  const { name, description, inputSchema, fn, bindings } = options;
  if (typeof name !== "string" || !name) {
    throw new Malformed("tool name must be a non-empty string");
  }
  if (typeof description !== "string") {
    throw new Malformed("tool description must be a string");
  }
  if (!isPlainJsonObject(inputSchema)) {
    throw new Malformed("tool input_schema must be a JSON object");
  }
  const { fn: callable, source } = requireInspectableFunction(fn);
  const tokens = tokenizeJs(source);

  const isAsync = callable.constructor?.name === "AsyncFunction";
  const isGenerator =
    callable.constructor?.name === "GeneratorFunction" ||
    callable.constructor?.name === "AsyncGeneratorFunction";

  const seen = new Map<object, number>();
  seen.set(callable, 0);

  const ownProps: Array<[string, unknown]> = [];
  const standardKeys = new Set(["length", "name", "prototype", "arguments", "caller"]);
  for (const key of Reflect.ownKeys(callable).sort((a, b) =>
    String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0,
  )) {
    const keyName = typeof key === "symbol" ? `symbol:${key.toString()}` : key;
    if (typeof key === "string" && standardKeys.has(key)) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(callable, key);
    if (!desc) {
      continue;
    }
    if ("value" in desc) {
      ownProps.push([keyName, ["value", fingerprintValue(desc.value, seen)]]);
    } else {
      ownProps.push([
        keyName,
        [
          "accessor",
          fingerprintValue(desc.get, seen),
          fingerprintValue(desc.set, seen),
        ],
      ]);
    }
  }

  const literals = tokens.filter((t) => t.kind === "str" || t.kind === "num").map((t) => [t.kind, t.value]);
  const identifiers = tokens.filter((t) => t.kind === "id").map((t) => t.value);

  const structurePayload = JSON.stringify([
    "js.structure/v0",
    callable.name,
    callable.length,
    isAsync,
    isGenerator,
    tokens.map((t) => [t.kind, t.value]),
  ]);

  const constsPayload = JSON.stringify([
    "js.consts/v0",
    {
      name: callable.name,
      length: callable.length,
      isAsync,
      isGenerator,
      hasPrototype: Object.prototype.hasOwnProperty.call(callable, "prototype"),
      literals,
      identifiers,
      ownProps,
      bindings: bindings === undefined ? null : fingerprintValue(bindings, seen),
    },
  ]);

  return {
    v: BINDING_VERSION,
    runtime: BINDING_RUNTIME,
    name,
    description,
    input_schema: inputSchema,
    code_sha256: sha256Hex(Buffer.from(source, "utf-8")),
    bytecode_sha256: sha256Hex(Buffer.from(structurePayload, "utf-8")),
    consts_sha256: sha256Hex(Buffer.from(constsPayload, "utf-8")),
  };
}

/** SHA-256 lowercase hex of the JCS binding document. One digest covers all inputs. */
export function toolBindingDigest(options: ToolBindingOptions): string {
  const material = toolBindingMaterial(options);
  return sha256Hex(canonicalize(material));
}

export function digestHexOk(value: unknown): value is string {
  return typeof value === "string" && HEX64_RE.test(value);
}
