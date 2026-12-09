/**
 * JSON logs. Field names that look like secrets are redacted, and any string
 * that contains a PEM private key is redacted. AWS ARNs keep their service and
 * region but lose the account id and resource. Do not log request bodies.
 */

export interface Logger {
  info(event: string, fields?: Record<string, unknown>): void;
  error(event: string, fields?: Record<string, unknown>): void;
}

const ARN_RE = /arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]+):([a-z0-9-]*):[0-9]{12}:[^\s"',]+/g;

const SECRET_FIELD =
  /passphrase|password|secret|token|authorization|credential|api_key|private|pem|pop/i;

function scrub(value: unknown, depth: number): unknown {
  if (depth > 6) {
    return "[depth]";
  }
  if (typeof value === "string") {
    if (value.includes("PRIVATE KEY") || value.includes("BEGIN ENCRYPTED")) {
      return "[redacted]";
    }
    const scrubbed = value.replace(ARN_RE, "arn:$1:$2:$3:[account]:[redacted]");
    return scrubbed.length > 2_000 ? `${scrubbed.slice(0, 2_000)}…` : scrubbed;
  }
  if (typeof value === "number" || typeof value === "boolean" || value === null || value === undefined) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => scrub(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, inner] of Object.entries(value as Record<string, unknown>)) {
      out[key] = SECRET_FIELD.test(key) ? "[redacted]" : scrub(inner, depth + 1);
    }
    return out;
  }
  return "[unsupported]";
}

export function createLogger(write: (line: string) => void = (line) => {
  process.stdout.write(`${line}\n`);
}): Logger {
  const emit = (level: "info" | "error", event: string, fields?: Record<string, unknown>): void => {
    const payload = {
      ts: new Date().toISOString(),
      level,
      event,
      ...(fields === undefined ? {} : (scrub(fields, 0) as Record<string, unknown>)),
    };
    write(JSON.stringify(payload));
  };
  return {
    info(event, fields) {
      emit("info", event, fields);
    },
    error(event, fields) {
      emit("error", event, fields);
    },
  };
}
