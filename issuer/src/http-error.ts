/** HTTP failure with a stable code. `message` is safe to return to the client. */
export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds: number | null;

  constructor(status: number, code: string, message: string, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** Startup failure. The message must not contain key material or secrets. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

export function clientErrorBody(err: HttpError, requestId: string): Record<string, unknown> {
  return {
    ok: false,
    error: err.code,
    message: err.message,
    request_id: requestId,
  };
}
