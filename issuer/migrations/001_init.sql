CREATE TABLE clients (
  client_id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  policy_json JSONB NOT NULL,
  disabled BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE issued_certs (
  cert_id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients (client_id),
  subject_id TEXT NOT NULL,
  role TEXT NOT NULL,
  issuer_key_id TEXT NOT NULL,
  not_before TIMESTAMPTZ NOT NULL,
  not_after TIMESTAMPTZ NOT NULL,
  body_sha256 TEXT NOT NULL,
  idempotency_key TEXT,
  cert_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX issued_certs_idempotency
  ON issued_certs (client_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE revocations (
  cert_id TEXT PRIMARY KEY REFERENCES issued_certs (cert_id),
  revoked_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  revoked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
  id BIGSERIAL PRIMARY KEY,
  ts TIMESTAMPTZ NOT NULL DEFAULT now(),
  event TEXT NOT NULL,
  client_id TEXT,
  cert_id TEXT,
  detail JSONB NOT NULL
);

CREATE INDEX audit_log_ts ON audit_log (ts);
