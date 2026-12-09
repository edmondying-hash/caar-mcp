-- Root-signed revocations of issuing keys (caar.root-revocation/v1).
-- The document is verified under the pinned root before it is stored, and
-- again at every startup.
CREATE TABLE root_revocations (
  revocation_id TEXT PRIMARY KEY,
  revoked_key_id TEXT NOT NULL,
  document JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
