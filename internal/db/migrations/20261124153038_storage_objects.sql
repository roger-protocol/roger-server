-- +goose Up
CREATE TABLE storage_objects(
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('S3', 'internal')),
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'warning', 'error', 'info')),
    status_message TEXT,

    config_json TEXT,
    encrypted_credentials BLOB,

    -- Every storage metric must be in base-2
    storage_used INTEGER NOT NULL DEFAULT 0,

    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,

    UNIQUE (workspace_id, name), -- Automatically creates a BTree indexing workspace_ids

    CHECK (storage_used >= 0),
    CHECK (
        (kind='S3' AND config_json IS NOT NULL AND encrypted_credentials IS NOT NULL)
        OR
        (kind='internal' AND config_json IS NULL AND encrypted_credentials IS NULL)
    )
);

-- +goose Down
DROP TABLE IF EXISTS storage_objects;
