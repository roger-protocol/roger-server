-- +goose Up
CREATE TABLE storage_objects(
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    kind TEXT NOT NULL CHECK (kind IN ("S3", "internal")),
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ("success", "warning", "error", "info")),
    status_message TEXT,

    config_json TEXT NOT NULL,
    encrypted_credentials BLOB NOT NULL,

    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),

    UNIQUE (workspace_id, name) -- Automatically creates a BTree indexing workspace_ids
);

-- +goose Down
DROP TABLE IF EXISTS storage_objects;
