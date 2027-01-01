-- +goose Up
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    storage_id TEXT NOT NULL REFERENCES storage_objects(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('game')),
    created_at TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL,
    last_deployed_at TEXT,

    UNIQUE (workspace_id, name)
);

-- +goose Down
DROP TABLE IF EXISTS projects;
