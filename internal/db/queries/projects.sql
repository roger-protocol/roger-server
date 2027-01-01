-- name: ListProjects :many
SELECT * FROM projects
WHERE workspace_id = ?
ORDER BY created_at DESC;

-- name: CreateProject :one
INSERT INTO projects (
    id,
    workspace_id,
    storage_id,
    name,
    kind,
    created_at,
    created_by,
    updated_at
)
SELECT
    @id,
    @workspace_id,
    @storage_id,
    @name,
    @kind,
    @created_at,
    @created_by,
    @updated_at
WHERE (
    SELECT COUNT(*)
    FROM projects AS p
    WHERE p.workspace_id = @workspace_id
) < CAST(@max_projects AS INTEGER)
RETURNING *;

-- name: RenameProject :one
UPDATE projects
SET
    name = ?,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: DeleteProject :one
DELETE FROM projects
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: SetProjectLastDeployedAt :one
UPDATE projects
SET
    last_deployed_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;
