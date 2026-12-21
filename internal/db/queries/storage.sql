-- name: ListStorageObjects :many
SELECT * FROM storage_objects
WHERE workspace_id = ?;

-- name: GetStorageObject :one
SELECT * FROM storage_objects
WHERE workspace_id = ? AND id = ?
LIMIT 1;

-- name: CreateStorageObject :one
INSERT INTO storage_objects (
    id,
    workspace_id,
    kind,
    name,
    status,
    status_message,
    config_json,
    encrypted_credentials,
    created_at,
    updated_at,
    created_by
)
SELECT
    @id,
    @workspace_id,
    @kind,
    @name,
    @status,
    @status_message,
    @config_json,
    @encrypted_credentials,
    @created_at,
    @updated_at,
    @created_by
WHERE (
    SELECT COUNT(*)
    FROM storage_objects AS so
    WHERE so.workspace_id = @workspace_id
) < CAST(@max_storage_objects AS INTEGER)
RETURNING *;

-- name: DeleteStorageObject :one
DELETE FROM storage_objects
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: RenameStorageObject :one
UPDATE storage_objects
SET
    name = ?,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: RotateStorageObjectCredentials :one
UPDATE storage_objects
SET
    status = ?,
    status_message = ?,
    encrypted_credentials = ?,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: IncrementStorageObjectUsage :one
UPDATE storage_objects
SET
    storage_used = storage_used + @uploaded_file_size,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: DecrementStorageObjectUsage :one
UPDATE storage_objects
SET
    storage_used = storage_used - @deleted_file_size,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;

-- name: SetStorageStatus :one
UPDATE storage_objects
SET
    status = ?,
    status_message = ?,
    updated_at = ?
WHERE id = ? AND workspace_id = ?
RETURNING *;
