package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/roger-protocol/roger-server/internal/convert"
	"github.com/roger-protocol/roger-server/internal/db"
	"github.com/roger-protocol/roger-server/internal/logging"
	"github.com/roger-protocol/roger-server/internal/services"
)

func (s *Server) toApiStorageObject(object db.StorageObject) (StorageObject, error) {
	kind := object.Kind
	createdAt, err := time.Parse(time.RFC3339Nano, object.CreatedAt)
	if err != nil {
		return StorageObject{}, err
	}

	updatedAt, err := time.Parse(time.RFC3339Nano, object.UpdatedAt)
	if err != nil {
		return StorageObject{}, err
	}

	status, statusMessage := s.storage.EffectiveStatus(object)

	switch kind {
	case "S3":
		var config services.S3Config
		var rawConfig string
		if configPtr := convert.FromNullString(object.ConfigJson); configPtr != nil {
			rawConfig = *configPtr
		}
		if err := json.Unmarshal([]byte(rawConfig), &config); err != nil {
			return StorageObject{}, fmt.Errorf("parse storage config: %w", err)
		}

		var S3StorageObject StorageObject
		S3StorageObject.FromS3CompatibleStorage(S3CompatibleStorage{
			Id:              object.ID,
			Name:            object.Name,
			Kind:            S3CompatibleStorageKind(object.Kind),
			Status:          S3CompatibleStorageStatus(status),
			StatusMessage:   statusMessage,
			BucketName:      config.BucketName,
			StorageEndpoint: config.StorageEndpoint,
			Region:          config.Region,
			CreatedAt:       createdAt,
			UpdatedAt:       updatedAt,
		})
		return S3StorageObject, nil
	case "internal":
		var InternalStorageObject StorageObject
		InternalStorageObject.FromInternalStorage(InternalStorage{
			Id:              object.ID,
			Name:            object.Name,
			Kind:            InternalStorageKind(object.Kind),
			Status:          InternalStorageStatus(status),
			StatusMessage:   statusMessage,
			StorageCapacity: int(s.storage.InternalStorageCapacity()),
			StorageUsed:     int(object.StorageUsed),
			CreatedAt:       createdAt,
			UpdatedAt:       updatedAt,
		})

		return InternalStorageObject, nil
	default:
		return StorageObject{}, services.ErrUnsupportedStorageKind
	}
}

func (s *Server) ListStorageObjects(ctx context.Context, request ListStorageObjectsRequestObject) (ListStorageObjectsResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return ListStorageObjects500JSONResponse(serverError), nil
	}

	objects, err := s.storage.ListStorageObjects(ctx, s.queries, actor.WorkspaceID)
	if err != nil {
		return nil, fmt.Errorf("list storage objects: %w", err)
	}

	apiObjects := []StorageObject{}
	for _, object := range objects {
		apiObject, err := s.toApiStorageObject(object)
		if err != nil {
			logging.LoggerFromContext(ctx).Error("skipping malformed storage object",
				slog.String("storage_id", object.ID),
				slog.String("kind", object.Kind),
				slog.Any("error", err),
			)
			continue
		}
		apiObjects = append(apiObjects, apiObject)
	}

	return ListStorageObjects200JSONResponse(apiObjects), nil
}

func (s *Server) CreateStorageObject(ctx context.Context, request CreateStorageObjectRequestObject) (CreateStorageObjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return CreateStorageObject500JSONResponse(serverError), nil
	}

	// Parse Body
	rawBody, err := request.Body.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}

	var meta struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rawBody, &meta); err != nil {
		return CreateStorageObject400JSONResponse(newApiError("invalid_request", "Invalid body: missing 'kind' or 'name' field")), nil
	}

	// Enforce config constraints
	config := s.config.Features.Storage
	if !slices.Contains(config.SupportedStorageKinds, meta.Kind) {
		return CreateStorageObject400JSONResponse(newApiError("invalid_request", "Unsupported storage kind")), nil
	}
	// Just in case
	if meta.Kind == "internal" {
		return CreateStorageObject400JSONResponse(newApiError("invalid_request", "Cannot create a storage object of type 'internal'")), nil
	}

	if len(meta.Name) < config.MinStorageNameLength {
		return CreateStorageObject400JSONResponse(newApiError("invalid_request", fmt.Sprintf("The provided storage name is too short (< %v)", config.MinStorageNameLength))), nil
	}
	if len(meta.Name) > config.MaxStorageNameLength {
		return CreateStorageObject400JSONResponse(newApiError("invalid_request", fmt.Sprintf("The provided storage name is too long (> %v)", config.MaxStorageNameLength))), nil
	}

	newObject, err := s.storage.CreateStorageObject(ctx, s.queries, actor.UserID, actor.WorkspaceID, meta.Kind, meta.Name, rawBody, rawBody)
	if err != nil {
		if errors.Is(err, services.ErrInvalidStorageConfig) || errors.Is(err, services.ErrStorageNameAlreadyUsed) {
			return CreateStorageObject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		if errors.Is(err, services.ErrInvalidStorageCredentials) {
			return CreateStorageObject400JSONResponse(newApiError("invalid_credentials", err.Error())), nil
		}
		if errors.Is(err, services.ErrInsufficientStorageCredentialsPermissions) {
			return CreateStorageObject400JSONResponse(newApiError("insufficient_permissions", err.Error())), nil
		}
		if errors.Is(err, services.ErrMaxStorageObjectsLimitExceeded) {
			return CreateStorageObject422JSONResponse(newApiError("max_storage_objects_exceeded", err.Error())), nil
		}
		return nil, fmt.Errorf("create storage object: %w", err)
	}

	apiObject, err := s.toApiStorageObject(newObject)
	if err != nil {
		return nil, err
	}

	return CreateStorageObject200JSONResponse(apiObject), nil
}

func (s *Server) RenameStorageObject(ctx context.Context, request RenameStorageObjectRequestObject) (RenameStorageObjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return RenameStorageObject500JSONResponse(serverError), nil
	}
	newName := request.Body.Name

	// Enforce config constraints
	config := s.config.Features.Storage
	if len(newName) < config.MinStorageNameLength {
		return RenameStorageObject400JSONResponse(newApiError("invalid_request", fmt.Sprintf("The provided storage name is too short (< %v)", config.MinStorageNameLength))), nil
	}
	if len(newName) > config.MaxStorageNameLength {
		return RenameStorageObject400JSONResponse(newApiError("invalid_request", fmt.Sprintf("The provided storage name is too long (> %v)", config.MaxStorageNameLength))), nil
	}

	renamed, err := s.storage.RenameStorageObject(ctx, s.queries, actor.WorkspaceID, request.StorageId, newName)
	if err != nil {
		if errors.Is(err, services.ErrStorageNotFound) {
			return RenameStorageObject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		if errors.Is(err, services.ErrStorageNameAlreadyUsed) || errors.Is(err, services.ErrStorageObjectImmutable) {
			return RenameStorageObject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		return nil, err
	}

	storageObject, err := s.toApiStorageObject(renamed)
	if err != nil {
		return nil, err
	}
	return RenameStorageObject200JSONResponse(storageObject), nil
}

func (s *Server) RotateStorageObject(ctx context.Context, request RotateStorageObjectRequestObject) (RotateStorageObjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return RotateStorageObject500JSONResponse(serverError), nil
	}

	rawBody, err := request.Body.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}

	rotated, err := s.storage.RotateStorageObject(ctx, s.queries, actor.WorkspaceID, request.StorageId, rawBody)
	if err != nil {
		if errors.Is(err, services.ErrInvalidStorageConfig) || errors.Is(err, services.ErrStorageObjectImmutable) {
			return RotateStorageObject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		if errors.Is(err, services.ErrStorageNotFound) {
			return RotateStorageObject404JSONResponse(newApiError("resource_not_found", "Storage object not found")), nil
		}
		if errors.Is(err, services.ErrInsufficientStorageCredentialsPermissions) {
			return RotateStorageObject400JSONResponse(newApiError("insufficient_permissions", err.Error())), nil
		}
		if errors.Is(err, services.ErrInvalidStorageCredentials) {
			return RotateStorageObject400JSONResponse(newApiError("invalid_credentials", err.Error())), nil
		}
		return nil, fmt.Errorf("rotate storage object: %w", err)
	}

	storageObject, err := s.toApiStorageObject(rotated)
	if err != nil {
		return nil, err
	}

	return RotateStorageObject200JSONResponse(storageObject), nil
}

func (s *Server) DeleteStorageObject(ctx context.Context, request DeleteStorageObjectRequestObject) (DeleteStorageObjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return DeleteStorageObject500JSONResponse(serverError), nil
	}

	deleted, err := s.storage.DeleteStorageObject(ctx, s.queries, actor.WorkspaceID, request.StorageId)
	if err != nil {
		if errors.Is(err, services.ErrStorageNotFound) {
			return DeleteStorageObject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		if errors.Is(err, services.ErrStorageInUse) {
			return DeleteStorageObject409JSONResponse(newApiError("storage_in_use", err.Error())), nil
		}
		if errors.Is(err, services.ErrStorageObjectImmutable) {
			return DeleteStorageObject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		return nil, fmt.Errorf("delete storage object: %w", err)
	}

	storageObject, err := s.toApiStorageObject(deleted)
	if err != nil {
		return nil, err
	}
	return DeleteStorageObject200JSONResponse(storageObject), nil
}

func (s *Server) IntrospectStorageObject(ctx context.Context, request IntrospectStorageObjectRequestObject) (IntrospectStorageObjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return IntrospectStorageObject500JSONResponse(serverError), nil
	}

	updated, err := s.storage.IntrospectStorageObject(ctx, s.queries, actor.WorkspaceID, request.StorageId)
	if err != nil {
		if errors.Is(err, services.ErrStorageNotFound) {
			return IntrospectStorageObject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		if errors.Is(err, services.ErrUnsupportedStorageKind) {
			return IntrospectStorageObject500JSONResponse(newApiError("server_error", "This storage object kind is no longer supported by the node")), nil
		}
		return nil, fmt.Errorf("introspect storage object: %w", err)
	}

	storageObject, err := s.toApiStorageObject(updated)
	if err != nil {
		return nil, err
	}
	return IntrospectStorageObject200JSONResponse(storageObject), nil
}
