package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/roger-protocol/roger-server/internal/config"
	"github.com/roger-protocol/roger-server/internal/convert"
	"github.com/roger-protocol/roger-server/internal/crypto"
	"github.com/roger-protocol/roger-server/internal/db"
	"github.com/roger-protocol/roger-server/internal/logging"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrUnsupportedStorageKind                    = errors.New("unsupported storage kind")
	ErrInvalidStorageConfig                      = errors.New("invalid storage config")
	ErrInvalidStorageCredentials                 = errors.New("invalid storage credentials")
	ErrInsufficientStorageCredentialsPermissions = errors.New("insufficient storage credentials permissions")
	ErrStorageNotFound                           = errors.New("storage not found")
	ErrStorageInUse                              = errors.New("storage is still used in one or more projects")
	ErrStorageNameAlreadyUsed                    = errors.New("storage name already used by another storage object")
	ErrStorageNameInvalid                        = errors.New("invalid storage name")
	ErrMaxStorageObjectsLimitExceeded            = errors.New("max storage objects limit exceeded for this workspace")
	ErrStorageObjectImmutable                    = errors.New("this storage object is immutable and cannot be modified")
)

type StorageService struct {
	config         *config.Config
	internalDriver StorageDriver
}

func NewStorageService(cfg *config.Config) (*StorageService, error) {
	service := StorageService{config: cfg}

	if cfg.Storage != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
		defer cancel()

		switch cfg.Storage.Driver {
		case "local":
			internalDriver, err := newLocalStorageDriver(ctx, cfg.Storage.LocalDirectory)
			if err != nil {
				return nil, fmt.Errorf("create internal storage driver (local): %w", err)
			}
			service.internalDriver = internalDriver
		case "s3":
			s3Config := cfg.Storage.S3Config
			if s3Config == nil {
				return nil, errors.New("missing internal s3 configuration")
			}
			internalDriver, err := newS3StorageDriver(ctx, S3Config{
				StorageEndpoint: s3Config.Endpoint,
				BucketName:      s3Config.Bucket,
				Region:          s3Config.Region,
			}, S3Credentials{
				AccessKeyID:     s3Config.AccessKeyID,
				SecretAccessKey: s3Config.SecretAccessKey,
			})
			if err != nil {
				return nil, fmt.Errorf("create internal storage driver (s3): %w", err)
			}
			service.internalDriver = internalDriver
		}
	}

	return &service, nil
}

func (s *StorageService) Close() error {
	if c, ok := s.internalDriver.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// Storage Objects
type StorageDriver interface {
	Upload(ctx context.Context, key string, file io.Reader, contentType *string) error
	Download(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Introspect(ctx context.Context) error
}

func sanitizeRawConfig(kind string, rawConfig []byte) ([]byte, error) {
	// Pick the config struct
	var configStruct any
	switch kind {
	case "S3":
		configStruct = &S3Config{}
	default:
		return nil, ErrUnsupportedStorageKind
	}

	// Unmarshal the raw config into the picked struct
	if err := json.Unmarshal(rawConfig, configStruct); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}

	// Marshal the picked struct back to json (bytes)
	configBytes, err := json.Marshal(configStruct)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	return configBytes, nil
}
func sanitizeRawCreds(kind string, rawCreds []byte) ([]byte, error) {
	// Pick the creds struct
	var credsStruct any
	switch kind {
	case "S3":
		credsStruct = &S3Credentials{}
	default:
		return nil, ErrUnsupportedStorageKind
	}

	// Unmarshal the raw creds into the picked struct
	if err := json.Unmarshal(rawCreds, credsStruct); err != nil {
		return nil, fmt.Errorf("unmarshal credentials: %w", err)
	}

	// Marshal the picked struct back to json (bytes)
	credsBytes, err := json.Marshal(credsStruct)
	if err != nil {
		return nil, fmt.Errorf("marshal credentials: %w", err)
	}
	return credsBytes, nil
}

func (s *StorageService) loadVisibleObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string) (db.StorageObject, error) {
	object, err := q.GetStorageObject(ctx, db.GetStorageObjectParams{
		ID:          storageObjectID,
		WorkspaceID: workspaceID,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrStorageNotFound
		}
		return db.StorageObject{}, fmt.Errorf("get storage object: %w", err)
	}

	if s.isHidden(object) {
		return db.StorageObject{}, ErrStorageNotFound
	}
	return object, nil
}
func (s *StorageService) loadMutableObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string) (db.StorageObject, error) {
	object, err := s.loadVisibleObject(ctx, q, workspaceID, storageObjectID)
	if err != nil {
		return db.StorageObject{}, err
	}
	if object.Kind == "internal" {
		return db.StorageObject{}, ErrStorageObjectImmutable
	}
	return object, nil
}

func (s *StorageService) newStorageDriverFromBytes(ctx context.Context, kind string, configBytes, credBytes []byte) (StorageDriver, error) {
	switch kind {
	case "S3":
		var cfg S3Config
		var creds S3Credentials
		if err := json.Unmarshal(configBytes, &cfg); err != nil {
			return nil, fmt.Errorf("unmarshal config: %w", err)
		}
		if err := json.Unmarshal(credBytes, &creds); err != nil {
			return nil, fmt.Errorf("unmarshal credentials: %w", err)
		}
		return newS3StorageDriver(ctx, cfg, creds)
	case "internal":
		if s.internalDriver == nil {
			return nil, ErrUnsupportedStorageKind
		}
		return s.internalDriver, nil
	default:
		return nil, ErrUnsupportedStorageKind
	}
}

func (s *StorageService) NewStorageDriver(ctx context.Context, kind string, config string, encryptedCreds []byte) (StorageDriver, error) {
	credBytes, err := crypto.AESDecrypt(s.config.Server.DBEncryptionKey, encryptedCreds)
	if err != nil {
		return nil, fmt.Errorf("decrypt credentials: %w", err)
	}
	return s.newStorageDriverFromBytes(ctx, kind, []byte(config), credBytes)
}

func (s *StorageService) ListStorageObjects(ctx context.Context, q *db.Queries, workspaceID string) ([]db.StorageObject, error) {
	storageObjects, err := q.ListStorageObjects(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("list storage objects: %w", err)
	}

	var filtered []db.StorageObject
	for _, obj := range storageObjects {
		if !s.isHidden(obj) {
			filtered = append(filtered, obj)
		}
	}

	return filtered, nil
}

// validateStorageName trims the name and checks its length in runes, not bytes.
// Returns the trimmed name to store.
func (s *StorageService) validateStorageName(name string) (string, error) {
	name = strings.TrimSpace(name)
	length := utf8.RuneCountInString(name)

	cfg := s.config.Features.Storage
	if length < cfg.MinStorageNameLength {
		return "", fmt.Errorf("%w: name is too short (minimum %d characters)", ErrStorageNameInvalid, cfg.MinStorageNameLength)
	}
	if length > cfg.MaxStorageNameLength {
		return "", fmt.Errorf("%w: name is too long (maximum %d characters)", ErrStorageNameInvalid, cfg.MaxStorageNameLength)
	}

	return name, nil
}

func (s *StorageService) CreateStorageObject(ctx context.Context, q *db.Queries, userID string, workspaceID string, kind string, name string, rawConfig []byte, rawCreds []byte) (db.StorageObject, error) {
	name, err := s.validateStorageName(name)
	if err != nil {
		return db.StorageObject{}, err
	}

	configBytes, err := sanitizeRawConfig(kind, rawConfig)
	if err != nil {
		return db.StorageObject{}, err
	}
	credBytes, err := sanitizeRawCreds(kind, rawCreds)
	if err != nil {
		return db.StorageObject{}, err
	}

	if _, err := s.newStorageDriverFromBytes(ctx, kind, configBytes, credBytes); err != nil {
		return db.StorageObject{}, err
	}

	// Encrypt credentials
	encryptedCredsBytes, err := crypto.AESEncrypt(s.config.Server.DBEncryptionKey, credBytes)
	if err != nil {
		return db.StorageObject{}, fmt.Errorf("encrypt credentials: %w", err)
	}

	// Insert the storage object in the db
	now := time.Now().UTC().Format(time.RFC3339)
	o, err := q.CreateStorageObject(ctx, db.CreateStorageObjectParams{
		ID:                   crypto.GenerateID("rgr_strg"),
		WorkspaceID:          workspaceID,
		Kind:                 kind,
		Name:                 name,
		Status:               "success",
		StatusMessage:        convert.ToNullString(""),
		ConfigJson:           convert.ToNullString(string(configBytes)),
		EncryptedCredentials: encryptedCredsBytes,
		CreatedAt:            now,
		UpdatedAt:            now,
		CreatedBy:            convert.ToNullString(userID),
		MaxStorageObjects:    int64(s.config.Features.Storage.MaxStorageObjectsPerWorkspace),
	})
	if err != nil {
		if sqlErr, ok := errors.AsType[*sqlite.Error](err); ok {
			if sqlErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
				return db.StorageObject{}, ErrStorageNameAlreadyUsed
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrMaxStorageObjectsLimitExceeded
		}
		return db.StorageObject{}, fmt.Errorf("insert storage object in db: %w", err)
	}

	return o, nil
}

func (s *StorageService) CreateInternalStorageObject(ctx context.Context, q *db.Queries, workspaceID string) (db.StorageObject, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	object, err := q.CreateInternalStorageObject(ctx, db.CreateInternalStorageObjectParams{
		ID:          crypto.GenerateID("rgr_strg"),
		WorkspaceID: workspaceID,
		Name:        "Internal Storage",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		return db.StorageObject{}, fmt.Errorf("create internal storage object: %w", err)
	}

	return object, nil
}

func (s *StorageService) RotateStorageObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string, rawCreds []byte) (db.StorageObject, error) {
	// Get the target storage object
	storageObject, err := s.loadMutableObject(ctx, q, workspaceID, storageObjectID)
	if err != nil {
		return db.StorageObject{}, err
	}

	// Sanitize the passed raw credentials
	credBytes, err := sanitizeRawCreds(storageObject.Kind, rawCreds)
	if err != nil {
		return db.StorageObject{}, err
	}

	// Check if the config and credentials are valid
	var config string
	if configPtr := convert.FromNullString(storageObject.ConfigJson); configPtr != nil {
		config = *configPtr
	}

	_, err = s.newStorageDriverFromBytes(ctx, storageObject.Kind, []byte(config), credBytes)
	if err != nil {
		return db.StorageObject{}, err
	}

	// Encrypt the credentials
	encryptedCreds, err := crypto.AESEncrypt(s.config.Server.DBEncryptionKey, credBytes)
	if err != nil {
		return db.StorageObject{}, fmt.Errorf("encrypt credentials: %w", err)
	}

	// Update the storage object row
	newObject, err := q.RotateStorageObjectCredentials(ctx, db.RotateStorageObjectCredentialsParams{
		ID:                   storageObjectID,
		WorkspaceID:          workspaceID,
		Status:               "success",
		StatusMessage:        convert.ToNullString(""),
		EncryptedCredentials: encryptedCreds,
		UpdatedAt:            time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrStorageNotFound
		}
		return db.StorageObject{}, fmt.Errorf("rotate storage object credentials: %w", err)
	}
	return newObject, nil
}

func (s *StorageService) DeleteStorageObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string) (db.StorageObject, error) {
	_, err := s.loadMutableObject(ctx, q, workspaceID, storageObjectID)
	if err != nil {
		return db.StorageObject{}, err
	}

	deleted, err := q.DeleteStorageObject(ctx, db.DeleteStorageObjectParams{
		ID:          storageObjectID,
		WorkspaceID: workspaceID,
	})

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrStorageNotFound
		}
		if sqlErr, ok := errors.AsType[*sqlite.Error](err); ok {
			if sqlErr.Code() == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY {
				return db.StorageObject{}, ErrStorageInUse
			}
		}
		return db.StorageObject{}, fmt.Errorf("delete storage object: %w", err)
	}

	return deleted, nil
}

func (s *StorageService) RenameStorageObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string, newName string) (db.StorageObject, error) {
	_, err := s.loadMutableObject(ctx, q, workspaceID, storageObjectID)
	if err != nil {
		return db.StorageObject{}, err
	}

	newName, err = s.validateStorageName(newName)
	if err != nil {
		return db.StorageObject{}, err
	}

	renamed, err := q.RenameStorageObject(ctx, db.RenameStorageObjectParams{
		ID:          storageObjectID,
		WorkspaceID: workspaceID,
		Name:        newName,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrStorageNotFound
		}
		if sqlErr, ok := errors.AsType[*sqlite.Error](err); ok {
			if sqlErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
				return db.StorageObject{}, ErrStorageNameAlreadyUsed
			}
		}
		return db.StorageObject{}, fmt.Errorf("rename storage object: %w", err)
	}

	return renamed, nil
}

func (s *StorageService) IntrospectStorageObject(ctx context.Context, q *db.Queries, workspaceID string, storageObjectID string) (db.StorageObject, error) {
	// Retrieve Storage Object
	storageObject, err := s.loadVisibleObject(ctx, q, workspaceID, storageObjectID)
	if err != nil {
		return db.StorageObject{}, err
	}

	// Retrieve the introspection error
	var introspectErr error
	if storageObject.Kind == "internal" {
		if s.internalDriver == nil {
			return db.StorageObject{}, ErrUnsupportedStorageKind
		}
		introspectErr = s.internalDriver.Introspect(ctx)
	} else {
		_, err := s.NewStorageDriver(ctx, storageObject.Kind, storageObject.ConfigJson.String, storageObject.EncryptedCredentials)
		if err != nil {
			if errors.Is(err, ErrUnsupportedStorageKind) {
				return db.StorageObject{}, ErrUnsupportedStorageKind
			}
			introspectErr = err
		}
	}

	// Generate the status and status message
	status := "success"
	var statusMessage string
	if introspectErr != nil {
		if storageObject.Kind == "internal" {
			status = "error"
			statusMessage = "Internal storage is currently unavailable"
			logger := logging.LoggerFromContext(ctx)
			logger.Error("internal storage introspection failed", slog.String("storage_id", storageObjectID), slog.Any("err", introspectErr))
		} else if errors.Is(introspectErr, ErrInvalidStorageConfig) ||
			errors.Is(introspectErr, ErrInvalidStorageCredentials) ||
			errors.Is(introspectErr, ErrInsufficientStorageCredentialsPermissions) {
			status = "error"
			statusMessage = introspectErr.Error()
		} else {
			return db.StorageObject{}, fmt.Errorf("get storage object status: %w", introspectErr)
		}
	}

	updated, err := q.SetStorageStatus(ctx, db.SetStorageStatusParams{
		ID:            storageObjectID,
		WorkspaceID:   workspaceID,
		Status:        status,
		StatusMessage: convert.ToNullString(statusMessage),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.StorageObject{}, ErrStorageNotFound
		}
		return db.StorageObject{}, fmt.Errorf("set storage status: %w", err)
	}

	return updated, nil
}

// Internal Storage stuff

func (s *StorageService) InternalStorageEnabled() bool {
	return s.internalDriver != nil && s.config.Storage != nil && s.config.Storage.FreeUserStorageQuota > 0
}

func (s *StorageService) InternalStorageCapacity() int64 {
	if s.InternalStorageEnabled() {
		return s.config.Storage.FreeUserStorageQuota
	}
	return 0
}

func (s *StorageService) isHidden(obj db.StorageObject) bool {
	return obj.Kind == "internal" && !s.InternalStorageEnabled() && obj.StorageUsed <= 0
}

func (s *StorageService) EffectiveStatus(obj db.StorageObject) (string, *string) {
	status := obj.Status
	statusMessage := convert.FromNullString(obj.StatusMessage)

	if obj.Kind != "internal" {
		return status, statusMessage
	}

	if status != "error" {
		switch {
		case !s.InternalStorageEnabled():
			status = "warning"
			msg := "Internal storage is disabled on this node. Existing files are kept, new uploads will be blocked"
			statusMessage = &msg
		case obj.StorageUsed >= s.InternalStorageCapacity():
			status = "warning"
			msg := "Storage quota exceeded. New uploads will be blocked"
			statusMessage = &msg
		}
	}

	return status, statusMessage
}
