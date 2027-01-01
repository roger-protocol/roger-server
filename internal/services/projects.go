package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/roger-protocol/roger-server/internal/config"
	"github.com/roger-protocol/roger-server/internal/convert"
	"github.com/roger-protocol/roger-server/internal/crypto"
	"github.com/roger-protocol/roger-server/internal/db"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrProjectNameInvalid       = errors.New("invalid project name")
	ErrProjectNameAlreadyUsed   = errors.New("project name already used in this workspace")
	ErrInvalidProjectKind       = errors.New("invalid project kind")
	ErrProjectNotFound          = errors.New("project not found")
	ErrMaxProjectsLimitExceeded = errors.New("max projects limit exceeded for this workspace")
)

type ProjectService struct {
	config  *config.Config
	storage *StorageService
}

func NewProjectService(cfg *config.Config, s *StorageService) *ProjectService {
	return &ProjectService{config: cfg, storage: s}
}

func (s *ProjectService) validateProjectName(name string) (string, error) {
	name = strings.TrimSpace(name)
	nameLength := utf8.RuneCountInString(name)

	projectConfig := s.config.Features.Projects
	if nameLength < projectConfig.MinProjectNameLength {
		return "", fmt.Errorf("%w: name is too short (minimum %d characters)", ErrProjectNameInvalid, projectConfig.MinProjectNameLength)
	}
	if nameLength > projectConfig.MaxProjectNameLength {
		return "", fmt.Errorf("%w: name is too long (maximum %d characters)", ErrProjectNameInvalid, projectConfig.MaxProjectNameLength)
	}
	return name, nil
}

func (s *ProjectService) ListProjects(ctx context.Context, q *db.Queries, workspaceID string) ([]db.Project, error) {
	projects, err := q.ListProjects(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	return projects, nil
}

func (s *ProjectService) CreateProject(ctx context.Context, q *db.Queries, workspaceID string, userID string, name string, kind string, storageID string) (db.Project, error) {
	name, err := s.validateProjectName(name)
	if err != nil {
		return db.Project{}, err
	}

	storage, err := s.storage.loadVisibleObject(ctx, q, workspaceID, storageID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.Project{}, ErrStorageNotFound
		}
		return db.Project{}, fmt.Errorf("load storage object: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	project, err := q.CreateProject(ctx, db.CreateProjectParams{
		ID:          crypto.GenerateID("rgr_prj"),
		Name:        name,
		Kind:        kind,
		WorkspaceID: workspaceID,
		StorageID:   storage.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		CreatedBy:   convert.ToNullString(userID),
		MaxProjects: int64(s.config.Features.Projects.MaxProjectsPerWorkspace),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.Project{}, ErrMaxProjectsLimitExceeded
		}
		if sqlErr, ok := errors.AsType[*sqlite.Error](err); ok {
			switch sqlErr.Code() {
			case sqlite3.SQLITE_CONSTRAINT_UNIQUE:
				return db.Project{}, ErrProjectNameAlreadyUsed
			case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
				return db.Project{}, ErrStorageNotFound
			case sqlite3.SQLITE_CONSTRAINT_CHECK:
				return db.Project{}, fmt.Errorf("%w: %q", ErrInvalidProjectKind, kind)
			}
		}
		return db.Project{}, fmt.Errorf("create project: %w", err)
	}

	return project, nil
}

func (s *ProjectService) DeleteProject(ctx context.Context, q *db.Queries, workspaceID string, projectID string) (db.Project, error) {
	project, err := q.DeleteProject(ctx, db.DeleteProjectParams{
		ID:          projectID,
		WorkspaceID: workspaceID,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.Project{}, ErrProjectNotFound
		}
		return db.Project{}, fmt.Errorf("delete project: %w", err)
	}

	return project, nil
}

func (s *ProjectService) RenameProject(ctx context.Context, q *db.Queries, workspaceID string, projectID string, name string) (db.Project, error) {
	name, err := s.validateProjectName(name)
	if err != nil {
		return db.Project{}, err
	}

	project, err := q.RenameProject(ctx, db.RenameProjectParams{
		ID:          projectID,
		WorkspaceID: workspaceID,
		Name:        name,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.Project{}, ErrProjectNotFound
		}
		if sqlErr, ok := errors.AsType[*sqlite.Error](err); ok && sqlErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
			return db.Project{}, ErrProjectNameAlreadyUsed
		}
		return db.Project{}, fmt.Errorf("rename project: %w", err)
	}

	return project, nil
}
