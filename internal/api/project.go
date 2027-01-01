package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/roger-protocol/roger-server/internal/convert"
	"github.com/roger-protocol/roger-server/internal/db"
	"github.com/roger-protocol/roger-server/internal/logging"
	"github.com/roger-protocol/roger-server/internal/services"
)

func toApiProject(p db.Project) (Project, error) {
	createdAt, err := time.Parse(time.RFC3339Nano, p.CreatedAt)
	if err != nil {
		return Project{}, fmt.Errorf("parse project created_at: %w", err)
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, p.UpdatedAt)
	if err != nil {
		return Project{}, fmt.Errorf("parse project updated_at: %w", err)
	}

	var lastDeployedAt *time.Time
	if raw := convert.FromNullString(p.LastDeployedAt); raw != nil {
		parsed, err := time.Parse(time.RFC3339Nano, *raw)
		if err != nil {
			return Project{}, fmt.Errorf("parse project last_deployed_at: %w", err)
		}
		lastDeployedAt = &parsed
	}

	return Project{
		Id:             p.ID,
		Name:           p.Name,
		Kind:           ProjectKind(p.Kind),
		StorageId:      p.StorageID,
		CreatedAt:      createdAt,
		UpdatedAt:      updatedAt,
		LastDeployedAt: lastDeployedAt,
	}, nil
}

func (s *Server) ListProjects(ctx context.Context, request ListProjectsRequestObject) (ListProjectsResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return ListProjects500JSONResponse(serverError), nil
	}

	projects, err := s.projects.ListProjects(ctx, s.queries, actor.WorkspaceID)
	if err != nil {
		return nil, err
	}

	apiProjects := []Project{}
	for _, project := range projects {
		apiProject, err := toApiProject(project)
		if err != nil {
			logging.LoggerFromContext(ctx).Error("skipping malformed project",
				slog.String("project_id", project.ID),
				slog.Any("error", err),
			)
			continue
		}
		apiProjects = append(apiProjects, apiProject)
	}

	return ListProjects200JSONResponse(apiProjects), nil
}

func (s *Server) CreateProject(ctx context.Context, request CreateProjectRequestObject) (CreateProjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return CreateProject500JSONResponse(serverError), nil
	}
	body := request.Body

	project, err := s.projects.CreateProject(ctx, s.queries, actor.WorkspaceID, actor.UserID, body.Name, string(body.Kind), body.StorageId)
	if err != nil {
		if errors.Is(err, services.ErrProjectNameInvalid) ||
			errors.Is(err, services.ErrProjectNameAlreadyUsed) ||
			errors.Is(err, services.ErrInvalidProjectKind) {
			return CreateProject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		if errors.Is(err, services.ErrStorageNotFound) {
			return CreateProject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		if errors.Is(err, services.ErrMaxProjectsLimitExceeded) {
			return CreateProject422JSONResponse(newApiError("max_projects_exceeded", err.Error())), nil
		}
		return nil, err
	}

	apiProject, err := toApiProject(project)
	if err != nil {
		return nil, err
	}
	return CreateProject200JSONResponse(apiProject), nil
}

func (s *Server) RenameProject(ctx context.Context, request RenameProjectRequestObject) (RenameProjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return RenameProject500JSONResponse(serverError), nil
	}

	project, err := s.projects.RenameProject(ctx, s.queries, actor.WorkspaceID, request.ProjectId, request.Body.Name)
	if err != nil {
		if errors.Is(err, services.ErrProjectNameInvalid) || errors.Is(err, services.ErrProjectNameAlreadyUsed) {
			return RenameProject400JSONResponse(newApiError("invalid_request", err.Error())), nil
		}
		if errors.Is(err, services.ErrProjectNotFound) {
			return RenameProject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		return nil, err
	}

	apiProject, err := toApiProject(project)
	if err != nil {
		return nil, err
	}
	return RenameProject200JSONResponse(apiProject), nil
}

func (s *Server) DeleteProject(ctx context.Context, request DeleteProjectRequestObject) (DeleteProjectResponseObject, error) {
	actor, ok := GetActorFromContext(ctx)
	if !ok {
		return DeleteProject500JSONResponse(serverError), nil
	}

	project, err := s.projects.DeleteProject(ctx, s.queries, actor.WorkspaceID, request.ProjectId)
	if err != nil {
		if errors.Is(err, services.ErrProjectNotFound) {
			return DeleteProject404JSONResponse(newApiError("resource_not_found", err.Error())), nil
		}
		return nil, err
	}

	apiProject, err := toApiProject(project)
	if err != nil {
		return nil, err
	}
	return DeleteProject200JSONResponse(apiProject), nil
}
