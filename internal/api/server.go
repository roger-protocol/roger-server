package api

import (
	"database/sql"
	"fmt"
	"log/slog"

	"github.com/roger-protocol/roger-server/internal/config"
	"github.com/roger-protocol/roger-server/internal/db"
	"github.com/roger-protocol/roger-server/internal/services"
)

type Server struct {
	db         *sql.DB
	queries    *db.Queries
	config     *config.Config
	logger     *slog.Logger
	users      *services.UserService
	tokens     *services.TokenService
	providers  *services.ProviderService
	sessions   *services.SessionService
	oauth      *services.OAuthService
	workspaces *services.WorkspaceService
	storage    *services.StorageService
	projects   *services.ProjectService
}

var _ StrictServerInterface = (*Server)(nil)

func NewServer(db *sql.DB, q *db.Queries, cfg *config.Config, logger *slog.Logger) (*Server, error) {
	storage, err := services.NewStorageService(cfg)
	if err != nil {
		return nil, fmt.Errorf("create storage service: %w", err)
	}
	providers := services.NewProviderService(cfg)
	projects := services.NewProjectService(cfg, storage)
	tokens, err := services.NewTokenService(logger, cfg)
	if err != nil {
		return nil, fmt.Errorf("create tokens service: %w", err)
	}
	sessions := services.NewSessionService(tokens)
	workspaces := services.NewWorkspaceService(db, storage)
	users := services.NewUserService(db, workspaces)
	oauth := services.NewOAuthService(logger, db, providers, users)

	return &Server{
		db:         db,
		queries:    q,
		config:     cfg,
		logger:     logger,
		users:      users,
		tokens:     tokens,
		providers:  providers,
		sessions:   sessions,
		oauth:      oauth,
		workspaces: workspaces,
		storage:    storage,
		projects:   projects,
	}, nil
}

func (s *Server) Close() {
	s.tokens.Close()
	s.oauth.Close()
	s.storage.Close()
}
