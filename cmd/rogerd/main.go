package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"github.com/roger-protocol/roger-server/internal/api"
	"github.com/roger-protocol/roger-server/internal/config"
	"github.com/roger-protocol/roger-server/internal/db"
	"github.com/roger-protocol/roger-server/internal/logging"
	_ "modernc.org/sqlite"
)

const CONFIG_FILE_PATH = "config.yaml"

func main() {
	if err := run(); err != nil {
		slog.Error("rogerd exited with error", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load env: %w", err)
	}

	cfg, err := config.Load(CONFIG_FILE_PATH)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	var logger *slog.Logger
	if cfg.Server.Logging != nil {
		logger = logging.New(cfg.Server.Logging.LogLevel, cfg.Server.Logging.Format)
	} else {
		logger = logging.New("info", "text")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := db.Open(cfg.Server.DBPath)
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			slog.Error("close database (current WAL checkpoint wasn't committed)", slog.Any("error", err))
		}
	}()

	queries := db.New(database)
	server, err := api.NewServer(database, queries, cfg, logger)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	defer server.Close()

	router, err := api.NewRouter(server)
	if err != nil {
		return fmt.Errorf("setup router: %w", err)
	}

	srv := &http.Server{Addr: cfg.Server.Addr, Handler: router}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("rogerd started",
			slog.String("version", cfg.Server.Version),
			slog.String("port", cfg.Server.Addr),
		)

		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("open http server: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	logger.Info("shutting down http server gracefully... Ctrl+C to force shutdown")
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown http server: %w", err)
	}
	logger.Info("http server shutdown successfully!")

	return nil
}
