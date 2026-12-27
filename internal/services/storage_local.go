package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/roger-protocol/roger-server/internal/crypto"
)

type localStorageDriver struct {
	dirPath string
	root    *os.Root
}

func newLocalStorageDriver(ctx context.Context, dirPath string) (*localStorageDriver, error) {
	absPath, err := filepath.Abs(dirPath)
	if err != nil {
		return nil, fmt.Errorf("get absolute storage dir path: %w", err)
	}
	if err := os.MkdirAll(absPath, 0o750); err != nil {
		return nil, fmt.Errorf("create storage directory: %w", err)
	}
	root, err := os.OpenRoot(absPath)
	if err != nil {
		return nil, fmt.Errorf("open storage root handle: %w", err)
	}
	if err := root.RemoveAll(".tmp"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("clear tmp folder: %w", err)
	}
	if err := root.MkdirAll(".tmp", 0o750); err != nil {
		return nil, fmt.Errorf("create tmp folder: %w", err)
	}
	if err := root.MkdirAll("blobs", 0o750); err != nil {
		return nil, fmt.Errorf("create blobs folder: %w", err)
	}

	driver := &localStorageDriver{
		dirPath: absPath,
		root:    root,
	}

	if err := driver.Introspect(ctx); err != nil {
		root.Close()
		return nil, err
	}

	return driver, nil
}

func (l *localStorageDriver) Close() error {
	return l.root.Close()
}

func (l *localStorageDriver) Upload(ctx context.Context, key string, file io.Reader, contentType *string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Compute the blob file path
	keyHash := crypto.Hash256([]byte(key), hex.EncodeToString)

	// Create the shard dir (if hash=af3b134 -> path=af/3b/af3b134)
	blobPath := filepath.Join("blobs", keyHash[:2], keyHash[2:4], keyHash)
	if err := l.root.MkdirAll(filepath.Dir(blobPath), 0o750); err != nil {
		return fmt.Errorf("create shard directory: %w", err)
	}

	// Compute the tmp file path
	var randomSuffix [8]byte
	if _, err := rand.Read(randomSuffix[:]); err != nil {
		return fmt.Errorf("generate random suffix: %w", err)
	}
	tmpPath := filepath.Join(".tmp", keyHash+"-"+hex.EncodeToString(randomSuffix[:]))

	// Write the file to the tmp path
	handle, err := l.root.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("create tmp file: %w", err)
	}
	if _, err := io.Copy(handle, file); err != nil {
		handle.Close()
		l.root.Remove(tmpPath)
		return fmt.Errorf("write tmp file: %w", err)
	}
	if err := handle.Sync(); err != nil {
		handle.Close()
		l.root.Remove(tmpPath)
		return fmt.Errorf("commit tmp file: %w", err)
	}
	if err := handle.Close(); err != nil {
		l.root.Remove(tmpPath)
		return fmt.Errorf("close tmp file: %w", err)
	}

	// Move the tmp file in place
	if err := l.root.Rename(tmpPath, blobPath); err != nil {
		l.root.Remove(tmpPath)
		return fmt.Errorf("move file in place: %w", err)
	}

	return nil
}

func (l *localStorageDriver) Download(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Compute the blob file path
	keyHash := crypto.Hash256([]byte(key), hex.EncodeToString)
	blobPath := filepath.Join("blobs", keyHash[:2], keyHash[2:4], keyHash)

	// Open file
	handle, err := l.root.Open(blobPath)
	if err != nil {
		return nil, fmt.Errorf("open blob file: %w", err)
	}
	return handle, nil
}

func (l *localStorageDriver) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Compute the blob file path
	keyHash := crypto.Hash256([]byte(key), hex.EncodeToString)
	blobPath := filepath.Join("blobs", keyHash[:2], keyHash[2:4], keyHash)

	// Delete the file
	if err := l.root.Remove(blobPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove blob: %w", err)
	}

	return nil
}

func (l *localStorageDriver) Introspect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Check directories
	for _, dir := range []string{".tmp", "blobs"} {
		info, err := l.root.Stat(dir)
		if err != nil {
			return fmt.Errorf("get %s stat: %w", dir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}

	// Test write
	// Generate probe path
	var randomSuffix [8]byte
	if _, err := rand.Read(randomSuffix[:]); err != nil {
		return fmt.Errorf("generate probe random suffix: %w", err)
	}
	probePath := filepath.Join(".tmp", ".probe-"+hex.EncodeToString(randomSuffix[:]))

	// Create temporary probe file
	handle, err := l.root.OpenFile(probePath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("create probe file: %w", err)
	}
	defer func() { l.root.Remove(probePath) }()

	// Test write
	if _, err := handle.Write([]byte("ok")); err != nil {
		handle.Close()
		return fmt.Errorf("write to probe file: %w", err)
	}
	if err := handle.Sync(); err != nil {
		handle.Close()
		return fmt.Errorf("commit probe file: %w", err)
	}

	// Close probe file
	if err := handle.Close(); err != nil {
		return fmt.Errorf("close probe file: %w", err)
	}

	return nil
}
