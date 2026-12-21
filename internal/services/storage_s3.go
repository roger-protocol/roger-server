package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

var (
	ErrInvalidS3Bucket   = fmt.Errorf("%w: invalid bucket name", ErrInvalidStorageConfig)
	ErrInvalidS3Endpoint = fmt.Errorf("%w: invalid endpoint", ErrInvalidStorageConfig)
)

type S3Config struct {
	StorageEndpoint string `json:"storage_endpoint"`
	BucketName      string `json:"bucket_name"`
	Region          string `json:"region"`
}

type S3Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

type s3StorageDriver struct {
	client *minio.Client
	bucket string
}

func classifyS3Error(err error) error {
	if minioErr, ok := errors.AsType[minio.ErrorResponse](err); ok {
		switch minioErr.Code {
		case minio.InvalidAccessKeyID, minio.SignatureDoesNotMatch:
			return ErrInvalidStorageCredentials
		case minio.AccessDenied:
			return ErrInsufficientStorageCredentialsPermissions
		}

		if minioErr.StatusCode >= 400 && minioErr.StatusCode < 500 {
			return ErrInvalidS3Endpoint
		}
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return ErrInvalidS3Endpoint
	}

	return err
}

func newS3StorageDriver(ctx context.Context, config S3Config, creds S3Credentials) (*s3StorageDriver, error) {
	u, err := url.Parse(config.StorageEndpoint)
	if err != nil {
		return nil, ErrInvalidS3Endpoint
	}
	secure := u.Scheme != "http" || u.Scheme == ""

	client, err := minio.New(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(creds.AccessKeyID, creds.SecretAccessKey, ""),
		Secure:       secure,
		Region:       config.Region,
		BucketLookup: minio.BucketLookupAuto,
		MaxRetries:   0,
	})
	if err != nil {
		return nil, classifyS3Error(err)
	}

	driver := s3StorageDriver{client: client, bucket: config.BucketName}
	if err := driver.Introspect(ctx); err != nil {
		return nil, err
	}

	return &driver, nil
}

func (s *s3StorageDriver) Upload(ctx context.Context, key string, file io.Reader, contentType *string) error {
	opts := minio.PutObjectOptions{}
	if contentType != nil {
		opts.ContentType = *contentType
	}

	_, err := s.client.PutObject(ctx, s.bucket, key, file, -1, opts)
	return classifyS3Error(err)
}

func (s *s3StorageDriver) Download(ctx context.Context, key string) (io.ReadCloser, error) {
	object, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, classifyS3Error(err)
	}
	if _, err := object.Stat(); err != nil {
		_ = object.Close()
		return nil, classifyS3Error(err)
	}
	return object, nil
}

func (s *s3StorageDriver) Delete(ctx context.Context, key string) error {
	err := s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
	return classifyS3Error(err)
}

func (s *s3StorageDriver) Introspect(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return classifyS3Error(err)
	}
	if !exists {
		return ErrInvalidS3Bucket
	}

	return nil
}
