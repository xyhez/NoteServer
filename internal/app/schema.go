package app

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		username TEXT NOT NULL UNIQUE CHECK (username = lower(username)),
		password_hash TEXT NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,
	`CREATE TABLE IF NOT EXISTS sessions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE CHECK (char_length(token_hash) = 64),
		expires_at TIMESTAMPTZ NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,
	`CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions (user_id)`,
	`CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions (expires_at)`,
	`CREATE TABLE IF NOT EXISTS snapshots (
		user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
		revision BIGINT NOT NULL CHECK (revision >= 1),
		manifest_gzip BYTEA NOT NULL,
		sha256 TEXT NOT NULL CHECK (char_length(sha256) = 64),
		raw_size BIGINT NOT NULL CHECK (raw_size >= 0),
		compressed_size BIGINT NOT NULL CHECK (compressed_size >= 0),
		notes_count BIGINT NOT NULL CHECK (notes_count >= 0),
		note_processing_count BIGINT NOT NULL CHECK (note_processing_count >= 0),
		memories_count BIGINT NOT NULL CHECK (memories_count >= 0),
		attachments_count BIGINT NOT NULL CHECK (attachments_count >= 0),
		updated_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS blobs (
		user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		sha256 TEXT NOT NULL CHECK (char_length(sha256) = 64),
		size BIGINT NOT NULL CHECK (size >= 0),
		data BYTEA NOT NULL,
		created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		PRIMARY KEY (user_id, sha256)
	)`,
}

// Migrate 执行幂等建表与索引 DDL。
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开始数据库迁移事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range schemaStatements {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("执行数据库迁移失败: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交数据库迁移失败: %w", err)
	}
	return nil
}
