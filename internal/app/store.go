package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound      = errors.New("未找到")
	ErrUsernameTaken = errors.New("用户名已被占用")
	ErrQuotaExceeded = errors.New("超出存储配额")
)

// RevisionConflictError 表示提交的 baseRevision 与云端当前版本不一致。
type RevisionConflictError struct {
	CurrentRevision int64
}

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("当前快照版本为 %d", e.CurrentRevision)
}

// MissingBlobError 表示快照引用的 blob 尚未由当前用户上传。
type MissingBlobError struct {
	SHA256 string
}

func (e *MissingBlobError) Error() string {
	return "引用的 blob 不存在: " + e.SHA256
}

// BlobSizeMismatchError 表示快照声明的附件大小与已上传 blob 不一致。
type BlobSizeMismatchError struct {
	SHA256   string
	Expected int64
	Actual   int64
}

func (e *BlobSizeMismatchError) Error() string {
	return fmt.Sprintf("快照中附件大小 %d 与已上传大小 %d 不一致: %s", e.Expected, e.Actual, e.SHA256)
}

type User struct {
	ID        string
	Username  string
	CreatedAt time.Time
}

type SnapshotMeta struct {
	Revision            int64
	SHA256              string
	UpdatedAt           time.Time
	NotesCount          int64
	NoteProcessingCount int64
	MemoriesCount       int64
	AttachmentsCount    int64
	RawSize             int64
	CompressedSize      int64
}

func (m SnapshotMeta) Counts() ManifestCounts {
	return ManifestCounts{
		Notes:          m.NotesCount,
		NoteProcessing: m.NoteProcessingCount,
		Memories:       m.MemoriesCount,
		Attachments:    m.AttachmentsCount,
	}
}

type SnapshotWriteParams struct {
	UserID         string
	BaseRevision   int64
	Gzip           []byte
	SHA256         string
	RawSize        int64
	CompressedSize int64
	Counts         ManifestCounts
	Attachments    []ManifestAttachment
	UpdatedAt      time.Time
	QuotaBytes     int64
}

type PutSnapshotResult struct {
	Revision  int64
	UpdatedAt time.Time
	SHA256    string
	Counts    ManifestCounts
	BlobBytes int64
}

// Store 封装全部 PostgreSQL 查询与事务。
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash string, createdAt time.Time) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash, created_at)
		 VALUES ($1, $2, $3)
		 RETURNING id::text, username, created_at`,
		username, passwordHash, createdAt,
	).Scan(&u.ID, &u.Username, &u.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrUsernameTaken
		}
		return User{}, err
	}
	return u, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, string, error) {
	var u User
	var passwordHash string
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, username, password_hash, created_at
		 FROM users WHERE username = $1`,
		username,
	).Scan(&u.ID, &u.Username, &passwordHash, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, "", ErrNotFound
		}
		return User{}, "", err
	}
	return u, passwordHash, nil
}

func (s *Store) CreateSession(ctx context.Context, userID, tokenHash string, expiresAt, createdAt time.Time) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM sessions WHERE expires_at <= $1`,
		createdAt,
	)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO sessions (user_id, token_hash, expires_at, created_at)
		 VALUES ($1::text::uuid, $2, $3, $4)`,
		userID, tokenHash, expiresAt, createdAt,
	)
	return err
}

func (s *Store) GetUserByTokenHash(ctx context.Context, tokenHash string, now time.Time) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx,
		`SELECT u.id::text, u.username, u.created_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = $1 AND s.expires_at > $2`,
		tokenHash, now,
	).Scan(&u.ID, &u.Username, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return u, nil
}

func (s *Store) DeleteSession(ctx context.Context, userID, tokenHash string) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM sessions WHERE user_id = $1::text::uuid AND token_hash = $2`,
		userID, tokenHash,
	)
	return err
}

func (s *Store) GetSnapshotMeta(ctx context.Context, userID string) (*SnapshotMeta, error) {
	var m SnapshotMeta
	err := s.pool.QueryRow(ctx,
		`SELECT revision, sha256, updated_at,
		        notes_count, note_processing_count, memories_count, attachments_count,
		        raw_size, compressed_size
		 FROM snapshots WHERE user_id = $1::text::uuid`,
		userID,
	).Scan(
		&m.Revision, &m.SHA256, &m.UpdatedAt,
		&m.NotesCount, &m.NoteProcessingCount, &m.MemoriesCount, &m.AttachmentsCount,
		&m.RawSize, &m.CompressedSize,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &m, nil
}

func (s *Store) GetSnapshotData(ctx context.Context, userID string) (*SnapshotMeta, []byte, error) {
	var m SnapshotMeta
	var gzipData []byte
	err := s.pool.QueryRow(ctx,
		`SELECT revision, sha256, updated_at,
		        notes_count, note_processing_count, memories_count, attachments_count,
		        raw_size, compressed_size, manifest_gzip
		 FROM snapshots WHERE user_id = $1::text::uuid`,
		userID,
	).Scan(
		&m.Revision, &m.SHA256, &m.UpdatedAt,
		&m.NotesCount, &m.NoteProcessingCount, &m.MemoriesCount, &m.AttachmentsCount,
		&m.RawSize, &m.CompressedSize, &gzipData,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return &m, gzipData, nil
}

func (s *Store) GetBlobMeta(ctx context.Context, userID, sha256 string) (int64, error) {
	var size int64
	err := s.pool.QueryRow(ctx,
		`SELECT size FROM blobs WHERE user_id = $1::text::uuid AND sha256 = $2`,
		userID, sha256,
	).Scan(&size)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return size, nil
}

func (s *Store) GetBlobData(ctx context.Context, userID, sha256 string) ([]byte, int64, error) {
	var data []byte
	var size int64
	err := s.pool.QueryRow(ctx,
		`SELECT data, size FROM blobs WHERE user_id = $1::text::uuid AND sha256 = $2`,
		userID, sha256,
	).Scan(&data, &size)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	return data, size, nil
}

func (s *Store) GetBlobTotalBytes(ctx context.Context, userID string) (int64, error) {
	var total int64
	err := s.pool.QueryRow(ctx,
		`SELECT COALESCE(SUM(size), 0)::bigint FROM blobs WHERE user_id = $1::text::uuid`,
		userID,
	).Scan(&total)
	return total, err
}

// PutBlob 在用户行锁内检查配额并写入新 blob，相同内容幂等返回 200。
func (s *Store) PutBlob(ctx context.Context, userID, sha256 string, data []byte, quotaBytes int64, now time.Time) (int64, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var locked int
	err = tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1::text::uuid FOR UPDATE`, userID).Scan(&locked)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, false, ErrNotFound
		}
		return 0, false, err
	}

	var existingSize int64
	err = tx.QueryRow(ctx,
		`SELECT size FROM blobs WHERE user_id = $1::text::uuid AND sha256 = $2`,
		userID, sha256,
	).Scan(&existingSize)
	if err == nil {
		if err := tx.Commit(ctx); err != nil {
			return 0, false, err
		}
		return existingSize, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, err
	}

	var blobTotal, snapshotCompressed int64
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE((SELECT SUM(size) FROM blobs WHERE user_id = $1::text::uuid), 0)::bigint`,
		userID,
	).Scan(&blobTotal); err != nil {
		return 0, false, err
	}
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE((SELECT compressed_size FROM snapshots WHERE user_id = $1::text::uuid), 0)::bigint`,
		userID,
	).Scan(&snapshotCompressed); err != nil {
		return 0, false, err
	}
	if blobTotal > quotaBytes {
		return 0, false, ErrQuotaExceeded
	}
	if snapshotCompressed > quotaBytes-blobTotal {
		return 0, false, ErrQuotaExceeded
	}
	if int64(len(data)) > quotaBytes-blobTotal-snapshotCompressed {
		return 0, false, ErrQuotaExceeded
	}
	if data == nil {
		data = []byte{}
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO blobs (user_id, sha256, size, data, created_at)
		 VALUES ($1::text::uuid, $2, $3, $4, $5)`,
		userID, sha256, int64(len(data)), data, now,
	); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, err
	}
	return int64(len(data)), true, nil
}

// PutSnapshot 在单个事务中串行化同用户更新：检查 baseRevision、引用 blob、配额，
// 保存 gzip 快照并清理未被新 manifest 引用的 blob。
func (s *Store) PutSnapshot(ctx context.Context, p SnapshotWriteParams) (*PutSnapshotResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var locked int
	err = tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1::text::uuid FOR UPDATE`, p.UserID).Scan(&locked)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var currentRevision int64
	err = tx.QueryRow(ctx,
		`SELECT revision FROM snapshots WHERE user_id = $1::text::uuid`,
		p.UserID,
	).Scan(&currentRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		currentRevision = 0
	} else if err != nil {
		return nil, err
	}
	if currentRevision != p.BaseRevision {
		return nil, &RevisionConflictError{CurrentRevision: currentRevision}
	}

	uniqueSHAs := make([]string, 0)
	seenSHAs := make(map[string]struct{})
	for _, attachment := range p.Attachments {
		if _, ok := seenSHAs[attachment.SHA256]; ok {
			continue
		}
		seenSHAs[attachment.SHA256] = struct{}{}
		uniqueSHAs = append(uniqueSHAs, attachment.SHA256)
	}

	storedSizes := make(map[string]int64, len(uniqueSHAs))
	if len(uniqueSHAs) > 0 {
		rows, err := tx.Query(ctx,
			`SELECT sha256, size FROM blobs
			 WHERE user_id = $1::text::uuid AND sha256 = ANY($2::text[])`,
			p.UserID, uniqueSHAs,
		)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sha string
			var size int64
			if err := rows.Scan(&sha, &size); err != nil {
				rows.Close()
				return nil, err
			}
			storedSizes[sha] = size
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}

	var referencedTotal int64
	for sha := range seenSHAs {
		storedSize, ok := storedSizes[sha]
		if !ok {
			return nil, &MissingBlobError{SHA256: sha}
		}
		referencedTotal += storedSize
	}
	for _, attachment := range p.Attachments {
		storedSize, ok := storedSizes[attachment.SHA256]
		if !ok {
			return nil, &MissingBlobError{SHA256: attachment.SHA256}
		}
		if storedSize != attachment.Size {
			return nil, &BlobSizeMismatchError{
				SHA256:   attachment.SHA256,
				Expected: attachment.Size,
				Actual:   storedSize,
			}
		}
	}

	if referencedTotal > p.QuotaBytes {
		return nil, ErrQuotaExceeded
	}
	if p.CompressedSize > p.QuotaBytes-referencedTotal {
		return nil, ErrQuotaExceeded
	}

	newRevision := currentRevision + 1
	if _, err := tx.Exec(ctx,
		`INSERT INTO snapshots (
		     user_id, revision, manifest_gzip, sha256, raw_size, compressed_size,
		     notes_count, note_processing_count, memories_count, attachments_count, updated_at
		 ) VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		 ON CONFLICT (user_id) DO UPDATE SET
		     revision = EXCLUDED.revision,
		     manifest_gzip = EXCLUDED.manifest_gzip,
		     sha256 = EXCLUDED.sha256,
		     raw_size = EXCLUDED.raw_size,
		     compressed_size = EXCLUDED.compressed_size,
		     notes_count = EXCLUDED.notes_count,
		     note_processing_count = EXCLUDED.note_processing_count,
		     memories_count = EXCLUDED.memories_count,
		     attachments_count = EXCLUDED.attachments_count,
		     updated_at = EXCLUDED.updated_at`,
		p.UserID, newRevision, p.Gzip, p.SHA256, p.RawSize, p.CompressedSize,
		p.Counts.Notes, p.Counts.NoteProcessing, p.Counts.Memories, p.Counts.Attachments,
		p.UpdatedAt,
	); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx,
		`DELETE FROM blobs WHERE user_id = $1::text::uuid AND sha256 <> ALL($2::text[])`,
		p.UserID, uniqueSHAs,
	); err != nil {
		return nil, err
	}

	var blobBytes int64
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE(SUM(size), 0)::bigint FROM blobs WHERE user_id = $1::text::uuid`,
		p.UserID,
	).Scan(&blobBytes); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &PutSnapshotResult{
		Revision:  newRevision,
		UpdatedAt: p.UpdatedAt,
		SHA256:    p.SHA256,
		Counts:    p.Counts,
		BlobBytes: blobBytes,
	}, nil
}
