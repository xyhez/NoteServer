package app

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

type statusResponse struct {
	Revision    int64          `json:"revision"`
	HasSnapshot bool           `json:"hasSnapshot"`
	UpdatedAt   string         `json:"updatedAt"`
	SHA256      string         `json:"sha256"`
	Counts      ManifestCounts `json:"counts"`
	BlobBytes   int64          `json:"blobBytes"`
}

type putSnapshotResponse struct {
	Revision  int64          `json:"revision"`
	UpdatedAt string         `json:"updatedAt"`
	SHA256    string         `json:"sha256"`
	Counts    ManifestCounts `json:"counts"`
	BlobBytes int64          `json:"blobBytes"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func compressManifest(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) handleGetSyncStatus(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	meta, err := s.store.GetSnapshotMeta(r.Context(), auth.User.ID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.logger.Error("查询快照元数据失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	blobBytes, err := s.store.GetBlobTotalBytes(r.Context(), auth.User.ID)
	if err != nil {
		s.logger.Error("统计 blob 大小失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	resp := statusResponse{
		BlobBytes: blobBytes,
		Counts:    ManifestCounts{},
	}
	if meta != nil {
		resp.Revision = meta.Revision
		resp.HasSnapshot = true
		resp.UpdatedAt = formatTime(meta.UpdatedAt)
		resp.SHA256 = meta.SHA256
		resp.Counts = meta.Counts()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutSnapshot(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	if !s.snapshotLimiter.Allow(auth.User.ID) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "上传过于频繁，请稍后再试")
		return
	}
	// Snapshot bodies are large; serialize them so a single instance cannot be
	// pushed over its memory budget by concurrent uploads.
	select {
	case s.snapshotSlot <- struct{}{}:
		defer func() { <-s.snapshotSlot }()
	case <-time.After(60 * time.Second):
		writeError(w, http.StatusTooManyRequests, "too_many_uploads", "当前有快照正在上传，请稍后再试")
		return
	case <-r.Context().Done():
		return
	}

	baseRevision, err := ParseBaseRevision(r.Header.Get("X-Dnote-Base-Revision"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_base_revision", "X-Dnote-Base-Revision 必须为非负整数")
		return
	}

	body, err := readBodyLimited(r, s.cfg.MaxSnapshotBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "snapshot_too_large", "快照请求体超过大小上限")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request", "读取快照请求体失败")
		}
		return
	}

	manifest, err := ValidateManifest(body, s.cfg.MaxBlobBytes)
	if err != nil {
		var verr *ManifestValidationError
		if errors.As(err, &verr) {
			writeError(w, http.StatusBadRequest, verr.Code, verr.Message)
		} else {
			writeError(w, http.StatusBadRequest, "invalid_snapshot", err.Error())
		}
		return
	}

	rawSHA := sha256Hex(body)
	gzipData, err := compressManifest(body)
	if err != nil {
		s.logger.Error("压缩快照失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	updatedAt := s.now().UTC().Truncate(time.Second)
	result, err := s.store.PutSnapshot(r.Context(), SnapshotWriteParams{
		UserID:         auth.User.ID,
		BaseRevision:   baseRevision,
		Gzip:           gzipData,
		SHA256:         rawSHA,
		RawSize:        int64(len(body)),
		CompressedSize: int64(len(gzipData)),
		Counts:         manifest.Counts,
		Attachments:    manifest.Attachments,
		UpdatedAt:      updatedAt,
		QuotaBytes:     s.cfg.PerUserQuotaBytes,
	})
	if err != nil {
		var conflict *RevisionConflictError
		var missing *MissingBlobError
		var mismatch *BlobSizeMismatchError
		switch {
		case errors.As(err, &conflict):
			writeError(w, http.StatusConflict, "revision_conflict", "云端快照版本已变化",
				map[string]any{"currentRevision": conflict.CurrentRevision})
		case errors.As(err, &missing):
			writeError(w, http.StatusBadRequest, "missing_blob", fmt.Sprintf("快照引用的附件不存在: %s", missing.SHA256))
		case errors.As(err, &mismatch):
			writeError(w, http.StatusBadRequest, "invalid_snapshot",
				fmt.Sprintf("快照中附件大小与已上传 blob 不一致: %s", mismatch.SHA256))
		case errors.Is(err, ErrQuotaExceeded):
			writeError(w, http.StatusRequestEntityTooLarge, "quota_exceeded", "存储空间配额不足")
		default:
			s.logger.Error("保存快照失败", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		}
		return
	}

	writeJSON(w, http.StatusOK, putSnapshotResponse{
		Revision:  result.Revision,
		UpdatedAt: formatTime(result.UpdatedAt),
		SHA256:    result.SHA256,
		Counts:    result.Counts,
		BlobBytes: result.BlobBytes,
	})
}

func (s *Server) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	meta, gzipData, err := s.store.GetSnapshotData(r.Context(), auth.User.ID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "no_snapshot", "云端暂无快照")
		return
	}
	if err != nil {
		s.logger.Error("查询快照失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzipData))
	if err != nil {
		s.logger.Error("解压快照失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	defer zr.Close()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Dnote-Revision", strconv.FormatInt(meta.Revision, 10))
	w.Header().Set("X-Dnote-Sha256", meta.SHA256)
	w.Header().Set("X-Dnote-Updated-At", formatTime(meta.UpdatedAt))
	w.Header().Set("Content-Length", strconv.FormatInt(meta.RawSize, 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, zr); err != nil {
		s.logger.Error("流式写出快照失败", "err", err)
	}
}
