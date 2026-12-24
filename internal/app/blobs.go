package app

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

type blobResponse struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func readBlobBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errBodyTooLarge
	}
	if r.ContentLength > maxBytes {
		return nil, errBodyTooLarge
	}
	if r.Body == nil {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	if r.ContentLength > 0 && r.ContentLength <= maxBytes {
		buf.Grow(int(r.ContentLength))
	}
	n, err := io.Copy(&buf, io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if n > maxBytes {
		return nil, errBodyTooLarge
	}
	if buf.Len() == 0 {
		return []byte{}, nil
	}
	return buf.Bytes(), nil
}

func (s *Server) handleHeadBlob(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	sha := r.PathValue("sha256")
	if !ValidSHA256(sha) {
		writeError(w, http.StatusBadRequest, "invalid_sha256", "sha256 必须为 64 位小写十六进制")
		return
	}
	size, err := s.store.GetBlobMeta(r.Context(), auth.User.ID, sha)
	if errors.Is(err, ErrNotFound) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		s.logger.Error("查询 blob 元数据失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Dnote-Sha256", sha)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	select {
	case s.blobSlots <- struct{}{}:
		defer func() { <-s.blobSlots }()
	case <-r.Context().Done():
		return
	}
	sha := r.PathValue("sha256")
	if !ValidSHA256(sha) {
		writeError(w, http.StatusBadRequest, "invalid_sha256", "sha256 必须为 64 位小写十六进制")
		return
	}
	data, err := readBlobBody(r, s.cfg.MaxBlobBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "blob_too_large", "附件 blob 超过大小上限")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request", "读取 blob 请求体失败")
		}
		return
	}
	if computed := sha256Hex(data); computed != sha {
		writeError(w, http.StatusBadRequest, "hash_mismatch", "请求体 SHA-256 与路径不一致")
		return
	}
	size, created, err := s.store.PutBlob(r.Context(), auth.User.ID, sha, data, s.cfg.PerUserQuotaBytes, s.now().UTC().Truncate(time.Second))
	if errors.Is(err, ErrQuotaExceeded) {
		writeError(w, http.StatusRequestEntityTooLarge, "quota_exceeded", "存储空间配额不足")
		return
	}
	if err != nil {
		s.logger.Error("保存 blob 失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, blobResponse{SHA256: sha, Size: size})
}

func (s *Server) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	sha := r.PathValue("sha256")
	if !ValidSHA256(sha) {
		writeError(w, http.StatusBadRequest, "invalid_sha256", "sha256 必须为 64 位小写十六进制")
		return
	}
	data, _, err := s.store.GetBlobData(r.Context(), auth.User.ID, sha)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "blob_not_found", "附件不存在")
		return
	}
	if err != nil {
		s.logger.Error("读取 blob 失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Dnote-Sha256", sha)
	w.WriteHeader(http.StatusOK)
	if len(data) > 0 {
		if _, err := w.Write(data); err != nil {
			s.logger.Error("写出 blob 失败", "err", err)
		}
	}
}
