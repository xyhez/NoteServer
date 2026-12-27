package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxUpdateManifestBytes = 1 << 20 // 1 MiB

var (
	updateTokenPattern    = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	updateFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// handleLatestUpdate 返回指定平台、架构与渠道的最新更新清单。
func (s *Server) handleLatestUpdate(w http.ResponseWriter, r *http.Request) {
	platform := r.URL.Query().Get("platform")
	arch := r.URL.Query().Get("arch")
	channel := r.URL.Query().Get("channel")
	if !updateTokenPattern.MatchString(platform) || !updateTokenPattern.MatchString(arch) ||
		!updateTokenPattern.MatchString(channel) {
		writeError(w, http.StatusBadRequest, "invalid_request", "platform、arch 或 channel 参数无效")
		return
	}

	manifestPath := filepath.Join(s.cfg.UpdateDir, "latest", platform, arch, channel+".json")
	info, err := os.Lstat(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "update_not_found", "未找到匹配的更新清单")
			return
		}
		s.logger.Error("读取更新清单失败", "path", manifestPath, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "读取更新清单失败")
		return
	}
	if !info.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "update_not_found", "未找到匹配的更新清单")
		return
	}
	if info.Size() > maxUpdateManifestBytes {
		s.logger.Error("更新清单超过大小限制", "path", manifestPath, "size", info.Size())
		writeError(w, http.StatusInternalServerError, "internal_error", "更新清单过大")
		return
	}
	f, err := os.Open(manifestPath)
	if err != nil {
		s.logger.Error("打开更新清单失败", "path", manifestPath, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "读取更新清单失败")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxUpdateManifestBytes+1))
	if err != nil {
		s.logger.Error("读取更新清单失败", "path", manifestPath, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "读取更新清单失败")
		return
	}
	if int64(len(data)) > maxUpdateManifestBytes || !json.Valid(data) {
		s.logger.Error("更新清单内容无效", "path", manifestPath)
		writeError(w, http.StatusInternalServerError, "internal_error", "更新清单内容无效")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleDownload 提供更新安装包下载，仅允许安全文件名且只读取 downloads 目录内文件。
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !updateFileNamePattern.MatchString(name) || strings.ContainsAny(name, `/\\`) {
		writeError(w, http.StatusBadRequest, "invalid_request", "下载文件名无效")
		return
	}
	filePath := filepath.Join(s.cfg.UpdateDir, "downloads", name)
	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "not_found", "文件不存在")
			return
		}
		s.logger.Error("打开更新包失败", "path", filePath, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "读取更新包失败")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "not_found", "文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime(), f)
}
