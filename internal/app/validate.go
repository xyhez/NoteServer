package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxJSONBodyBytes          = 16 * 1024
	maxManifestNotes          = 100000
	maxManifestNoteProcessing = 100000
	maxManifestMemories       = 500000
	maxManifestAttachments    = 500000
)

var (
	usernamePattern           = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)
	attachmentFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	sha256Pattern             = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidPattern               = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// ManifestCounts 是快照中各类数组的长度。
type ManifestCounts struct {
	Notes          int64 `json:"notes"`
	NoteProcessing int64 `json:"noteProcessing"`
	Memories       int64 `json:"memories"`
	Attachments    int64 `json:"attachments"`
}

// ManifestAttachment 是校验通过后的附件引用。
type ManifestAttachment struct {
	NoteID   string
	Filename string
	SHA256   string
	Size     int64
}

// ValidatedManifest 保存快照校验结果，原始 manifest 字节仍按请求原样保存。
type ValidatedManifest struct {
	Counts      ManifestCounts
	Attachments []ManifestAttachment
}

// ManifestValidationError 携带机器可读的错误 code。
type ManifestValidationError struct {
	Code    string
	Message string
}

func (e *ManifestValidationError) Error() string { return e.Message }

func manifestError(code, format string, args ...any) error {
	return &ManifestValidationError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// NormalizeUsername 转小写后按协议校验用户名。
func NormalizeUsername(raw string) (string, bool) {
	normalized := strings.ToLower(raw)
	if !usernamePattern.MatchString(normalized) {
		return "", false
	}
	return normalized, true
}

// ValidatePassword 校验密码字节长度（8–128 字节，不裁剪）。
func ValidatePassword(password string) bool {
	n := len(password)
	return n >= 8 && n <= 128
}

func ValidSHA256(s string) bool {
	return sha256Pattern.MatchString(s)
}

func ValidUUID(s string) bool {
	return uuidPattern.MatchString(s)
}

func NormalizeUUID(raw string) (string, bool) {
	if !ValidUUID(raw) {
		return "", false
	}
	return strings.ToLower(raw), true
}

func ValidAttachmentFilename(s string) bool {
	return attachmentFilenamePattern.MatchString(s)
}

// ParseBaseRevision 严格解析 X-Dnote-Base-Revision 请求头。
func ParseBaseRevision(raw string) (int64, error) {
	if raw == "" {
		return 0, errors.New("缺少 X-Dnote-Base-Revision")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("X-Dnote-Base-Revision 必须为十进制非负整数")
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("X-Dnote-Base-Revision 超出范围")
	}
	return n, nil
}

// ValidateManifest 校验 v1 快照 manifest 的字段类型、引用关系与数量上限。
func ValidateManifest(raw []byte, maxBlobBytes int64) (*ValidatedManifest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, manifestError("invalid_request", "快照请求体不能为空")
	}
	if !json.Valid(trimmed) {
		return nil, manifestError("invalid_request", "快照不是合法 JSON")
	}
	if trimmed[0] != '{' {
		return nil, manifestError("invalid_snapshot", "快照顶层必须是 JSON 对象")
	}
	obj, err := parseRawObject(trimmed)
	if err != nil {
		return nil, manifestError("invalid_request", "快照不是合法 JSON 对象")
	}

	fvRaw, ok := obj["formatVersion"]
	if !ok {
		return nil, manifestError("invalid_snapshot", "缺少 formatVersion")
	}
	fv, err := parseRawInt64(fvRaw)
	if err != nil || fv != 1 {
		return nil, manifestError("invalid_snapshot", "formatVersion 必须为 1")
	}
	for _, field := range []string{"dnoteVersion", "exportedAt"} {
		if v, exists := obj[field]; exists {
			if _, err := parseRawString(v); err != nil {
				return nil, manifestError("invalid_snapshot", "%s 必须为字符串", field)
			}
		}
	}

	notesArr, err := parseManifestArrayField(obj, "notes")
	if err != nil {
		return nil, err
	}
	noteProcessingArr, err := parseManifestArrayField(obj, "noteProcessing")
	if err != nil {
		return nil, err
	}
	memoriesArr, err := parseManifestArrayField(obj, "memories")
	if err != nil {
		return nil, err
	}
	attachmentsArr, err := parseManifestArrayField(obj, "attachments")
	if err != nil {
		return nil, err
	}

	if len(notesArr) > maxManifestNotes {
		return nil, manifestError("invalid_snapshot", "notes 数量超过上限 %d", maxManifestNotes)
	}
	if len(noteProcessingArr) > maxManifestNoteProcessing {
		return nil, manifestError("invalid_snapshot", "noteProcessing 数量超过上限 %d", maxManifestNoteProcessing)
	}
	if len(memoriesArr) > maxManifestMemories {
		return nil, manifestError("invalid_snapshot", "memories 数量超过上限 %d", maxManifestMemories)
	}
	if len(attachmentsArr) > maxManifestAttachments {
		return nil, manifestError("invalid_snapshot", "attachments 数量超过上限 %d", maxManifestAttachments)
	}

	notesByID := make(map[string]map[string]struct{}, len(notesArr))
	for i, rawNote := range notesArr {
		noteObj, err := parseRawObject(rawNote)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "notes[%d] 必须为对象", i)
		}
		idRaw, ok := noteObj["id"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "notes[%d] 缺少 id", i)
		}
		idStr, err := parseRawString(idRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "notes[%d].id 必须为字符串", i)
		}
		noteID, ok := NormalizeUUID(idStr)
		if !ok {
			return nil, manifestError("invalid_snapshot", "notes[%d].id 不是合法 UUID", i)
		}
		if _, dup := notesByID[noteID]; dup {
			return nil, manifestError("invalid_snapshot", "notes[%d].id 重复", i)
		}
		attachmentNames := make(map[string]struct{})
		if attRaw, exists := noteObj["attachments"]; exists {
			attArr, err := parseRawArray(attRaw)
			if err != nil {
				return nil, manifestError("invalid_snapshot", "notes[%d].attachments 必须为字符串数组", i)
			}
			for j, item := range attArr {
				name, err := parseRawString(item)
				if err != nil {
					return nil, manifestError("invalid_snapshot", "notes[%d].attachments[%d] 必须为字符串", i, j)
				}
				if !ValidAttachmentFilename(name) {
					return nil, manifestError("invalid_snapshot", "notes[%d].attachments[%d] 不是合法附件文件名", i, j)
				}
				if _, dup := attachmentNames[name]; dup {
					return nil, manifestError("invalid_snapshot", "notes[%d].attachments[%d] 附件文件名重复", i, j)
				}
				attachmentNames[name] = struct{}{}
			}
		}
		notesByID[noteID] = attachmentNames
	}

	seenProcessing := make(map[string]struct{}, len(noteProcessingArr))
	for i, rawItem := range noteProcessingArr {
		itemObj, err := parseRawObject(rawItem)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d] 必须为对象", i)
		}
		noteIDRaw, ok := itemObj["noteId"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d] 缺少 noteId", i)
		}
		noteIDStr, err := parseRawString(noteIDRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d].noteId 必须为字符串", i)
		}
		noteID, ok := NormalizeUUID(noteIDStr)
		if !ok {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d].noteId 不是合法 UUID", i)
		}
		if _, exists := notesByID[noteID]; !exists {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d].noteId 引用了不存在的便签", i)
		}
		if _, dup := seenProcessing[noteID]; dup {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d].noteId 重复", i)
		}
		seenProcessing[noteID] = struct{}{}
		versionRaw, ok := itemObj["extractorVersion"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d] 缺少 extractorVersion", i)
		}
		if _, err := parseRawNumber(versionRaw); err != nil {
			return nil, manifestError("invalid_snapshot", "noteProcessing[%d].extractorVersion 必须为数字", i)
		}
		for _, field := range []string{"extractedHash", "extractedAt", "lastError", "lastAttemptAt"} {
			rawField, ok := itemObj[field]
			if !ok {
				return nil, manifestError("invalid_snapshot", "noteProcessing[%d] 缺少 %s", i, field)
			}
			if _, err := parseRawString(rawField); err != nil {
				return nil, manifestError("invalid_snapshot", "noteProcessing[%d].%s 必须为字符串", i, field)
			}
		}
	}

	seenMemoryIDs := make(map[string]struct{}, len(memoriesArr))
	for i, rawItem := range memoriesArr {
		itemObj, err := parseRawObject(rawItem)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "memories[%d] 必须为对象", i)
		}
		idRaw, ok := itemObj["id"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d] 缺少 id", i)
		}
		idStr, err := parseRawString(idRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "memories[%d].id 必须为字符串", i)
		}
		memoryID, ok := NormalizeUUID(idStr)
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d].id 不是合法 UUID", i)
		}
		if _, dup := seenMemoryIDs[memoryID]; dup {
			return nil, manifestError("invalid_snapshot", "memories[%d].id 重复", i)
		}
		seenMemoryIDs[memoryID] = struct{}{}

		noteIDRaw, ok := itemObj["noteId"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d] 缺少 noteId", i)
		}
		noteIDStr, err := parseRawString(noteIDRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "memories[%d].noteId 必须为字符串", i)
		}
		noteID, ok := NormalizeUUID(noteIDStr)
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d].noteId 不是合法 UUID", i)
		}
		if _, exists := notesByID[noteID]; !exists {
			return nil, manifestError("invalid_snapshot", "memories[%d].noteId 引用了不存在的便签", i)
		}

		kindRaw, ok := itemObj["kind"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d] 缺少 kind", i)
		}
		kind, err := parseRawString(kindRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "memories[%d].kind 必须为字符串", i)
		}
		switch kind {
		case "episode", "fact", "preference", "entity":
		default:
			return nil, manifestError("invalid_snapshot", "memories[%d].kind 必须为 episode、fact、preference 或 entity", i)
		}

		for _, field := range []string{"title", "content", "eventTime", "sourceHash", "createdAt"} {
			rawField, ok := itemObj[field]
			if !ok {
				return nil, manifestError("invalid_snapshot", "memories[%d] 缺少 %s", i, field)
			}
			if _, err := parseRawString(rawField); err != nil {
				return nil, manifestError("invalid_snapshot", "memories[%d].%s 必须为字符串", i, field)
			}
		}
		keywordsRaw, ok := itemObj["keywords"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "memories[%d] 缺少 keywords", i)
		}
		keywordsArr, err := parseRawArray(keywordsRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "memories[%d].keywords 必须为字符串数组", i)
		}
		for j, keywordRaw := range keywordsArr {
			if _, err := parseRawString(keywordRaw); err != nil {
				return nil, manifestError("invalid_snapshot", "memories[%d].keywords[%d] 必须为字符串", i, j)
			}
		}
	}

	validated := &ValidatedManifest{
		Counts: ManifestCounts{
			Notes:          int64(len(notesArr)),
			NoteProcessing: int64(len(noteProcessingArr)),
			Memories:       int64(len(memoriesArr)),
			Attachments:    int64(len(attachmentsArr)),
		},
		Attachments: make([]ManifestAttachment, 0, len(attachmentsArr)),
	}
	seenAttachmentKeys := make(map[string]struct{}, len(attachmentsArr))
	listedByNote := make(map[string]map[string]struct{}, len(notesByID))
	seenAttachmentSizes := make(map[string]int64, len(attachmentsArr))
	for i, rawItem := range attachmentsArr {
		itemObj, err := parseRawObject(rawItem)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 必须为对象", i)
		}
		noteIDRaw, ok := itemObj["noteId"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 缺少 noteId", i)
		}
		noteIDStr, err := parseRawString(noteIDRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "attachments[%d].noteId 必须为字符串", i)
		}
		noteID, ok := NormalizeUUID(noteIDStr)
		if !ok {
			return nil, manifestError("invalid_snapshot", "attachments[%d].noteId 不是合法 UUID", i)
		}
		noteAttachments, exists := notesByID[noteID]
		if !exists {
			return nil, manifestError("invalid_snapshot", "attachments[%d].noteId 引用了不存在的便签", i)
		}

		filenameRaw, ok := itemObj["filename"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 缺少 filename", i)
		}
		filename, err := parseRawString(filenameRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "attachments[%d].filename 必须为字符串", i)
		}
		if !ValidAttachmentFilename(filename) {
			return nil, manifestError("invalid_snapshot", "attachments[%d].filename 格式无效", i)
		}

		shaRaw, ok := itemObj["sha256"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 缺少 sha256", i)
		}
		sha, err := parseRawString(shaRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "attachments[%d].sha256 必须为字符串", i)
		}
		if !ValidSHA256(sha) {
			return nil, manifestError("invalid_snapshot", "attachments[%d].sha256 必须为 64 位小写十六进制", i)
		}

		sizeRaw, ok := itemObj["size"]
		if !ok {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 缺少 size", i)
		}
		size, err := parseRawInt64(sizeRaw)
		if err != nil {
			return nil, manifestError("invalid_snapshot", "attachments[%d].size 必须为整数", i)
		}
		if size < 0 || size > maxBlobBytes {
			return nil, manifestError("invalid_snapshot", "attachments[%d].size 超出允许范围", i)
		}

		key := noteID + "\x00" + filename
		if _, dup := seenAttachmentKeys[key]; dup {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 的 (noteId, filename) 重复", i)
		}
		seenAttachmentKeys[key] = struct{}{}

		if _, listed := noteAttachments[filename]; !listed {
			return nil, manifestError("invalid_snapshot", "attachments[%d].filename 未出现在对应便签的 attachments 数组中", i)
		}
		if listedByNote[noteID] == nil {
			listedByNote[noteID] = make(map[string]struct{})
		}
		listedByNote[noteID][filename] = struct{}{}
		if prevSize, exists := seenAttachmentSizes[sha]; exists && prevSize != size {
			return nil, manifestError("invalid_snapshot", "attachments[%d] 与同一 sha256 的附件大小不一致", i)
		}
		seenAttachmentSizes[sha] = size

		validated.Attachments = append(validated.Attachments, ManifestAttachment{
			NoteID:   noteID,
			Filename: filename,
			SHA256:   sha,
			Size:     size,
		})
	}

	for noteID, noteAttachments := range notesByID {
		listed := listedByNote[noteID]
		for filename := range noteAttachments {
			if _, exists := listed[filename]; !exists {
				return nil, manifestError("invalid_snapshot",
					"便签 %s 的附件 %s 未在 attachments 数组中声明", noteID, filename)
			}
		}
	}
	return validated, nil
}

func parseManifestArrayField(obj map[string]json.RawMessage, name string) ([]json.RawMessage, error) {
	raw, ok := obj[name]
	if !ok {
		return nil, manifestError("invalid_snapshot", "缺少 %s 数组", name)
	}
	arr, err := parseRawArray(raw)
	if err != nil {
		return nil, manifestError("invalid_snapshot", "%s 必须为数组", name)
	}
	return arr, nil
}

func parseRawObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("不是对象")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("不是对象")
	}
	return obj, nil
}

func parseRawArray(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("不是数组")
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil, err
	}
	return arr, nil
}

func parseRawString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", errors.New("不是字符串")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func parseRawInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, errors.New("不是整数")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, err
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("不是数字")
	}
	n, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return 0, errors.New("不是整数")
	}
	return n, nil
}

func parseRawNumber(raw json.RawMessage) (json.Number, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", errors.New("不是数字")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	num, ok := v.(json.Number)
	if !ok {
		return "", errors.New("不是数字")
	}
	return num, nil
}
