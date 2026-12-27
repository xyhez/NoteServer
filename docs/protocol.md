# DNote NoteServer 协议 v1

服务端基础地址形如 `https://8.141.113.19`，所有接口位于 `/api/v1` 下。
请求与响应均使用 UTF-8 JSON（附件 blob 接口和快照原始体除外）。

## 通用约定

- 认证：`Authorization: Bearer <token>`
- 成功响应设置 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`
- 错误响应统一格式：

```json
{"error":{"code":"invalid_credentials","message":"账号或密码错误"}}
```

版本冲突时附 `details`：

```json
{"error":{"code":"revision_conflict","message":"云端快照版本已变化","details":{"currentRevision":2}}}
```

- 普通 JSON 请求体上限 16 KiB；快照请求体上限可配置，默认 64 MiB；单个 blob 上限可配置，默认 10 MiB（`10485760` 字节）。
- 登录/注册按客户端 IP 限流，超限返回 `429 {"error":{"code":"rate_limited",...}}`。

## 健康检查

`GET /api/v1/health` → `200 {"status":"ok"}`；数据库不可用时 `503 {"status":"unavailable"}`。

## 账号与认证

用户名：注册和登录时统一转小写，3–32 位，正则 `^[a-z0-9][a-z0-9_.-]{2,31}$`。
密码：8–128 字节，不做裁剪。

### `POST /api/v1/auth/register`

请求：

```json
{"username":"alice","password":"secret-pass-1"}
```

响应 `201`：

```json
{"user":{"id":"uuid","username":"alice","createdAt":"2026-01-01T00:00:00Z"}}
```

错误：`400 invalid_username` / `invalid_password` / `invalid_request`；`409 username_taken`；`429 rate_limited`。

### `POST /api/v1/auth/login`

请求同注册。响应 `200`：

```json
{"token":"<43位base64url>","expiresAt":"2026-01-31T00:00:00Z","user":{"id":"uuid","username":"alice","createdAt":"2026-01-01T00:00:00Z"}}
```

错误：`400 invalid_request`；`401 invalid_credentials`（用户名不存在或密码错误使用同一错误）；`429 rate_limited`。

Token 为 32 字节随机数的 base64url（无填充），服务端只保存其 SHA-256 十六进制摘要；默认有效期 30 天。

### `POST /api/v1/auth/logout`

需认证。删除当前 token 对应会话，返回 `204`；无效 token 返回 `401 unauthorized`。

### `GET /api/v1/me`

需认证。响应 `200 {"user":{...}}`。

## 同步快照

快照体（manifest）示例：

```json
{
  "formatVersion": 1,
  "dnoteVersion": "0.6.53",
  "exportedAt": "2026-01-01T00:00:00Z",
  "notes": [
    {"id":"<uuid>","attachments":["<filename>"],"...":"Note::toJson 其余字段"}
  ],
  "noteProcessing": [
    {"noteId":"<uuid>","extractedHash":"","extractedAt":"","extractorVersion":0,"lastError":"","lastAttemptAt":""}
  ],
  "memories": [
    {"id":"<uuid>","noteId":"<uuid>","kind":"fact","title":"","content":"","eventTime":"","keywords":[],"sourceHash":"","createdAt":""}
  ],
  "attachments": [
    {"noteId":"<uuid>","filename":"<file>","sha256":"<64位小写hex>","size":1234}
  ]
}
```

字段约束（服务端校验）：

- `formatVersion == 1`；`notes`/`noteProcessing`/`memories`/`attachments` 均为数组。
- `notes` 每项为对象且 `id` 为合法 UUID，无重复；若含 `attachments`，必须为字符串数组，每项是所在便签的附件文件名。
- `noteProcessing` 的 `noteId` 为已存在的便签 UUID，无重复；`extractorVersion` 数字，其余字符串。
- `memories` 的 `id` 为合法 UUID 且无重复，`noteId` 为已存在便签 UUID；`kind` 只能是 `episode`、`fact`、`preference`、`entity`；`keywords` 为字符串数组。
- `attachments` 每项 `noteId` 为已存在便签 UUID，`filename` 匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`，同一 `(noteId, filename)` 不重复，且该文件名必须出现在对应便签的 `attachments` 数组中；`sha256` 为 64 位小写十六进制；`size` 为 `0..maxBlobBytes` 的整数。
- 快照引用的所有 blob 必须已由同一用户上传；缺失返回 `400 missing_blob`。
- 配额：每用户默认 1 GiB（env 可调），按用户所有 blob 大小 + 当前快照压缩体大小计算；超额返回 `413 quota_exceeded`。

### `GET /api/v1/sync/status`

需认证。无快照时 `200`：

```json
{"revision":0,"hasSnapshot":false,"updatedAt":"","sha256":"","counts":{"notes":0,"noteProcessing":0,"memories":0,"attachments":0},"blobBytes":0}
```

有快照时 `hasSnapshot:true`，`revision` 从 1 开始递增，`updatedAt` 为 RFC3339，`sha256` 为原始 manifest 字节的 SHA-256 十六进制，`counts` 为对应数组长度，`blobBytes` 为该用户全部 blob 总字节数。

### `PUT /api/v1/sync/snapshot`

需认证。请求体为原始 manifest JSON（Content-Type `application/json`）。
必须提供 `X-Dnote-Base-Revision: <n>`，缺失或非法返回 `400 invalid_base_revision`。

- 无快照时当前版本视为 `0`；`baseRevision` 必须等于当前版本，否则返回 `409 revision_conflict`（details 含 `currentRevision`）。
- 校验通过后事务内保存：`revision = current + 1`，服务端用 gzip 压缩存储 manifest，记录原始 SHA-256、压缩大小、原始大小、计数和 `updatedAt`。
- 同一事务内删除该用户未被新 manifest 引用的 blob。
- 成功 `200`：

```json
{"revision":1,"updatedAt":"2026-01-01T00:00:00Z","sha256":"<hex>","counts":{"notes":1,"noteProcessing":1,"memories":2,"attachments":1},"blobBytes":1234}
```

### `GET /api/v1/sync/snapshot`

需认证。无快照 `404 no_snapshot`。成功时响应体为原始 manifest JSON，并带：

- `Content-Type: application/json`
- `X-Dnote-Revision: <n>`
- `X-Dnote-Sha256: <hex>`
- `X-Dnote-Updated-At: <RFC3339>`

## 附件 Blob

路径中的 `{sha256}` 必须是 64 位小写十六进制，否则 `400 invalid_sha256`。

### `HEAD /api/v1/blobs/{sha256}`

需认证。存在返回 `200`，带 `Content-Length` 和 `X-Dnote-Sha256`；不存在返回 `404`；不返回响应体。

### `PUT /api/v1/blobs/{sha256}`

需认证。请求体为原始文件字节（`application/octet-stream`），上限 `maxBlobBytes`，超出返回 `413 blob_too_large`。
服务端计算请求体 SHA-256，必须等于路径值，否则 `400 hash_mismatch`。
幂等：相同内容已存在时返回 `200`；新建返回 `201`。成功响应：

```json
{"sha256":"<hex>","size":1234}
```

配额检查：写入新 blob 前要求 `users blob 总字节 + 当前快照压缩体大小 + 新 blob 大小 <= quota`，否则 `413 quota_exceeded`。

### `GET /api/v1/blobs/{sha256}`

需认证。存在返回 `200`，`Content-Type: application/octet-stream`、`Content-Length`；不存在 `404 blob_not_found`。

## 软件更新

### `GET /api/v1/update/latest`

公开接口，查询参数 `platform`、`arch`、`channel` 必须匹配 `^[a-z0-9_-]{1,32}$`，缺失或非法返回 `400 invalid_request`。
服务端读取 `$DNOTE_UPDATE_DIR/latest/<platform>/<arch>/<channel>.json`，成功返回 `200`、`Content-Type: application/json` 与清单原文；文件不存在返回 `404 update_not_found`；文件不是合法 JSON 或超过 1 MiB 返回 `500 internal_error`。

清单示例：

```json
{
  "version": "0.6.53",
  "channel": "stable",
  "platform": "windows",
  "arch": "x64",
  "publishedAt": "2026-12-27T09:48:45Z",
  "mandatory": false,
  "package": {
    "url": "https://8.141.113.19/downloads/DNote-0.6.53-windows-x64.zip",
    "size": 48129428,
    "sha256": "<64位小写hex>"
  },
  "releaseNotes": ""
}
```

### `GET|HEAD /downloads/{name}`

公开接口，从 `$DNOTE_UPDATE_DIR/downloads/<name>` 返回安装包，`name` 必须匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`，非法返回 `400 invalid_request`，不存在返回 `404 not_found`。
成功返回 `200`、`Content-Type: application/octet-stream`、`Content-Disposition: attachment`，支持 `Range` 请求；`HEAD` 只返回响应头。

## 服务端实现约束

- Go 标准库 `net/http` + `github.com/jackc/pgx/v5` + `golang.org/x/crypto/argon2`。
- PostgreSQL 表：`users`、`sessions`、`snapshot` 使用表名 `snapshots`、`blobs`。
- 密码必须 Argon2id 加盐（`m=19456 KiB,t=2,p=1`，16 字节盐，32 字节输出），存储格式 `$argon2id$v=19$m=19456,t=2,p=1$<b64salt>$<b64hash>`。
- Token 使用 `crypto/rand` 生成，只保存 SHA-256 摘要；会话过期后拒绝认证。
- 日志不得记录密码、token、Authorization 头和快照内容。
- 服务默认监听 `127.0.0.1:18080`，TLS 由 nginx 终止。
