# NoteServer

DNote 的可选云同步服务端：Go 1.24 + PostgreSQL 16，提供账号密码认证与快照/附件 blob 存储。协议见 [`docs/protocol.md`](docs/protocol.md)。

## 构建与运行

```bash
export DATABASE_URL='postgres://dnote_app:PASSWORD@127.0.0.1:5432/dnote?sslmode=disable'
export DNOTE_LISTEN_ADDR='127.0.0.1:18080'
go build ./cmd/noteserver
./noteserver
```

启动时自动执行幂等建表 DDL；服务默认只监听回环地址，由 nginx 终止 TLS 后反向代理。

### 配置环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATABASE_URL` | 必填 | PostgreSQL 连接串 |
| `DNOTE_LISTEN_ADDR` | `127.0.0.1:18080` | HTTP 监听地址 |
| `DNOTE_MAX_SNAPSHOT_BYTES` | `67108864`（64 MiB） | 快照 manifest 原始体上限 |
| `DNOTE_MAX_BLOB_BYTES` | `10485760`（10 MiB） | 单个附件 blob 上限 |
| `DNOTE_PER_USER_QUOTA_BYTES` | `1073741824`（1 GiB） | 每用户存储配额（blob + 当前快照压缩体） |
| `DNOTE_SESSION_TTL_HOURS` | `720` | 登录 token 有效期（小时） |
| `DNOTE_LOGIN_RATE_LIMIT` | `60/min` | 每 IP 登录限流，格式 `<次数>/<s|min|h|d>` |
| `DNOTE_REGISTER_RATE_LIMIT` | `10/hour` | 每 IP 注册限流 |
| `DNOTE_UPDATE_DIR` | `updates` | 更新清单与安装包目录（相对进程工作目录） |

服务信任 nginx 设置的 `X-Real-IP` 作为客户端地址，因此不要把它直接暴露到公网。

## 软件更新

更新文件放在 `DNOTE_UPDATE_DIR`（默认相对工作目录的 `updates/`）：

```text
updates/
  latest/<platform>/<arch>/<channel>.json   # 例如 latest/windows/x64/stable.json
  downloads/<安装包文件名>                   # 例如 downloads/DNote-0.6.53-windows-x64.zip
```

- `GET /api/v1/update/latest?platform=windows&arch=x64&channel=stable`：返回对应清单 JSON；参数必须匹配 `^[a-z0-9_-]{1,32}$`，否则 `400 invalid_request`；不存在返回 `404 update_not_found`；清单必须为不超过 1 MiB 的合法 JSON，否则 `500 internal_error`。
- `GET|HEAD /downloads/{name}`：从 `updates/downloads/` 读取文件，`name` 必须匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`，支持 `Range` 与 `HEAD`；不存在返回 `404 not_found`。
- 清单字段与 DNote 客户端约定一致：`version`、`channel`、`platform`、`arch`、`publishedAt`、`mandatory`、`releaseNotes`、`package{url,size,sha256}`。`package.url` 指向本服务 `https://<host>/downloads/<name>`。
- 发布新版本时上传安装包并替换对应 `<channel>.json` 即可，无需重启服务。

## 测试

```bash
go build ./...
go vet ./...
go test -race ./...
TEST_DATABASE_URL='postgres://dnote_app:PASSWORD@127.0.0.1:5432/dnote_test?sslmode=disable' go test ./...
```

未设置 `TEST_DATABASE_URL` 时 PostgreSQL 集成测试自动跳过；测试使用随机唯一用户名，不要求清空数据库。

## 生产部署（当前实例）

- 程序：`/srv/noteserver/bin/noteserver`，systemd 单元 `noteserver.service`（`deploy` 用户运行，`MemoryMax=512M`）
- 更新目录：`/srv/noteserver/updates`（由 `WorkingDirectory=/srv/noteserver` 下的默认 `updates` 目录解析得到）
- 环境文件：`/srv/noteserver/.env`（0600，含数据库密码，不提交到仓库）
- 数据库：PostgreSQL 本地 `/srv` 之外的 `dnote` 库与 `dnote_app` 角色；测试库 `dnote_test`
- 入口：nginx 站点 `/etc/nginx/sites-available/noteserver`
  - 80 端口只处理 `/.well-known/acme-challenge/` 并跳转 HTTPS
  - 443 端口使用 Let's Encrypt 裸 IP 证书，反代 `127.0.0.1:18080`
  - 必须配置 `client_max_body_size 64m`（或更大）以容纳快照/附件，并设置足够的 `proxy_read_timeout`/`proxy_send_timeout`（当前 600s）；
  - 服务端默认将快照上传并发限制为 1、blob 上传并发限制为 2，并按用户对快照 PUT 限流 60/min，HTTP 读写超时为 15min
- 证书：`/etc/lego` 由 lego v5 申请短生命周期 IP 证书（约 160 小时），`noteserver-cert.timer` 每天两次检查续期并 reload nginx

升级时重新构建静态二进制并替换 `/srv/noteserver/bin/noteserver`，再 `systemctl restart noteserver`；数据库迁移在启动时幂等执行。
