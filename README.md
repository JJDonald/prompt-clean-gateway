# prompt-clean-gateway

面向 Parrot **Antigravity** 渠道的独立 Go 提示词与工具清洗反向代理。

## 核心特性

- **100% 兼容 Parrot 现役 `promptRules` JSON 格式**：内置 [antigravity.json](configs/rules/antigravity.json) 包含 **57 条** Parrot 兼容基础规则、**5 条**参数 Schema 专属规则与 **12 条** PI-Desktop 专项规则（共 **74 条**），兼容目标规则经与 Parrot Python `src/prompt_rules.py` 逐字段、逐命中数回归校验 100% 一致。
- **三层混合规则引擎**：
  - 单字面量原生快路径 → 普通正则/多词字面量走 Go 标准库 RE2 → 含前瞻/后顾、反向引用或 Unicode `\b`/`\w` 的正则自动 fallback 至 `regexp2`（200ms 超时与膨胀上限保护）；
  - 编译期通过 `regexp/syntax` AST 自动提取必含字面量集合，配合零分配 ASCII 折叠预筛跳过无关文本。
- **安全结构保真（`json.RawMessage`）**：
  - 仅改写文本字段（`system`、`user_text`、`assistant_text`、`tool_description`、`tool_schema_description`、`tool_result_text`）；
  - 严守红线：不碰 `tool_use.input`、`function_call.arguments`、base64 媒体、`thinking`/`signature`、`encrypted_content`；完整保留 Anthropic 空块裁剪与 `cache_control` 转移；
  - 未命中任何改写时**零重编码直通原始字节**；禁用 JSON HTML 转义；解析异常或超限时 **fail-open**；原样透传下游 `User-Agent` 与认证头。
- **工具参数 Schema 清洗增强**：
  - 支持显式 target `tool_schema_description` 或 Profile 开关 `"toolSchemaInToolDescription": true`；
  - 默认递归清洗 `description`、`title`、`$comment`、`enumDescriptions`、`enumTitles`（`examples` 字符串项通过 `"cleanToolSchemaExamples": true` 按需开启，默认关闭）；
  - 完整覆盖 Draft-07 / 2019-09 / 2020-12 递归容器及 `tool.custom` 形态，绝不改参数键名、`type`、`enum`、`const`、`required`、`default`、`pattern`、`format`。
- **静态双向工具名映射（`toolMappingFile`）**：
  - 支持精确映射（`exact`）与前缀替换（`prefixes`，最长前缀优先），单射防碰撞校验保证 100% 可逆；
  - **请求侧**：同步改写 Chat / Responses / Anthropic 三协议的工具声明、`tool_choice` 与历史工具调用（跳过 Anthropic 内置 server tools）；可选开关 `rewritePromptRefs`（默认 `false`）按词边界同步改写 `system` / `tool_description` / `tool_schema_description` 中的旧工具名引用（避开文件路径与文件名），并自动发现 `system`（如 PI-Desktop `# On-demand tools`）中的延迟加载工具；
  - **白名单元工具参数双向还原（`searchTools`）**：支持配置白名单元工具（如 `{"toolName": "ToolSearch", "argField": "query"}`），在请求侧正向改写历史 `ToolSearch` 入参与其返回结果中的工具名，在响应侧（含非流式 JSON 与三大协议跨帧拆分 SSE）仅对该元工具参数做微缓冲反向还原（16 KiB 上限 fail-open），其余工具参数与普通文本仍严守红线零缓冲透传；
  - **响应侧**：仅当本次请求发生了工具改名时才启用按请求隔离的还原器（未映射时 100% 零开销直通），支持非流式 JSON、TCP 拆包安全的 SSE 流式逐事件还原及 gzip 响应还原，只改协议工具名字段与白名单元工具查询字段、绝不误伤正文。
- **按路径前缀分 Profile + 热重载 + 回环管理 API + 内存调试环**：
  - `/ag/v1/*` 剥离 `/ag` 并注入 `provider=antigravity`，`/` 直通不清洗；
  - 规则文件与工具映射文件均支持 mtime 自动热重载、Linux `SIGHUP` 与 `POST /api/v1/reload`；
  - 回环管理端（默认 `127.0.0.1:22131`，非回环默认拒绝启动）支持 `If-Match` CAS、CRUD、排序、`/test` dry-run 与工具映射管理；
  - 内存调试环默认关闭、永不落盘正文与凭据；临时开启后 `diffs` 带出精确 `tool.param` 路径和 `toolMappings`，关闭即自动清空内存。

---

## 快速开始

```bash
cp configs/config.example.json configs/config.json

# 校验配置、74 条提示词规则与工具映射文件
go run ./cmd/gateway -config ./configs/config.json -check

# 启动服务（代理 127.0.0.1:22130，管理端 127.0.0.1:22131）
go run ./cmd/gateway -config ./configs/config.json
```

Docker 部署（与同机 Parrot 配合）：先按上一步创建 `configs/config.json`。主配置只读挂载；管理 API 原子保存需要对 `configs/rules` 目录有创建和重命名权限。普通 Linux Docker（无 UID 重映射）可由管理员执行以下一次性准备，只授权规则目录本身；rootless 或 userns 部署请使用容器 UID 10001 对应的宿主 UID。

```bash
sudo chown 10001 ./configs/rules
docker compose build --build-arg GO_IMAGE=golang:1.25-alpine
docker compose up -d
curl -s http://127.0.0.1:22131/healthz
```

显式配置的规则或映射文件缺失时，启动和 `-check` 会失败；运行中缺失则报告重载错误，继续使用最近一次成功加载的版本。启用工具改名后，SSE 还原器对单个事件（含分隔符）限制为 1 MiB；超过限制会中断该响应，而非继续缓冲或发送未还原的工具名。

客户端路由：
- 反重力清洗入口：`http://127.0.0.1:22130/ag/v1/...`（转发至 Parrot `/v1/...`）
- 其它直通入口：`http://127.0.0.1:22130/v1/...`（零改动透明转发）

> 启用 `/ag` 清洗后，请关闭 Parrot 内置对应的 `antigravity` `promptRules`，避免双份规则漂移。

---

## 回环管理 API（默认 `127.0.0.1:22131`）

若配置 `adminKey` 或环境变量 `CLEAN_GW_ADMIN_KEY`，除 `/healthz` 外均需携带 `Authorization: Bearer <key>`。写接口支持 `If-Match: <revision>` 乐观锁。

| 方法与路径 | 说明 |
|---|---|
| `GET /healthz` | 健康检查、版本、各 Profile 规则与工具映射统计 |
| `GET /api/v1/profiles` | 查看全部 Profile 状态与命中/映射/fail-open 计数 |
| `GET /api/v1/profiles/antigravity/rules` | 获取提示词规则集与 `revision` |
| `PUT /api/v1/profiles/antigravity/rules` | 整套覆盖导入 Parrot `promptRules` JSON |
| `PATCH /api/v1/profiles/antigravity/rules/settings` | 开关 `{"enabled": true/false}` |
| `POST /api/v1/profiles/antigravity/rules/items` | 新增单条规则 |
| `PATCH /api/v1/profiles/antigravity/rules/items/{ruleId}` | 更新单条规则 |
| `DELETE /api/v1/profiles/antigravity/rules/items/{ruleId}` | 删除单条规则 |
| `PUT /api/v1/profiles/antigravity/rules/order` | 按 `{"ruleIds": [...]}` 调整规则顺序 |
| `POST /api/v1/profiles/antigravity/rules/test` | Dry-run 演练（支持 `samples`、整份 `body` 与 `draftRule`） |
| `GET /api/v1/profiles/antigravity/tool-mapping` | 获取当前静态工具映射配置与 `revision` |
| `PUT /api/v1/profiles/antigravity/tool-mapping` | 更新并热生效静态工具映射（支持 `If-Match` CAS） |
| `POST /api/v1/reload` | 立即从磁盘重载规则与工具映射文件 |
| `GET / PATCH / DELETE /api/v1/debug` | 查看、临时开关或清空内存调试环（关闭即清空） |

### 工具映射热更新示例

```bash
curl -s -X PUT http://127.0.0.1:22131/api/v1/profiles/antigravity/tool-mapping \
  -H 'Content-Type: application/json' \
  -d '{
    "enabled": true,
    "rewritePromptRefs": true,
    "searchTools": [ { "toolName": "ToolSearch", "argField": "query" } ],
    "exact": { "plugin_pi_browser_Browser": "browser_cdp" },
    "prefixes": [ { "from": "plugin_cn_star_computer_use_", "to": "gui_" } ]
  }'
```

---

## 测试与回归

```bash
go vet ./...
go test -v ./...
go build -o prompt-clean-gateway ./cmd/gateway
python scripts/parity_check.py
```
