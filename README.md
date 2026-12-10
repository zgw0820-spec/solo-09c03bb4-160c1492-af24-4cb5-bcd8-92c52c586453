# 边缘网关 · Wasm 插件检疫与瘦身发布台

Node.js 服务 + 单页发布台，用于在把 `.wasm` 插件下发到边缘节点之前做结构检疫、剔除调试节（瘦身），并以快照方式切换发布槽位。

## 快速开始

```bash
docker compose up --build -d
# 打开 http://localhost:8080/publisher/
```

本地开发：

```bash
npm ci
npm start            # 默认 :8080，GATEWAY_DATA_DIR 默认为系统临时目录
npm test             # 43 个单元 + 集成测试，含 32 MiB 内存上限测试
```

配置（环境变量）：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | HTTP 端口 |
| `GATEWAY_DATA_DIR` | 临时目录 | 槽位快照、暂存与会话目录 |
| `GATEWAY_IDLE_MS` | `900000`（15 分钟） | 无引用快照的回收 TTL；`0` 表示关闭回收 |

## 界面

- **左侧输入**：上传 `.wasm`（≤ 64 MiB），或点选内置样本；可填写「必选导出函数」「保留自定义节名」。
- **检疫报告**：
  - 「节与导出」列出每个节的 id、名称、字节偏移、大小与发布处置（标准 / 保留 / 剔除），以及导出项（名称、类型、索引）。
  - 「校验结果」展示判定、失败字节偏移与原因；出错时进程保持存活、槽位不变。
- **发布**：`试发布` 只做校验与瘦身预演；`瘦身并发布` 通过后立即切换槽位。
- **槽位与下载**：当前 generation、SHA-256、在途下载数；快照列表与回收日志；「下载当前槽位 Wasm」。

HTTP API 与页面同源：

- `GET /api/samples`、`POST /api/quarantine/:sample`、`POST /api/bench`（原始上传）
- `POST /api/publish/:sample`、`POST /api/publish`、`?dryRun=1`
- `GET /api/slots`、`GET /api/slots/current.wasm`、`GET /api/slots/current/download`
- `GET /api/state`、`POST /api/admin/reap`、`GET /api/health`
- 固定 / 解固：`POST /api/slots/pin?generation=<n>`、`POST /api/slots/unpin?generation=<n>`
- 差分：`GET /api/diff/samples`、`GET /api/diff/samples/:id/raw`
- 差分还原：`POST /api/diff/restore/trial`、`POST /api/diff/restore/publish`（原始 .wdl 包体，或 `?sample=<id>`）
- 差分导出：`GET /api/slots/current/diff/:generation`（等价 `GET /api/diff/export/:generation`）
- 发布专用入口：`POST /publish/api/publish`（或 `/publish/api/publish/:sample`）、`/publish/api/diff/restore/*`

## 差分包（节级增量）

节点已有旧代插件时不必重拉整包。差分包以「节」为单位做增量，线缆格式（多字节整数均为最多 5 字节、不溢出 u32 的 LEB128）：

```
00 77 64 6c 01 00 00 00            8 字节魔数（"wd l" + 版本 1）
<基线 SHA-256>                     32 字节二进制摘要
<目标 SHA-256>                     32 字节二进制摘要
<指令数>                           u32 LEB128
指令流（每条）：
  00 <基线节号>                    复用：单字节 0 + u32 LEB 基线节号（从 0 起，含自定义节），
                                   该节整节（id+长度+体）按基线原字节复用
  01 <完整 Wasm 节>                内联：单字节 1 + 完整节（id 字节 + u32 LEB 节长 + 节体）
```

规则与保证：

- 与基线**整节同字节**走复用（0 + 基线节号），其余节完整内联（1 + 完整节）。
- 指令数、节号、节长的 LEB128 都限 5 字节、不溢出 u32；指令流必须**刚好读尽**，多一个尾随字节即拒绝。
- 还原模块 = Wasm 头 + 按指令序拼接的节，成功时与目标**逐字节一致**且摘要匹配，并重新通过严格 Wasm 1.0 结构解码与必选导出（kind 0）校验。
- **缺基线**（无任何在库代匹配内嵌基线摘要）返回 `404 baseline-missing`，节点据此回退整包拉取；摘要不符返回 `409 baseline-mismatch`。
- 任何违规返回 `{ offset, reason }` 字节偏移与原因，进程存活，原槽位与在途下载不变；失败还原不残留输出文件。
- 全程 64 KiB 窗口流式处理（读、哈希、逐字节比对、写出），32 MiB 单节内联还原的峰值 RSS 增量 < 8 MiB。

### 固定 / 解固与回收

- 网页与接口都可把某个在库代**固定**（pin）或**解固**（unpin）。
- 被固定的代即使退位（retired）也保留磁盘文件；**固定中或存在在途读写引用（refs > 0）时绝不删盘**。
- 解固后，已退位且无引用的代按 `GATEWAY_IDLE_MS` 回收（TTL=0 时立即回收）；在途引用收齐后才删除。

### 差分内置样本

| id | 类型 | 说明 |
| --- | --- | --- |
| `diff-baseline-a` / `diff-baseline-b` | 在库基线 Wasm | 差分样本的基线代（B 携带 32 MiB 自定义节），也可走普通发布 |
| `diff-legal-mixed` | 合法 | 节复用 + 内联混合，还原逐字节等于目标 |
| `diff-legal-all-reuse` | 合法 | 目标与基线逐节相同，指令全部复用 |
| `diff-large-inline` | 合法 | 32 MiB 自定义节整节内联，验证内存上限 |
| `diff-bad-magic` / `diff-bad-opcode` / `diff-bad-leb` | 畸形 | 魔数错、未知操作码、LEB128 超 5 字节 |
| `diff-bad-reuse-index` / `diff-bad-section-id` / `diff-inline-truncated` | 畸形 | 节号越界、非法节 id、内联节越过包尾 |
| `diff-bad-digest` / `diff-trailing` | 畸形 | 基线摘要不符、指令读完后有尾随字节 |
| `diff-trunc-header` / `diff-trunc-leb` / `diff-trunc-inline` | 截断 | 摘要区 / LEB / 内联节各阶段截断 |

## 检疫规则（严格 Wasm 1.0 结构）

只做结构解码，从不编译或实例化模块：

- 魔数 `00 61 73 6d`，版本 `01 00 00 00`。
- 标准节只接受 1～11，且**严格递增、不重复**；自定义节（0）可任意穿插、任意数量。
- 节长度、自定义节名、导出名等所有长度均为 u32 LEB128：**最多 5 字节**，第 5 字节不得有延续位且只能携带 4 个有效位（不溢出）。
- 自定义节名、导出名必须是**不越界**的合法 UTF-8。
- 导出节（7）必须被**刚好读尽**：不允许尾随字节；导出项类型 ∈ 0～3；导出名唯一。
- 所有长度都要落在所属节/模块边界内，越界即「截断」。
- 任何失败都返回 `{ offset, reason }`，进程存活。

尺寸上限：单个节由 256 KiB 提升到 **32 MiB**；上传请求体硬上限 64 MiB。整条链路流式处理：

- 上传按块直接落盘，超限部分计入后丢弃，不整体缓冲；
- 解码使用 64 KiB 滑动窗口（`FileSource` + `Reader`）；
- 瘦身复制使用 64 KiB 拷贝缓冲；
- 下载从快照文件流式输出并尊重背压。

因此 32 MiB 单节的校验、发布、下载实测 RSS 峰值增量 < 8 MiB（`test/pipeline.test.js` 中断言）。

## 发布语义

1. 校验通过后才开始瘦身；导出不符（缺失或类型非 0）直接拒绝，**原槽位与在途下载不受影响**。
2. 输出 = 魔数版本 + 标准节 1～11（原序、原字节）+ 命中的保留自定义节（原序、原字节）；其余自定义节全部剔除。
3. 输出写到暂存目录，重新严格校验一遍，`fsync` 后 rename 到槽位目录，随后原子切换快照指针。
4. 槽位切换不等待下载：旧快照立即退休，但在途请求各自持有引用，收齐后文件才删除。
5. 无引用的退休快照按 TTL 回收；被引用的快照无论多闲置都不会被回收。

## 内置样本

| id | 类型 | 说明 |
| --- | --- | --- |
| `legal-bench` | 合法 | 含全部标准节 1～11 与多个穿插自定义节 |
| `legal-debug-256k` / `legal-large-debug` | 合法 | 256 KiB / 4 MiB 调试自定义节 |
| `legal-huge-debug` | 合法 | 单节 32 MiB 上限样本 |
| `legal-custom-only` / `empty-module` | 合法但无导出 | 用于验证导出不符时槽位不变 |
| `bad-magic` / `bad-version` | 畸形 | 魔数 / 版本错误 |
| `section-order` / `section-dup` / `section-id` / `section-too-large` | 畸形 | 顺序、重复、非法节 id、单节超 32 MiB |
| `leb6` / `leb-overflow` | 畸形 | LEB128 超 5 字节 / 溢出 |
| `export-kind` / `export-duplicate` / `export-trailing` | 畸形 | 导出节约束 |
| `custom-name-utf8` / `custom-name-overrun` / `export-name-overrun` | 畸形 | 名称 UTF-8 非法或越过所属节边界 |
| `required-wrong-kind` / `required-missing` | 导出不符 | 必选导出类型错误 / 缺失 |
| `trunc-magic` / `trunc-version` / `trunc-section` / `trunc-leb` | 截断 | 各阶段截断 |

## 目录结构

```
server.js             HTTP API 与发布流水线
lib/wasm.js           严格结构解码、导出校验、瘦身写出
lib/diff.js           差分包构建、严格解析与流式还原（64 KiB 窗口）
lib/samples.js        内置 Wasm 样本（大样本流式生成到磁盘）
lib/diffsamples.js    内置差分样本（合法/畸形/截断，含 32 MiB 流式样本）
lib/slotstore.js      快照、引用计数、固定/解固、闲置回收
lib/build.js          样本模块构造器
public/publisher.html 发布台页面
test/                 单元 + 集成测试
```

## 测试

```bash
npm test
```

覆盖：样本矩阵（合法/畸形/截断的判定与偏移）、字节级瘦身一致性、导入导出约束、发布拒绝不改变槽位、慢速下载持有旧快照且不阻塞切换、引用收齐后删盘、闲置回收不打断在途下载、固定/解固与在途引用的删盘保护、差分包构建/解析/还原逐字节一致性与全矩阵错误、缺基线回退、差分导出→还原闭环、32 MiB 样本与差分流式处理 RSS 增幅 < 8 MiB、页面可达。
