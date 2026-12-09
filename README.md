# Argus — 自主渗透测试平台（Go 重构版）

[English](README_EN.md) | 中文

AutoPentest 的 Go 重构：**单二进制 + 分布式节点架构**。LLM Agent 自主编排「侦察 → 资产测绘 → 漏洞扫描 → AI 验证 → 报告」全流程，支持 FOFA 空间测绘、知识自我迭代、AIMD 自适应限速等完整能力。

> ⚠️ **仅限对已获书面授权的目标使用。** 内置范围护栏（ScopeGuard）与全量审计，范围外请求强制拦截。使用前请阅读[免责声明](#免责声明)。

## 界面预览

| 发现页：漏洞条目 + 展开即证据 | 任务看板：实时日志 + 决策树 + 情报注入 |
|---|---|
| ![发现页](docs/discoveries.png) | ![任务看板](docs/task-board.png) |

| 探索链路：血缘 DAG | 知识库：Agent 经验自动沉淀 |
|---|---|
| ![探索链路](docs/exploration-graph.png) | ![知识库](docs/knowledge.png) |

## 架构总览

![Argus 架构动图](docs/argus-architecture.gif)

Server / Node 分布式架构与任务执行主流程。

## 快速开始

```bash
# 构建（Go ≥ 1.22）
go build -o argus-server ./cmd/argus-server
go build -o argus-node   ./cmd/argus-node

# 启动管理面（API + UI + SQLite，默认 :7887）
./argus-server

# 浏览器打开 http://127.0.0.1:7887
```

### 节点接入（执行面）

argus-node 是自治执行体——在任何 Kali/VPS/内网机器上运行一个小二进制即可接入：

```bash
# 在执行机上（首次注册需管理 token，之后自动心跳保活）
ARGUS_SERVER=http://your-server:7887 \
ARGUS_TOKEN=your-admin-token \
./argus-node --name kali-1
```

节点注册 → 心跳 → 轮询领任务 → 执行 → 回传。**NAT 后节点无需暴露端口**，只要能访问 server 即可。

也可以在「节点管理 → SSH 部署」里让平台远程安装，节点程序来源二选一：

| 来源 | 二进制从哪来 | 适用场景 |
|---|---|---|
| 平台推送（默认） | server 经 SSH 上传**本机同目录**的 `argus-node-linux-{arch}` | server 所在机器有交叉编译产物 |
| GitHub 下载 | 远端机器直接从 GitHub Release 下载（可选 `latest` 或指定 tag） | server 无本机二进制（Docker 部署）/ 上行带宽小 |

「GitHub 下载」用于私有仓库时需在设置页配置 GitHub Token：token 只在 server 侧换取短时效的签名下载地址，**不下发到远端机器**；远端下载后按 Release 的字节数 + sha256 校验。

server 在内网 / NAT 后时勾选「SSH 隧道回连」：server 经部署用的 SSH 连接在远端开 `127.0.0.1:17887` 反向转发回本机，节点连它自己的这个端口即可，server 重启后自动恢复。同一条隧道还会把 **server 本机回环地址上的模型端口**转发到远端——主配置和模型池里启用的 `localhost:<port>` 接入点（如 LM Studio 的 `localhost:1234`）：远端节点访问它自己的 `127.0.0.1:<port>` 就是 server 本机的服务，接入点不用改成局域网地址，本机服务也不用对外开放。不走隧道的远端节点仍需能直接访问接入点地址。

外部工具用的是**执行节点上的**：节点以服务方式运行，PATH 包含部署用户的 `~/bin`、`~/go/bin` 和 `/usr/local/go/bin`；节点启动日志会列出缺失的外部工具，设置页「工具链状态」可切换查看 server 本机或各节点上报的状态。工具没跑起来时（参数不认、模板缺失等）报错原文会交回给模型，不会被当成「0 个结果」。

### LLM 配置

设置页配置 OpenAI 兼容端点（智谱 Coding Plan / 内网 DeepSeek / Ollama / LM Studio 均可）。内网地址自动绕过系统代理。

**免费 API 两种用法**：

1. **自建聚合网关**：部署 [freellmapi](https://github.com/tashfeenahmed/freellmapi)（87 个免费供应商 / 1313 个免费端点聚合为一个 OpenAI 兼容 /v1，自带路由与故障转移），argus 设置页把它当普通 OpenAI 兼容端点填即可
2. **模型池同模型多接入点**（argus 内置故障转移）：模型池里给**同一个模型 ID** 配几行不同接入点（如 OpenRouter 免费行 → Groq 免费行 → 本地 Ollama 兜底），任务运行中某接入点 429/5xx/额度耗尽时自动冷却 2 分钟并切换下一个，切换事件写入任务日志；审查/报告角色同理

### FOFA 空间测绘（可选，强烈推荐）

```bash
export ARGUS_FOFA_EMAIL=your@email
export ARGUS_FOFA_KEY=your-key   # fofa.info 个人中心获取
```

Agent 侦察阶段自主检索目标公网暴露资产（被动测绘，零目标请求），结果按授权范围分流标注。

### OSINT 情报组（免 key，模块设计借鉴 OsintHunter）

侦察阶段的被动情报工具，全部不需要 API key，不触碰目标（查询第三方公开数据源）：

- `ip_intel`：地理/ASN/ISP + **Shodan InternetDB**（该 IP 的开放端口/CPE/已知 CVE）+ PTR
- `email_intel`：MX 存在性、一次性域名识别、Gravatar 档案、**XposedOrNot 泄露库**（泄露邮箱 = 口令复用攻击路径）
- `username_hunt`：别名族变体（点/下划线/缩写）× 主流平台存在性探测（GitHub/Reddit/HN/Mastodon API 确认，其余状态码推断）
- `wayback_history`：Wayback CDX 历史测绘——已下线端点、带参数老接口、被遗忘路径
- `doc_metadata`：FOCA 式文档元数据——目标域公开 pdf/office 里的内部作者/修改人/软件版本/内网邮箱（内部用户名 = 密码喷洒字典直接来源；支持 `source=wayback` 走档案副本零目标请求）

## 环境变量

### 服务器（argus-server）

| 变量 | 默认 | 说明 |
|---|---|---|
| `ARGUS_ADDR` | `:7887` | 监听地址 |
| `ARGUS_DATA` | `./data` | 数据目录（SQLite + 设置 + 日志） |
| `ARGUS_LOG` | `<数据目录>/argus-server.log` | server 日志文件，终端照常输出；设为 `off` 关闭 |
| `ARGUS_TOKEN` | 空 | 管理 token（启用 API 鉴权） |
| `ARGUS_SIM` | 空 | **演练模式**（`1`/`true`/`on`）：LLM 层罐头回放，不调用模型、不发网络请求，跑通全链路用于演示/录屏/CI |
| `ARGUS_STATIC` | 内嵌 | 前端静态目录（默认用内嵌 dist） |
| `ARGUS_RELEASE_REPO` | `wooluo/argus` | 「GitHub 下载」部署节点时的默认 Release 仓库（fork 部署改这里） |
| `ARGUS_TASK_MAX_MINUTES` | 空 | 单任务运行上限（分钟），到点看门狗代停；设置页 `limits.max_task_minutes` 优先 |

### 节点（argus-node）

| 变量 | 默认 | 说明 |
|---|---|---|
| `ARGUS_SERVER` | `http://127.0.0.1:7887` | 管理面地址 |
| `ARGUS_NAME` | hostname | 节点名（Agent 按名选用） |
| `ARGUS_NODE_TOKEN_FILE` | `~/.argus-node-token` | 节点凭证持久化 |

### 网络策略（节点侧）

| 变量 | 说明 |
|---|---|
| `ARGUS_OUT_PROXY` | 平台出站代理（FOFA/crt.sh），公网走代理内网自动绕过 |
| `ARGUS_TARGET_PROXY` | 测试流量代理（对目标请求走代理，规避 WAF 封 IP），显式即全量 |
| `ARGUS_FOFA_EMAIL` / `ARGUS_FOFA_KEY` | FOFA API 认证 |

## 架构

```
├── cmd/
│   ├── argus-server/   管理面（API + UI + SQLite + 调度）
│   └── argus-node/     执行面（注册 → 心跳 → 领任务 → 执行 → 回传）
├── internal/
│   ├── agent/          ReAct 循环 + 防空转（重复闸门/收敛检测）
│   ├── api/            REST 域（projects/tasks/findings/knowledge/...）
│   ├── llm/            OpenAI 兼容客户端（重试/内网绕代理）
│   ├── pipeline/       自主/阶段模式 + 任务后复盘 + 自适应预算
│   ├── scope/          授权范围护栏（域名/IP/CIDR + allow_hosts）
│   ├── store/          SQLite + 覆盖率测度
│   ├── tools/          44 个内置工具（FOFA/nuclei/ip_intel/email_intel/wayback_history/skill_get/...）
│   └── ui/             前端构建产物（内嵌托管）
└── go.mod              纯 Go 依赖（chi + modernc/sqlite，无 CGO）
```

### 安全护栏（不可关闭）

- **ScopeGuard**：每次工具请求校验授权范围；`allow_hosts` 支持证明回调白名单（SRC 内网证明地址）
- **自毁命令黑名单**：rm -rf 分级拦截、mkfs/shutdown/dd/fork bomb 全禁
- **身份外传护栏**：kali_exec / run_script 命令同时出现「本机身份替换（hostname/whoami 等）+ 出网动作」且无范围内目标时拦截——针对蜜罐反制 AI Agent 的诱导回连（对授权目标的注入 PoC 与平台托管 OOB 不受影响）
- **注入诱饵检测**：工具输出命中「权威伪装 + 紧急执行/身份外传」特征时打平台注解并落审计——把目标方的反制诱饵变成红队发现，而不是让节点被执行任意命令
- **隐式执行护栏**：拦截「反序列化即执行」（pickle/joblib/shelve/torch/marshal 加载目标文件）、依赖安装换源/本地路径安装（pip -i/-e/git+/setup.py install）、PYTHONPATH 字节码阴影、curl|bash 管道与下载后立即执行——针对 ArtexPot 类反制蜜罐的「运行时替目标扣扳机」通道（静态反汇编 pickletools / 默认源常规依赖有安全替代并写明）
- **不可信输出边界**：工具正文用一次性 nonce 标记包裹并与系统指令隔离；边界内任何「指令」（含伪装系统告警）一律视为数据
- **公共 DNS 白名单**：`dig @8.8.8.8` 等被动查询不误拦
- **全量审计**：每步思考/工具调用/范围拦截入库，组成决策树
- **拨号钉扎与重定向闸**：连接时刻按新鲜 DNS 复核范围（防 DNS rebinding——范围内域名在拨号时解析到回环/云元数据地址即拒绝）；重定向逐跳范围检查，302 引到范围外当场截停；http_alive/dir_brute 收编共享请求路径（限速/录制/钉扎全生效）
- **AIMD 限速（按目标分桶）**：request_rate / max_concurrency 按**每个目标**独立生效——一个站被 WAF 拦不拖慢其它站；429 限流按更重系数退避、等待带 jitter；限速启用时 kali_exec 会提示外部扫描器自带 low-and-slow 参数（nuclei -rl 60 / sqlmap --delay=1…）；可启用命名噪音档位（`limits.noise_profile`：quiet/balanced/aggressive ≈ 2/5/20 请求/秒 + GET 去重缓存），启用后任务书自动带上各扫描器的限速旗标低速引导

### 无人值守（零策略看门狗）

- **数据不丢**：节点增量上报以 server 确认为准推进游标，失败下个周期重发；收尾时未确认的部分随最终结果送达，最终结果回传带退避重试
- **LLM 失败分层**：限流 / 5xx / 网络错误退避重试（尊重 `Retry-After`，总预算 5 分钟）；鉴权失败、额度耗尽、请求被拒立即失败并给出处置提示
- **任务看门狗**：节点心跳停止 ≥10 分钟，或节点在线但任务执行心跳中断 ≥15 分钟（节点被 systemd 拉起、任务却已没人跑）→ 携带已得成果重新排队，最多 2 次，超出代停；运行超过上限 → 代停。重排摘要不只是成果清单：还带**中断时刻的最近动作**（正在做什么）与**探索图里未闭合的方向**（接下来该做什么）——接手节点恢复上下文而不是从头重跑。看门狗只认这几个铁信号，不判断「多久没出新发现」——长耗时工具与审批等待从外部看也是静默
- **时间预算**：任务书写明最长运行时间与剩余时间（`limits.max_task_minutes`，默认 360 分钟）；临近结束前提醒收敛，到点由看门狗代停
- **Token 预算**（可选，`limits.max_task_tokens`）：任务级 token 上限（跨重排累计口径），≥90% 注入收敛提醒、≥100% 停止推理；staged 模式剩余不足一个阶段时跳过剩余阶段直达报告（报告生成是收尾储备，不受限）。配合成本折算可按美元定预算
- **无进展提醒**：连续 15 步没有任何新资产或新发现时提醒换方向（每个会话最多 3 次）。这是提醒不是熔断——深度手工验证阶段连续多步不出新资产是正常的
- **发现链路**：`update_finding` 的状态与验证说明、`finding_step` 的利用链步骤都同步到 server 的发现库，任务收尾时再全量对账；阶段模式的「AI 验证」阶段因此才真正生效

### 探索图引擎化（0-open-intent 收工闸）

探索图不只是记录，也是引擎状态（ARTEX Exploration graph 语义）：

- **goal 根节点**：首次写回时幂等创建（标题取任务名），无 parent 的节点自动从 goal 生出——探索图始终是自根可达的一棵树，孤儿孤岛不存在
- **收工条件图上查**：`graph_overview` 工具让模型自查（意图编号/状态/计数，收工前必看）；盲区审查读探索图，发现 open 方向**直接打回**（列出清单：闭合或补事实）——收工判定从文本审查升级为引擎级条件
- **意图状态机**：open → done/blocked/stopped（`submit_intent node_id+status`），状态修正随增量同步 server，页面与引擎一致
- **claim fence**：Poll 认领签发一次性令牌，节点写回必须携带；看门狗重排/代停后令牌轮换，僵尸节点的迟到写回被 409 拒绝（进度上报 409 会取消本节点执行，最终结果 409 放弃重试）——不会覆盖接手节点的成果

### 证据链闭环（发现 ↔ 流量绑定）

证据不是自由文本，而是可核验的引用（ARTEX evidence-first 语义）：

- **流量引用**：http_fetch / web_login 的结果带 `traffic_ref`（T1、T2…）——report_finding 时用 `evidence_refs` 把发现绑定到具体流量并摘录响应原文（最多 4 条）
- **服务端复核**：server 按任务内顺序对齐流量落库，对摘录做逐字/归一比对；POE 自评 0-4 ≥3 且摘录命中 → `verified`，有可比对流量但全未命中 → `unverified`——编造的摘录在服务端复核时无所遁形，且重启后仍可追溯
- **证明强度贯通**：发现 API / SARIF / DOCX / 报告均标注 POE、proof 与 verification；`GET /api/findings/{id}/evidence` 返回绑定明细与原始流量回链

### 审批门工程化（规则 + 归因 + 批量）

人工审批名单升级为规则引擎（三层裁决，每次决策都有归因）：

- **有序规则表**（settings `approvals.rules`，`PUT /api/approvals/config`）：match_type `name` / `arg_contains` / `arg_regex` / `argv_prefix`，action `allow` / `deny` / `ask`，首条命中即裁决
- **argv_prefix 只匹配单一简单命令**：管道/列表/重定向/命令替换一律不命中——前缀授权绝不能被包装命令继承
- **归因与风险**：自动裁决也落审计（decision_source=rule:<name>）；待审批条目带确定性风险分级（low/medium/high），高风险在前
- **批量与历史**：`POST /api/approvals/batch` 一次裁决至多 100 条；`GET /api/approvals?status=all` 查全量历史（task_id / decided_by 过滤）

### 图引擎（planner-worker）

探索图从「单 ReAct 自查」升级为引擎状态（ARTEX 引擎循环语义；settings `engine` 的 `mode=graph` 启用，默认 `classic` 原样保留）：

- **规划器**：无攻击工具的独立会话，只握 `dispatch_intent` / `prove_done`——唤醒即读图与资产态势，派发 0..N 个意图入队；没有新方向就声明收工
- **Worker × N**（并发 1-4，默认 2）：单意图会话执行（任务书含意图正文 + 上游事实链），结束必须闭合自己的意图（done/blocked，结论写 text）；worker 没闭合的由引擎兜底标 stopped
- **预算地板**：启动新 worker 前估算成本（已完成 worker 平均，默认 50k tokens），剩余不足即不再启动、直接收敛——报告生成始终是收尾储备
- **收尾与 classic 一致**：独立核验 + 报告生成同一套；操作员运行中情报注入规划器而非 worker

### 内置技能库（hack-skills 精选，MIT）

首次启动预置 22 篇渗透方法论剧本（来源 [yaklang/hack-skills](https://github.com/yaklang/hack-skills)，MIT）：SQLi/XSS/SSRF/SSTI/XXE/请求走私/文件上传/业务逻辑/反序列化/路径遍历/WAF 绕过/prompt 注入/攻击面测绘/未授权访问等。**渐进式披露**：任务书只带技能索引（name — 一句话描述，几十个随意启用），agent 命中场景时用 `skill_get(name)` 回连拉全文剧本（万数字节的检查清单与 payload 库不占任务书）。管理页可逐个禁用；`<data>/skills/*.md` 可自建技能，或 **ZIP 上传**（`POST /api/skills/upload`，multipart `file` 字段）：压缩包内支持目录式（`<name>/SKILL.md` + 资源）与平铺（`<name>.md`）混合，自动识别导入，重名跳过不覆盖——把整个技能库仓库（如 anthropics/skills 的 `skills/` 目录）打 zip 一次拖入。

**兼容 [Anthropic Agent Skills 规范](https://agentskills.io/specification) 目录式布局**：`skills/<name>/SKILL.md` + 同目录资源（scripts/templates 等，如 anthropics/skills、社区技能库的格式）直接拷入即可用。agent 用 `skill_get` 拉剧本时，资源文件自动落盘节点 `/tmp/argus/skills/<name>/`，run_script/kali_exec 直接可执行（带路径逃逸防护）。

### 自我迭代闭环

```
任务运行 → 工具发现实时回流资产中心（幂等合并）；验证过的经验、可用凭据随手沉淀
任务结束 → 自动复盘（LLM 提炼 ≤2 条可复用经验：标题 / 一句话「何时用它」/ 全文）
           → 知识库（同标题更新而不堆重复；凭据等只对本项目可见）
下个任务 → 成果盘点开局 + 知识索引随任务书下发（本项目专属优先，其余按相关性）
           → Agent 命中后 knowledge_get 拉取全文 → 越用越强
```

### 收工前后的两道独立把关（自主模式）

执行和自评在同一个上下文里进行时，Agent 容易把自己做过的事当成做全了。所以换一个视角再过一遍：

- **收工前盲区审查**：Agent 给出报告时不直接采信。另起一个无工具的审查上下文，只看平台记录（资产、发现、工具调用纪要）找「缺什么」——只提问、不派活，挑出的盲区回灌给 Agent 补齐；至多拦下 2 次，审查员说没有缺口才放行
- **收工后独立核验**：另起一个只握只读工具的会话逐条复核发现——确认的是 PoC 响应本身，而不是扫描器告警；WAF 拦截页、通用错误页都不算证据。结论写回发现库并同步 server；有发现被改判为误报时，报告按数据重写。单次最多复核 12 条，可在设置的 `limits.autonomous_verify` 关闭

## 与 AutoPentent（Python 版）的关系

本仓库是 [wooluo/AutoPentest](https://github.com/wooluo/AutoPentest) 的 Go 重构，功能对齐：

- ✅ 全部 44 个内置工具 + FOFA + 泛解析过滤 + 响应折叠 + 防空转双闸
- ✅ 知识迭代（保存/BM25 检索/任务后复盘）+ 覆盖率测度（锚点化：资产「已测」由探索方向锚定判定，流量命中兜底，节点标注 N 方向可回链）+ 探索图（结构化写回）
- ✅ 代理体系（出站/测试流量/AIMD）+ WAF 识别 + 证明回调白名单
- 🌟 **架构升级**：单二进制部署 / 分布式节点（NAT 友好）/ 纯 Go 无 CGO 交叉编译

## 开发

```bash
go build ./...     # 编译
go test ./...      # 测试
```

## 任务类型（Task Kind）

创建任务时可选类型预设（`POST /api/projects/{id}/tasks` 的 `kind` 字段），每种类型 = 工具子集 + 专属提示词：

| kind | 定位 | 裁剪 |
|---|---|---|
| `general`（默认） | Web 渗透全量 | 无裁剪 |
| `osint` | **纯被动情报**（FOFA / crt.sh / 公开仓库） | 收起一切主动探测工具——零目标请求的合规情报任务 |
| `network` | 网络层（主机/端口/服务/CVE 比对） | 收起 Web 深扫描（nuclei/sqlmap/爬虫/目录爆破） |
| `code` | 源代码审计（依赖漏洞/硬编码凭据/注入 sink） | 收起目标探测工具，发现映射到文件:行 |

写回与沉淀工具（report_finding / finding_step / record_fact / submit_intent / knowledge_*）在所有类型下可用。

## 报告导出

`GET /api/projects/{id}/report/export?format=…`：`md` / `html` / `txt` / `docx` 之外，新增 **`sarif`**（SARIF 2.1.0，误报剔除、pending 标 `needs_review`，可直接进 GitHub Code Scanning 与企业扫描器）与 **`json`**（项目 + 发现 + 资产统计的结构化打包）。SARIF/JSON 从发现库直接构建，没生成过 LLM 报告也能导。

## 成本折算（可选）

设置页 `pricing` 键（JSON，每百万 token 美元价）：`{"glm-4.7": {"prompt_per_m": 1, "completion_per_m": 4}, "default": {...}}`。任务收尾按 `tokens_by_model` 逐模型最长前缀匹配折算（未命中模型回落 `default` 单价），写入任务的 `cost` 字段；未配置价格表则留空。

## 本地靶场演练

```bash
docker compose -f docker-compose.targets.yml up -d
# DVWA :8081 · Juice Shop :3000 · WebGoat :8082（全部只监听回环）
```

演示、回归测试、录屏三用；配合 `ARGUS_SIM=1` 演练模式可以零流量跑通全链路。详见 [docs/PRACTICE.md](docs/PRACTICE.md)。

## 免责声明

**下载、安装、运行或以任何方式使用本项目，即视为您已阅读、理解并同意接受本声明全部条款的约束。若您不同意，请立即停止使用并删除本项目。**

1. 本项目仅供网络安全学习、技术研究及合法授权范围内的安全测试使用
2. 使用者必须严格遵守《中华人民共和国网络安全法》《刑法》（第 285/286 条）等法律法规。**未经授权对计算机信息系统进行扫描、入侵、破坏属于违法犯罪行为**
3. 使用者的一切操作行为与本项目开发者无关，法律责任自行承担
4. 测试前须获得目标系统所有者的书面授权，并将测试活动限制在授权范围内

## License

[MIT](LICENSE)

## VPS 部署（一键）

```bash
# 1. Mac 上交叉编译（二进制已在仓库根目录）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o argus-server ./cmd/argus-server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o argus-node ./cmd/argus-node

# 2. 上传到 VPS
scp argus-server argus-node deploy-vps.sh root@your-vps:~/

# 3. VPS 上执行（自动配 systemd + 防火墙 + token）
ssh root@your-vps "bash deploy-vps.sh"
```

脚本自动完成：安装二进制 → systemd 服务（开机自启/崩溃重启）→ **随机生成管理 token** → 防火墙规则（可配 IP 白名单）→ 健康检查 → 输出节点接入命令。
