# 本地靶场演练指南

`docker-compose.targets.yml` 提供三个刻意存在漏洞的本地靶场，用于演示、回归
测试与录屏。**仅对这三个本地地址发起测试**——平台有 ScopeGuard，把范围写错
的后果是测试直接被拦截。

## 启动

```bash
docker compose -f docker-compose.targets.yml up -d
# DVWA       http://127.0.0.1:8081   admin / password（首次访问点「Create / Reset Database」）
# Juice Shop http://127.0.0.1:3000
# WebGoat    http://127.0.0.1:8082/WebGoat  guest / guest
```

## 项目与任务书配置

1. **建项目**：范围填 `127.0.0.1`（类型 IP），说明留空或写「仅本地靶场演练」。
2. **LLM**：设置页配置任意 OpenAI 兼容端点；或者用演练模式（`ARGUS_SIM=1` 启动
   server 与节点，不调用模型、不发真实流量，走完整个任务链路用于演示与 CI）。
3. **建任务**（三种方式任选）：
   - UI 创建（Web 渗透全量，general 类型）；
   - API 创建并指定任务类型（Task Kind）：

     ```bash
     curl -X POST http://127.0.0.1:7887/api/projects/1/tasks \
       -H 'Content-Type: application/json' \
       -d '{"mode":"autonomous","kind":"general"}'
     ```

     `kind` 可选：`general`（Web 渗透全量）/ `osint`（纯被动情报）/ `network`
     （网络层）/ `code`（源代码审计）。OSINT 类型下平台只保留被动测绘工具，
     不会对目标发起任何请求。
4. **看板**：任务看板实时日志、探索图（Agent 用 record_fact / submit_intent
   写回的血缘链）、发现页（每条发现带 proof 证明强度标注）。

## 演练收尾

- 报告导出：`GET /api/projects/1/report/export?format=sarif|json|md|html|docx`。
  SARIF 可直接上传 GitHub Code Scanning 或导入企业扫描器。
- 停靶场：`docker compose -f docker-compose.targets.yml down`。

## 常见问题

- **DVWA 登录后乱码/数据库未初始化**：首页点「Create / Reset Database」再登录。
- **WebGoat 端口**：容器内 8080 映射到本机 8082，路径带 `/WebGoat` 前缀。
- **Agent 卡在侦察**：靶场是单主机，属正常；它应当转向端口与 Web 目录测试。
- **全程零发现**：确认 DVWA 安全级别是 low（DVWA Security 页），Juice Shop
  直接让 Agent 对 `/rest` 接口面做测试。
