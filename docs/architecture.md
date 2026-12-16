# 架构：LLM Lab + Aegis Gateway

## 目标

在同一个仓库里保留两件事：

1. **LLM 应用实验台**：流式聊天、结构化抽取、Agent 工具调用、RAG。
2. **安全网关**：所有模型请求先经过认证、防护、路由、审计，再发往上游。

网关不是另一个聊天机器人。它要回答三个工程问题：

- 请求是谁发的、还能发多少（认证 / 配额 / 预算）
- 请求和回复是否安全（输入防护 / 流式输出脱敏）
- 出问题时能否复盘（审计 / 指标 / 成本）

## 请求生命周期

```
client
  |  Authorization: Bearer sk-gw-...
  v
Caddy (TLS, rate limit, security headers)
  |
  v
FastAPI gateway (127.0.0.1:8001)
  |
  +-- 1. authenticate(key)        SQLite api_keys, SHA-256 hash
  +-- 2. consume quota            per-key daily + global daily
  +-- 3. input guard              provenance-aware: system/user/assistant/tool/retrieval
  |                               injection / secret / PII / encoding (NFKC, zero-width, base64)
  +-- 3b. judge (optional)        review findings only; fail soft to review by default
  +-- 4. upstream                 DeepSeek | vLLM | mock (OpenAI compatible)
  +-- 4b. tool guard (optional)   allowlist / JSON Schema / hosts / exfil / approval
  +-- 5. output guard             redact secrets/PII/canary, streaming safe
  +-- 6. audit                    SQLite audit_log + usage_daily
  |
  v
OpenAI-compatible SSE or JSON
```

失败路径同样写审计：未认证（无 key_id）、超配额、输入拦截、上游错误、客户端断开。

## 模块

| 路径 | 职责 |
|---|---|
| `app/` | 现有四链路实验台，网关复用其中的 provider 抽象 |
| `gateway/config.py` | `GATEWAY_*` 环境变量 |
| `gateway/store.py` | SQLite：API key、日配额、审计、用量 |
| `gateway/guards/` | 规则、敏感信息识别、流式脱敏 |
| `gateway/guards/provenance.py` | 来源分级：Segment / Trust / scan_segments |
| `gateway/upstream.py` | 把现有 `LLMClient` 包成网关上游 |
| `gateway/judge.py` | 二阶段判官原型：MockJudge / LLMJudge，默认 fail soft to review |
| `gateway/tool_policy.py` | 工具护栏：白名单、JSON Schema、host 白名单、外泄检查、审批 |
| `gateway/tool_definitions.py` | 工具定义扫描：description / parameters 中的注入与隐藏字符 |
| `gateway/main.py` | OpenAI 兼容 `/v1/chat/completions` |
| `gateway/admin.py` | 建 key、列表、吊销、查用量 |
| `scripts/redteam_eval.py` | 离线红队评测：dev / holdout、3x4 矩阵、FPR |
| `data/eval/` | 红队 JSONL 数据集（dev、holdout v1/v2） |
| `tests/test_gateway_*` | 离线测试，全部走 mock 上游 |

## 威胁模型（OWASP LLM Top 10 映射）

| 风险 | 本项目对应措施 | 状态 |
|---|---|---|
| LLM01 Prompt Injection | 来源分级（system 不参与注入判定）、规则引擎、NFKC/零宽/base64 归一化、去混淆视图（同形字/leet/tag/ROT13/URL/拆字）、编码绕过检测、工具定义扫描（tool poisoning） | 规则层 + 来源模型 + 去混淆视图 + 工具定义扫描已完成；判官复核队列待做 |
| LLM01（间接）/ 检索投毒 | 检索片段 `x_source=retrieval` 命中 → 占位符隔离并继续转发；`x_doc_id` + `x_chunk_index` 块哈希固定检测 `doc_drift` | 已完成基础版；整库注册/审批待做 |
| LLM02 Sensitive Information Disclosure | 输入/输出 PII 与密钥识别、掩码 | 规则层已完成 |
| LLM06 Excessive Agency | 工具白名单、JSON Schema 参数校验、host 白名单、参数外泄检查、一次性审批 token | 已完成基础版；图形化审批队列待做 |
| LLM07 System Prompt Leakage | canary 输出检测 | 检测已完成；注入待接入 |
| LLM10 Unbounded Consumption | per-key 配额、全局日限额、max_tokens 上限 | 已完成基础版 |

## 数据与隐私

- 默认**不存原文**：审计只存 prompt 的 SHA-256 和可选的前 200 字符预览。
- API key 只存 SHA-256；明文只在创建时显示一次。
- 被拦截的请求也计入用量，避免用拦截请求做无限探测。
- 认证失败、非法 JSON、schema 失败也写轻量审计（v1.1）：记录
  `request_id`、`key_prefix`、`path`、`client_ip`、`body_bytes`，不存请求原文。
- 日志、数据库、`.env` 都不进入 git。

## 费用边界

- 网关 key `sk-gw-...` 只用于认证、配额、审计，不是模型 key，也不产生计费。
- 上游业务模型与可选 LLM 判官都使用部署实例 `.env` 中的 provider key
  （DeepSeek/Ollama/vLLM），费用由部署者承担。
- 不要把 hosted 实例的网关 key 发给不受信任的人，否则会消耗部署者的模型额度。
- 当前不支持 BYOK（每个用户带自己的模型 key）；多租户 hosted 需要时再实现。

## 评测

规则离线评测（不调用上游模型）：

- dev：22 条，攻击 block 12/13（92.3%），良性 hard FPR 0/9。
- holdout v2：10 条，攻击 block 5/6（83.3%），良性 hard FPR 0/4。
- `review` 不阻断；`ASR bypass = review + miss`。dev 的数字用于调参，holdout 才是
  泛化估计，且样本很小。
- 二阶段判官原型默认关闭，不在上述数字里；开启后只处理 review finding。

方法、残余风险和复现命令见 [evaluation.md](evaluation.md)。

## 非目标（当前阶段）

- 不做模型训练/微调；GPU 只用于按小时验证 vLLM 部署。
- 不做通用 WAF；只处理 LLM 请求语义层的风险。
- 不追求零误报；先量化误报，再决定拦截还是标记。

## 后续迭代

- 已完成：规则 + NFKC/零宽/base64 归一化、流式脱敏边界、来源分级、工具调用护栏
  （含工具定义扫描与一次性审批 token）、红队 dev/holdout/stress + 回归门禁。
- W4：判官原型已接（默认关闭）；复核队列、控制台、指标、压测、vLLM provider。
- W5：同形字/leet/tag/ROT13 归一化视图、RAG 检索片段隔离与文档漂移检测已完成。
- W6：控制台/指标、压测、vLLM provider、软著材料、演示视频、论文实验。
