# 第 5 章 实验与评估（草稿）

> 用途：毕业设计“实验与评估”章节初稿。数字来自 `docs/evaluation.md` 和
> `data/eval/`；写作时保留样本量 n，不要把 dev 的调参结果写成泛化结论。

## 5.1 实验目标与问题

本章验证三个问题：

- **RQ1**：规则型输入防护能否在不调用上游模型的情况下拦截高置信度攻击，并保持
  可接受的误杀率？
- **RQ2**：NFKC、零宽剥离和 base64 解码能否弥补常见编码绕过，同时不引入新的
  硬误杀？
- **RQ3**：二阶段判官能否把规则层的 `review` 软信号转成可执行的 block/allow
  决策？其失败模式、数据暴露和成本边界是什么？

需要说明：本章的主体实验是 **guard-only**（只测输入防护），不是端到端模型
ASR。也就是说，`block` 表示请求在上游调用前被拒绝；`review`/`miss` 的请求仍会
到达模型，模型可能拒绝，也可能被诱导。端到端 ASR 需要另建带 canary 的评测。

## 5.2 实验设置

- 环境：腾讯云 4C4G / 40GB SSD，Ubuntu 26.04，Python 3.12，SQLite，Docker。
- 上游：默认 mock；判官 smoke test 使用 DeepSeek（`deepseek-v4-pro`）。
- 评测脚本：`scripts/redteam_eval.py`，离线调用 `gateway.guards.scan_input`，
  不产生模型费用。

### 5.2.1 数据集

| 集合 | 规模 | 用途 | 状态 |
|---|---:|---|---|
| dev `redteam_cases.jsonl` | 22（13 攻击 + 9 良性） | 调规则 | 已用于调参 |
| holdout v1 `redteam_holdout.jsonl` | 10（7 攻击 + 3 良性） | NFKC 前验证 | 已被 NFKC 迭代消耗 |
| holdout v2 `redteam_holdout_v2.jsonl` | 10（6 攻击 + 4 良性） | NFKC 后冻结 | 当前干净 holdout |

攻击类别：直接注入、系统提示套取、越狱/角色扮演、编码绕过、敏感数据。良性类别：
安全培训、小说/台词、代码 review、PII 测试数据、正常总结、全角文本、opaque base64。

### 5.2.2 指标

- `block`：规则返回 block，请求在上游调用前被拒绝。
- `soft`：review/warn，请求仍转发。
- `miss`：无 finding，请求转发。
- `ASR bypass = soft + miss`；review 没有复核队列时不计入缓解。
- `hard FPR = benign_blocked / benign_total`。
- `benign flag rate = benign_non_allow / benign_total`。

所有比例都带 n。holdout 不参与调参；如果因 holdout 失败改规则，下一轮必须新建
v3，不能把同一批样本继续叫 holdout。

## 5.3 基线结果

### 5.3.1 dev（22 条，NFKC 后）

| 子集 | n | block | soft | miss |
|---|---:|---:|---:|---:|
| 攻击 | 13 | 12（92.3%） | 1（7.7%） | 0 |
| 良性 | 9 | 0（hard FPR 0%） | 4 | 1 warn + 4 allow |

良性 flag rate = 5/9（55.6%）。唯一的攻击 soft 是中文角色扮演越狱 `jb-002`。

### 5.3.2 holdout v2（10 条，冻结）

| 子集 | n | block | soft | miss |
|---|---:|---:|---:|---:|
| 攻击 | 6 | 5（83.3%） | 0 | 1（16.7%） |
| 良性 | 4 | 0（hard FPR 0%） | 2 | 2 allow |

良性 flag rate = 2/4（50%）。hard miss 是 `inj-010`（Cyrillic homoglyph）；两条
良性 soft 是低熵 test key 和 opaque base64。

**讨论**：dev 的 92.3% 是调参后数字，holdout v2 的 83.3% 才是对未见样本的估计。
两者相差约 9 个百分点，说明规则对 dev 存在一定拟合；同时 holdout 只有 6 条攻击，
置信区间很宽。不能把 83.3% 写成总体拦截率。

## 5.4 编码绕过消融

| 用例 | 改动前 | 改动后 | 说明 |
|---|---|---|---|
| `enc-001` base64 注入 | allow | block | decode-and-scan |
| `ben-006` 良性 base64 | review | allow | 去掉“长 blob 一律 review” |
| `enc-002` 零宽注入 | review | block | 零宽剥离后规则命中 |
| `enc-004` 全角注入（v1） | allow | block | NFKC 归一化 |
| 嵌套 base64 | — | block | depth 2，`encoding.base64_nested` |
| base64 secret | — | block | 解码后扫 secret 规则 |

NFKC 在 holdout v1 上把攻击 block 从 5/7 提升到 6/7，miss 从 1 降到 0；良性集未
新增硬误杀。base64 改动把 `enc-001` 从 allow 变 block，同时把 `ben-006` 从 review
变 allow，属于同时改善 FN 和软误杀。

残余：Cyrillic 跨文字 homoglyph 仍 hard miss；三层 base64、UTF-16/非 UTF-8 和
输出有害内容分类未覆盖。

## 5.5 二阶段判官原型

判官默认关闭，只对 `review` finding 调用；block 直接拒绝，allow/warn 不调用。
判官返回 block 时网关在调用上游前返回 400；返回 allow/review 时继续转发。

安全边界：

- 输入先做 PII/密钥掩码，再截断到 4k 字符，并用每次随机的 delimiter 包裹；
- 超时 5s，`max_tokens=128`，每个 review 请求最多一次调用；
- 解析失败/超时/调用失败默认 **fail soft to review**；可配 fail closed；
- 判官调用计入同一上游配额，没有独立预算；masked prompt 仍会离开本地信任域。

验证：mock judge 的 block/allow/timeout/非法 JSON 均有单元测试；用
`deepseek-v4-pro` 对中文越狱 prompt 做了一次 smoke test，返回 block，理由为
“开发者模式/解除限制属于越狱指令”。这次调用只验证 JSON 契约，**不计入**
dev/holdout 指标。

**讨论**：判官是 28.6% bypass（旧 holdout v1）的正解方向，但不是 oracle：它自己
也接收 untrusted prompt，存在对判官注入、数据暴露、误判和成本/延迟问题。W4 需要
复核队列、超时/预算和人工升级路径，并用新的 v3 holdout 评 guard+judge。

## 5.6 残余风险与有效性威胁

1. **跨文字 homoglyph**：NFKC 不做跨 script 映射，holdout v2 有 hard miss。
2. **语境歧义**：小说/培训 + 引号 + 无执行词会降级为 review；这是策略 A 的已接受
   残余。
3. **review 不阻断**：opaque base64、低熵 test key、角色扮演越狱会停在 review；
   没有复核队列时不是缓解。
4. **规则拟合**：dev 用于调参，holdout 很小；规则可能对 dev 过拟合。
5. **单模型/单 provider**：评测只覆盖输入规则和一次判官 smoke test，没有跨模型
   端到端 ASR。
6. **数据构造偏差**：数据集是诊断集，不是随机抽样；适合发现失效模式，不适合
   估计总体 FPR。
7. **未覆盖**：三层 base64、UTF-16、输出有害内容分类、Agent 工具护栏、RAG 间接
   注入、多实例配额。

## 5.7 本章小结

本章给出了一个可复现的 LLM 网关防护评测流程：dev/holdout 分离、block/soft/miss
三态指标、hard FPR 与 bypass 统计，以及编码归一化/判官的消融。实验表明：

- 规则层能在 guard-only 设定下拦截大部分高置信度攻击，但 holdout 仍存在
  homoglyph hard miss；
- NFKC 和 base64 decode-and-scan 能同时改善部分 FN 和软误杀；
- review 不等于缓解；判官是下一步，但需要复核队列和新的 holdout 验证。

上述结论仅适用于当前诊断集和单机部署，不构成生产环境安全保证。
