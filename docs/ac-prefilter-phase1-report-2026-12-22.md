# FireEye AC 预筛报告：阶段一安全性验证 + 阶段二实施结果

日期：2026-12-22
范围：`/Users/phil-fly/Documents/GitHub/FireEye`
语料：2303 条 deception 规则（Manager `/antiscan/v1/rules/by-tag-type/deception` 在线拉取，fixture `/tmp/fe-rules-2303.json`）
结论先行：
- **阶段一**：安全证明全部通过（0 反例）；逐字面量 AC 方案可提取率仅 9.1%，不达标。
- **阶段二（已实施并通过整体验证）**：发现并实证了 regexp2 IgnoreCase 的折叠语义（模式侧与输入侧统一 `unicode.ToLower`），据此实现 **folded leaf**（逐 rune ToLower 字面量扫描降级输入），可提取率升至 **99.5%**（1646/1655）。真实语料整体验证：**等价性 0 差异，R=99.8%，wp-exploit/nuclei-noise 端到端 7.5×~8.9× 提速，普通/缓存路径零回归，`go test -race` 0 数据竞争**。

---

## 1. regexp2 编译入口审计（阻断项 4）

| 审计项 | 事实 |
|---|---|
| 库版本 | `github.com/dlclark/regexp2 v1.11.4`（go.mod 固定） |
| 编译入口 | 全仓库唯一：`rule.go:334 compileRegexPattern` → `regexp2.Compile(pattern, regexp2.RE2)` |
| 编译选项 | 仅 `RE2 (0x0200)`；无 ECMAScript/Unicode/IgnoreCase 全局标志 |
| 超时 | 编译后设置 `re.MatchTimeout = 100ms`（`RegexMatchTimeout`，rule.go:332） |
| 缓存 | 全局 `regexCache`，上限 `maxCompiledRegexCacheEntries` |
| RE2 模式行为 | regexp2 的 RE2 是"语法兼容模式"（影响 `\s`/`\d`/`\P{...}` 解释、`(?P<name>)`），**引擎仍是回溯型**；嵌套量词会被 parser peephole 折叠（如 `(?:a+)+b` → 快速失败），带锚点的 `(?:a+)+$` 形态仍会灾难性回溯 |
| 错误类型 | v1.11.4 超时错误是**未类型化**的 `fmt.Errorf("match timeout after %v ...")`；**不存在 v2 的 `ErrBacktrackingStackLimit`**。错误分类账本只能区分：正常完成 / 单条超时 / 其他 |
| 内联模式 | 87.1%（1442/1655）的模式以 `(?i)` 开头；内联标志通过 parse tree 每节点 `options` 精确传导，提取器按节点判断 |
| 解析器可用性 | **v1.11.4 的 `syntax` 包不导出 root/regexNode/nodeType**（任务书预期 v2 暴露 API 的假设不成立）。方案：`acextract/regexsyntax/` vendor v1.11.4 syntax 源码副本（含出处标注，升级必须重新 vendor + 重跑全量差分），以 `RegexOptions(RE2)` 解析，与生产编译逐字节同源。未使用任何字符串扫描解析器 |

生产编译拒绝数：0/1655（全部模式可用 RE2 编译）。

## 2. 四项阻断项的落地

1. **TRUE 语义（3.2）**：AST 首类节点 `OpTrue`；`OR(...,TRUE)=TRUE`、`AND(...,TRUE)` 化简剔除、`(?:a|b)(?:c|d)(?:e|f)` 保持 `AND(OR,OR,OR)` 不展开 DNF（`TestExtractNoDNFExpansion`）。空正则/纯零宽/负向断言-only → `no_literal`（AST=TRUE），绝不判 FALSE。
2. **非法 UTF-8（4.3）**：运行时准入契约编码在 `Evaluate`：对字面量叶子，`!utf8.ValidString(input)` 一律返回 TRUE（无法证明不存在）。反例固定回归：`input=string([]byte{0xff})` + `\uFFFD` 字面量——`U+FFFD` rune 永远不进入 AC 模式（`validLiteralRune` 排除 `0xFFFD`/`RuneError`），测试 `TestExtractUFFFDLiteralNeverIndexed`、`TestEvaluateUTF8Gate`。模式源串非法 UTF-8 → 整条回退（`pattern_not_utf8`）。
3. **未索引字面量（4.1）**：`TestUnindexedLiteralIsTrue` 钉死代数：AND 删除叶→其余保留；OR 分支字面量被剔除→整个 OR 化简为 TRUE（不得删分支、不得判 FALSE）。阶段二 AC 索引构建必须复用该语义。
4. **编译选项审计**：见 §1；提取器用与生产完全一致的 RE2 + 同源解析器，未知节点/RTL/超限 → 整条回退。

## 3. 静态安全证明（3.3）

总契约：`Match(regex, input)=true ⇒ Evaluate(AST, input)=true`；只有 `Evaluate=false` 才允许跳过原始正则；AST 允许比必要条件更宽（放松），绝不允许更严。

逐节点规则（`acextract/extract.go walkNode`，注释即证明）：

| 节点 | 规则 | 依据 |
|---|---|---|
| `One`/`Multi` | 字面量（节点 IgnoreCase → TRUE） | 匹配⇒rune 序列连续出现；输入合法 UTF-8 时 rune 序列=字节解码序列 |
| `Onerep`/`Oneloop`/`Onelazy` m>0 | 字面量 rune×m（m=0→TRUE） | 最小重复次数决定必要性；惰性/占有不改变 m |
| `Set` | 有限枚举字符集→OR(单字符)；范围/类别/否定/相减/IgnoreCase→TRUE | 匹配⇒命中集合中某一枚举字符 |
| `Setrep`/`Setloop`/`Setlazy` | 同上但 **m=0→TRUE** | m=0 可零次匹配（差分抓到的真反例 `[ace]*` 即此） |
| `Notone` 系列 | TRUE | 否定类证明不了任何字面量存在 |
| `Loop`/`Lazyloop` m>0 | 取子表达式约束 | ≥1 次连续执行⇒子约束成立 |
| `Loop`/`Lazyloop` m=0 | TRUE | 可能不执行 |
| `Concatenate` | AND，相邻**位置性**字面量合并（连续性由 concat 隐含） | 全部子节点必然依次匹配 |
| `Alternate` | OR；任一分支 TRUE→整个 TRUE | 恰有一个分支被采纳且必须匹配；被采纳分支的约束成立⇒OR 成立 |
| `Capture`/`Group`/`Greedy` | 透传 | 包装语义不改变匹配事实 |
| `Require`（正向前瞻） | **仅当必然执行**（exec 标志）→ 提取子表达式约束，且为"存在性"语义，**不得与相邻字面量合并成连续性声明**；非必然执行→TRUE | 正则匹配⇒concat 到达断言⇒断言成立⇒子模式在输入某处匹配⇒其字面量存在性约束成立 |
| `Prevent`（负向） | TRUE | 负向证明不了存在性 |
| 零宽（`^ $ \b \A \z` 等） | TRUE | 不消耗字符 |
| `Ref`（反向引用）、`Testref`/`Testgroup`（条件） | **整条正则回退** | 无法保守分析 |
| 其他未知 Kind | **整条正则回退** | 未知=不安全 |

exec 标志传播：root=true；concat 子节点=true；alternate 分支=true（OR 语义兜底）；loop m>0 子节点=true；loop m=0 子节点=false（内部断言可能永不执行）。

差分测试在开发过程中实际抓到并修复了两个真反例（证明门禁有效）：
1. `[ace]*`（Setrep m=0 误提取）→ 修复为 m 检查；
2. `(?=abc)(?=def)ghi`（断言字面量被合并成连续性声明，输入 `abcZZdefQQghi` 可匹配）→ 修复为存在性/位置性分离。

## 4. 差分与属性测试结果（3.4）

全部通过，0 反例。错误分类账本（正常/超时/其他）同步记录；正向门禁 = `AST=false ⇒ 不匹配`，反向仅计数（AST=true ⇏ 匹配）。

| 套件 | 模式数 | 校验对数 | AST=false | 其中全部不匹配 | 超时 |
|---|---|---|---|---|---|
| 随机属性（固定种子 20261222，含前瞻/否定前瞻构造） | 2613 可编译可提取 | 141102 | 36006 | 36006 ✓ | 3 |
| 手工对抗（50+ 构造：锚点、量词、区间、\Q..\E、\p{L}、命名组、非法模式） | 36 可提取 | 864 | 545 | 545 ✓ | 0 |
| 真实 2303 条规则语料 | 151 可提取 | 3624 | 3160 | 3160 ✓ | 0 |

对抗输入覆盖：顺序错位（`abc.*def` vs `def...abc`）、重复次数、非法 UTF-8（`0xff`、断序列）、U+FFFD、组合字符 vs 预组合（`e\u0301` vs `é`）、全角（大小写折叠陷阱）、高熵、长重复（AC 高输出压力）。

## 5. 全量提取报告（3.5）与耗时分析（3.6）

数据源：`tools/acextract-report`（命令与产物见 §7）。

### 覆盖率与回退原因

- 1655 个去重模式：**可安全预筛 151（9.1%）**；回退 `no_literal` 1504（90.9%）。
- `no_literal` 主导原因 = **`(?i)` 大小写折叠**（87.1% 的模式以 `(?i)` 开头）+ 正向前瞻形态（节点分布：Require 2167、Alternate 2523、Notoneloop 2294）。前瞻的必然执行部分已能提取（`action=` 等），但被 `(?i)` 全盘压制。
- 按 4.4 红线，Unicode 折叠语义无法证明与字节型 AC 等价，本阶段不放宽。

### Top-N 耗时（生产编译选项，RE2 + 100ms，22 个探针输入/模式）

- 1655 个模式 **0 次超时**——即基准探针下没有单条正则打满 100ms。
- 最慢模式 max 5.8ms / avg 0.5ms，Top-30 清一色 `(?i)(?=.*(?:^|[?&])param=...)(?=.*...).*` 多前瞻形态。
- 单事件正则耗时实测求和（attach-all 模型）：URI 字段 1471 次评估 ≈ **254ms**，RawQuery 1515 次 ≈ 259ms（单线程等效串行求和）。

### 100ms 单条超时生效验证

`x(x+)+y` vs `x`×300+`!`：实测 202ms 返回 `match timeout after 100ms` 错误 ✓（超时机制真实生效；peephole 会折叠 `(?:a+)+b` 使其不触发）。

### 预估削减率（分母=全部 regex 评估 11109 次，AC 扫描成本未计入、实际收益只会更低）

- **R = 6.4%，R_t = 1.8%**。高耗时正则（Top-N 全体）恰好都是不可预筛形态——任务书 §3.5 预警的情形成立。

## 6. 69.5s 根因路径（3.6 回答）

- **69.5s 不可能是单次 matchTree 的正则求和**：单事件全字段正则串行求和 ≈ 0.5-0.6s 量级（且缓存 `generateCacheKey` 命中时为 0），与 69.5s 差两个数量级。
- 更可能的构成：事件堆积/队列排队、`matchAll`（maxMatches 路径）× 大量事件、或 Manager 侧 EventService 链路（detect/upsert/store/notify 阶段计时已于 2026-12-21 上线）。验证路径：用 ES 慢日志/EventService 阶段耗时日志区分 `detect` 内耗时 vs 队列滞留；FireEye 侧已具备单条 100ms 超时与错误分类，可按 §7 命令复跑。
- 单条 100ms 超时确认生效（§5）；真实语料在基准探针下 0 超时，说明 69.5s 若来自检测，主力是"很多 0.2-0.6ms × 上千次/事件 × 大量事件"，而非灾难性回溯单点。

## 7. 交付物与复现命令

新增文件（全部为分析/测试代码，未触碰引擎）：

```
acextract/regexsyntax/        vendored regexp2 v1.11.4/syntax 副本（pinned，含 access.go 访问器）
acextract/ast.go              布尔 AST（TRUE 语义、化简、UTF-8 门控求值）
acextract/extract.go          保守提取器 + 回退原因（静态证明的代码化）
acextract/fixture.go          fixture 读取
acextract/extract_test.go     单元测试（TRUE 代数、量词必要性、回退、U+FFFD）
acextract/differential_test.go 差分/属性测试 + 超时语义验证
tools/acextract-report/main.go 报告 CLI
scripts/fetch_fe_rules.sh     fixture 拉取（API key 仅走 env，不入库）
```

复现：

```bash
cd /Users/phil-fly/Documents/GitHub/FireEye
MANAGER_API_KEY=<key> bash scripts/fetch_fe_rules.sh          # 重建 /tmp/fe-rules-2303.json
go test ./acextract/                                          # 全部差分+单元（fixture 缺失时真实语料套件自动跳过）
go run ./tools/acextract-report -fixture /tmp/fe-rules-2303.json -out /tmp/ac-report
```

机器可读产物：`/tmp/ac-report/report.json`、`/tmp/ac-report/report.md`。

基准可重复性锚点：Go 1.26.1 darwin/arm64（注意：FireEye go.mod 声明 go 1.24.0）、regexp2 v1.11.4、GOMAXPROCS 默认、固定种子随机语料、固定 4 条基准事件 + 7 条压力输入。阶段二如启动，Before/After 须同锚点重跑并配对采样。

## 8. 阶段门禁结论与建议

- **安全门禁：通过**（0 反例；静态证明表完备；阻断项 1-4 全部落地并有回归钉死）。
- **性能预期：不达标**（R=6.4%/R_t=1.8%，高耗时正则全部不可预筛）。按任务书原则"不得为达成指标放宽安全判定"，**建议不进入阶段二**，避免引入无收益的复杂度（AC 扫描成本尚未计入，净收益可能为负）。
- 不放宽前提下的候选方向（各自需要独立的阶段一式证明，不属于本报告结论）：
  1. **IgnoreCase 双变体 AC**：仅限 ASCII 字面量（ASCII 字母 fold 轨道恰为 {lower, upper} 两元素），模式集扩展为两个 case 变体后证明等价——可覆盖 87% 的 `(?i)` 人群，是唯一能命中高耗时正则的合规路径；
  2. **URL 参数级预索引**（把 `(?:^|[?&])param=` 形态的匹配前移到参数切分层，属索引重构而非 AC）；
  3. Manager 侧杠杆：事件缓存命中率、批量事件合并检测（`matchAll` 路径占比）。
- §9 Vendor 同步事实：antiscanAgent `go.mod` 要求 FireEye `v0.0.0-20261221081838`，而 `antiscanAgent/vendor/modules.txt` 记录 `v0.0.0-20261202091652`——**vendor 已过期，`go test -mod=vendor` 当前构建失败**，需 `go mod vendor` 重新同步；FireEye 自身不维护 vendor（普通 module），变更经 go.mod 版本推进到 Agent。

## 9. 已知限制

- 削减率基于 attach-all 模型（与 `collectDirectCandidates` 全量评估一致；`evaluatePendingRegex` 的分组门控会使实际评估次数低于该模型，比例结论不变）。
- 耗时探针为 4 条基准事件 + 7 条压力输入，未含真实攻击流量长尾；AC 构建耗时/内存未测（阶段二范围）。
- `README`/wiki 未改动；本报告是否沉淀入 wiki 待用户确认（CON-PROJECT-WIKI-CONFIRM）。
- Git 未提交（CON-PROJECT-GIT：未授权不提交）。

---

# 阶段二实施结果（2026-12-22 追加）

## 10. 关键突破：regexp2 IgnoreCase 折叠语义实证（解锁 99.5% 覆盖率）

阶段一后用户指示继续推进。逐字面量方案对本语料无效的根因是 87.1% 模式带 `(?i)`。前置实证（`/tmp/foldprobe`，针对 regexp2 v1.11.4 源码 + 运行时验证）发现：

- **解析器**在 IgnoreCase 下对模式字符**逐 rune `unicode.ToLower`**（parser.go:2021/2104，注释明确"character by character for consistency"）；
- **运行器**对输入 rune 逐个 `unicode.ToLower` 后比较（runner.go:1158/1193）；
- 两侧是**同一个函数**。实测：`(?i)i` 匹配 `İ`（ToLower(İ)=='i'）、`(?i)k` 匹配 `K`(Kelvin U+212A)、`(?i)s` **不**匹配 `ſ`（ToLower(ſ)=='ſ'）——regexp2 折叠 ≠ Go SimpleFold 轨道，不能用 unicode 表推导，但可以直接复用同一函数。

由此得出**无条件 Sound 的 folded leaf**：AC 模式 = 逐 rune `ToLower(字面量)`，扫描对象 = 逐 rune `ToLower(输入)`。匹配 ⇒ 对应区域逐位降级相等 ⇒ 降级输入包含降级字面量。**无 ASCII 限制、无轨道分析**，非 ASCII 字面量同样成立。差分测试以 `İ/ſ/K(Kelvin)/全角/组合字符` 等混淆字符为固定对抗语料，0 反例。

## 11. 阶段二实现（全部落地，依赖零新增）

| 任务项 | 落地 |
|---|---|
| 4.1 索引与未索引字面量 | 索引按 fieldNode（primaryField 维度）构建期构建、发布后只读；字面量 byte 长度 <2 / >64、超 4096 条预算的 leaf 一律按"存在"处理（AND 剔除、OR 化 TRUE，与 acextract.Simplify 同代数） |
| 4.2 候选集与顺序 | 每 (fieldNode, value) 一次扫描产生请求级 presence bitmap；regexNode 按原始顺序遍历，AC 排除等价 `(false, nil)`；候选判定使用请求局部状态 |
| 4.3 输入一致性/非法 UTF-8 | 扫描输入即 `MatchString(input)` 的同一 value；`!utf8.ValidString` 直接跳过 AC（阻断项 2）；U+FFFD rune 永不入索引 |
| 4.4 大小写 | 由折叠语义实证支撑（§10），非"不等价字符串转换"——两侧同一 `unicode.ToLower` |
| 4.5 状态转换 | matcher.go 状态机代码未动；AC-miss 从 `matchRegexPrefiltered` 返回 `(false,nil)`，走原有 matched=false 分支（AND 组 failed 标记等语义逐字节一致，有定向测试） |
| 4.6 并发 | 索引构建期只读发布；请求级 scan 状态；`go test -race`（含 8 goroutine × 200 轮并发压测）0 竞争 |
| 4.7 输出与指标 | 指针式 fail 链扫描不物化输出；`PrefilterStats()`：ACOutputCount / UniqueLiteralHitCount / UniqueCandidateCount / ACExcludedCount / TotalRegexChecks |
| 4.8 快照 | AC 索引在 buildRuleTree 内构建，随 engineState 快照原子发布（复用现有机制），cond 数组按发布后的 regexRules 排序索引，无新旧错配可能 |
| 4.9 启用阈值 | 短字段（<minLen）零扫描；fieldNode 无可用 cond/模式时自动关闭该字段预筛；cond==nil 的正则恒走原始路径 |
| 4.10 观测契约 | AC 排除的正则不再产生单条超时事件（未执行）；错误分类账本由 acextract 测试钉死；报告如实标注此变化 |
| 依赖 | **自研 AC 自动机（prefilter.go），零新增外部依赖** → antiscanAgent vendor 无需同步 FireEye 以外任何内容 |

## 12. 整体验证结果

安全门禁（全部通过）：
- `TestPrefilterEquivalence`（构造语料 11 类对抗事件 × matchTree/matchAll）与 `TestPrefilterEquivalenceRealCorpus`（2303 条真实规则）**全部 0 差异**；
- 差分测试扩展 folded leaf 后：随机 167,580 对 + 真实语料 49,380 对，0 反例；
- 对抗事件含：大小写变体、İ/ſ/Kelvin/全角、顺序错位、非法 UTF-8、U+FFFD、空值、长重复。

性能（同一 2303 条规则、Go 1.26.1 darwin/arm64、配对采样）：

| 场景 | AC off | AC on | 提升 |
|---|---|---|---|
| wp-exploit（p50） | 3,879 µs | 421 µs | **9.2×** |
| case-variant（p50） | 2,437 µs | 37 µs | 66× |
| unicode-confusable（p50） | 1,043 µs | 450 µs | 2.3× |
| invalid-utf8（p50） | 619 µs | 485 µs | 1.3× |
| Benchmark wp-exploit | 4,000,126 ns/op | 532,539 ns/op | **7.5×** |
| Benchmark nuclei-noise | 4,944,253 ns/op | 554,439 ns/op | **8.9×** |
| Benchmark sql-scan / wp-probe（缓存命中路径） | 1.2 / 4.7 µs | 1.2 / 4.7 µs | 零回归 |

AC 计数（11 事件单遍）：ACOutputCount=55、UniqueLiteralHitCount=52、UniqueCandidateCount=3、ACExcludedCount=1240、TotalRegexChecks=1243 → **R = 99.8%**。

验证命令：
```bash
cd /Users/phil-fly/Documents/GitHub/FireEye
go test ./...                    # 全量回归（含引擎既有测试）
go test -race . ./acextract/     # 0 数据竞争
FIREEYE_PREFILTER_REPORT=1 go test . -run TestPrefilterLatencyReport -v   # 配对延迟报告
go test . -bench "BenchmarkRealworldDetect" -benchtime 2s -run XXX       # on/off 基准
```

## 13. 改动文件清单（阶段二）

```
新增  prefilter.go             AC 自动机 + 条件编译/求值 + 扫描 + 指标（自研，零依赖）
新增  prefilter_test.go        自动机单测 + 等价性门禁 + race + 延迟报告 + 基准
修改  engine.go                Engine 增 prefilterOn/pfMetrics + SetPrefilterEnabled/PrefilterStats（+49 行）
修改  tree.go                  regexNode.pattern、fieldNode.prefilter、buildRuleTree 构建索引（+20 行）
修改  matcher.go               两个评估点接入 scan+判定（+22 行，状态机分支未动）
修改  acextract/ast.go         Folded leaf + FoldRunes/LowerInput + Leaves()
修改  acextract/extract.go     IgnoreCase 字面量 folded 提取 + 合并按 case 模式分组 + flush 别名修复
```

运行时开关：`engine.SetPrefilterEnabled(false)` 可整体回退原始路径（验证/应急用）。

## 14. 已知限制与后续

- AC 扫描/条件求值成本已计入端到端基准（上表为净收益）；
- `matchAll` 路径自动受益（同一决策点）；`ruleCache` 命中路径不受影响；
- 阶段三（全局预算/超时状态）按任务书仍需单独评审，未实施；
- antiscanAgent 侧 vendor 已重同步（`go mod vendor`，vendor 现与 go.mod 的 FireEye v0.0.0-20261221081838 一致）；`go build -mod=vendor ./...` 全量通过，`go test -mod=vendor ./internal/...` 中 policy（FireEye 消费方）等全部通过，仅 5 个绑定 127.0.0.2 的 TCP/UDP handler 测试因 macOS 未配置该回环别名而失败（环境性、与本次改动无关）；引擎代码仍为 20261221 版本，预筛代码发布新版本后需再次 `go get` + `go mod vendor`；
- Git 未提交（待授权）。

---

# 阶段三实施结果（2026-12-22 追加）：独立的资源保护

## 15. 前提检查（任务书 §5 硬性前提）

`DetectionResult`（rule.go:80）与 `MultiDetectionResult`（types.go）均为带 JSON tag 的公开结构体，追加可选字段向后兼容 → **允许实施**。

关键约束核实（regexp2 v1.11.4 源码）：`Regexp` 内含 runner 缓存（`muRun *sync.Mutex` + `runner []*runner`，缓存 runner 反向持有 `re` 指针，putRunner 原地扩容）→ **浅拷贝实例不安全**（共享底层数组 + 切片头分叉会把同一 runner 发给两个实例）。因此放弃"运行时钳制 MatchTimeout"方案，改用保守软预算设计。

## 16. 设计与实现

| 任务项 | 落地 |
|---|---|
| 5.1 全局预算 | `Engine.SetGlobalBudget(d)`（atomic，0=禁用默认）；deadline 用单调时钟（`time.Now`/`time.Until`）；**软预算**：已启动正则可运行至自身 MatchTimeout（默认 100ms），超冲量有界不为零，如实声明 |
| 5.2 单条 ≤ 剩余预算 | 每个正则执行前检查：`剩余预算 < 该正则 MatchTimeout` → 不启动该正则、计 skipped、标记 incomplete（matcher 索引路径 + match.go 验证路径两处） |
| 5.3 超时隔离 | 共享 regexp2 实例零改动、零拷贝——通过"不启动"而非"改超时"达成钳制 |
| 5.4 状态区分 | 请求级 `matchExecution`：completed/skipped/timeout/otherError 四计数 + incomplete 标志；`DetectionResult.Incomplete/TimeoutCount` 与 `MultiDetectionResult` 同字段；单条超时与预算跳过都标记 incomplete，绝不静默当 false；**AND 组语义修复**：超时/错误不再把 AND 组标记 failed（旧实现把超时当 false 毒化整组），只有真否定（含 AC 无损排除）才标记 failed |
| 5.5 优先级 | 未做任何重排；预算耗尽时停止评估后续候选并标记 incomplete |
| 5.6 验证 | 预算耗尽 → Incomplete=true 且不报命中；充足预算 → 结果与无预算逐事件一致（含命中/未命中/RuleID）；默认禁用 → 全量既有回归零变化 |

超时错误分类：regexp2 v1.11.4 超时为未类型化 `fmt.Errorf("match timeout after ...")`，按消息前缀分类并用 `TestMatchExecutionClassification` 钉死（含"unknown state in regex runner"等非超时错误）。

## 17. 验证结果

- `resource_test.go` 8 项：默认禁用基线、预算 < MatchTimeout 钳制（1ms 预算下 detect < 900ms 且不报命中）、单条超时标记（Incomplete=true ∧ TimeoutCount>0 ∧ 不报命中）、充足预算结果一致性（含灾难性回溯输入）、DetectAll 传播、AND 组不毒化、分类/单调时钟单测、预算开关并发（-race）
- 全量 `go test ./...` 全绿（默认无预算 = 阶段二行为逐字节不变）；`go test -race . ./acextract/` 0 竞争
- 阶段二等价性套件（11 类对抗事件 + 2303 真实规则）在预算禁用下全部保持通过

## 18. 改动文件（阶段三）

```
新增  resource.go          matchExecution + 软预算契约 + 超时分类（+110 行）
新增  resource_test.go     8 项阶段三验证
修改  engine.go            budgetNanos + SetGlobalBudget/GlobalBudget + detect/matchAll 传播（+41 行）
修改  matcher.go           matchTree/matchAll 返回 ex、候选循环 deadline 检查、AND 组真否定才标记 failed
修改  match.go             matchEx 穿线、verifyOK 预算钳制 + 超时分类
修改  prefilter.go         matchRegexPrefiltered 增 ex 参数（AC 排除不计 incomplete）
修改  rule.go/types.go     DetectionResult/MultiDetectionResult 增 Incomplete/TimeoutCount（JSON 可选）
```

已知限制：soft budget 的总超冲量以"最后启动正则的 MatchTimeout"为界（默认 100ms）；预算耗尽后的正则条件保持未知，由调用方通过 Incomplete 标志决定重试或告警；Git 未提交（待授权）。

---

# 审查修复记录（2026-12-22，PR #2 审查意见）

## 19. P0 修复（漏报/误报级）

| 问题 | 修复 | 回归测试 |
|---|---|---|
| P0-1 folded 长度预判：`fp.minLen()` 用原始字节长度与折叠模式长度比较；ToLower 不保字节数（Ⱥ 2B→ⱥ 3B、İ 2B→i 1B） | scanFieldPrefilter 改为**各自动机按其实际扫描数据长度**独立门控：sensitive 用 `len(fieldValue)`，folded 用 `len(lowered)`；被门控跳过仍 sound（更短数据不可能含更长模式） | `TestPrefilterFoldedLengthGateRegression`（(?i)Ⱥ/Ⱥ）+ 公共对抗语料新增 folded-length-grow/shrink 事件（三套等价套件全跑） |
| P0-2 字面量身份键 `"\x00fold:"+text` 可被原始字面量碰撞 | 全链路改结构化键 `literalKey{Text, Folded}`：ast.go Simplify/Leaves、prefilter.go leafID/compilePreCond | `TestPrefilterLiteralKeyNoCollision`（原始 `\x00fold:abc` vs `(?i)abc` 跨规则碰撞） |
| P0-3 负向正则超时/预算跳过被 `return rule.Negate` 反转为确认命中 | match.go 全链路改三态 `triState`（false/true/unknown）：verifyOK 的超时/跳过/其他错误返回 unknown；Negate 只反转已确定结果；AND 组 unknown 不确认、OR 组 unknown 不确认；matchTree/matchAll 仅 triTrue 算命中 | `TestNegateRegexTimeoutNeverConfirmsHit`、`TestNegateRegexBudgetSkipNeverConfirmsHit`、`TestNegateRegexUnknownInsideANDGroup`（验收：所有 unknown 场景均无确认命中，TimeoutCount/SkippedRegexCount 正确区分） |

## 20. P1 修复

| 问题 | 修复 |
|---|---|
| P1-4 `a{100000000}` 在规则加载期分配数亿 rune | `n.Min() > maxLiteralRunes` 在 repRune 分配**前**检查（超限放宽为 TRUE，sound）；新增语法树遍历节点预算 maxSyntaxNodes=8192（遍历中即回退，不在建 AST 后才检查） |
| P1-5 预算未覆盖 AC 扫描与字段处理 | matchTree/matchAll/collectDirectCandidates/evaluatePendingRegex 的字段循环入口检查 deadline；AC 扫描后超时即标记 incomplete（扫描本身超冲也如实上报，不再出现"扫描耗尽预算却报正常未命中"） |
| P1-6 真实语料测试 CI 静默跳过 | 提交合成语料 `testdata/ci-rules-corpus.json`（220 条，覆盖 11 类构造）+ SHA256 完整性门禁 + **永不跳过**的等价性测试 `TestCICorpusPrefilterEquivalence`；真实 2303 条 fixture 保持本地可选（可能含敏感检测逻辑，不入库） |
| P1-7 对外统计缺预算跳过口径 | `DetectionResult`/`MultiDetectionResult` 新增 `SkippedRegexCount`、`OtherErrorCount`；`TimeoutCount` 只计真实运行超时；README 契约同步修正 |
| 三.1 非法 UTF-8 测试无断言 | 改为真实断言：`scanFieldPrefilter(fp, invalidUTF8) == nil`、合法值 scan != nil、双引擎检测等价 |
| 三.2 等价测试被正缓存污染 | 三套等价测试全部改用**两个全新引擎**（同规则、隔离 ruleCache）；AND 组测试同步修正 |
| 三.3 延迟报告/基准缓存污染 | 新增 `ResetMatchCache()`；延迟报告每样本冷测量 + 独立缓存命中段；新增 `BenchmarkRealworldDetectCold` + `FIREEYE_BENCH_PREFILTER=off` 开关 |

## 21. 缓存隔离后的修正基准数据

冷测量（每样本 ResetMatchCache，非缓存命中）：

| 场景 | cold off (p50) | cold on (p50) | 提升 |
|---|---|---|---|
| wp-exploit | 4,026 µs | 456 µs | 8.8× |
| sql-scan | 3,352 µs | 553 µs | 6.1× |
| long-repeat | 157,523 µs | 608 µs | 259× |
| case-variant | 2,458 µs | 43 µs | 57× |
| invalid-utf8 | 633 µs | 493 µs | 1.3× |

BenchmarkRealworldDetectCold（`go test -bench BenchmarkRealworldDetectCold`）：wp-exploit 3.91ms(off)→506µs(on) 7.7×；nuclei-noise 4.88ms→509µs 9.6×；wp-probe 3.93ms→468µs 8.4×；sql-scan 3.21ms→583µs 5.5×。缓存命中路径 hit_off ≈ hit_on（4-5µs，AC 不影响缓存路径）——此前报告的提速数字在冷测量下成立，非缓存污染产物。

R 口径修正（第二轮审查 P2-1）：上式的分母 checks（1,433,400）是 **有可用 AC 条件（prefilterable）的正则评估次数**，不含提取失败、no_literal、无可用条件与非法 UTF-8 回退路径的正则。新增指标后：`R_full = ACExcludedCount / OriginalRegexEligibleCount`（全量执行削减率）、`C_coverage = TotalRegexChecks / OriginalRegexEligibleCount`（预筛覆盖率）、`RegexExecutedCount`（实际进入 regexp2 次数）。§5 的预估削减率口径为全量分母，两者不可混用；修正基准数据的全量口径数值见 §23。

## 22. 未处理项与说明

- **AC failure 链遍历放大**（审查 四.4）：确认为已知性能项，采用 output-link 优化属后续工作，不影响无损证明；启用阈值 4.9 的综合成本模型同批跟进。
- **阶段拆分**（审查 四）：本 PR 保留三阶段单合并单元，但提交边界清晰（见提交列表）；如需拆分可在合并前按文件边界整理。
- 其他错误（非超时 match error）的引擎级负向测试无法确定性构造（regexp2 v1.11.4 无可注入错误源），由 triState 单元路径与超时路径同一返回分支保证，`TestMatchExecutionClassification` 钉死分类。

验证：`go test ./...` 全绿；`go test -race . ./acextract/` 0 竞争；`go vet ./...` 干净。

## 23. 第二轮审查修复（P1-1 至 P1-4、P2-1）

审查基线：PR #2 第二轮（head 892cc598）。四项 P1 阻断问题全部修复，P2-1 统计口径落地；P2-2 的 R_t / p95/p99 / CPU/RSS 交付见 §24。

### P1-1 预算耗尽不再丢弃已确定命中

`matcher.go` matchTree 直连/分组两条候选循环与 matchAll 候选循环统一重排：`candidate.guaranteed`（索引证据单独即可确认命中的候选）的判定移到预算检查之前——预算耗尽后仍返回已证明命中，仅阻止需要正则验证的候选启动新正则，整体保持 `Incomplete=true`。DetectAllDetailed 同步受益（共享 matchAll 循环）。回归：`TestBudgetExhaustionKeepsDeterminedHit`（直连）、`...Grouped`（双条件 AND 组强制分组路径）、`...All`（matchAll），均断言 `Matched=true && Incomplete=true && RuleID=已证明规则`。

### P1-2 不完整结果不进正向缓存

matchTree 三处 `ruleCache.Store` 均增加 `!ex.incomplete` 守卫：任何被标记 Incomplete 的执行（含 guaranteed 命中但前序字段被截断的情形）不写入正向缓存，后续相同事件重新完整评估，而不是从缓存拿到被抹掉 Incomplete 标记的"完整"结果。回归：`TestIncompleteResultNeverCached`（黑盒断言第二次检测结果 Incomplete 与首次一致 + 白盒断言缓存为空）。

### P1-3 CI 等价性门禁不再有跳过路径

`loadRealworldRules` 拆分：新增 `loadRealworldRulesOptional`（fixture 缺失时返回 ok=false，不 Skipf）；`TestCICorpusPrefilterEquivalence` 改为 committed 语料（220 条）无条件先行，真实语料 fixture 仅作为本地增强可选追加，跳过路径彻底移除。CI workflow 新增显式步骤 `go test -run 'TestCICorpus' -v -count=1 .`，使等价性测试在 CI 日志中可见、可验证真实执行。回归：`TestCICorpusEquivalenceGateDoesNotSkip`（子测试中调用 optional loader，若存在残留 Skipf 会显式失败）。

### P1-4 AC 扫描可被预算中断

`acAutomaton.scan` 增加 `stop` 回调：每 4096 字节（`acScanDeadlineCheckInterval`）轮询执行 deadline，超时立即中止并返回 `completed=false`。`scanFieldPrefilter` 接收 `ex`，扫描中止时：丢弃不完整的 present bitmap（绝不参与排除判定）→ 标记 `Incomplete` → 返回 nil 使该字段全部正则走原路径（由预算跳过）。调用侧（evaluatePendingRegex / collectDirectCandidates）扫描后若 deadline 已过则直接停止本字段 regexRules 遍历。同时补齐：`collectIndexedEntriesWithSensitivity` 按 primaryField/sourceField 检查预算、`collectFieldCandidates` 扫描规则遍历中途检查预算。预算契约注释同步修正：超冲上界 = 最后启动正则的 MatchTimeout + 每次扫描至多一个 4KiB 轮询间隔的处理时间。回归：`TestACScanStopCallbackAborts`（自动机契约）、`TestScanFieldPrefilterDiscardsAbortedBitmap`（bitmap 丢弃 + incomplete 标记，确定性白盒）、`TestGlobalBudgetInterruptsHugeACScan`（64MB 场景契约断言）。

### P2-1 全量分母统计

`prefilterMetrics` 新增 `originalRegexEligibleCount`（matchRegexPrefiltered 每次调用计数，即原始路径本应执行的正则条件次数）与 `regexExecutedCount`（matchRegexBudgeted 实际启动正则计数）；`PrefilterStats` 暴露 `OriginalRegexEligibleCount`、`RegexExecutedCount`，`TotalRegexChecks` 明确为 prefilterable 口径。派生：`R_full = ACExcluded / OriginalEligible`、`C_coverage = TotalRegexChecks / OriginalEligible`。回归：`TestPrefilterStatsFullDenominator`（不变式 excluded ≤ prefilterable ≤ eligible，executed ≤ eligible−excluded）。

### 验证

`go test ./... -count=1` 全绿（含 220 条 committed 语料 + 本地 2303 条真实语料等价性）；`go test -race .` 0 竞争；`go vet ./...` 干净。全部新回归以 `-count=3` 重复运行稳定。

## 24. 阶段三性能验收数据（第二轮审查 P2-2 交付）

测量工具：`perf_acceptance_test.go`（本地验收工具，fixture 缺失时跳过；CI 门禁仍是 committed 语料等价性测试）。条件：真实语料 2303 条规则、4 事件 × 300 次缓存冷迭代（ResetMatchCache 在计时段外）、AC on/off 双引擎隔离。测量代码：macOS darwin/arm64，Go 1.26.1。

### 逐事件延迟分位数（缓存冷）

| 事件 | off p50 | on p50 | 提升 | off p95 | on p95 | off p99 | on p99 |
|---|---|---|---|---|---|---|---|
| wp-exploit | 3,679 µs | 425 µs | 8.7× | 3,933 | 884 | 4,942 | 1,562 |
| nuclei-noise | 4,560 µs | 436 µs | 10.5× | 4,817 | 906 | 5,660 | 1,512 |
| sql-scan | 3,188 µs | 520 µs | 6.1× | 3,873 | 974 | 5,144 | 1,617 |
| wp-probe | 3,850 µs | 410 µs | 9.4× | 4,190 | 882 | 5,373 | 1,711 |

### 削减率（两种口径）

| 指标 | 数值 | 口径 |
|---|---|---|
| R_t（正则耗时加权削减率） | **99.9%** | regex 耗时 10,749,766 µs (off) → 15,979 µs (on)；由新增 `RegexExecutedNanos` 计数器（matchRegexBudgeted 内包裹 `re.MatchString`）直接测得 |
| R_full（全量执行削减率） | **99.6%** | excluded 407,100 / original_eligible 408,600 |
| C_coverage（预筛覆盖率，规则口径=执行口径） | **100.0%** | prefilterable 408,600 / eligible 408,600（本语料无不可预筛正则；口径仍按 eligible 分母独立统计） |
| R_partial（prefilterable 内削减率，旧口径） | 99.7% | excluded / prefilterable —— 与 §21 数值口径一致 |

### AC 扫描成本与资源占用

- AC 扫描总耗时 7,214 µs（1,200 次检测摊销 ≈ 6 µs/次），为 on 路径 regex 耗时的 45.1%（on 路径 regex 已被压缩到 16 ms，AC 成本占比显得高，绝对值可忽略）。
- CPU（getrusage user+sys）：工作负载全程 6.66 s（含 off 引擎的全部正则开销；off 单侧占绝对多数）。
- RSS 代理（runtime Sys）：76.9 MB → 93.2 MB（含双引擎、2303 条规则索引与自动机）。
- 自动机内存：37,484 状态、4,723 输出条目、估算 4.6 MB，分布在 5 个 fieldNode 索引（估算公式：每状态 fail 4B + out 头 24B + map 头 ~50B + 每转移项 ~50B）。

### 已完成收益与未完成性能工程项（明确区分）

- 已完成：R_t 99.9%、R_full 99.6%、缓存冷 p50 提升 6.1–10.5×、AC 扫描摊销 ~6 µs/次、自动机常驻 ~4.6 MB、预算可中断扫描（P1-4）。
- 未完成（后续优化，不影响无损证明与结果契约）：AC failure 链 output-link 优化（四.4）；4.9 综合启用阈值成本模型；output 链遍历放大场景的长尾 p99 优化。

## 25. 第三轮审查修复（head 7a6315e，CI Run #17）

审查基线：PR #2 第三轮（head 7a6315e22bc111c82a73d6e923b6cdce19e1a894）。上一轮三个 P0 与不完整结果缓存、CI 门禁修复均保留；本轮 4 项 P1 + 2 项 P2 统计缺陷全部修复。CI Run #17 的两个失败用例在本地因机器快而 PASS、在 CI 因慢而 FAIL——根因确认为缓存键 SHA256 占用检测预算的时序依赖，已结构性消除。

### P1-1 缓存键计算移出检测预算

`matchTree` 中 `generateCacheKey(event, sensitivityMode)` 移到 `ex := newMatchExecution(...)` **之前**：缓存键哈希属于缓存基础设施，不是规则检测工作。实测 64MB 字段的 SHA256 约 40ms，远超 25ms 预算；旧实现把它算在计时窗口内且早于候选收集，慢机器（CI）上预算在 Method=GET 候选收集前就耗尽，导致 guaranteed 命中被丢弃——这精确解释了 `matchAll`（不算缓存键）通过而 `DetectDetailed`（算缓存键）失败的现象。

同时 `collectDirectCandidates` 改为两阶段：Phase A 对所有 primaryField 先收集 O(1) 的 exact-value 命中与 default 桶条目（不受预算约束），Phase B 才做预算门控的 AC 扫描/正则/scanRules。这给出**与时序无关的结构保证**：任何字段的昂贵 AC 扫描都不能饿死其他字段的已确定候选。

回归：`TestCacheKeyHashNotChargedToBudget`（64MB+1ms，确定性的哈希超预算前提）、`TestExactHitsCollectedBeforeACScan`（白盒，预算已耗尽时 Phase A 仍产出 guaranteed 候选）、原 `TestBudgetExhaustionKeepsDeterminedHit` 三路径。

### P1-2 直连路径不再二次验证已确定候选

`matchTree` 直连候选循环把 `candidate.guaranteed` 判定移到预算门控之前，直接返回，不再调用 `candidate.rule.matchEx`。此前 guaranteed 正则候选虽在收集阶段已被 `matchRegexPrefiltered` 验证成功，候选循环仍整体重验规则；剩余预算不足 `MatchTimeout` 时 `verifyOK` 返回 triUnknown，把已确认命中反转成漏报。现在直连与分组路径语义一致。

回归：`TestGuaranteedRegexNotReVerified`（regexp2 精确进入 1 次，证明无二次执行）、`TestGuaranteedRegexSurvivesTightRemainingBudget`（预算 150ms > MatchTimeout，首次正则成功后 64MB 扫描耗尽预算，命中仍保留且 Incomplete=true）。

### P1-3 全部预处理纳入可中断流程

新增 `acextract.LowerInputBounded`（与 `LowerInput` 逐字节一致，完成路径共享 ASCII 快路径与 rune-wise 折叠）与 `validUTF8Bounded`，二者每 4KiB 轮询 stop；`scanFieldPrefilter` 用同一个 stop 闭包覆盖 UTF-8 校验、大小写折叠、两轮 AC 扫描，任一阶段中止即丢弃整个 present bitmap、标记 Incomplete。`collectDirectCandidates` 的 scanRules 遍历补预算检查。预算超冲界限重定义为：**最后启动正则的 MatchTimeout + 至多一个 4KiB 处理窗口**，不再依赖"1ms 预算超到 2s 就算通过"的宽松断言。

`TestGlobalBudgetInterruptsHugeACScan` 改用 Method=POST（无 guaranteed 命中，验证中断不确认命中），上界改为 `cacheKeyCost + 100ms`（先实测缓存键基线），可区分"真中断"与"全量扫描"。回归：`TestValidUTF8BoundedStopsAtDeadline`、`TestLowerInputBoundedMatchesLowerInput`（含 Ⱥ 增长、İ 缩短、多字节混合）。

### P2-1 正则计数精确一次

`resource.go` 删除 `ex != nil` 分支里重复的 `regexExecutedCount.Add(1)`（正常引擎路径 ex 恒非 nil，导致每次执行计两次）。回归：`TestRegexExecutedCountExactlyOnce`（单次进入恰好 +1）、`TestGuaranteedRegexNotReVerified`（guaranteed 命中恰好 +1）。

### P2-2 R_t 统计口径修正

两处缺陷：(1) `perf_acceptance_test.go` 把各事件的 `PrefilterStats()` 累计快照按事件相加，重复累加且受 map 遍历顺序影响；(2) `RegexExecutedNanos` 只包裹 `matchRegexBudgeted`，`matchEx → verifyOK` 的二次验证 re.MatchString 未计时。修复：工作量开始前/结束后各取一次累计快照，用差值作为总量（顺序无关）；`matchExecution` 增加 `metrics` 指针由 `matchTree`/`matchAll` 注入，`verifyOK` 的正则执行在同一计数器记账。

**修正后的验收数据**（§24 的 99.9% 为旧错误口径，作废）：

| 指标 | 修正值 | 口径 |
|---|---|---|
| R_t | **99.2%** | regex 耗时 4,278,766 µs (off) → 34,792 µs (on)，前后累计差值，含二次验证 |
| R_full | 99.6% | excluded 407,100 / eligible 408,600 |
| C_coverage | 100.0% | prefilterable 408,600 / eligible 408,600 |
| RegexExecutedCount | 2,759（on 侧） | 全量 regexp2 进入次数，含 verifyOK 二次验证 |
| AC 扫描 | 10,192 µs 总计（on 侧 regex 耗时的 29.3%） | 摊销 ~8.5 µs/次检测 |
| 缓存冷 p50 提升 | 6.7–11.0× | 四事件，含 p95/p99（见测试日志） |

R_t 从 99.9% 调整为 99.2%，原因是旧口径既重复累加累计快照、又漏掉二次验证耗时；修正后的 99.2% 是可复现、口径完整的结论。§24 的性能数字（延迟分位数、CPU/RSS、自动机内存）仍有效，仅 R_t 一项以本节为准。

### 验证

`go test ./... -count=1` 全绿；新增回归 `-count=3` 稳定；`go test -race .` 0 竞争；`go vet ./...` 干净。CI 门禁 `go test -run 'TestCICorpus' -v -count=1 .` 不跳过、真实执行 committed 220 条语料等价性。

## 26. 第四轮审查修复（head 3f630a5，CI Run #19）

审查基线：PR #2 第四轮（head 3f630a52e7f6398ddbfc288ca71bd8132d07dfd3）。CI Run #19 全绿（含显式等价性门禁 220 条提交语料真实执行、无 Skip）。上一轮的结果正确性修复全部保留；本轮聚焦资源预算的三个盲区与两个边界澄清。

### P1-1 消除预算检查前的整块内存复制

两个层面各有全量复制发生在 deadline 检查之前：

1. `acextract.LowerInputBounded`：旧实现先 `[]byte(input)` 复制整块输入、rune 路径先 `make([]rune, 0, len(input))` 按字节长度预分配（多字节输入可放大到 4 倍内存），之后才轮询 stop。重写为直接从 input string 逐字节/逐 rune 流式写入一个从 4KiB 增量增长的 byte buffer：首次 stop 检查在至多 4KiB 之后，非 ASCII 用固定 `utf8.UTFMax` 缓冲重新编码（保留 Ⱥ 2→3、İ 2→1 的长度可变语义），完成时输出与 `LowerInput` 逐字节一致。
2. `acAutomaton.scan`：签名由 `data []byte` 改为 `data string`，按 `data[i]` 取字节，不再复制。`scanFieldPrefilter` 去掉 `[]byte(fieldValue)` / `[]byte(lowered)` 两处转换，直接把 string 交给自动机。

回归：`TestLowerInputBoundedAbortAllocBounded`（64MB ASCII，立即 abort 分配 <2MB，旧实现 ≥64MB）、`TestLowerInputBoundedNonASCIIAbortAllocBounded`（48MB 中文，防 rune 预分配）、`TestACScanAbortAllocBounded`（64MB scan 分配 <2MB）、原 `TestLowerInputBoundedMatchesLowerInput` 继续保证折叠等价性，另修正其中一处"假通过"。

### P1-2 正则节点遍历在预算耗尽时整体停止

`evaluatePendingRegex`（分组路径）和 `collectDirectCandidates`（直连路径）的 `for idx, regexNode := range fieldNode.regexRules` 循环入口增加 `ex.exhausted()` 检查：耗尽即 `markIncomplete()` 并 `break`，不再逐条调用 `matchRegexBudgeted` 只为收到 `errBudgetExhausted`——此前当字段有大量不可预筛正则（`prefilter==nil`、AC 中断保护不触发）时，工作量仍与规则数成正比。未访问的条件保持 unknown，绝不解释为确认未命中。

回归：`TestRegexTraversalStopsAtDeadline`（200 条无字面量正则 + 1ns 预算，regexp2 进入次数 delta=0）、`TestGroupedRegexTraversalStopsAtDeadline`（分组路径同契约）。

### P1-3 候选预收集预算边界

精确命中桶与 default 桶可能持有大量规则，此前无预算约束地全量追加。现三处补预算检查：

- `collectDirectCandidates` Phase A 的 exact-value 桶遍历、default 桶追加；
- `collectFieldCandidates` 的 exact-value 桶遍历；
- `collectIndexedEntriesWithSensitivity` 的 default 桶追加。

语义统一为：预算耗尽时**已收集**的候选保留（确定性命中不丢失），未处理候选标记 unknown，`Incomplete=true`，绝不把截断结果解释为"完整未命中"。同时修正 `TestExactHitsCollectedBeforeACScan`：旧测试在 `budgeted=false` 的执行上改 deadline，`exhausted()` 恒为 false，是"假通过"。CI Run（head 67757ae）`go test -race ./...` 进一步暴露该测试的墙钟竞赛脆弱性——Phase A 桶遍历补预算边界后，race 负载下 25ms/16MB 乃至 100ms/64MB 窗口都可能让预算在 Phase A 完成前耗尽。最终改为**确定性时钟注入**：`matchExecution` 增加可选 `now func() time.Time`（生产为 nil 即 `time.Now`，`remaining`/`exhausted` 统一经 `nowFunc()`，语义不变），测试注入可控时钟在 Phase A 的 `exhausted()` 检查次数内保持未过期、于 Phase B 入口跳至过期，断言 Phase A 候选完整保留且 `acScanNanos==0`。无墙钟假设、无大字段分配，`-race -count=20` 稳定通过，未改动引擎预算语义。

回归：`TestExactBucketBudgetBounded`（500 条同值规则 + 1ns 预算）、`TestDefaultBucketBudgetBounded`（500 条 default 规则 + 1ns 预算），均断言候选数 < 规则总数且 incomplete。

### 边界澄清（非隐蔽实现错误，需产品侧接受）

1. **性能验收边界**：`TestPerformanceAcceptance` 在无 2303 条真实 fixture 时 Skip。CI Run #19 的绿色证明的是回归/Race/220 条合成语料等价性/静态分析，**不证明**真实规则下的 R_t=99.2%、延迟分位数与自动机内存。这些是本地 opt-in 验收数据，README 与 §25 已明确区分，不得把 CI 全绿等同于真实语料性能验收通过。
2. **预算契约边界**：`generateCacheKey` 的 SHA256 在检测预算之外（缓存在基础设施，不是检测工作）。`GlobalBudget` 限制的是检测阶段，不是整个 `DetectDetailed` 调用的 CPU/内存上限。对超大事件应由调用方设输入大小上限或关闭正向缓存，避免哈希成为预算绕过点。README 已注明。

### 验证

新增 `prefilter_round4_test.go`（7 个回归），`-count=3` 稳定；修正的 round-3 预收集测试 `budgeted=true` 下稳定通过。`go test ./... -count=1` 全绿、`go vet ./...` 干净；完整 `-race` 与 CI 门禁结果随提交后 CI Run 记录。
