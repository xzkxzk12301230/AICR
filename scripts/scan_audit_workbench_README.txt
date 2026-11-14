扫描核查与模型对照工作台
======================

所有命令在仓库根目录运行，除标明 cd backend 的命令。
依赖：Python 3.10+、本仓库的 Go 工具链。Python 不需要额外安装库。
不会修改线上配置、扫描任务或漏洞结论。

1. 核对上传、选区与读取状态

python -B scripts/scan_audit_workbench.py input TASK_DIR --output input-audit.json

TASK_DIR 是含 task_summary.json 和 agent_checkpoints.json 的单个任务目录。
有原始上传包时加 --upload ORIGINAL.zip；也可以传解压后的根目录，保留
monica-main/、jshERP-master/ 等原始前缀。ZIP 只列目录，不解压、不跟随链接。

报告分开列出：宿主已记录的源码存在性、选择结果、排除理由、语义读取覆盖、
每个请求的最后读取状态、actual_targets、missing 和 next_action。
同一单元同一请求按最后记录去重；这不是终止任务数，不能与告警主因相加。
selected_not_yet_read 是准备阶段资格状态，不等于最终未读取。
supplied 可以来自路径纠正后的 actual_targets，不保证原请求路径存在。

--upload 除了验证名称和字节数，还会按 scanner.go 的相同算法重算内容指纹。
只有完整清单、单个无前缀仓库、历史选中文件数量及全部内容指纹都匹配，才会
标记 content_identity_verified=true。此标记只覆盖历史选中文件，不覆盖原包
内未入选文件。多仓库根目录映射不明确、链接、读取失败或超过 512MiB 哈希
读取上限时保留 unverified；同名同大小但内容不同的文件会被识别为 mismatch。
排除目录下未枚举的子文件、符号链接、清单不完整均保持 unknown。
没有原始包时，只能核对宿主记录的解压工作区，不能证明上传前是否漏打包。
不得为满足模型请求补造 Kernel.php 或 WebSecurityConfig。

2. 抽检同指纹结论

python -B scripts/scan_audit_workbench.py review OLD_TASK NEW_TASK --limit 12 --output review.json

只有相同 project_id、相同 source fingerprint、不同 task_id 才比较结论。
重复指纹、路径/CWE/规则冲突不会强行配对。新发现和消失项不计作结论翻转。
样本优先高风险，并覆盖 confirmed->rejected、needs_review->rejected、
rejected->confirmed。附前后理由、契约冲突标记和宿主源码引用（路径、行号、
代码 SHA-256、finding/checkpoint 来源）。有限窗口不代表全仓库覆盖。

每个样本的 review 可以记录 reviewer、conclusion、rationale 和 citations。
conclusion 建议使用 supported / unsafe_rejection / insufficient_security_impact /
candidate_identity_drift / undetermined。记录源码事实与未解决问题，不能只抄
模型解释。AI 抽检需要标为 AI review，不应冒充人工标签或据此自动修改漏洞。
两批引擎、提示词、模型同时变化时，只能描述差异，不能推断因果。

3. 单变量模型实验

python -B scripts/scan_audit_workbench.py probe review.json --limit 2 --output probe.json
cd backend
go build -o modelprobe.exe ./cmd/modelprobe
./modelprobe.exe -plan ../probe.json -out ../probe-preflight

默认只预检，不调用模型。manifest.json 记录固定条件、源码任务及指纹、
提示词/执行程序 SHA-256、请求数和 token 预留估计；prompts.json 可检查实际
经过脱敏的提示词。每个输出目录只能创建一次，防止覆盖此前实验。
预检通过取消本地捕获适配器来截取生产提示词；日志中的
task=offline-prompt-capture-no-provider 属于本地捕获，不是模型请求失败。

实际执行前，在部署机进程环境设置 AICR_PROBE_BASE_URL、AICR_PROBE_API_KEY；
从现有安全配置注入凭据，不将密钥写入计划或聊天。然后执行：

./modelprobe.exe -plan ../probe.json -out ../probe-live-001 -execute -provider sec_llm

也支持 -provider openai 的兼容网关。超时默认 300 秒/请求；可用 -timeout
调整，最大 900 秒。默认 -max-reserved-tokens 2000000 是输入估计+输出上限
的整批护栏，不是实际账单；实际用量写入 usage.jsonl，估算标记独立保留。

默认 model 轴仅 fast/agent 改变；源码、当前编译版本、生产阶段提示词、8192 输出上限、
temperature=0、top_p=1、并发=1 保持不变。每个候选分别运行 analyzer 和
confirmer，至少两轮重复，按 AB/BA 交错。禁止宿主缓存、历史结论泄漏、
检索推进、自动重试和输出预算放大。保留服务端缓存/路由不可控的限制。

这是固定证据下的“首个验证响应”对照，不是完整扫描实验，不重现旧版本
提示词，也不能直接量化告警改善或模型准确率。基线前后均使用当前引擎。
来源于已有扫描的候选样本存在选择偏差；线上全量选型还需要固定项目集合、
独立人工标签和多轮扫描。不要把 needs_review 或空响应当作 rejected。

cd ..
python -B scripts/scan_audit_workbench.py probe-summary probe-live-001 --output probe-results.json

结果报告检查每个 case/repeat/arm 的唯一性、模型和提示词哈希，缺样、重样、
提示词变更或中断时不会标记 complete_and_paired。分别统计空正文/截断/
请求失败、原始判定、证据契约处理后的判定、耗时及真实/估算 token 用量。
判断哪个模型更准仍需上一步源码抽检或可信人工标签。

本次离线产物：docs/postmortems/scan1027-controls/
先读 SUMMARY.json 和 SPOTCHECK.json。*-input.json 是逐请求明细；
*-review.json 是分层抽样包；*-probe.json 是实际可执行的固定样本。
preflight-* 只表示预检，不表示线上模型实验已经完成。

10-28 告警修复后的独立恢复实验开关

以下开关配置在扫描后端进程环境，默认全部关闭。每次只改变一个开关；
先在同一新版本、同一项目源码与扫描选择下取得全部关闭的基线。
旧版本与新版本同时更换模型/开关，不能视为单变量对照。

AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS
  未设置或 0：保持既有输出预算学习/恢复策略。
  8192 / 16384 / 32768 / 49152：仅 sec_llm 的 analyzer/confirmer、估算输入至少
  20000 token 时启用较高起点；不会降低已有起点，不突破上下文/超时上限。
  这不是保证模型不截断，也不改变 business_chain 的默认预算。
AICR_ANALYZER_GATEWAY_SPLIT_RETRY=true
  多候选 Analyzer 请求输入超过 40000 token，且常规网关重试仍失败时，
  允许拆小批次。单候选不能靠此开关二分源码。
AICR_ANALYZER_GATEWAY_TAIL_RETRY=true
  常规批次结束后，网关失败单元最多各补跑一次；每个 Analyzer 调用共享
  最多 4 个尾批额度，等待 30 秒后顺序补跑，支持取消。既有传输重试仍计数。
  只有同一 Analyzer 阶段得到有效结果才能清除该阶段失败；后续 Confirmer
  成功不用于擦除 Analyzer 失败，鉴权失败也不进入尾批重试。

三个开关的有效值记录在任务 snapshot_json.limits.recovery_experiments。
固定引擎、源码、提示词、模型、选区、并发和其它参数，分别验证：

python -B scripts/scan_experiment_conditions.py compare BASELINE_TASK_DIR EXPERIMENT_TASK_DIR --axis initial_output
python -B scripts/scan_experiment_conditions.py compare BASELINE_TASK_DIR EXPERIMENT_TASK_DIR --axis gateway_split
python -B scripts/scan_experiment_conditions.py compare BASELINE_TASK_DIR EXPERIMENT_TASK_DIR --axis gateway_tail

compare 仅读取两份 task_summary.json；缺少开关快照或同时改变其它条件时
返回非零退出码，不能以“缺少字段”推断旧任务的开关状态。
对照还需记录实际调用/输入输出 token、空正文/截断/网关最终失败、未闭合
维度、高风险待复核候选和同指纹人工抽检质量。不要仅凭告警数量选择配置。
本地模拟测试不代表已经执行线上模型实验；上线效果需用新扫描确认。

11-02 告警复核后的补充
49K 初始输出可使用 AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS=49152 单独测试。
同一新版基线固定全部条件，只改变该值；不要同时改变温度、模型或并发。
保持旧的后续恢复策略和学习上限不变；实际初始输出仍受路由、上下文、
超时上限约束，可能低于 49152。请按 effective_output_tokens 核对实际处理组。
原批次 32K→49K 恢复还改变了温度，因此不能当作单变量效果证据。
扫描健康报告新增 business_chains.gap_groups（缺口代码/请求类型汇总）和
verdict_families（仅供展示/分层抽检）。gaps、verdicts 保留原始详细口径，
CWE 分组不会改变候选指纹、精确结论缓存或覆盖率统计。

11-04 完成：固定模型的输出额度对照

python -B scripts/scan_audit_workbench.py probe REVIEW.json --limit 1 --axis output --model agent --baseline-output 32768 --treatment-output 49152 --output OUTPUT_PROBE.json

modelprobe 仍默认只做本地预检。用上面的计划替换 -plan，输出目录必须是新目录。
output 轴要求两组模型相同、输出额度不同；model 轴要求模型不同、输出额度相同。
两组在较严格的输入额度下共用一份冻结提示词，防止输出上限变化连带改变源码窗口。
每个请求记录 max_output_tokens 和提供方实际报告的输入/输出/推理 token。
缺少 reasoning_tokens 时保留缺失，不使用字符数或输出上限冒充推理 token；
probe-summary 按组输出 reasoning_usage_samples、reasoning_usage_missing、
reported_reasoning_share。只有完整、唯一、条件一致的配对才算完成对照。
输出容量恢复、温度调整和重试仍禁止，避免实验组执行到不同预算。

准备好的 jshERP 计划与预检保存在 docs/postmortems/scan1103-controls/。
这是首响应行为实验，不能据此直接声称全量扫描告警下降或审计更准确。

11-04 完成：有边界的业务链预算

以下后端环境变量仅作为新任务默认值，四项互相独立：
名称                                      默认值     允许范围
AICR_BUSINESS_CHAIN_MAX_ROUNDS               12        1..24
AICR_BUSINESS_CHAIN_MAX_CALLS                14        1..28
AICR_BUSINESS_CHAIN_MAX_PROVIDER_CALLS        42        1..84
AICR_BUSINESS_CHAIN_MAX_RESERVED_TOKENS      512000    1..2048000

任务 config 的 business_chain_limits 对象可以单任务覆盖，例如：
{"business_chain_limits":{"max_reserved_tokens":768000}}
字段名依次是 max_rounds、max_calls、max_provider_calls、max_reserved_tokens。
任务省略字段时继承部署配置；环境也未设置时沿用原默认。
显式 0、非法整数或超界值回退原默认；非法值另写入配置诊断。
不设置则行为保持原上限。提高轮次不会同时提高调用次数或 token 花费。
MaxCalls 统计逻辑请求；MaxProviderCalls 包含重试等实际提供方请求；
MaxReservedTokens 是保守预留/核销控制，不是账单金额或单请求上下文长度。

有效值冻结到 snapshot_json.limits.business_chain 和每条业务链检查点 limits，
诊断在 limits.business_chain_limit_notes。恢复任务沿用检查点额度与已消耗量；
改环境不会为旧任务补发预算。要对比新额度，使用新任务和相同源码/选区。
后端需要重新编译并部署；本次没有前端改动，也未修改线上默认值。

python -B scripts/scan_experiment_conditions.py compare BASELINE_TASK_DIR EXPERIMENT_TASK_DIR --axis chain_tokens

其它独立轴是 chain_rounds、chain_calls、chain_provider_calls。脚本要求两份
完整有效额度快照，只允许选定的有效值变化；旧快照缺字段不能当成默认。
仍需同时观察未闭合维度、高危候选、实际调用/token 用量及抽检质量。

11-04 完成：检索请求与选区诊断

python -B scripts/compare_lookup_diagnostics.py BEFORE_TASK_DIR AFTER_TASK_DIR --output LOOKUP_COMPARISON.json

比较以每个 job 最新检查点中的所有检索轮次为准，次数是请求出现次数，
不是独立未完成任务数。比较入口使用 file_path/name/source_hash，而非随
策略变化的 job_id；旧任务只在重算 job 哈希完全相符时恢复入口身份。
未识别入口、分页分片及不匹配的请求不算回退证据。当前脚本不展开分片摘要。

新检查点包含 entry_identity、source_lookup_reviews[].lookup_batches；
候选补证轨迹也记录 lookup_batches。每次宿主调用记录请求数、实际处理数、
延后数、选区内/外/未指定路径数及重复数，负缓存命中标 cache_hit=true、
processed=0，不冒充新检索。链级历史缺口复用也不计入新本地检索批次。

request_statuses[].diagnostic_code 区分请求目标与关联目标不在选区，
callers 诊断区分已定位声明但没有静态绑定调用点、声明未定位或未索引、歧义。
declaration_targets 只是声明导航，不能当作 actual_targets 或调用关系证据。
文件路径省略不再被记录为“.”；缺席、未知、歧义仍不能自动改为安全或不适用。
