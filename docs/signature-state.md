# 签名工程：唯一当前状态

更新：2026-12-04。**Own bootstrap→confirm→sameOwner SIGN 两轮实证；整体 NOT_COMPLETE；Goal ACTIVE；原批生命周期修复5项定向MODEL通过；a4刷新在调用前命中120s SDK deadline，未实测到目标校验。关闭另有D78 backing错误，整体未完成。** 不使用“接近完成”百分比。

固定 Source 为 QQ **9.9.33-52230**。本工程负责签名、SDK材料及合法会话交接，不接管登录算法；历史登录 experimental51728/protocol12 与 Source52230 是不同实验轴，互操作资格不能混写。Own 指本方协议与复刻 runtime；Native 指原生 QQ 的参考观察。实际 Own 成功不等于 Tencent 原 DLL oracle、完整 SIGN 数学/逐位等价或任意业务服务器接受。

## 当前入口与阅读规则

**只有本文件说明 current state。** COORDINATION、原 HANDOFF、旧 reports、旧 GO、pins 和旧命令均为历史证据或导航，不得据此自动运行。后续协调结论也在本文件合并，不另造一套当前状态机或收据；历史细节查 Git、原始 evidence 和归档。

路径简写（均为本机私有 G 盘，不是发布资产或自动执行入口）：

- `R` = `G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119`
- `A` = `R/overall-signing-service`
- `T` = `R/trusted-local-captures`
- 原文原字节归档：[HISTORICAL 状态全文](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/state-before-consolidation-20261204/HISTORICAL-signature-state-before-consolidation-20261204.md)。其中旧 ACTIVE、pending、NOT_RUN、GO 只属于当时，不是当前待办或授权。

证据层严格区分：implemented 是代码存在；MODEL 是绑定输入下的受控检查；Own-real 是本方实际运行及真实回包；Native参考是原生程序观察。PASS 仅覆盖原报告绑定的输入、分支和环境。进程退出不等于 Source 正常 close，字段非空不等于有效材料，初次发包 SIGN 不等于消费新安装材料。

## 已有能力与边界

| 能力 | 已有实现／现成入口 | 已证范围 | 未完成边界与证据 |
| --- | --- | --- | --- |
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime | implemented、MODEL；Own-real 已返回 SIGN，且成功基线证明后续 SIGN 与已安装 SDK材料、extra、digest、runtime 关联 | 不证明全 SIGN 数学等价或任意业务接受。证据：`A/qimei-sdk-sign-vertical-20261201/a5/{execution/,verification/offline-verification.private.json}` |
| Normal SDK 请求→认证→安装／发布→选材→sameOwner SIGN | [NormalSdkTransport.step_once](../src/qq_nt_replica/primary_normal_sdk_transport.py)；[FreshNormalSdkSession](../src/qq_nt_replica/primary_authenticated_sdk_session.py) 是已实现的认证来源组合入口 | Own-real cold a5 及 restore a1 已有同 Owner SDK回包认证、验签／业务解析、cache空→非空、后续独立业务 SIGN消费；本轮Fresh a2/a3另证Origin20自身身份非A2 bootstrap安装12B材料、confirm与sameOwner消费；刷新type1尚未发出 | 仅报告所绑定分支，不覆盖所有四命令、secure/empty/mode1、全部刷新与通知。证据：上述 a5、`A/qimei-restore-20261201/actual/a1/` 及其 `verification/` |
| Own Qimei cold＋restore | [Qimei factory](../src/qq_nt_replica/primary_windows_qimei_composition.py)、[module backend](../src/qq_nt_replica/primary_qimei_module_backend.py)；原 producer/codec/Store/getter | Own-real cold carrier→解析→提交／持久化→getter/config→SDK key28；合法密文缓存恢复→SDK→SIGN 已分别取得限定独立资格 | 当前缓存 TTL、跨环境绑定未知；不能借另一 profile，也不能把首次配置复制或空文件当服务器发行。证据：cold a5、`A/qimei-restore-20261201/actual/a1/{ACTUAL-RESULT.md,execution/,verification/}` |
| UIN配置、通知、刷新 | `confirm_uin`、`request_device_refresh`、`drain`；[module_sync](../src/qq_nt_replica/primary_module_sync.py) 与 notification/worker 路径已经实现 | Own-real run4：baseline SDK成功，SAME_CONTEXT_NOOP→FULL_NOTIFY 配置及公开身份匹配，postconfig SIGN材料关系通过；部分 warm同值及通知 MODEL/实际阶段证据可复用 | run4 第二 exchange／刷新后最终 SIGN未到。run4 暴露的 module_sync worker绑定后来已实现并在 run5 越过，**不是待写功能**；完整 FULL_NOTIFY target-task、刷新新材料及最终 SIGN仍缺。证据：`A/uin-notification-assembly-20261202/run4/{actual-result.md,execution/,verification/}`、`run5/actual-result.md`、`run19-prep/actual-result.json`、`A/normal-source-warm-refresh-20261201/` |
| protocolTokenHex 与 Token角色 | 现有已装 wrapper 的异步 acquire/sign 包装是参考；不是新建接口的依据 | 静态参考可见 await、falsy/empty、UTF8→hex投影；SDK材料 cache→consumer→序列化路径已有 Own实现及有限实际证据 | protocolTokenHex 的固定 Native producer/consumer、Owner绑定、None/空/非法值尚未闭合；不能按名字等同其他 Token。证据：`A/{PROTOCOL-HEX-ORIGIN.md,PROTOCOL-HEX-PROXY-QUALIFICATION.md}` |
| close 与失败债务 | 原 Normal/Owner/Qimei worker/IO、activation/core close；失败保持 retained/debt，禁止伪清零 | 有 Own-real 正常 close、healthy pending close及 late no_pending有限正例；Qimei timer停止、join、IO债务保留已有实现／MODEL | 部分旧失败只能由进程回收；并发 inflight、全异常展开、逐 DLL卸载与所有 pending/node债务未全证。证据：`A/healthy-pending-close-20261201/a1/`、run4 actual-result、`A/actual20-normal-resume-20261203/a6/actual-result.json` |

Token角色必须保留：登录 d2/tgt/d2key/21TLV 是会话输入；Qimei main 是设备材料并在已证链进入 SDK key28；SDK响应 Token 是安装缓存材料；SIGN.extra 在限定基线与选中材料关联；SIGN.token 是调用上下文输出；protocolTokenHex 是尚未完成绑定的另一个接口输入。它们不能互相代填。Native 后续 SDK请求复用响应 Token，也不等于 Own SIGN消费或 protocolTokenHex完成。

## 材料库存：文件还在，身份链不能拼接

| 资产／来源 | 位置 | 已证用途 | 当前限制 |
| --- | --- | --- | --- |
| Own Origin20 登录 | `T/20261203-140652-ajy__03p/`；DTO来源绑定 `A/actual20-normal-resume-20261203/a6/{ORIGIN-INPUTS,ENTRY-INPUTS,input-pins}.json` | accepted/ONLINE、InfoSync成功、21TLV、sessionDTO与其原 GUID/profile 仍在；必要 DTO子树已核 | 自身GUID/profile已用于a2/a3成功Fresh bootstrap；登录票据当前有效性仍UNKNOWN，非A2成功不证明type1票据被接受。整体capture旧unsupported项不等于必要DTO丢失；与run4 profile不同 |
| 其他已知 accepted登录 | `T/20261124-094010-4mbxfr34/`、`T/20261127-230826-8avs4h50/` | 已知成功 capture列表 | 不据同账号认定同设备；本轮未恢复或重新比对，不新增可复用会话结论 |
| Own Qimei缓存＋profile | `A/uin-notification-assembly-20261202/run4/{restore-input/,restore-input.json,execution/qimei/}`；来源 `A/qimei-restore-20261201/cache-preflight/a1/data/`；profile来源 `A/qimei-sdk-sign-vertical-20261201/a3/preowner/identity/own-device.json` | main/identity1/settings/RanMgr持久材料及合法 Source恢复基线保留 | profile与 Origin20不同；当前 TTL、机器／context绑定及是否自然刷新未验证。不能复制 GUID、合并身份或把 Origin20认证配给该缓存 |
| Own SDK已关闭基线 | `A/uin-notification-assembly-20261202/run4/execution/` 的请求、回包、认证明文、key28、qualification、postconfig SIGN等私有文件 | SDK安装、选材及 sameOwner SIGN阶段证据仍在 | Owner/runtime已 close、进程已退出，不能声称仍 resident；保存的 cache/Token证据不等于新 runtime可合法恢复的会话。run4 Normal细项债务未全采 |
| Native QQ／OneBot参考 | `A/onebot-observe-20261204/a2/{private-history-events/,newfamily-history-events/}`、`a5-analysis/`、`a6-live-key/` | 已保存 SDK收发、当前 key/selector私有快照；14请求及3非空回复离线认证；下一 device请求携带前一回复 Token | 不能拼入 Own。初期 capture未保存其 AES key，field3只是 device_random；actual26缺请求绑定 mode0 key/明文。后来 mode1当前 key不能补写早期 ShareKey事实；Native业务 SIGN消费未证 |
| Fresh第一次失败 | `A/fresh-bootstrap-composition-20261204/a1/execution/`；`T/20261204-130120-rkxgxldu/` | 两次自然 Qimei POST及 traceback/raw保留 | HttpSendRequestA失败；嵌套异常属性当时漏存，原错误码不可恢复，capture incomplete。main64B/RanMgr190B不是 server-issued证明；SDK/confirm/SIGN均未到 |
| Fresh诊断失败 | `A/fresh-bootstrap-composition-20261204/capture-fix/diagnostic-run/execution/`；`T/20261204-132245-vzymtfci/` | 两次自然 POST均报错；传播异常叶真实 error12029、发送标志、三个 Internet句柄关闭已保存；capture complete、failures0、unserialized0 | 另一被 Source处理的错误没有数值码，不补写。无成功 Qimei业务回包、无 SDK/confirm/SIGN。生成的缓存文件不是服务器发行材料；资源已清零 |

因此，“材料丢了”不是当前总解释。Origin20自身身份的 Fresh a2/a3 已完成非A2 bootstrap真实回包认证、12B材料安装、confirm与sameOwner SIGN消费；当前缺口是其后刷新交接、新材料消费及正常关闭。不能把 run4另一设备profile拼入这条身份链；没有证据证明必须重新扫码。

## 三类业务失败，不能混成同一原因

| 日期／范围 | 实际失败层 | 已知与未知 |
| --- | --- | --- |
| 2026-11-28/29 fresh nonA2 | 外层 SSO0；内层 SDK **1003**，Source标签“下游服务失败” | 有真实请求／关联回包，未安装／发布新材料，后续新材料 SIGN未到。具体下游原因 UNKNOWN；改单个 appid曾进入 wire但未解决，不能归因 SIGN、Qimei或扫码。证据：`A/own-fresh-nona2-sdk-noprofile-20261128/RESULT.json`、`A/own-fresh-nona2-sdk-hostappid-20261129/RESULT.json`、`A/SDK1003-STATUS-PROVENANCE-20261129.md` |
| 2026-12-03 actual26 A2 | 外层 SSO **-10003**；SDK验签／安装未到 | 与内层1003不同。Origin20同票据 InfoSync曾 SSO0，当前票据有效性仍 UNKNOWN；不能从“身份验证失败”自动推导过期或需要扫码。证据：`A/actual20-normal-resume-20261203/a6/actual-result.json`、原 capture与票据对照 |
| 2026-12-04 Fresh a1及capture-fix诊断 | Qimei WinInet **12029 / ERROR_INTERNET_CANNOT_CONNECT**（仅诊断传播叶有数值） | 失败在 Qimei发送阶段，尚未到 SDK。DNS/TCP可达不等于 HTTPS或业务成功；direct/proxy HEAD均未建立成功 HTTPS，代理 CONNECT200不算到源站。实际路由 UNKNOWN，不据此改 TLS／代理或再 POST。证据：上述两个 Fresh执行目录、`A/fresh-bootstrap-composition-20261204/connection-check/` |

这三类结果不能串成“同一算法错误”，也不能串成“重新扫码即可解决”。首次 Fresh丢失的错误属性与诊断日志修复分别保留，修好日志不算算法进展。

## 代码基线与当前候选

当前已交付代码提交为 **`5eaf068fa26bcd3fe8cd42dcf2d4147abed788c4`**，已正常推送到 `origin/codex/signature-material-b-20261120` 并核远端一致；main未改。包含本轮12个代码/测试/manifest文件及当时唯一文档，历史e8fe52f是前置基线。后续纯文档提交不改变此代码交付标识。

本轮已交付的 **12文件**（本文件文档另计）覆盖nonwait、有限FIFO及原批生命周期修复：

- `src/qq_nt_replica/primary_qimei_module_backend.py`
- `src/qq_nt_replica/primary_windows_qimei_composition.py`
- `src/qq_nt_replica/primary_authenticated_sdk_session.py`
- `src/qq_nt_replica/primary_device_request.py`
- `tests/test_primary_qimei_module_backend.py`
- `tests/test_primary_windows_qimei_composition.py`
- `tests/test_primary_authenticated_sdk_session.py`
- `tests/test_primary_device_request_capi.py`
- `tests/test_primary_normal_sdk_transport.py`
- `tests/test_primary_device_pending_transport.py`
- `source-manifest.json`
- `source-manifest.sha256`

候选只调用既有 `globals.config` 补 empty-AUX Source分支、用现行70字节（0x46）局部缓冲实现 empty-primary ret1/no caller write，并添加显式 nonwait（factory默认 wait保持；Fresh选 nonwait）。**没有新 SIGN算法；本轮实际证据见下方当前执行。**

原独立审查发现 **P1 ABBA锁环**：query持 settings锁进入 globals，而后台 globals.model持 globals锁再读 settings。`QIMEI-LOCK-ORDER-FIX/a1` 已将 flags/main/identity1 在 settings锁内一次快照，释放后才按需进入原 globals.config；其他 Source与当前IO语义保持。修前锁交错回归 FAIL，修后相关10项 MODEL检查 PASS，线程均退出；原审查者已复核 **approve**，本轮实际运行已越过该锁环；后续故障见当前执行。旧46项检查未覆盖该锁序，不能据其宣称集成通过。证据：`A/fresh-bootstrap-composition-20261204/nonwait-init/lock-order-fix/{before-fix-regression.log,after-fix-focused.log}`。

## 为什么反复，以及哪些方向已经停止

- 旧文档长期追加编年，旧 pending/NOT_RUN没有归并，已被实现或后续实际越过的门仍像当前待办；这导致重复查找、接线和恢复。
- 已完成组件的再次装配、重新恢复旧 Owner输入及本地工具修复，被过多描述为算法进展；应只把新的真实业务证据算作该范围进展。
- 登录身份、Qimei profile和 SDK Owner生命周期没有始终放在同一张事实表上；“各段都成功”不能替代同一合法身份／有效 runtime的因果链。
- 局部测试绿与独立静态审查不能替代集成证据；本轮曾漏掉的锁环说明并发风险检查不足；现已补针对检查并获复核，但46 PASS和修锁均不能当真实集成成功。
- PMHQ运行时 cache／映像／loader找指针、延长盲等、反复重启旧探针及连接基础设施旁支收益已不足，**这些方向停止，不得依据旧报告重启**；已有 Own缓存恢复基线作为证据保留，不再重做。

Root对范围收敛、事实归并和当前状态质量负责；不能把停滞归咎于用户、扫码或额度。本次只留下一个当前状态文档，旧报告承担可追溯证据职责。Claude Opus此前已拒绝本具体用途，须尊重该咨询边界；不宣称其参与本轮技术决策，也不通过改写请求规避其拒绝。

## 当前最小推进顺序（具体运行另行登记）

1. 锁序风险已修复，修前回归复现、修后10项相关检查及定向复核通过；复用这些证据，不重复修复或重跑无关基线。
2. 复用a2/a3的bootstrap安装、confirm及sameOwner消费证明。已修复“原批完成证明＝最近批索引”的错误；真实pending所有权检查保留，5项定向MODEL通过。a4未走到修复目标，实际业务影响仍未证明；不因本地绿而标完成。
3. 已核deadline为SDK阶段整体绝对截止，命中符合现有契约。已测刷新前置约154s，当前120s配置不足以覆盖这条实测路径；若扩大实验预算，须作为显式配置决定，不包装成算法修复。D78失败仍有五个候选子条件，先使既有失败诊断可区分，再考虑下一次有界复现，不改guard/重绑/重分配掩盖它。
4. 后续 Qimei结果是否自然更新 SDK metadata仍 UNKNOWN；protocolTokenHex、完整通知／刷新、secure/empty/mode1、过期／失败保旧、取消／迟到／部分发布及剩余 close债务保持未完成，按实际依赖处理。

**Goal 已由用户恢复为 ACTIVE。** 当前没有“必须扫码”的证据；若下一步确需扫码且用户仍不在，按已有指令暂停 Goal。旧 GO、网络预算、pin绑定和命令均不得自行恢复执行。
## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 每次网络实验仍需在本文件登记具体输入、目标、意图和有限范围；旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 当前执行

- 已有业务正例：Fresh a2及a3均完成自身Origin20身份的非A2 `SsoEstablishShareKey` seq1/device真实认证、12B材料安装、confirm与sameOwner SIGN消费；该阶段不再当待实现。两次整体仍FAILED，证据为 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a{2,3}/execution/` 及各自child-result的Capture指针。
- a3刷新初始N2：`SsoSecureA2Access` seq2/device/type1、seq3/online/type1。seq2在SIGN/drain后的第二次snapshot.validate因“原批须仍为最近批”被拒，原失败completion同错；刷新未send、无新receipt/安装，seq3未开始，remaining3。a3 normal.close同错、retained1，Owner/activation/core close未到；close_diag=not_present。本次未观察SDK join258；a2的正10000ms join258仍是另一个未解问题。两次原进程均已由父监督回收，不冒充Source正常关闭。
- 根因与候选：原snapshot已持有原batch/grant/node；正常后续批只替换最近索引，不会释放pending。`primary_device_request.py` SHA `47ee66e208e72ecf5cf7dbb54b9f4335d401ca76914d901d57434cd9f37aa5b6` 将原批完整完成证明与当前live条件分开，保留owner/runtime/epoch、service/idle、原grant/entry/frame/list及pending/map/callback/backing校验，不新增registry/receipt、不读已释放producer函数节点。Source独立只读核对未发现本局部实质缺陷，不能替代业务验收。
- 新行为检查：`LIFETIME-CHECK-RECOVERY/a1` 在上述Source及7项前后相同输入上，明确5个新增case **5 passed in0.65s，exit0**，监督总2.786s。含合法后续批、原批14个失败/归属subTest、grant=None、5个snapshot负例，以及SIGN→drain→原completion恰一次且tail保留。均为MODEL，不是实际Source回调闭环。证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/pending-batch-lifetime-fix/recovery-focused-20261204.{execution.json,stdout.log,stderr.log,resources.json}`；本次supervisor33372、pytest32384均退出，线程join断言通过。
- 历史检查边界：原“12项PASS”仅消息汇报，无完整原日志，reported/unverified；原3文件集中检查命令/returncode/完整日志缺失，UNKNOWN。PID17832已复用为ChatGPT（新birth16:32:18.890014Z），未处理；当前无该pytest命令，不倒填历史子进程清单。session8484是Root资源查询exit0，非pytest。P1锁修复、有限FIFO及私有close诊断的既有独立证据按原适用范围复用，不重跑整套。
- `NONWAIT-ACTUAL/a4` 唯一实测FAILED；runner等字节SHA `9320cf3999a7f32819d4d359de7248b1c588cec4c8222a0ce0065a4b15bc9148`，最终cfg `967814ac74cf3871587c7d92e9159eaff7711c74775f25e87422ee3a2cf0d2d5`，24输入pin。bootstrap仍认证/安装/消费成功，但刷新N2（seq2/device、seq3/online，均type1 SsoSecureA2Access）仅head/snapshot/binding真；调用normal.step_once前_live即FRESH_NORMAL_DEADLINE，两项started/completion_attempted均false、remaining2。failure里的receipt是bootstrap seq1，不是刷新回包；本次没有刷新send/reply/新安装/新消费，也未到目标第二次validate。
- a4时间按parent启动：Origin1.119s、bootstrap pending68.044s、receipt74.651s、SIGN proof92.207s、refresh batch153.844s、_live失败153.851s、close诊断164.160s。**600s global未耗尽，命中的是120s SDK deadline。** identity→pending47.723s、proof→batch61.637s内无更细计时，具体耗时UNKNOWN；不能据此盲目加时或推测卡在某函数。
- a4关闭已完成construction_setup_owned、sdk_threads_prepare、heartbeat_joined_cleanup；首个失败guest_callbacks：InputError('creator aliases/D78 backing changed')。Owner正常close返回未证，activation/core close未到，retained1。Capture事件41诊断saved；available真、closed/complete假、failures0/unserialized0。证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a4/execution/{parent-result,child-result}.private.json`、`T/20261204-163715-y_8j5z11/`（41事件）。session21893 exit1；父29720/子5972均不存在，父确认reap/handle关闭，任务后台资源0；Source逻辑债务未清零。
- a3/a4均未推进刷新业务，停止同路径自动实测；Opus原拒绝边界继续有效，不宣称其指挥了这两轮，也不包装新请求绕过边界。Goal完整范围保持ACTIVE，不缩成bootstrap成功。
- `SDK-DEADLINE-CONTRACT/a1` 预留 `/root/nonwait_a4_execute`（6.1Sol read-only）：仅核已有Fresh/Normal options/_live及a4 runner/cfg调用链，分清session与per-exchange绝对deadline契约，解释120s在哪产生/被复用；不得先加时、修代码或实际重跑。`D78-CLOSE-CAUSE/a1` 预留独立6.1Sol源码叶子：仅基于a4已存close诊断和首个creator-alias检查定位2–3个相关符号，报告合法变化与真实损坏的判据；只读、不扩大到全DLL仿真或新增证明机制。

- `SIGNATURE-CANDIDATE-GIT/a1` 预留6.1Sol deliver叶子：对当前已审12候选文件＋本唯一文档做必要diff/现有manifest一致性检查，复用限定MODEL/Source结论（不把a4FAILED说成集成PASS），定向正常提交并推送既有 `origin/codex/signature-material-b-20261120`；基准HEAD d168734，不merge/main/force/reset/stash/add-all，不入私有材料。根授权为用户此前要求维护404F0X/QQ与本轮必要交付；Source只读调查不改候选，Root在此Git操作终态前不写本文件。新事实后续原地合并，不为提交重复行为测试。

### 本轮只读结论（取代上面的调查预留）

- `SDK-DEADLINE-CONTRACT/a1` 完成：CLI与a4 runner仅一次计算 `min(global_deadline, now+sdk_timeout)`；Fresh保存为session/phase绝对截止，carrier与每次exchange都复用。现有120s覆盖Owner构造/Qimei/drain/confirm/SIGN/刷新，不逐exchange续期。global600未耗尽不能替代phase截止；无证据支持修改该语义。本轮不另做help/时钟基础设施工作。
- `D78-CLOSE-CAUSE/a1` 完成：`primary_creator_domain._validate_domain` 同一异常涵盖region身份、span offset、domain TLS值、runtime TLS base、runtime epoch地址五项。前置creator身份/线程/epoch/lease与域发布/未退休/services未关闭检查均已越过，故错误名不能直接证明Owner失效或region被替换。失败在`_creator_closing_context`恢复保存状态后激活TLS入口，guest callback尚未真正进入；事后finally保存状态不能补写失败瞬间值。
- a4无heartbeat角色；`heartbeat_joined_cleanup=completed`可能是无scheduler的直接返回，不能用作此前D78校验成功或改写backing的证据。原creator D78应在后续`crt_process_and_creator`/`_finish_domain`才退休，此阶段未到。普通free/unmap不因释放其他对象重建剩余region。原日志缺五个子判据/原域allocation和保存aliases的对应，**实际原因UNKNOWN**。
- 下一项可实施范围仅是使这个已复现的现有失败检查给出可区分的无敏感关系诊断，保留原失败与所有权语义；不新增guard、不自动修复/重绑、不把诊断改动算签名业务进展。新代码所有权和实际运行须另登记，当前没有a5 GO。

### 最新交付与当前责任

- `SIGNATURE-CANDIDATE-GIT/a1` 已完成：上述5eaf068正常commit/push，远端一致、交付时工作树干净、无未决Git进程。4项Source blob/manifest/sidecar匹配；CRLF-aware必要diff检查exit0（默认diff把CR识别为尾空白，实际空格/tab尾白0），未改Git配置。未重跑行为测试；5case MODEL限定及a4失败保留。
- 本轮实验设计缺陷：a4前未核阶段120s能否覆盖完整刷新前置，导致再次只取得已证bootstrap。不能把它归因全局600s耗尽或Source deadline错误。后续实验若沿用这条路径，SDK phase预算显式设480s（仍在global600s、parent720s内），理由为已测约154s前置，加两项真实网络处理与后续签名余量；这是有界实验配置取舍，不改现有phase截止语义，不保证成功，也不自动重跑。
- `D78-FAILURE-DIAGNOSTIC/a1` → `/root/nonwait_a4_execute`（6.1Sol implement）预留：仅拥有 `primary_creator_domain.py`、其既有creator-domain相关测试（仅必要预期更新）、相应manifest行/sidecar，以及私有 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/` 准备输入。针对a4已复现的五条件混合错误，使现有失败能区分失败子条件，使用既有异常/Capture通道，无原指针/材料输出；保留失败类型与短路读取/所有权语义，不新增guard、重绑、分配、registry、receipt或日志框架。只做必要既有定向检查，不新建镜像测试矩阵。actual-a5可等字节复用runner并准备SDK480/global600草稿，但**无运行GO、无最终pin、不得进程/网络**。源码变更静止后Root另决下一次一次性运行。
- `SIGNATURE-STATE-GIT/a1` → `/root/signature_candidate_git` 仅正常提交并推送本文件最新状态；新creator诊断候选由上方实现者独占，不加入此文档提交、不回滚。Root在文档Git终态前不改本文件，避免暂存竞态。
