# 签名工程：唯一当前状态

更新：2026-12-04。**Own bootstrap→confirm→sameOwner SIGN 已实证；整体 NOT_COMPLETE；Goal ACTIVE；a5真实刷新已越过第二次validate并发包/回包，外层SSO -10003拒绝；无新材料安装/消费。关闭明确runtime_tls_base不匹配，整体仍未完成。** 不使用“接近完成”百分比。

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

当前已交付代码提交为 **`ef7838149bb74bb5c8086714356f57647c5acc41`**，已正常推送到 `origin/codex/signature-material-b-20261120` 并核远端一致；main未改。前置5eaf068交付nonwait/FIFO/原批生命周期修复；ef78381仅追加D78失败原因细分及manifest，不宣称修复关闭。后续纯文档提交不改变此代码交付标识。

本轮已交付的 **13文件**（本文件文档另计）覆盖nonwait、有限FIFO、原批生命周期修复及D78失败诊断：

- `src/qq_nt_replica/primary_qimei_module_backend.py`
- `src/qq_nt_replica/primary_windows_qimei_composition.py`
- `src/qq_nt_replica/primary_authenticated_sdk_session.py`
- `src/qq_nt_replica/primary_device_request.py`
- `src/qq_nt_replica/primary_creator_domain.py`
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
2. 复用a2/a3的bootstrap安装、confirm及sameOwner消费证明。已修复“原批完成证明＝最近批索引”的错误；真实pending所有权检查保留，5项定向MODEL通过。a4未走到修复目标，其实际通过证据现见a5；该局部不等于新材料业务闭环，不因本地绿而标完成。
3. a5已证明原批生命周期修复在实际路径越过SIGN/drain后校验、完成请求/回包与原失败completion；当前最早材料断点是外层SSO -10003。只读核现有type1凭据与Origin20来源/peer映射；关闭则仅追已确定runtime_tls_base保存/恢复条件。无新事实不改协议/身份、不重跑或认定需QR。
4. 后续 Qimei结果是否自然更新 SDK metadata仍 UNKNOWN；protocolTokenHex、完整通知／刷新、secure/empty/mode1、过期／失败保旧、取消／迟到／部分发布及剩余 close债务保持未完成，按实际依赖处理。

**Goal 已由用户恢复为 ACTIVE。** 当前没有“必须扫码”的证据；若下一步确需扫码且用户仍不在，按已有指令暂停 Goal。旧 GO、网络预算、pin绑定和命令均不得自行恢复执行。
## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 每次网络实验仍需在本文件登记具体输入、目标、意图和有限范围；旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 当前执行与证据适用范围

### 已经完成及仍未证明

- Own Fresh a2/a3/a4均取得自身Origin20身份的非A2 `SsoEstablishShareKey` seq1/device真实认证回包、12B材料安装、confirm及sameOwner SIGN消费。a2是本轮新增业务证据；后两次重复该阶段不算刷新进展。证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a{2,3,4}/execution/` 及各child-result实际Capture指针。
- a3初始刷新N2：type1 `SsoSecureA2Access` seq2/device、seq3/online。seq2在SIGN/drain后第二次validate错误要求“原批仍为最近批”；原失败completion同错。刷新send/新receipt/安装0、remaining3，close同错保留retained1；OS父子均回收，不是正常Source关闭。该错误不能归因服务器/票据过期。
- 原批生命周期修复已随代码 `5eaf068` 交付：`primary_device_request.py` SHA `47ee66e208e72ecf5cf7dbb54b9f4335d401ca76914d901d57434cd9f37aa5b6` 将原batch/grant完整完成证明与当前live条件分开；Source独立只读未发现本局部缺陷。`LIFETIME-CHECK-RECOVERY/a1` 对7项前后相同输入执行5新增case **5 passed in0.65s / exit0**，含后续批正例、14原批失败/归属subTest、grant=None、5个snapshot负例与SIGN→drain→原completion恰一次/tail保留。日志 `A/fresh-bootstrap-composition-20261204/nonwait-init/pending-batch-lifetime-fix/recovery-focused-20261204.*`。此为MODEL，不是实际Source回调闭环；a4尚未走到目标第二次validate。
- 历史“12PASS”仅消息无完整原日志，reported/unverified；原3文件集中检查命令/returncode/日志缺失，UNKNOWN。旧PID17832已复用为ChatGPT（新birth16:32:18.890014Z），未处理；session8484只是Root资源查询exit0，非pytest。新5case监督33372/pytest32384退出且线程join断言通过；不倒填历史子进程清单。

### a4失败与正确的预算解释

- a4唯一实测FAILED：最终cfg `967814ac74cf3871587c7d92e9159eaff7711c74775f25e87422ee3a2cf0d2d5`。刷新N2同上，head/snapshot/binding真，但normal.step_once调用前_live即FRESH_NORMAL_DEADLINE，started/completion_attempted均false、remaining2。failure.receipt仍是bootstrap seq1；无刷新send/reply/新安装/新消费，也未验证修复后的第二次validate。
- 按parent启动计：Origin1.119s、bootstrap pending68.044s、receipt74.651s、SIGN proof92.207s、refresh batch153.844s、_live失败153.851s、close诊断164.160s。**global600未耗尽，命中SDK phase120s。** 现有CLI/runner一次计算min(global,now+sdk_timeout)，Fresh及carrier/exchange始终复用该绝对值，包含构造/Qimei/drain/confirm/SIGN/刷新，不逐项续期；命中符合现行契约，不是Source deadline错误。
- Root实验设计缺陷：a4运行前未核120s能否覆盖完整刷新前置，导致又只重复bootstrap。已测前置约154s，后续SDK phase显式选480s，为初始有限两项请求及后续签名留有界余量，global600/parent720保持；这是配置决定，不改deadline语义、不保证成功、不自动重跑。identity→pending47.723s、proof→batch61.637s内无细阶段计时，具体耗时UNKNOWN，不编造归因。
- a4关闭已完成construction_setup_owned、sdk_threads_prepare、heartbeat_joined_cleanup；guest_callbacks阶段激活creator TLS时抛 `InputError('creator aliases/D78 backing changed')`，callback尚未进入。无heartbeat角色，已完成阶段可能是无scheduler直接返回，不能证明此前D78校验/改写。Owner正常close未证，activation/core未到，retained1。Capture事件41诊断saved；available真、closed/complete假、failures0/unserialized0。证据 `actual-a4/execution/{parent-result,child-result}.private.json`、`T/20261204-163715-y_8j5z11/`（41事件）。session21893 exit1，parent29720/child5972均不存在且父确认reap/handle关闭，任务OS资源0；不清零逻辑债务。a2另有SDK secondary正10000ms join258，仍未解决。
- a3/a4均未推进刷新业务，停止自动重复同路径。Opus原拒绝边界继续有效，不宣称其指挥了这两轮或包装请求规避。Goal完整范围保持ACTIVE，不缩成bootstrap成功。

### 当前已交付诊断与检查缺口

- D78根因仍UNKNOWN：同一异常原覆盖region身份/span offset/domain TLS/runtime TLS base/runtime epoch地址五条件；前置creator身份/线程/epoch/lease及域发布/未退休/services未关闭均已过。`_creator_closing_context`先恢复保存state再激活TLS，finally后的快照不能补失败瞬间。原D78应在后续crt_process_and_creator/_finish_domain才退休，不能把此前释放/替换直接认作合法retirement。
- `/root/nonwait_a4_execute` 已完成并静止唯一诊断候选：`primary_creator_domain.py` SHA `1f01132e29b63f47519f8936938bb106c1f8b5cfbc27c98246f8f37c03ba24db`，相应manifest `11ca4b5228f8c9c32e6737625f68696a429bd0e1e17fe8b7e34caee66e4ca1b4`。10增2删，五条件仅按原顺序拆开，原InputError前缀/失败类型/短路读取/正常路径不变，追加具体失败条件名；无指针/材料输出，无新guard/重绑/分配/registry/receipt/日志机制。独立`D78-DIAGNOSTIC-DELTA/a1`核对与5eaf068谓词/对象读取/次序一致，无额外读取或正常路径改变；这是静态结论，非业务验收。
- 此诊断没有MODEL PASS：整文件pytest60s超时；随后2既有unittest首项60.501s未返、次项未开始，均not_pass，原因UNKNOWN，不是断言FAIL。日志 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/preparation-checks/creator-domain{,-focused}.*`；两轮原Popen已terminate/wait并关闭handle，后轮PID9356不存在，首轮未落PID缺单独复查，不补写。无第三轮检查，无测试文件修改。
- Git已交付代码5eaf068及文档dcdd29b，远端签名分支一致；前次交付工作树干净。随后ef78381已正常提交/推送诊断Source/manifest/sidecar三文件并核远端一致；目前只有Root本文件修改，未暂存。原4Source blob/manifest匹配及CRLF-aware必要diff检查exit0；未改Git配置、main或远端历史。后续纯文档HEAD不替代代码交付标识。

### a5：真实刷新回包，整体仍FAILED

- 本次唯一运行使用SDK phase480/global600/parent720；此前a4的120s是整体phase截止，预算配置改变不改Source语义、不逐请求续期、不自动重跑。runner SHA `4e8e30adb24dfdca68b6d1fa328aaaeaec5079b60b8241437e663657239dc5bd` 相比a4仅固定预算值120→480；最终cfg `5775209ac924a3d692b21a1a386a9da6ef16acfebfbc104aa3889fe8fa590c1a`，25pins含creator，Doc/HEAD dcdd29b及必要Origin20 DTO均绑定。
- 时间按parent启动：bootstrap receipt64.595s、sameOwner proof83.099s、初始batch151.546s、seq2 send168.107s/receive168.384s、失败168.590s、close诊断178.386s。初始N2同前，seq2/device/type1已越过`step_once→SIGN/drain→第二次validate`，实际发送并收到回复；不是到下一函数即记业务进展。
- seq2原失败completion产生**新receipt serial2/seq2**：outcome=dispatched、pending_consumed/operation_completed真，transport_success假。Fresh显示completion_unverified，这个显示不覆盖原receipt已记录的失败completion事实，也不是成功回包/安装。既有解码器对原Capture事件39离线解析得到 **外层SSO -10003**（encryption2、wire_sequence7291697、SsoSecureA2Access），不同于SDK内层1003。未验签/解析SDK业务/触cache，无新安装/新消费；seq3未开始，remaining2，不追tail。不能仅据-10003断言过期或要求扫码。
- 关闭具体失败为 `creator aliases/D78 backing changed: runtime_tls_base`：region身份/offset/domain TLS前三关系已过，后runtime epoch地址条件未读。guest_callbacks入口激活TLS未过，Owner正常close未证、activation/core未到、logicalretained1。新诊断没有放宽guard或重绑。
- 证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/execution/{parent-result,child-result}.private.json`、`reply39-outer-summary.private.json`；`T/20261204-170500-nfjioqwh/`44事件，close诊断事件44 saved、available真、closed/complete假、failures0/unserialized0。session39735 exit1；preGO719.164≥660，父17276/子15504均不存在且父确认reap/handle关闭，任务OS资源0。a5已终态，无后续运行GO。

### 最新归并：本轮无活跃运行或写入者

- 代码最新交付 **ef7838149bb74bb5c8086714356f57647c5acc41**，已正常推送并核远端签名分支一致；Source/manifest/sidecar三文件、单项hash/CRLF-aware检查通过，不涉及main/历史改写。此时仅Root本文件改动待提交，无后台Git操作。
- `TYPE1-ORIGIN-CONTRACT/a1` 已完成只读：a5 routing UIN与原DTO一致；machine=原GUID.hex；outer48=D2、inner18=TGT，请求可用原D2 key解密；store/project还原原TGT/D2/key，无重复投影；header DWORD **537376767=原profile.sub_app_id**（不是app_id1600001604）；payload等于seq2/device原pending.body，wire seq与回复匹配。未发现实际请求相对Origin20 DTO的具体映射/编码错误。encryption2回复走零key，不能说它实际验证了current-D2-key回包分支。experimental51728合法DTO与固定52230 SDK Source的服务器互操作资格、当前票据在原合法上下文中是否仍被接受、-10003具体原因均UNKNOWN；三字段匹配不等完整88h setter/原生issuer资格。
- `D78-TLS-RESTORE/a1` 已完成只读：_save_domain明确保存tls_base_address/tls_epoch_address为新dict；_creator_closing_context与_restore_domain逐项恢复，_safe_restore不改TLS aliases；不存在已证“close恢复循环漏列base”这一直接缺项。_creator_crt_context退出又以当时runtime覆盖保存state。a5尚缺 `保存state含base`、`保存base==原域base`、`恢复后base==保存base` 三关系，不能区分坏快照与恢复后覆盖，故暂无可指定代码行的修复证据。保留校验，不强设原域alias/重绑/重分配，不伪称已修复。
- 下一项高价值静态问题是**固定52230调用方对peer三字段来源及header DWORD角色的直接证据**。先复用既有A2/owner/Source材料；若已证则不重复调查，不为解释-10003猜改appid或票据。签名侧现有接口、a5实际请求/回包和最小失败复现均已具备，登录算法仍由另一负责人维护。
- 关闭方向仅在需要合法有界复现时，补上述三关系的现有失败诊断，定位快照保存者/覆盖者后才修复；不扩全CRT仿真，不为日志另起基础设施，不用本地模型或进程回收冒充正常退出。
- 当前所有本轮叶子已静止，a5终态后没有a6 GO；不自动重试、不要求扫码。Goal保持原完整范围ACTIVE；只有本文件描述当前状态，旧GO/报告仍是历史证据。
- `SIGNATURE-STATE-GIT/a2` → `/root/signature_candidate_git`：仅正常提交/推送本文件最新归并，父为ef78381；Root在其Git终态前不写本文件。Source与所有测试静止，不重复行为检查，不把诊断消息或收到拒绝回包当完成新材料闭环。
