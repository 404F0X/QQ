# 签名工程：唯一当前状态

更新：2026-12-05。**新Own登录→SDK回包认证→12B材料安装→同Owner后续SIGN消费已实证；整体NOT_COMPLETE。** 当前优先外层鉴权：a3原始SSO -10003回包实际含服务端文字“身份验证失败，请你重新登录。(s21)”，此前摘要遗漏，不能再说只有数字。它尚未证明哪份票据、应用绑定或SIGN错误，也不自动要求扫码。公共调用creator上下文修复167f3b4已交付、6项MODEL及独立审查通过；独立a2/a3主链通过、旧TLS/D78错误未再出现，关闭仍因身份正确但已逻辑关闭的receiver被producer访问而失败；正常Source close及AV根因未解。当前无实际进程或新扫码要求；独立诊断不补写原resident a5后半段，不使用“接近完成”百分比。

固定 Source 为 QQ **9.9.33-52230**。本工程负责签名、SDK材料及合法会话交接，不接管登录算法；历史登录 experimental51728/protocol12 与 Source52230 是不同实验轴，互操作资格不能混写。Own 指本方协议与复刻 runtime；Native 指原生 QQ 的参考观察。实际 Own 成功不等于 Tencent 原 DLL oracle、完整 SIGN 数学/逐位等价或任意业务服务器接受。

## 当前入口与阅读规则

**只有本文件说明 current state。** COORDINATION、原 HANDOFF、旧 reports、旧 GO、pins 和旧命令均为历史证据或导航，不得据此自动运行。后续协调结论也在本文件合并，不另造一套当前状态机或收据；历史细节查 Git、原始 evidence 和归档。

路径简写（均为本机私有 G 盘，不是发布资产或自动执行入口）：

- `R` = `G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119`
- `A` = `R/overall-signing-service`
- `T` = `R/trusted-local-captures`
- 原文原字节归档：[HISTORICAL 状态全文](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/state-before-consolidation-20261204/HISTORICAL-signature-state-before-consolidation-20261204.md)。其中旧 ACTIVE、pending、NOT_RUN、GO 只属于当时，不是当前待办或授权。

证据层严格区分：implemented 是代码存在；MODEL 是绑定输入下的受控检查；Own-real 是本方实际运行及真实回包；Native参考是原生程序观察。PASS 仅覆盖原报告绑定的输入、分支和环境。进程退出不等于 Source 正常 close，字段非空不等于有效材料，初次发包 SIGN 不等于消费新安装材料。

## 调试日志入口

公共 `run_authenticated_sdk_session.py` 必须传 `--trusted-capture-root`，本任务固定使用上面的私有 `T` 根；不是另开日志服务或依赖屏幕输出。每次运行新目录，实际目录从该次 `child-result.private.json` 的 `private_capture_directory` 取得。

| 文件／字段 | 调试用途及边界 |
| --- | --- |
| `events.jsonl` | 结构化事件逐条flush；用command、SDK sequence、receipt serial及runtime/Owner关联请求和完成。此次候选补原batch row的实际wire_sequence，未编码仍为null |
| `blob-*.bin` | 原始字节及对应长度/SHA引用，可离线重解码；不是完整TCP抓包 |
| `private-output.log` | Python及原Source fd输出，与结构化事件互补 |
| `python-stacks.private.log` | 当前诊断版本在Native前注册60秒间隔Python全线程栈转储，覆盖run及finally关闭；正常退出先取消timer再关文件。旧4026ef8的a5没有该文件，不能回补现场 |
| capture manifest／异常事件 | 保存采集available、closed、complete、unserialized与异常因果/堆栈；此次候选补独立status字段，不把SSO -10003与SDK 1003混成code=null。notes保留关闭失败瞬间三关系，不写原始指针 |

capture完整与业务成功分开判断；写盘失败/不支持对象如实影响采集状态，不用进程已退冒充正常close。原始TLV、密钥、收发及详细异常仅存私有G，不入Git或聊天。此处日志改动及既有轻量检查只证明可诊断性，不算新材料签名闭环进展。

## 已有能力与边界

| 能力 | 已有实现／现成入口 | 已证范围 | 未完成边界与证据 |
| --- | --- | --- | --- |
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime | implemented、MODEL；Own-real 已返回 SIGN，且成功基线证明后续 SIGN 与已安装 SDK材料、extra、digest、runtime 关联 | 不证明全 SIGN 数学等价或任意业务接受。证据：`A/qimei-sdk-sign-vertical-20261201/a5/{execution/,verification/offline-verification.private.json}` |
| Normal SDK 请求→认证→安装／发布→选材→sameOwner SIGN | [NormalSdkTransport.step_once](../src/qq_nt_replica/primary_normal_sdk_transport.py)；[FreshNormalSdkSession](../src/qq_nt_replica/primary_authenticated_sdk_session.py) 是已实现的认证来源组合入口 | 12月5日公共resident a5：全新Own登录、同一accepted物理连接、正常退休login core后current Fresh完成SsoEstablishShareKey真实匹配回包认证/验签解析、12B材料安装/选中、同Owner后续SIGN实际消费。此前cold/restore及12月4日Origin20各自基线仍保留；12月4日Fresh a5刷新曾外层SSO -10003 | 当前a5刷新send/receive未到、是否已安排unknown，proof后位置待查，关闭未证。新正例不覆盖四命令/secure/empty/mode1/全部通知/刷新。最新证据 `A/resident-sdk-actual-20261205/a5/execution/observed-summary.private.json`；历史 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/execution/` 等不冒充当前 |
| Own Qimei cold＋restore | [Qimei factory](../src/qq_nt_replica/primary_windows_qimei_composition.py)、[module backend](../src/qq_nt_replica/primary_qimei_module_backend.py)；原 producer/codec/Store/getter | Own-real cold carrier→解析→提交／持久化→getter/config→SDK key28；合法密文缓存恢复→SDK→SIGN 已分别取得限定独立资格 | 当前缓存 TTL、跨环境绑定未知；不能借另一 profile，也不能把首次配置复制或空文件当服务器发行。证据：cold a5、`A/qimei-restore-20261201/actual/a1/{ACTUAL-RESULT.md,execution/,verification/}` |
| UIN配置、通知、刷新 | `confirm_uin`、`request_device_refresh`、`drain`；[module_sync](../src/qq_nt_replica/primary_module_sync.py) 与 notification/worker 路径已经实现 | Own-real run4：baseline SDK成功，SAME_CONTEXT_NOOP→FULL_NOTIFY 配置及公开身份匹配，postconfig SIGN材料关系通过；部分 warm同值及通知 MODEL/实际阶段证据可复用 | run4 第二 exchange／刷新后最终 SIGN未到。run4 暴露的 module_sync worker绑定后来已实现并在 run5 越过，**不是待写功能**；完整 FULL_NOTIFY target-task、刷新新材料及最终 SIGN仍缺。证据：`A/uin-notification-assembly-20261202/run4/{actual-result.md,execution/,verification/}`、`run5/actual-result.md`、`run19-prep/actual-result.json`、`A/normal-source-warm-refresh-20261201/` |
| protocolTokenHex 与 Token角色 | 现有已装 wrapper 的异步 acquire/sign 包装是参考；不是新建接口的依据 | 静态参考可见 await、falsy/empty、UTF8→hex投影；SDK材料 cache→consumer→序列化路径已有 Own实现及有限实际证据 | protocolTokenHex 的固定 Native producer/consumer、Owner绑定、None/空/非法值尚未闭合；不能按名字等同其他 Token。证据：`A/{PROTOCOL-HEX-ORIGIN.md,PROTOCOL-HEX-PROXY-QUALIFICATION.md}` |
| close 与失败债务 | 原 Normal/Owner/Qimei worker/IO、activation/core close；失败保持 retained/debt，禁止伪清零 | 有 Own-real 正常 close、healthy pending close及 late no_pending有限正例；Qimei timer停止、join、IO债务保留已有实现／MODEL | 部分旧失败只能由进程回收；并发 inflight、全异常展开、逐 DLL卸载与所有 pending/node债务未全证。证据：`A/healthy-pending-close-20261201/a1/`、run4 actual-result、`A/actual20-normal-resume-20261203/a6/actual-result.json` |

Token角色必须保留：登录 d2/tgt/d2key/21TLV 是会话输入；Qimei main 是设备材料并在已证链进入 SDK key28；SDK响应 Token 是安装缓存材料；SIGN.extra 在限定基线与选中材料关联；SIGN.token 是调用上下文输出；protocolTokenHex 是尚未完成绑定的另一个接口输入。它们不能互相代填。Native 后续 SDK请求复用响应 Token，也不等于 Own SIGN消费或 protocolTokenHex完成。

## 材料库存：文件还在，身份链不能拼接

| 资产／来源 | 位置 | 已证用途 | 当前限制 |
| --- | --- | --- | --- |
| 最新Own resident a5登录 | `T/20261205-120052-lp2ua4p4/`；本次SDK-only绑定 `A/sdk-postproof-diagnostic-20261205/a1/` | 手机确认、ticket/registration accepted；同raw的SDK认证安装及后续SIGN消费已证。必要DTO/profile/GUID子树及blob完整一致，可构造独立SDK诊断输入 | 原进程已回收，不能称仍在线；票据现在是否有效须新真实回包判定。新连接不能证明resident刷新已修复，不直接安装旧SDK缓存 |
| Own Origin20 登录 | `T/20261203-140652-ajy__03p/`；DTO来源绑定 `A/actual20-normal-resume-20261203/a6/{ORIGIN-INPUTS,ENTRY-INPUTS,input-pins}.json` | accepted/ONLINE、InfoSync成功、21TLV、sessionDTO与其原 GUID/profile 仍在；必要 DTO子树已核 | 自身GUID/profile已用于a2/a3成功Fresh bootstrap；登录票据当前有效性仍UNKNOWN，非A2成功不证明type1票据被接受。整体capture旧unsupported项不等于必要DTO丢失；与run4 profile不同 |
| 其他已知 accepted登录 | `T/20261124-094010-4mbxfr34/`、`T/20261127-230826-8avs4h50/` | 已知成功 capture列表 | 不据同账号认定同设备；本轮未恢复或重新比对，不新增可复用会话结论 |
| Own Qimei缓存＋profile | `A/uin-notification-assembly-20261202/run4/{restore-input/,restore-input.json,execution/qimei/}`；来源 `A/qimei-restore-20261201/cache-preflight/a1/data/`；profile来源 `A/qimei-sdk-sign-vertical-20261201/a3/preowner/identity/own-device.json` | main/identity1/settings/RanMgr持久材料及合法 Source恢复基线保留 | profile与 Origin20不同；当前 TTL、机器／context绑定及是否自然刷新未验证。不能复制 GUID、合并身份或把 Origin20认证配给该缓存 |
| Own SDK已关闭基线 | `A/uin-notification-assembly-20261202/run4/execution/` 的请求、回包、认证明文、key28、qualification、postconfig SIGN等私有文件 | SDK安装、选材及 sameOwner SIGN阶段证据仍在 | Owner/runtime已 close、进程已退出，不能声称仍 resident；保存的 cache/Token证据不等于新 runtime可合法恢复的会话。run4 Normal细项债务未全采 |
| Native QQ／OneBot参考 | `A/onebot-observe-20261204/a2/{private-history-events/,newfamily-history-events/}`、`a5-analysis/`、`a6-live-key/` | 已保存 SDK收发、当前 key/selector私有快照；14请求及3非空回复离线认证；下一 device请求携带前一回复 Token | 不能拼入 Own。初期 capture未保存其 AES key，field3只是 device_random；actual26缺请求绑定 mode0 key/明文。后来 mode1当前 key不能补写早期 ShareKey事实；Native业务 SIGN消费未证 |
| Fresh第一次失败 | `A/fresh-bootstrap-composition-20261204/a1/execution/`；`T/20261204-130120-rkxgxldu/` | 两次自然 Qimei POST及 traceback/raw保留 | HttpSendRequestA失败；嵌套异常属性当时漏存，原错误码不可恢复，capture incomplete。main64B/RanMgr190B不是 server-issued证明；SDK/confirm/SIGN均未到 |
| Fresh诊断失败 | `A/fresh-bootstrap-composition-20261204/capture-fix/diagnostic-run/execution/`；`T/20261204-132245-vzymtfci/` | 两次自然 POST均报错；传播异常叶真实 error12029、发送标志、三个 Internet句柄关闭已保存；capture complete、failures0、unserialized0 | 另一被 Source处理的错误没有数值码，不补写。无成功 Qimei业务回包、无 SDK/confirm/SIGN。生成的缓存文件不是服务器发行材料；资源已清零 |

因此，“材料丢了”不是当前总解释。最新12月5日公共resident a5已在本轮新Own身份/同accepted连接完成12B SDK材料认证安装及后续同Owner SIGN消费；当前具体未知是proof之后_drain/条件刷新/返回/关闭哪一步未返回，未观测刷新收发和正常Source close。历史Origin20及run4各自保留资格，不拼设备/Owner，也不以旧扫码待办否定新成功。

## 三类业务失败，不能混成同一原因

| 日期／范围 | 实际失败层 | 已知与未知 |
| --- | --- | --- |
| 2026-11-28/29 fresh nonA2 | 外层 SSO0；内层 SDK **1003**，Source标签“下游服务失败” | 有真实请求／关联回包，未安装／发布新材料，后续新材料 SIGN未到。具体下游原因 UNKNOWN；改单个 appid曾进入 wire但未解决，不能归因 SIGN、Qimei或扫码。证据：`A/own-fresh-nona2-sdk-noprofile-20261128/RESULT.json`、`A/own-fresh-nona2-sdk-hostappid-20261129/RESULT.json`、`A/SDK1003-STATUS-PROVENANCE-20261129.md` |
| 2026-12-03 actual26 A2 | 外层 SSO **-10003**；SDK验签／安装未到 | 与内层1003不同。Origin20同票据 InfoSync曾 SSO0，当前票据有效性仍 UNKNOWN；不能从“身份验证失败”自动推导过期或需要扫码。证据：`A/actual20-normal-resume-20261203/a6/actual-result.json`、原 capture与票据对照 |
| 2026-12-04 Fresh a1及capture-fix诊断 | Qimei WinInet **12029 / ERROR_INTERNET_CANNOT_CONNECT**（仅诊断传播叶有数值） | 失败在 Qimei发送阶段，尚未到 SDK。DNS/TCP可达不等于 HTTPS或业务成功；direct/proxy HEAD均未建立成功 HTTPS，代理 CONNECT200不算到源站。实际路由 UNKNOWN，不据此改 TLS／代理或再 POST。证据：上述两个 Fresh执行目录、`A/fresh-bootstrap-composition-20261204/connection-check/` |

这三类结果不能串成“同一算法错误”，也不能串成“重新扫码即可解决”。首次 Fresh丢失的错误属性与诊断日志修复分别保留，修好日志不算算法进展。

## 代码基线与当前候选

当前功能源码交付commit为 **`1a41018c596bbe7055c95e327004b78409f663aa`**，正常push后原签名分支一致；它只在167f3b4之上增加两条receiver失败现场note及manifest绑定。**`167f3b442a46b808ba83dabd04a3122f134af54b`** 的4文件修复公共operation creator上下文，6MODEL及独立审查通过；新Own a2/a3均完成材料→SIGN主链，未再见原TLS/D78错误，但关闭未完成，不能声称全TLS或AV根因解决。前版9e7f4e2相对resident a5运行版本 **`4026ef820e620385dbaf134e30c43c5c647d0f32`** 的5文件增量仅补停滞取证。签名分支 `codex/signature-material-b-20261120`，main未改。7c2b895交付同accepted连接/core先后组合，b9b0ad8正式入库C活跃transport包装、reply key上下文及capture原子保存receipt，3908838移除逐推送命令白名单，4026ef8将resident登录SIGN本地预算45→120秒。SDK phase480/total600/parent720及原绝对截止保持；没有改SIGN数学或登录算法。resident a5刷新未到/安排unknown；独立a1/a2/a3刷新仍-10003，不冒充完整服务验收。本文最终状态更新单独交付，不改变上述Source输入。

前置已交付的 **13文件**（本文件文档另计）覆盖nonwait、有限FIFO、原批生命周期修复及D78失败诊断：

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

前置变更只调用既有 `globals.config` 补 empty-AUX Source分支、用现行70字节（0x46）局部缓冲实现 empty-primary ret1/no caller write，并添加显式 nonwait（factory默认 wait保持；Fresh选 nonwait）。**没有新 SIGN算法；本轮实际证据见下方当前执行。**

原独立审查发现 **P1 ABBA锁环**：query持 settings锁进入 globals，而后台 globals.model持 globals锁再读 settings。`QIMEI-LOCK-ORDER-FIX/a1` 已将 flags/main/identity1 在 settings锁内一次快照，释放后才按需进入原 globals.config；其他 Source与当前IO语义保持。修前锁交错回归 FAIL，修后相关10项 MODEL检查 PASS，线程均退出；原审查者已复核 **approve**，本轮实际运行已越过该锁环；后续故障见当前执行。旧46项检查未覆盖该锁序，不能据其宣称集成通过。证据：`A/fresh-bootstrap-composition-20261204/nonwait-init/lock-order-fix/{before-fix-regression.log,after-fix-focused.log}`。

## 为什么反复，以及哪些方向已经停止

- 旧文档长期追加编年，旧 pending/NOT_RUN没有归并，已被实现或后续实际越过的门仍像当前待办；这导致重复查找、接线和恢复。
- 已完成组件的再次装配、重新恢复旧 Owner输入及本地工具修复，被过多描述为算法进展；应只把新的真实业务证据算作该范围进展。
- 登录身份、Qimei profile和 SDK Owner生命周期没有始终放在同一张事实表上；“各段都成功”不能替代同一合法身份／有效 runtime的因果链。
- 局部测试绿与独立静态审查不能替代集成证据；本轮曾漏掉的锁环说明并发风险检查不足；现已补针对检查并获复核，但46 PASS和修锁均不能当真实集成成功。
- PMHQ运行时 cache／映像／loader找指针、延长盲等、反复重启旧探针及连接基础设施旁支收益已不足，**这些方向停止，不得依据旧报告重启**；已有 Own缓存恢复基线作为证据保留，不再重做。

Root对范围收敛、事实归并和当前状态质量负责；不能把停滞归咎于用户、扫码或额度。本次只留下一个当前状态文档，旧报告承担可追溯证据职责。Claude Opus此前已拒绝本具体用途，须尊重该咨询边界；不宣称其参与本轮技术决策，也不通过改写请求规避其拒绝。

## 当前下一步：a5真实材料链已通过，定位proof后的阻塞

1. 已实现/已证明的bootstrap、选材、SIG消费、锁序/原批生命周期及限定close不再重复装配。新交付只解决同一accepted连接的组合能力，MODEL与独立审查不能替代远端验收。
2. 公共脚本 `run_authenticated_sdk_session.py` 通过 `--qimei-worker-bridge <DLL Path>` 配对 `--connection-index <uint32>`选择Fresh，再配既有 `--trusted-capture-root`。DLL Path不是活worker，真实SDK Owner在current core内创建；非Fresh legacy及显式offline DTO脚本仍是各自原范围，不能冒充resident。
3. a5已用本轮新Own扫码/同一accepted物理连接，正常退休login core后完成current Fresh bootstrap匹配回包认证、安装及同Owner后续SIGN消费；此前首帧误配/逐命令白名单阻点已真实越过。该已证材料链不再重做；后续若需现场复现只补新阻点证据，不将新一轮基础复现计为算法进展。
4. a5最后记录为proof157，随后未见刷新收发/Source close或最终entry结果；parent720到期按原handle终止并回收，刷新NOT_REACHED、阻塞原因未知、正常关闭未证。当前无新网络/QR GO，先只读定位proof后的直接调用与既有证据缺口；完整目标仍NOT_COMPLETE，其他未决项保持。

## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 每次网络实验仍需在本文件登记具体输入、目标、意图和有限范围；旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 最新实际运行与当前断点

### 材料请求：刷新已实际收发，服务器拒绝仍未解决

- 本轮Fresh a2至a5均以Origin20自身profile完成非A2 bootstrap：真实SsoEstablishShareKey回包认证/解析、安装12B SDK材料、confirm及同一Owner后续SIGN消费。重复通过这段不再计刷新进展。
- a3暴露原batch仍存活却被“最近批索引”否决；已随5eaf068修复，保留原grant/node/Owner及live检查。5项定向MODEL在 `A/fresh-bootstrap-composition-20261204/nonwait-init/pending-batch-lifetime-fix/recovery-focused-20261204.*` 实际5 passed/0.65s。历史12PASS只有消息无日志，仍reported/unverified；旧三文件整体检查UNKNOWN。
- a4未走到该修复目标：SDK phase120s为一次绝对deadline，含构造/Qimei/drain/confirm/SIGN/刷新；在约153.851s命中，global600未耗尽。是Root预算设计错误，不是deadline代码错误。a5显式配置phase480/global600/parent720，没有逐请求续期或自动重试。
- a5初始N2：type1 SsoSecureA2Access seq2/device、seq3/online。seq2越过SIGN/drain后的第二次validate，约168.107s发送/168.384s接收，原失败completion产生新receipt serial2/seq2，pending_consumed与operation_completed真、transport_success假。Fresh completion_unverified不抹掉原失败completion事实。解码原事件39得到**外层SSO -10003**，encryption2、wire_sequence7291697；不是SDK内层1003。未到SDK认证/解析/cache，无新材料安装/消费；seq3未开始，remaining2，不追新tail。
- a5关闭在creator TLS激活失败：`creator aliases/D78 backing changed: runtime_tls_base`。先前region身份/offset/domain TLS关系通过，后runtime epoch地址未读；guest callback尚未进入，activation/core未到，retained1。不能把进程回收当正常Owner.close。
- 证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/execution/{parent-result,child-result}.private.json`、`reply39-outer-summary.private.json`；`T/20261204-170500-nfjioqwh/`44事件，available真、closed/complete假、failures0/unserialized0，事件44保存关闭诊断。原监督session39735 exit1；父17276/子15504已reap并确认不存在、handle关闭，任务OS资源0。a2/a3/a4也均已终态，不重跑。

### 凭据来源：接口已存在，不再重复造交接

- a5 routing UIN/GUID、outer48=D2、inner18=TGT、D2 key解密请求、原pending.body/seq均与Origin20一致；store/project未重投影。header DWORD537376767是profile.sub_app_id，不是app_id1600001604。encryption2回复不能证明current-D2-key回包分支。
- 固定52230已有直接证据：UpdateSignaureInfo RVA7375AE将R8/R9/第三范围写vec18/vec48/raw78(16B)，日志a2/d2/d2_key；key来自service+1F0，account参数在此仅日志，v40=B7C5B8 deep-copy并登记至Session+1A8 manager(1B4C8BC)。header DWORD来自Login.initConfig.appid十进制解析到MSF+2C8的uint32，非零使用、零用0x20067C69。证据 `A/type1-issuer-readiness/`、`R/cold12-signed-exchange-a1/fresh-options-producer/RESULT.md`、`A/sdk-type1-peer-origin/RESULT.md`，本轮复用已存固定Source证据，不重新机械追字段。
- 用户给定登录目录的registration_overlay/resident_run.py已有run_session(...,on_authenticated) RAM回调，签名CLI已有_login_phase一次接入，material/profile含票据、身份、app_id/sub_app_id；reconstruct_inputs是离线恢复，不是live证明。没有缺一个待写的签名交接API。
- UNKNOWN仍是实际上层issuer、experimental51728 DTO对固定52230的资格、选定service账户key/appid，以及登记manager与transport+38是否同一安装。registration_overlay的require_session+InfoSync ret0随后关闭连接不证明这些资格；CredentialBoundSession.online固定false也不是健康查询。所需是登录集成方沿现有回调提供同上下文来源绑定证据，不是让用户贴密钥；不猜改票据/appid、不据-10003断言过期或发QR。

### 关闭：空SDK缓存正例通过，带材料路径仍有历史失败

- D78只读定位：_save_domain确实保存TLS base/epoch新dict，_creator_closing_context与_restore_domain逐项恢复，_safe_restore不改aliases；未证实“恢复循环漏base”。_creator_crt_context退出会从当前runtime重存state，因此要在失败瞬间观察三关系，不能拿finally后值补写。
- 本轮primary_windows_threads.py只在原InputError增加三条bool note：保存state含base、保存base匹配原domain、恢复后base匹配保存base。原guard/失败类型/恢复/所有权保持，无重绑/分配/原始指针。轻量实际handler→嵌套异常组→原error_record→JSON读回通过；不是Native正常close通过。
- `A/creator-close-standalone-20261204/a1/` 已实际终态exit1：公共工厂等待材料时自然kind4 HttpSendRequestA失败，Owner未返回，Normal.close/晚到completion/目标Owner.close未到。identity1 decoded accepted，main走cold，不能声称QimeiRestoreMain成功。2 carrier-call/2 carrier-error/0 return，旧投影丢失数值，UNKNOWN且不能套用其他运行12029。构造回滚18阶段完成、registrar关闭/file pending0/retained CRT0/bridge unloaded，仅属回滚路径。
- a1共享Seconfig260B前后SHA同，QQProtect两值观测同、无写回；父27836/子12084均回收/handle关闭，无terminate，资源0。证据该目录 `execution/observed-summary.private.json` 及原child/parent/provenance，最终pins bb0ba61d85af867d7feb4cef8e5e30b3aab90a25aa27f2f76886ac0fb0f24146。已消费GO不可复用。
- 同方向第2候选 `A/creator-close-standalone-20261204/a2/` 已一次执行exit0：公共nonwait、新Owner/自然queue1→0/空SDK cache，Normal.close qualification=true，原序列晚到失败completion=no_pending且Owner前后健康；同creator线程Owner.close实际RETURNED，19cleanup completed/state closed/retained CRT0/file pending0/CRT closed/bridge unloaded，无关闭错误。实际metadata为空bytes长度0，不证明Qimei主材料或服务器成功。两条自然WinInet错误均HttpSendRequestA/12029，尝试发送真、成功假、远端未知，各3个Internet句柄已关闭；源异常数值/因果/notes经新日志实际保存。SDK wire/SIGN未进入，Seconfig前后SHA及QQProtect两值观测同。原session66823 exit0，父2396/子12824均reap并确认不存在，handle关闭，无terminate/资源0；不是OS回收冒充正常close。证据该目录execution/observed-summary.private.json及原child/parent/provenance。最终pins2208d7e2…56651绑定Source/Doc71b00f16…918c2/HEAD a73b617a。GO已消费；三关系失败未触发，a5 D78根因仍未知。

## 本轮日志变更与有效检查

本轮代码提交ee26ec6集中于原日志通道：trusted_login_capture.py补独立status；primary_authenticated_sdk_session.py补实际wire_sequence并将Qimei真实异常交原Capture.exception、保留metadata；primary_qimei_dispatch.py在原carrier-error附真实exception并保exception_type/原raise；primary_windows_threads.py补上述失败三关系notes。没有新logger服务、通用trace、guard、重试或业务算法替代。

- `LOGGER-STATUS-CORRELATION/a1`：嵌套真实NormalSdkTransportError(-10003)保status/code/notes，batch row区分SDKseq与wireseq/None，旧相关异常/FIFO行为，共 **4 passed in0.61s exit0**。完整原命令/输出/输入SHA在 `A/fresh-bootstrap-composition-20261204/nonwait-init/logger-focused-20261204.execution.json`，SHA bb4c60bdb1d3a4e19063ecceccb76d27619c7a991450236ee8e0e8a23cae9673，绝对执行时间unknown、不补造。
- `CREATOR-CLOSE-NONWAIT-PREP/a2`日志局部：2项既有dispatcher unittest通过；真实WinInetFailure经实际dispatcher→WindowsQimeiModuleIO.provenance→私有显式Sink→原Capture.exception→JSON读回通过，同一异常对象/数值/phase/flags/close_results/因果/notes保留。原命令/输出/输入绑定见a2的 `{dispatch-focused,explicit-carrier}.execution.json`。无Native/网络。
- `QIMEI-ERROR-SINK-CONTRACT/a1`发现公共Fresh原来会将BaseException记为$unserialized（此分支并不自动available=false）。`QIMEI-PUBLIC-ERROR-LOG/a1`已在原锁内显式调用既有异常编码器，原qimei事件仍保完整剩余metadata；None/capture不可用语义保持。真实公共入口读回 **1 passed in0.17s exit0**：数值/phase/notes/cause/metadata完整、unserialized0/available真。证据 `A/fresh-bootstrap-composition-20261204/nonwait-init/qimei-public-error-log-20261204.execution.json`，SHA f7bf289659baebfcc6b553f5b82e632353caa72fdf4a09ac5345bac1320cb247；复用原4项未重跑。
- 日志交付基线session SHA d756ae2441c40fbb6a1ae0b520435287b93a0b02030f53553d7d8e789e76db84；dispatch2a23f2534413420f02025b47f09ed73ebdeabcf62b431a89cdb5ba2de43e329d；WindowsThreads5efdd22ab92698c53a898cd041382f7b3e01e3492394747650c253cddf16d369；creator_domain保1f01132e29b63f47519f8936938bb106c1f8b5cfbc27c98246f8f37c03ba24db。manifest0585e81d83df572dd3a49926ccd160d72141b9608e5e13f2f07e48f410ea1d88/sidecar3abe896217412fcb3359657fcf2c31ea92d1e5e46a417a45fbb818dcaf3c9b47，相应行递次移交/更新，其他既有项保留。
- 原creator-domain重型检查两轮仍NOT_PASS/UNKNOWN：整文件pytest60s超时，后两case首项60.501s未返回/次项未开始，不是断言FAIL，原因未证；不跑第三轮。原日志 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/preparation-checks/creator-domain{,-focused}.*`。原Popen已terminate/wait/handle关闭，后轮PID9356不存在，首轮无单独落PID，不补写历史清单。新的轻量日志检查不冒充该Native行为通过。

## 本轮进一步取得的实际证据

- `CREATOR-SIGN-DRAIN/a1`：H/a3-sign-drain（H=A/creator-close-standalone-20261204），在a2同一合法Own恢复profile上只增加一次真实SIGN及drain，均RETURNED，自然N1→1/原head保留/健康及SDKcache空；Normal.close1→0/dispatched、晚到原head failure completion=no_pending，释放检查通过；Owner.close实际RETURNED，19cleanup全部完成、CRT/worker-domain retained0/file pending0/CRT closed/bridge unloaded。没有触发TLS guard，三关系notes未产生；这个前缀不足以复现a5，而且与Origin20不是同一profile，不能跨profile排除历史故障。
- 原session59323 exit0，父14104/子20412均reap/handle关闭并确认不存在，无terminate/OS资源0。两retired thread的native_still_active=true历史元数据与joined/handle_closed=true同时保留，不抹除也不单凭其认定存活。两自然Qimei错误均HttpSendRequestA/12029，各3个Internet handle关闭，Seconfig260B内容SHA及QQProtect两值前后同。SDK wire0，无新材料安装声明。
- 证据H/a3-sign-drain/execution/observed-summary.private.json（SHA70cbf89c889effb844e9b24465d6a526bab8e969ae0a00d6326c329271a29fe7）及原parent/child/provenance；最终pins62d93e8ae473053ffb7dbfafe6cc6e2aa3f333e191c7fe577ccdb6f2b6eb0619、Doc69a123f3b43022776fd5b706a35c1069411876841fbb5183ba688c0cde87613e、HEAD a73b617a。a2和本次GO均已消费，不自动再加阶段/重跑；任务OS资源0。

## 已核清的边界与停止重复项

- `TYPE1-UPPER-ISSUER/a1`：setter只定位到MSFService虚表；callers空不能证明无caller。initConfig公开Node descriptor→D4F6B2→D4F840读取外部可选字符串，不证明上层实际选值。issuer/账户key/appid资格继续UNKNOWN，不再重复字段映射或以-10003推断票据过期。
- `PROTOCOL-HEX-BOUNDARY/a1`：两份既有报告已足够，无新的固定52230 producer/consumer资格。第三方wrapper的truthy UTF8→hex、falsy空串、inflight和旧值fallback不能移植成Own合同。保留原目标，先缺版本/API/类型/Owner绑定，不新造Token接口。
- `SSO-SIGN-INPUT-BINDING/a1`：实际a5 event36/37逐字节证明最终command/body一致，wireseq7291697，包中reserve field24确实使用该次Normal.step_once生成的SIGN，子项1/2/3非空；不同于event33独立proof。未发现实际command/body错绑；字段非空不证明算法或服务器接受。
- `FIXED-SIGN-PROVIDER-INPUT/a1`：固定72C5FE→BA22B0的R9D来自原虚方法第五参低32，未被来源证据命名为SDKseq或wireseq。既有最终arg4-decimal-flow分析已证正常显式值流转signed32短字符串后返回指针在使用前覆盖，body复制独立，无已证材料/输出依赖，明确不支持加seq输入/改adapter；非全程序或服务端接受证明。报告P/replica-primary-sign-core-20261019/main96-fixed-primary-sso-signature-adapter-20261118/static-sequence-use/arg4-decimal-flow/FINAL-RESULT.json，SHA3fbe7fbb4ee186198ce65caa5204f86d40a62e244676b210729b21378348f2f3，四项相关IR/edges/live-ranges/receipt SHA匹配，未重复解码。当前_sign_body不调用五参数invoke_primary_entry，不能说arg4默认0或把adapter常数2当它。此方向停止猜修。
- `A5-TAIL-SEMANTICS/a1`：原seq3/online SecureA2Access在event35已存在，不是errorcompletion新建。event41 items是原冻结batch，不是剩余queue重新枚举；remaining2中未知新tail的命令/type/domain/产生时点未保存。不能推断Source转回NoA2或新增retry/无限追tail。

## 新交付：保留accepted连接，合法切换core

已证缺口：C._login_phase创建原transport（CLI:502），经L.run_session传入；L:153在InfoSync accepted后、:172关闭前同步调用on_authenticated。原C回调只存DTO，随后登录Owner/core/连接全关，再启动SDK新连接。此事实不是-10003原因证明，但当前组合无法验证同一accepted连接。

`RESIDENT-SDK-COMPOSITION/a1`拟回调内直接启动SDK，开发前发现真实隔离冲突而未编辑：signature_core.IsolatedCore.activate要求sys.modules无qq_nt_replica；历史login core仍活且不同current pins，已confirmUIN的登录Owner也不是Fresh coldUIN0 Owner。该方案已废止，不能删namespace、假online或借旧core绕开。

`RESIDENT-CORE-LIFETIME/a1`已给可实施Source合同：W.send/receive/close仅socket/clock/thread/buffer，heartbeat经Q冻结的本地codec，不依赖qq_nt_replica；policy_domain只临时patch登录runtime，返回还原；qr/glue关闭不销毁捕获material/profile。因此C可保有原rawtransport，L只借用，原登录清理正常结束后才激活current SDK core，无需两core共存或IPC。

**本轮实现行为约定 `RESIDENT-SDK-COMPOSITION/a2`（已完成并审查）**：

- 责任人`/root/nonwait_a4_execute`，6.1Sol implement。拥有C/run_authenticated_sdk_session.py现有组合、src/qq_nt_replica/primary_authenticated_sdk_session.py必要carrier注入接缝、相应聚焦CLI/session测试及Source manifest对应行/sidecar。CLI无既有测试时可新增一个针对真实跨阶段缺口的文件。保留他人修改；L、signature_core、Signer/Threads、RootDoc和Git不属写入范围。
- 顺序固定：C独占raw物理关闭责任→L借用facade→accepted回调仅捕获原material/profile→L正常释放借用/qr/glue与policy还原→登录observer/Owner/activation/core正常关闭→current Fresh独立cold-UIN0 Owner经同一raw完整frame exchange→SDK借用释放及SDK资源按原顺序收尾→C最终raw.close一次/stop guard。登录清理失败不进SDK，保原主因/异常组及Native retained/debt。
- Fresh仅加必要可选carrier注入并与新连接connector互斥，原默认流程/日志/有限FIFO保真；借用start验证真实accepted绑定/同线程/期限/未关闭，复用既有SSO编码，不重connect/startup/ping或失败改连。close只释放SDK视图；不改登录算法、appid/票据，不混Native身份或另device profile。
- 原raw掌管11累计额度/inflight/buffer/heartbeat，原样继承，不重置/绕过或另造counter；预算耗尽真实失败。SDK/global绝对期限按既有阶段规则一次算定，不逐请求续期；accepted前post-confirm登录期限不篡改。原socket网络许可持有至最终close，继续拒绝新DNS/socket/connect，不转connect_sdk。
- L无条件connection_closed通知/flags须按raw真实本地物理状态投影或明确为借用释放，不能fake online=True。原Sourcefd文本可保私有，但不能冒充已物理关闭。原material/profile身份不变；Owner与网络域释放责任明确。
- 必要轻量MODEL覆盖实际函数组合的同raw/frame、core先后激活、最终物理close一次且无connect/ping、原额度/heartbeat延续、deadline不续期、登录清理失败不进SDK、业务/cleanup异常并存及闭连通知保真。复用无关成功证据，不跑全套/重型Native。

本轮5文件已定向提交7c2b895af101bf81fdae3dd725ade2c160eb3d53，441增26删。全部源码写入者静止，9个去重MODEL通过，独立生命周期审查approve；本轮Root只写本文件。代码commit与Doc分开，正常push后核同名远端ref，禁止main/force/reset/stash/add-all/私有证据入库。

**没有当前Native/登录/扫码/SDK网络GO。** 当前完成标准是可审阅候选与轻量检查；真实验证另需绑定当前输入，证明同一物理连接跨登录清理后可交换、current Fresh正常运行/关闭并保存原始服务器状态。MODEL不证明-10003解决、跨build资格或远端接受。确需新扫码且用户仍不在时，按其既有指令暂停Goal，不提前生成二维码。

Goal完整范围未缩减，验收NOT_COMPLETE；运行状态由Goal接口管理，本轮代码/检查/Git交付完成后依用户条件暂停、等待可扫码再恢复。以上正常close正例不替代SDK刷新新材料/后续消费、protocolTokenHex、通知/失败/取消等剩余验收。Claude此前拒绝边界保持，本轮由Codex按真实Source协调，不重复请求或改顾问规避。
- `RESIDENT-SDK-COMPOSITION/a2` 入口范围澄清：公共run以qimei_worker非None（既有要求配对connection_index）进入Fresh；此路径一律resident，包括own_bootstrap_factory覆盖时也传connector=None及同accepted carrier，不支持则原TypeError失败，不因override兼容静默另连。qimei_worker=None的非Fresh legacy及明确offline DTO脚本保留原范围，不称resident。此澄清不增兼容开关/回退策略。

- `RESIDENT-SDK-COMPOSITION/a2` 候选已静止，9个不同聚焦MODEL case有效通过：resident实际C.run/_login_phase与L.Transport.exchange组合6项、原guard/default相关及Fresh注入共计9项去重。首命令缺PYTHONPATH收集失败、注入fixture的Normal.close未委托失败均原样保留；只按真实Normal.close合同修fixture后exec834d94两Fresh项通过0.31s/exit0，其他原成功按相关输入增量复用。完整原命令/输出/退出码/输入SHA见B/resident-sdk-composition-20261204.execution.json（B=A/fresh-bootstrap-composition-20261204/nonwait-init），SHA87dcd1a0501076c6909a9de3b7c08e5517b16033130c4880ef4eecbb8d46aef3。无Native/网络/QR，进程全部终态/资源0，write_quiesced=true。
- 最终CLI SHA4804712293549d9c04a0425824d35aa0805e335a97f1b5c033f60ce0ccbc5577；session76112c1b00d8aa546b91ab223c835b794a9f89f38651b30afec8149bfa7421e6；报告聚焦tests SHA b0a41aded878986451bbe2a6a79353958eb8eae67409e92f8afe2abe8656beac；manifest85dc1ddf9d1d4be1b88c609e275186d075c9ac351dcbab465a2104a424c70a03/sidecar4418e90cd22e5b3ea7e3dee8dfb4f839290b9990d770186ec94cfafde2334291，仅session行更新，逆替换回原0585精确一致。CLI原无manifest项未扩表，dispatch2a23/Threads5efd/creator1f01/capture424d保持原SHA。
- `RESIDENT-SDK-LIFETIME-REVIEW/a1` 独立审查派发预留，6.1Sol workflow_review，只读冻结候选：以上CLI/session/相关聚焦测试/manifest，以实际Git变更清单核文件范围和精确输入。按原a2合同检查连接身份/两个core先后/借用关闭/真实物理close/原11及inflight-heartbeat-buffer/deadline/无新connect-ping-fallback/异常与清理债务/闭连通知及lazy import，不把作者总结或MODEL当真实Native接受。Source/测试/manifest在verdict前冻结，审查不改实现/测试/RootDoc/Git，不重跑原检查、不Native/网络/QR；有实质缺陷只返可定位发现，Root交原实现者集中修复，最多两轮后重规划。审查通过后Git交付，再按真实扫码需要执行用户已有暂停条件。
- `RESIDENT-SDK-LIFETIME-REVIEW/a1` 独立workflow_review（/root/resident_sdk_review，6.1Sol）已approve：冻结CLI/session/test/manifest/sidecar匹配，未发现阻断性缺陷；按实际代码核同raw/先退休login core/current cold Owner/无新connect-ping/原11-inflight-heartbeat-buffer/deadline/闭连投影/原异常组及债务，复用9个MODEL原证据，无重复检查或Native/网络/QR。有效测试确切路径tests/test_primary_authenticated_sdk_session.py，SHA b0a41aded878986451bbe2a6a79353958eb8eae67409e92f8afe2abe8656beac。
- 实际入口已核：qimei_worker是--qimei-worker-bridge提供的DLL Path，不是存活Native worker；配对--connection-index显式uint32。真worker/Owner在current SDK core内创建，故无需dummy mode selector或延迟factory。可用现有公共CLI；真实a5曾用A/qimei-canonical-assembly-20261201/native-helpers/qimei/primary_worker_bridge.dll及index1，下一次须绑当前DLL/sidecar，不复用旧pins/Owner/offline脚本冒充resident。
- 当前公开Fresh真实验证确需新扫码：run必经_login_phase新建transport；L.run_session新QrAttempt、无条件prepare_fetch/QR_ISSUED再等手机确认，没有免扫码resume/导入其他live accepted transport分支；本任务旧socket均已闭。用户此前“暂时离开，需要扫码时暂停goal”条件在代码/检查/交付就绪后适用，不提前发码。
- `RESIDENT-SDK-GIT/a1` → `/root/signature_logger_git`（6.1Sol workflow_deliver）：5文件已提交7c2b895af101bf81fdae3dd725ade2c160eb3d53，冻结hash/manifest单行与CRLF-aware检查符合合同，当前仅本Doc未提交、index空、无范围外修改。Root已同步本文件并静止，剩余授权仅定向提交此Doc、正常push全部至原签名分支、核远端ref和工作树；不重跑检查/Native/QR或改Source。不main/force/reset/stash/add-all/私有证据。此Git授权不是网络或扫码GO。

## 2026-12-05 用户可扫码：resident实际验证准备

- 用户已表示“可以扫码”，解除此前等扫码的停止条件，授权继续现有完整目标；Goal接口尚显示paused，现工具无resume方法，不重建/缩小原Goal。以用户本次继续授权推进实际验证。
- `RESIDENT-ACTUAL/a1` 准备派发：6.1Sol workflow_implement，私有范围A/resident-sdk-actual-20261205/a1/及本次T新capture；只读核现分支/HEAD（预期52e21e9、代码7c2b895）、CLI/session/manifest与已审查输入、真实DLL/sidecar及现有合法Own登录入口参数。复用既有资料，不跑测试/全树hash/过时offline resume；不改Source/测试/manifest/Git/本Doc，不接管登录算法。
- 立即给Root完整公共CLI argv、当前必要绑定及预算，Root登记具体一次GO即启动新QR；此时只准备不发码/网络/Native。目标同一accepted连接跨合法core清理后完成Fresh材料认证/安装/刷新/后续SIGN实际消费，保原11累计/绝对deadline/失败语义。共享注册表仍仅原QQProtect两值、Seconfig写/NetBIOS RESET false；不动用户QQ/OneBot/代理/TLS/hosts，原始材料只私有G。扫码图片出现时立刻给精确本地路径，Root直接贴图，避免只依赖窗口。
- `RESIDENT-QR-DISPLAY/a1` 只读并行预留6.1Sol research：仅核当前公共CLI/observer/capture的QR输出字段及原始PNG路径，给Root最快贴图入口；不生成码、不网络/Native、不改文件/Source/Doc/Git，不解析其他凭据。与执行者共享结论，避免窗口不可见或等到终态才取码。
- `RESIDENT-ACTUAL/a1` 预检发现当前公共run仍硬限sdk_timeout<=120，480在登录前AUTH_TIMEOUT_RANGE；实际未启动任何Native/网络/二维码。完整argv已定位，Source/DLL绑定正常，只有RootDoc变更。不得静默退回不足的120。
- `SDK-PUBLIC-BUDGET/a1` 交同一执行者最小扩写权：仅C/run_authenticated_sdk_session.py SDK timeout单一上限由120改600（为已选phase480留足，同本次global600有限预算）；其余timeout范围、默认值与既有min(global_deadline, now+sdk_timeout)绝对截止语义不变，不添加sdk<=total的新约束/重试/逐项续期。必要既有测试文件仅补480可进入实际MODEL流程、>600在网络前拒绝的两项相关检查，原成功无关检查复用；CLI原无manifest项不扩表、不改session/其他Source。执行者修改/检查静止后先回报真实hash/结果，Root再处理Git与本次最终输入；仍无Native/QR GO。
- `RESIDENT-QR-DISPLAY/a1` 允许补读直接实际L/registration_overlay/resident_run.py二维码通知片段，因前wrapper文件不含字段，这是原问题必要扩读；不扩其他源码/写入/网络。

### RESIDENT-ACTUAL/a1：2026-12-05 一次真实扫码/SDK验证GO

- SDK预算修复已静止：公共SDK cap仅120→600，默认及原绝对min截止不变；两定向MODEL实际2passed/0.42s（480可执行、601网络前拒绝），证据A/resident-sdk-actual-20261205/a1/sdk-budget.execution.json。CLI SHA681112e0ec082bb24ec3ed0b4407077415f5cccdd829c81a09f1d436999998fa；test7cd69686a581523ebc1989b83de27bc3301962bb4bec992b13d2f7ce8cccfabb，其他Source/manifest不变。当前HEAD52e21e9，dirty仅上述CLI/test及本Doc；运行前私有最终pins须如实绑定dirty源码，不假称旧7c全一致。
- 执行者/root/resident_actual_execute，授权仅一次运行已准备a1/supervise.py所持原Popen公共CLI argv（精确文本见a1/launch.json，SHAf4c956f460b353420e9ef1ffc53da9c578bfc7b5de1e670543fb3ca0c83df6dc）；ENTRY-INPUTS SHA75318964eba171b94e6fbb92527bee48868993679c006aa5e52f92b36df55694。核心命令为C:/Python314/python.exe C/run_authenticated_sdk_session.py --run --inputs 本次ENTRY-INPUTS.json --login-root L --bridge P/replica-primary-sign-core-20261019/signature-device-records-r916-build-a1/primary_caller_bridge.dll --worker-bridge P/replica-primary-sign-core-20261019/signature-windows-worker-bridge-r1046-a1/build/primary_worker_bridge.dll --storage-root 本次owned-normal-runtime --loader-profile 10.0.26100.9974 --timeout 600 --sdk-timeout 480 --qimei-worker-bridge A/qimei-canonical-assembly-20261201/native-helpers/qimei/primary_worker_bridge.dll --connection-index 1 --qr-timing-events 本次execution/qr-timing.jsonl --trusted-capture-root T。
- 本次全新Own QR/会话/profile，不用Origin20 DTO、旧Owner、他设备Qimei或Native OneBot。允许本次公共NetworkDomain已绑定登录QR/WTLogin/InfoSync端点及其原协议操作；accepted后同raw连接供SDK有限流程，不允许另connect SDK。Qimei仅Source原有https://snowflake.qq.com:443/ola/v2自然POST；保原11累计/inflight/heartbeat/buffer，不重置、不逐请求续期、不自动重跑。
- 目的为实际证同一连接跨正常login core清理后current Fresh SDK认证/安装/confirm/后续SIGN消费及有限刷新；失败照实保完整原始回包/错误/status/notes，不把空值/非空输出/进程回收当成功。源码/测试/manifest/本Doc在本次终态前冻结，所有原始数据仅本次私有G；Source/关键DLL不符即停止不猜修。
- 全局600s、SDK phase480s、父监督720s；父为终止监督触发非Native close硬期限，必要terminate/reap另耗时。按原Popen handle/PID/birth/image持有到确认退出；正常Owner close/retained-debt与OS资源分开。借用依赖至正常关闭，失败保债务；只处理本任务进程不触用户QQ/OneBot。
- QQProtect仅既有HKCU两值installFlag读/创建覆盖、installStatus删；Seconfig写/NetBIOS RESET false，不改代理/TLS/hosts，不reg import/共享文件写回。QimeiDLL/各sidecar已匹配已用能力；Source INPUTS仅95必要路径闭包增量重绑，不混旧业务材料。
- fetch.accepted生成时立即以真实image原始bytes校验length/SHA并复制本次qr.png给Root贴图，不能等终态或只依赖GUI；不重新编码/伪造二维码。用户确认后继续同一原进程；若过期/网络失败先报告，不擅自换码或重启。此GO已含用户“可以扫码”授权，不再重复索要许可。

### RESIDENT-ACTUAL/a1 已终态：原连接交接通过，首先收到异步推送

- 本次真实QR已由用户手机确认；capture T/20261205-084749-hgja5p9z，event71 registration.accepted、74 resident handoff；login.cleanup.end在22762.631654仅在observer/Owner/activation/core全正常返回后写。随后current Fresh启动，同一raw发送event98/接收event101，connect_attempts=1，未另连SDK。这是本轮新增Own-real交接证据，不等于材料闭环完成。
- 实际首先收到的232B帧outer version12/encryption1；本地primary_source_cold12_reply.py:111抛InputError(type1 current snapshot and received routing required)。离线以本次真实accepted D2 key／实际routing诊断解密，得到SSO0、命令trpc.msg.register_proxy.RegisterProxy.PushParams、wireseq2415919109；已发bootstrap是SsoEstablishShareKey、wireseq2091139，二者不匹配。该SSO0只属推送，bootstrap状态仍UNKNOWN，不能记服务端接受／拒绝。失败阶段fresh_normal_bootstrap_exchange，SDKseq1失败receipt consumed/operation_completed真、transport_success假，无认证安装/confirm/proof/刷新。
- session49336自然exit1，父27132/子32760均reap/handle关闭且确认不存在，无terminate，原QR观察器退出，任务OS0。Fresh close按实际异常路径均返回（没有额外close异常组），无19项细粒度关闭遥测，不冒称此前场景的19项证明。raw最终closed真/close_unknown假。两Qimei自然HttpSendRequestA/12029，各3handle已关；共享Seconfig/registry没有单独前后快照，不能声称不变。
- 证据A/resident-sdk-actual-20261205/a1/execution/observed-summary.private.json，SHA944e3045fe5f6a906bb6c14974dbb3747ff1fbb49c9ef952cfbaf4fc008e1686；104事件available/closed真、failures0，但unserialized44，complete=false，不能抹除。最终Source/DLL绑定逐项未变，Source/test写者静止，无重跑。
- `RESIDENT-REPLY-ROUTING/a1` → /root/resident_actual_execute（6.1Sol implement，先事实就绪）：只核CLI borrowed carrier→现有回复decoder的current snapshot/received routing实际缺参及现有默认路径提供方式，最多三个直接函数+本次actual packet/accepted material必需子树。允许私有a1/analysis保存现有codec离线解码脚本/结果，必须同次会话真实key/实际收到的路由字段，不能用expected请求字段伪造received、默认key或伪造来源。可先诊断性解密outer并严格分开SDK认证/材料安装证明；不新Native/网络/二维码、不更改Repo Source直至定位具体合同/最小修复范围。并只汇总44个unsupported的label/type分布及必要材料子树是否实际齐全，不另建logger或改无关字段。
- 该离线定位已完成：Fresh已构造真实request/reply peer，非Type1请求却同时省去reply key；Normal也拒绝非Type1携带该pair，须分离请求编码模式与回复key选择。仅补key仍不足：全decoder拒绝推送47B extension有限域，当前raw.exchange还将首个非heartbeat帧作为回复。必要uin/tgt72B/d288B/d2key16B齐全且blob绑定匹配；44unsupported已分类，无需以扩logger为前置。私有a1/analysis/RESULT.md、routing-summary.private.json（SHA747a9e0ed9f8fb1d5b82f32a8680914765b48ebb17af2fb646e18162bd0331cc）记录证据；仓库未改、资源0。

### 当前离线合同与所有权

- `RESIDENT-STREAM-CONTRACT/a1` 预留给/root/resident_actual_execute（继续6.1Sol high）：只读C/L现有raw.exchange直接收帧／buffer／heartbeat／预算／绝对deadline路径，查是否有无需重发即可继续收帧的接口及现成关联规则；检查本次capture是否已保存后续帧或同TCP chunk余部。私有a1/analysis可写必要离线脚本/结果；不改Repo/L/Doc/Git、不Native/网络/新QR、不重发／重连／造响应／预设ACK。回报最小具体边界与证据，不能只给抽象重构建议。
- `RESIDENT-PUSH-CONTRACT/a1` 预留给/root/resident_qr_display（6.1Sol high research）：只读C/L及已知固定Source参考中PushParams字面量、现有通知／ACK入口和47B extension解码限制；先有界检索已知文件，证据不足明确unknown，不扩全盘扫描。图谱已知C@291d6b6未覆盖本轮模块且L不在覆盖内，相关未知采用有界源搜索、不刷新索引。需要明确推送是否必须ACK、现成处理能否复用及匹配reply的合法header解析入口；不写任何文件/Source/Doc/Git、不Native/网络/新QR，不把诊断header当SDK认证。
- 两项调查输入为本次终态capture、当前dirty cap CLI及原session/manifest；源码无新增写者。收到合同证据后再授权单一实现者做集中最小修复，未授予实现／外部操作GO。
- `RESIDENT-DEMUX-DESIGN/a1` 预留6.1Sol high workflow_architect：只读上述两叶证据及必要直接方法，确定reply解密上下文／严格header路由筛选／push保留与未知ACK／单次exchange内原_receive和deadline／C与L最小接口边界。避免重复两叶检索、整套codec/transport重写、静默丢推送、任意ACK、借expected伪造received、重发或重连；固定Source未知保持unknown。交可实施接口与最小行为验收，不能将诊断解析提升为SDK业务认证；无文件写入/Native/网络/QR/Git。Root保留实际派发及唯一Doc写权。
- 两项事实调查已终态：STREAM确认L/envelope.py:103 exchange需最小显式选择／保留接口，复用W/candidate.py:122原_receive；当前C无法在原inflight内续收。SDK发包后只采到该232B推送，无partial/chunk余部／后续帧，真实bootstrap回包无法离线恢复，kernel是否曾有余帧UNKNOWN。证据私有analysis/STREAM-CONTRACT.md、stream-summary.private.json（SHAb6efdd2d8800bd4defbd9ecfb68b0907b88f18b07ea2aa9c7b3efa000ba58d26）。PUSH确认C/L只见允许命令表，ACK/handler仍UNKNOWN；旧宽松codec不能作可信筛选。严格cold12在extension后还有payload/compression未校验，未来header视图只能用于关联，匹配后仍需完整原decoder及SDK认证。两叶无Repo/L修改、无Native/网络、资源0；等待设计契约收敛后再授实现权。
- 设计收敛与所有权决定：L是非Git冻结snapshot，保持只读，不以私有L修改或单独patch充当交付。C新增实际源文件resident_sdk_transport.py（顶层避免SDK包preimport），正式接管活跃resident_transport包装层，直接继承原W.FiniteTcpTransport、保原capture wrapper；W/Q/socket/codec/Envelope仍复用L，不复制底层、不monkeypatch。CLI在resident组合显式选择C工厂；L.run_session仍使用传入borrowedtransport，登录算法不改。该选择取代前述“必须改L”的文件归属建议；同次exchange内的最小selector/sink接口结论不变。
- `RESIDENT-DEMUX-IMPLEMENT/a1` 预留/root/resident_actual_execute（6.1Sol high implement）单一源码写者：C新顶层resident_sdk_transport.py、run_authenticated_sdk_session.py、src/qq_nt_replica/{primary_source_cold12_reply.py,primary_normal_sdk_transport.py,primary_authenticated_sdk_session.py}、对应必要既有/新聚焦测试及manifest对应行/sidecar；私有a1/analysis与checks证据。保留当前cap补丁及其他人修改；不写L/RootDoc/Git、无Native/网络/QR。typed reply上下文与request mode分开；严格header视图只做真实command+uint32 seq关联，匹配后仍原完整decoder/SDK认证；仅PushParams同步保留为pending_unhandled/ack_unknown后续收，其他mismatch保存后失败。不猜ACK、不静默丢帧、不新增任意frame cap/内存队列；原单send/累计11/inflight/heartbeat/MAX_FRAME/绝对deadline保持。sink须确认既有capture同步write+flush成功，非仅调用吞错observe，不宣称fsync。能力不足真实失败不兼容降级；必要调用方集中更新，若既有非resident路径需接口调整先核直接合同、保持其原成功行为。仅运行三组必要MODEL行为检查；资源结束确认，静止后给diff/输入SHA/证据/未知，最多两轮实质返工后重规划。
- 该实现已实际编辑C包装层、strict header、Normal/Fresh与CLI绑定；发现capture.record本身无锁、无receipt且wire写者不走Fresh锁，before+1无法作为并发保存证明。Root批准同合同最小扩写C/trusted_login_capture.py及其必要测试：record序号分配/encode/write/flush/observed和close共用RLock，成功返回真实event index/path receipt，失败保持available=false并返回None；原调用者忽略return的行为保持。Fresh sink凭该真实receipt确认，不用私有锁冒充全局原子性、不新logger。顶层module/CLI/capture只按现INPUTS必要闭包绑定，不擅扩src manifest惯例；src变更对应manifest行仍需更新。此为关键写入确认的必要接口调整，无Native/网络/QR授权。
- `RESIDENT-DEMUX-IMPLEMENT/a1` 候选已静止：10个源码/测试/manifest文件，精确清单及SHA为私有a1/checks/candidate.json（SHA669d827e54e4038c7f883d8b643d7d42fd6f1967ac07e1ab5fd68e23987f4d63），HEAD仍52e21e9；RootDoc另计。实际31个不同MODEL通过，完整命令/输出/逐检查输入在checks/execution.json（SHA18e7463c9c77dc69a2c01dd19d30edf84c7b6345b2af69aa76f9fafaa8856e38）；一次类名误写0collected、manifest断言未写入失败及既有CRLF普通diff误报均保留，修后对应命令/CRLF-aware检查成功。无Native/网络/QR，所有进程终态、两线程joined、资源0。MODEL不证明真实bootstrap接受，ACK仍unknown。
- `RESIDENT-DEMUX-REVIEW/a1` 预留独立6.1Sol high workflow_review：只读上述冻结10文件、原diff/必要L只读接口及原检查证据，核单send/count/inflight/heartbeat/deadline、CLI同raw与preimport/输入闭包、真实routing及严格header只关联/fulldecoder认证不放宽、PushParams保存/未知ACK/其他错帧失败、capture并发锁/close/真实receipt及manifest增量。针对当前跨模块风险做独立判断，不重复全套测试/旧探索，不改任何文件/Git，不Native/网络/QR；有具体证据缺口才建议最小补查。审查前Source/测试/manifest继续冻结，本Doc可更新协调状态但不变更验收含义。
- `RESIDENT-ACTUAL/a2-PREPARE` 预留原实现者，只写新的私有A/resident-sdk-actual-20261205/a2/输入/argv/原Popen监督脚本；复用a1已核DLL/sidecar/合法Own入口及原预算global600/SDK480/parent720，不复制任何旧业务材料/Owner/profile。当前候选尚在审查，只准备不运行；INPUTS加入新C顶层module并绑定当前源码，标待最终候选核对。无Source/测试/manifest/Doc/Git写入，无Native/网络/QR，不修改a1证据。最终review/Git及用户扫码可用后Root另登记一次具体GO；用户就可扫码问题的回复仍在等待，不能把等待时间当同意。
- a2私有准备已静止：97条Source闭包（原95中增量改6条、添新top module及cold12两条），L绑定不变；ENTRY-INPUTS SHA f8dcf904242e711c9627ee2411bf8aa79854bd6c127a880045d82ee94a73ab3f，launch SHA23283728cb670cd4fca2849457d6664f811683d815d3ed9367ef92581d10a044，supervise.py SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8。完整argv在a2/launch.json，仅本次storage/timing目录变化，review_status=PENDING。没有新CLI/Native/网络/QR进程，资源0；未取得新GO。
- `RESIDENT-DEMUX-REVIEW/a1` 独立/root/resident_demux_review（6.1Sol high）已approve：冻结10文件/manifest/证据SHA匹配，未发现阻断性缺陷；逐项核对上述跨模块不变量及锁序/真实receipt。直接复用绑定当前输入的31个不同MODEL，不重复执行；无文件修改/Native/网络/QR/后台资源。该approve只适用此候选，不证明真实bootstrap/ACK/SDK闭环，不构成外部运行GO。
- `RESIDENT-DEMUX-GIT/a1` 预留6.1Sol high workflow_deliver：只在原codex/signature-material-b-20261120分支定向提交冻结10源码/测试/manifest文件（candidate.json是私有证据不入Git），先返code commit；Root同步本Doc后再定向提交Doc、正常push该分支并核远端ref/工作树。保持main、私有材料/现有未授权改动；不force/reset/stash/add-all/改Source/复跑检查/Native/QR。已有用户仓库维护授权覆盖该操作；本Doc协调写仍仅Root，执行者只stage/commit指定Doc，不编辑其内容。
- Git第一阶段已完成code commit b9b0ad8d6c1ec09a4910d71e3d3fd0026b5b99d9，恰10文件、工作及stage blob哈希10/10匹配，manifest仅三源码行与校验变更，CRLF-aware check通过；index空，余dirty仅本Doc。Root已同步代码标识/当前下一步并静止，授权第二阶段仅定向commit本Doc、正常push原签名分支、核远端ref/工作树。用户扫码可用回复仍待，不启动a2；private preparation原review_status由执行者最终核对时再改，旧PENDING不是新源码审查状态。

### RESIDENT-ACTUAL/a2：用户已可扫码，一次真实验证GO

- Git交付已完成：code b9b0ad8d6c1ec09a4910d71e3d3fd0026b5b99d9、Doc/HEAD77021b2118c07500a5ddd4bf417d5ccef0c512ad，原origin签名分支ref一致；此前index/worktree干净。用户本轮“可以扫码”授权继续；Goal工具若仍paused，无resume接口，不重建/缩减原Goal。
- 执行者/root/resident_actual_execute（继续6.1Sol high），仅一次运行已备a2/supervise.py持有的公共CLI原Popen，完整argv见a2/launch.json（SHA23283728cb670cd4fca2849457d6664f811683d815d3ed9367ef92581d10a044），ENTRY-INPUTS SHA f8dcf904242e711c9627ee2411bf8aa79854bd6c127a880045d82ee94a73ab3f，supervise.py SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8。运行前只核最终HEAD/候选10文件/97条必要INPUTS及已备DLL/sidecar，不重跑检查/全树扫描；不符即停、不边跑改源码。更新本次私有preparation为review批准/当前HEAD，并绑定本Doc最终SHA。
- 本次新Own QR/profile/accepted会话，禁止拼入旧DTO/Origin20/Native OneBot；公共登录QR/WTLogin/InfoSync原端点按既有流程，accepted后仅同一raw给current Fresh，无新SDK connect。SDK请求/真实匹配回包→认证安装/confirm/后续同Owner SIGN消费及有限刷新；先证分流越过本次已复现推送。仅PushParams保存为pending_unhandled/ack_unknown后续收，不猜ACK、不重发、不把推送状态当bootstrap状态；其他错误保持真实失败。
- 维持global600/SDK480/parent720一次绝对预算、原11累计/inflight/heartbeat/buffer/MAX_FRAME，parent按原Popen/PID/birth/image监督到reap/handleclose。Qimei仅原Source自然https://snowflake.qq.com:443/ola/v2 POST，不额外探测/改代理/TLS/hosts；QQProtect仅原HKCU installFlag/installStatus授权，Seconfig写/NetBIOS RESET false；不触用户QQ/OneBot。
- 写权仅本次私有a2目录及T新capture，Source/测试/manifest/本Doc在终态前冻结；源码/材料不入聊天，原始frame/TLV/key只私有G。二维码fetch.accepted即校length/SHA并给Root真实PNG路径贴图，不等终态/只依GUI；过期/失败先报，不自动重开/换码。所有清理按真实close/retained-debt和OS退出分别保存，不用进程回收冒充Source正常close。
- `RESIDENT-QR-DISPLAY/a2` 预留独立6.1Sol high research只读本次supervision身份/新capture fetch.accepted元数据及image blob；即时回Root精确PNG路径/长/SHA/对应原PID，不写文件/Source/Git、不Native/网络/生成二维码。只在原运行中等待有界取码，取码后退出观察进程并报告。

### RESIDENT-ACTUAL/a2 已自然终态：首推送分流通过，第二非匹配帧被过窄规则拒绝

- 当前capture T/20261205-111810-voyf2wsh；本次用户确认已由原进程poll2 CONFIRMED消费，registration.accepted81、handoff84、login.cleanup.end31804.9828589实际完成，Fresh identity103。同raw的PushParams在event112保存为pending_unhandled/ack_unknown，随后同一次exchange继续receive113→114，event115第二帧以rejected_unmatched保存，seq3489660934；本次bootstrap尚无匹配完成/安装，不据推送状态宣称成功。
- session40831自然exit1，原父32460/子38520的监督已报告reap/handleclosed真、terminate假，观察进程41102 exit0；event117记录物理close。第二帧command/status、详细close/Source输入及capture完整性由原执行者正在收敛，不补写未观测事实。此处“只放行PushParams”的边界过窄是本方实现选择，需要修正，不能归咎扫码/材料或让用户逐次补证。
- `RESIDENT-CORRELATION-DESIGN/a2` 预留原6.1Sol high架构叶只读增量：复用原设计/冻结代码与a2第二帧事实，决定严格header可解密且实routing有效的非匹配sequence帧同步保留为unhandled/ACKunknown、同一绝对deadline继续匹配的最小合同；不得泛化成丢帧、ACK/来源认证/业务处理已完成。明确同sequence但错command、状态失败、解析失败、sink失败和known heartbeat分支；不再逐命令白名单，不造内部guard框架或额外网络。原执行者先完成事实/资源摘要，尚无新源码写权/Native/网络/QR GO。
- 第二帧已确认为trpc.msg.register_proxy.RegisterProxy.InfoSyncPush（wireseq3489660934），不是本次bootstrap命令；单一InputError NORMAL_SDK_REPLY_SEQUENCE_OR_COMMAND，无cause/context/cleanup组。raw最终connect1/heartbeat1/frames8/closed真/close_unknown假。capture118事件、available/closed真、failures0/unserialized47，不能标完整；细项仍待原终态summary。
- `RESIDENT-CORRELATION-IMPLEMENT/a2` 已采用架构增量：严格header先解析，seq不同即非本请求，先同步保存pending_unhandled/ACKunknown再按原exchange/deadline继续；seq同而command错仍保存后显式失败；seq和command同才进入原full decoder。移除逐命令白名单；原header状态/解密/有限域及SDK认证语义不改，不将外帧当已处理/ACK完成。单一实现者/root/resident_actual_execute（6.1Sol high）仅写C/src/qq_nt_replica/{primary_normal_sdk_transport.py,primary_authenticated_sdk_session.py}、tests/test_resident_sdk_demux.py及必要对应manifest两行/sidecar，私有a2/checks证据；不改transport/header/capture/CLI/L/RootDoc/Git，无Native/网络/QR。重点检查不同seq任意command含本次两类、同seq错command、相同command但不同seq、sink失败以及single_send/count/deadline仍保持；无关31项不重跑。终态事实保存后即可实现，不以第二帧状态为额外等待前置，完成冻结后交原独立审查者只核增量。
- a2终态详细摘要已保存execution/observed-summary.private.json（SHA0e8fb589434e61155d45b7d3a3f3d1d94054b0a4be39387d1c3e020f587f5198）：pending SsoEstablishShareKey SDKseq1/wire8741246；两帧PushParams/InfoSyncPush的strict header均SSO0、实际routing匹配、同次真实D2key，仅各自非匹配帧状态。两帧blob/事件locator已核，receipt未额外序列化但当时均通过同步写flush/receipt检查。189.369s自然exit1，无terminate，父32460/子38520均不存在且原handleclosed，观察进程退出，OS0；Source10/10未变，GO时/终态时DocSHA分开保留。无材料安装/confirm/proof/刷新。
- 该关联增量已静止：仅5文件，候选a2/checks/candidate.json SHA92f95a6a0bb59b20431b3b8ff7e27d1fd98b3dc8c08cec8fab044390ad61cb2e，检查execution.json SHA46d0a876fb8b613bc6044e36359f77ffba69a4f6f6474bfa9dec643869d539bf；实际5passed/0.77s，无本增量失败，27项未受影响证据按相关范围复用。manifest仅Normal/Fresh两源码hash及sidecar，其他Source/transport/header/CLI/capture未动，无Native/网络/QR，资源0。
- `RESIDENT-CORRELATION-REVIEW/a2` 交原独立/root/resident_demux_review（6.1Sol high）只读以上5文件冻结增量/必要上下文与原检查关联：核不同seq留存续收、同seq错cmd保留后失败、matched原认证/SSO错误不放宽、receipt/状态真实及既有inflight/deadline不变，核5新检查和27项复用的实际适用范围。复用原审查结论，不重做全模块/全测试/旧调查，无文件/Git写入/Native/网络/QR。
- `RESIDENT-ACTUAL/a3-PREPARE` 交原实现者仅准备新的私有a3入口/97条Source闭包/argv/原Popen监督脚本，更新本次已变Source及目录，不复制a2的运行材料/profile/Owner/capture。复用原DLL/sidecar/loader/原有限预算，无Source/Doc/Git写入或CLI/Native/网络/QR。候选仍待增量review，用户本次可扫码授权保留；准备不等于下一次运行GO。
- `RESIDENT-CORRELATION-REVIEW/a2` 原独立审查者已approve：5文件/两证据SHA匹配，未发现阻断性缺陷；异seq留存续收、同seq错cmd保存后失败、匹配后原full decoder/SSO/completion与所有原预算语义保持。实际5检查适用，原27项按decoder10/Normal3/Fresh2/capture4/resident8未受影响范围复用，未重复计旧Demux4。无写入/测试复跑/Native/网络/QR/资源；ACK和真实SDK结果仍unknown。
- a3准备已静止：97条Source闭包仅两src/manifest/sidecar4条增量变化，其他93及L/DLL绑定复用；INPUTS SHAde7466c1047e1a5755ff0182fb40bd458aa17aaa2dba0995992a4bd4f62972db，launch SHA3047dd8245da2f5f2b078d2696997b3401637b50fa526fc9ca59c06555cb7c04，supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8。只有私有准备文件，无新业务材料/Native/QR；原PENDING在最终执行核对时改为APPROVED，不作当前review状态。
- `RESIDENT-CORRELATION-GIT/a2` 授原/root/resident_demux_git（6.1Sol high）定向提交上述冻结5文件及本Doc共6文件一次提交，然后正常push原签名分支并核remote ref=HEAD/干净工作树；candidate私有文件不入Git。不改文件内容/main/force/reset/stash/add-all/私有材料，不复跑检查或Native/QR。Root本Doc此处写静止，源码写者静止；适用检查按原证据复用。

### RESIDENT-ACTUAL/a3：交付完成后的一次有条件真实验证GO

- 用户本次“可以扫码”“登陆成功”授权继续有效，未收到离开/暂停新指令。原执行者/root/resident_actual_execute仅在以上Git正常交付、核新HEAD确实包含冻结5文件与本Doc且97条INPUTS/launch/supervisor/DLL绑定精确匹配后，更新私有preparation review APPROVED/最终HEAD/DocSHA，然后一次运行a3/supervise.py原Popen公共CLI。不符即停、不边跑修复，不重跑测试/全树扫描；旧a1/a2 GO不复用。
- 精确目标argv在a3/launch.json（SHA3047dd8245da2f5f2b078d2696997b3401637b50fa526fc9ca59c06555cb7c04），INPUTS SHAde7466c1047e1a5755ff0182fb40bd458aa17aaa2dba0995992a4bd4f62972db、supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8；storage/timing为新a3、capture新T目录。新Own QR/profile/会话，禁止旧DTO/Owner/Qimei身份拼接或Native OneBot材料；L原登录算法只读，accepted后仅同raw/current Fresh不新connect。
- 目标是实际证通用异seq外帧可靠保存后继续等待真正匹配SDK回包，并按原认证/安装/confirm/后续SIGN消费及有限刷新流程取得真实结果。异seq外帧为pending_unhandled/ACKunknown，不能当SDK状态或假定通知处理/ACK完成；同seq错cmd、header/routing/sink/full decode/服务器失败保真实语义。global600/SDK480/parent720、原11累计/heartbeat/inflight/buffer/MAX_FRAME/绝对deadline不变，不重发/重连/自动重跑/逐帧续期。
- 允许公共原登录QR/WTLogin/InfoSync和原SDK端点及Source自然Qimei https://snowflake.qq.com:443/ola/v2 POST；QQProtect仅原HKCU两值授权，Seconfig写/NetBIOS RESET false，不改代理/TLS/hosts或用户QQ/OneBot。原始TLV/frame/key仅私有G，所有Source/测试/manifest/本Doc在运行终态前冻结，执行者只写本次a3和新capture。
- 二维码fetch.accepted立即校length/SHA给Root真实PNG路径贴图；复用只读取码叶/root/resident_qr_display_a2，以本次a3原PID/birth/capture为准，旧图不复用，观察器取图后退出。码过期/异常先报不自动换码。原Popen监督到reap/handleclose、Source正常close/retained-debt和OS回收分别保存，不用OS退出冒充业务/close成功。

### RESIDENT-ACTUAL/a3 已自然终态：QR签名失败，未发码／未到SDK

- 已交付commit3908838d8864054a4f826996000f00566bc5ef3d含5文件修复+本Doc，origin同名ref一致、运行前工作树干净；97INPUTS/合成10file/DLL/launch/supervisor绑定匹配。运行DocSHA71ab118ea5781d76f27676dab4eb836e600738a98c7d4467b3fb6de66aef365c；capture T/20261205-113320-5fuxz_nm。
- 原exec82548、父18860/子35708，自然exit1/207.961s；factory实际耗144.384s在32729.725返回，qr.sign在32731.328→32784.253，之后无fetch.accepted/新PNG。session.exception为QrError/QR_SIGNING_FAILED，后续login/entry为ResidentError/OWN_OPERATION_DEADLINE，其context含前述错误；签名结果细项与deadline来源仍待核，不先推断唯一根因。
- raw connect1/heartbeat_send1、heartbeat reply真/SSO0，fetch_send0/frames_received1；close_attempted/closed真、close_unknown假；login.cleanup.end32792.178出现。原Popen reaped/handleclosed真、termination_requested假，父子均不存在，二维码观察器均exit0/OS0。capture15事件available/closed真、failures0/unserialized13，不能标完整。无扫码/accepted/SDK请求、安装/后续消费；本次不能当通用分流实际验收结果。
- `RESIDENT-QR-SIGN-DEADLINE/a3` 原实现者只读本次capture/child-result/diagnostics已有签名结果、错误causal chain及计时字段，必要沿真实错误最多1–2直接函数核deadline来源/生效范围；可写私有a3分析摘要，不能改Source/测试/manifest/本Doc/Git，无Native/网络/重跑/换码。先返回可实施的具体断点，不因错误标签直接延长限额或重做签名算法。
- 已核L/resident.py:106固定调用policy.operation('SIGN',45,owner.sign_result)，:42–55以min(global,start+45,phase)作为end，function返回后clock>=end则OWN_OPERATION_DEADLINE。本次qr.sign外包52.924691s；request.deadline_monotonic33185.2585013/global600未到，SDK480尚未进入。局部OP_BEGIN/END未采，精确内部超额及变慢原因UNKNOWN。sign.result event9保存PrimarySignatureResult（原始bytes仅私有）；不能以非空/长度判算法正确。原执行者获准只补读CoreObservedSigner记录点来核是否原sign_result正常返回后才被guard拒绝；公开失败JSON实际在stderr.private.log，private-output.log为空。
- `RESIDENT-LOGIN-BUDGET-DESIGN/a3` 预留原6.1Sol high架构叶，只读C现Policy构造/显式传入L接口与原L.operation契约，复用上述真实45s/52.9s/global未到事实；原执行者只查sign.result记录点，不重复。确定现有resident组合中表达明确SIGN操作预算的最小接缝、有限默认及原global/phase约束，不改冻结L、不monkeypatch、不静默删除deadline、重试/新框架/增加无需要的公共CLI选项。若签名原调用未证正常返回，实施仍等该关键事实；设计只给具体最小修改/必要检查，无Source/Doc/Git写入、Native/网络/QR。没有新实际GO。
- 原调用返回已证：L/core_result_r10.py35–42只有owner.sign_result正常返回后才记录sign.result，43–55后续快照后return；真实OWN_OPERATION_DEADLINE来自L.operation函数返回后的postcheck。不能以DTO大小判业务有效。终态摘要execution/observed-summary.private.json SHAc33cf6946a12eb93d437c535eafe97ddd468448411ebfd0d89c1ae400fdf9332，15事件/37blob已核，unsupported13仍不完整；无Owner真实异常、OS0。
- `RESIDENT-LOGIN-BUDGET-IMPLEMENT/a3` 交原/root/resident_actual_execute（6.1Sol high）最小写权：仅C/run_authenticated_sdk_session.py及既有tests/test_primary_authenticated_sdk_session.py，私有a3/checks证据。C局部Policy子类仅resident组合把name==SIGN向原super.operation传120s，非SIGN原seconds，非resident仍原Policy/45；同一实例交原CoreObservedSigner/run_session。原super的min(global,start+seconds,phase)、live/thread/cancel/事件、返回后真实超时保持，不动冻结L/SDK480/total600/parent720，不新CLI knob/重试/默认成功。45是本地Python运行预算，非固定QQ签名数学约束；本次真实52.9s正常返回后被拒支持有限改120。必要检查覆盖resident/nonresident/SIGN以外传参及原global/phase实际限制；不复跑无关旧检查。顶层CLI原无src manifest项，不擅扩manifest/改其他Source。完成精确候选/证据、静止后只做增量独立审查；无Native/网络/QR GO。
- 预算修复候选已静止：仅CLI SHA d9299f20ca61cab56afd3676b7fd2754f66ff4c3e53d913f12234ca4f1a79eec、既有test SHA1bcd8b3074dc7717ca0bf7f2797898ad385b4e64a15f096dcdc95fda556a9153。a3/checks/candidate.json SHA9e0ec6d743ca435f7fdac31f3c33b3bb036eea83ac692f1a3ba91ca6844a0ddc；execution.json SHAe0941db0ad003c779be029abee483520a81c45552a491268da28b67f01228346。实际2个Git MODEL+7个真实L纯Policy受控clock检查全pass，含53s正常返回单执行、legacy拒绝/resident同值返回、120/global/QR/postphase截止及其他操作cap保持；CRLF-aware检查通过。两次初始入口错误及修正原样留存，没有改实现掩盖。无Native/网络/QR，资源0。
- `RESIDENT-LOGIN-BUDGET-REVIEW/a3` 交原独立6.1Sol high审查者，只核以上两文件冻结增量/真实Policy离线证据及原组合接口：resident范围、super完整继承、同一policy、legacy/其他cap/phase/global及错误/清理不变；按影响复用旧证据，不重跑全套/其他Source调查。无文件/Git写入/Native/网络/QR。
- `RESIDENT-ACTUAL/a4-PREPARE` 交原执行者，仅新私有a4入口/97条Source绑定/argv/原监督脚本；只更新CLI哈希及a4目录，不复制旧运行材料/Owner/profile。无Source/Doc/Git写入、Native/网络/二维码；review及用户扫码可用回复待定，准备不是实际GO。
- `RESIDENT-LOGIN-BUDGET-REVIEW/a3` 原独立审查者已approve：两文件/证据/真实L离线脚本SHA匹配，resident范围、同policy、完整super/global/phase/legacy限制不变；复用2MODEL+7真实Policy离线检查，无阻断性缺陷，无重跑/Native/网络/QR/资源。120是否足够实际运行、签名业务有效性/SDK闭环仍未证。
- a4准备已静止：97条INPUTS仅更新CLI哈希，其他96及DLL复用，未复制业务材料；INPUTS SHA08a1cd752a81dca7d758b4fd1d4edc62032a99507be170fca62901b55e3dc1b6，launch SHAa4e9c27e467a54ef8d88b7879f7aaee4780ef7965fe1b7633901f72ea36d652e，supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8。旧PENDING只属准备，最终核对时更新APPROVED/新HEAD/DocSHA。
- `RESIDENT-LOGIN-BUDGET-GIT/a3` 授原6.1Sol high交付叶定向提交冻结CLI/test两文件及本Doc共3文件，正常push原签名分支并核remote=HEAD/worktree clean。不改文件内容、manifest/其他Source/main/force/reset/stash/add-all/私有数据，不复跑检查。Root本Doc此处写静止，源码写者已静止。

### RESIDENT-ACTUAL/a4：预算修复交付后的一次有条件真实GO

- 沿用用户本次可扫码/继续任务授权及已经说明的可用性假设；未收到离开/暂停指令。仅在以上Git提交push完成、新HEAD含冻结CLI/test+本Doc，且97条Source/原DLL/sidecar、launch/supervisor精确匹配后，原执行者/root/resident_actual_execute（6.1Sol high）更新私有review APPROVED/最终HEAD/DocSHA，一次运行a4/supervise.py原Popen公共CLI；不符即停、不边跑修复，不重验全树或重复测试。若收到用户暂停/不便扫码，启动前停止并依原指令暂停Goal。
- 具体argv为a4/launch.json（SHAa4e9c27e467a54ef8d88b7879f7aaee4780ef7965fe1b7633901f72ea36d652e），INPUTS SHA08a1cd752a81dca7d758b4fd1d4edc62032a99507be170fca62901b55e3dc1b6，supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8；新a4storage/timing和T新capture，不复用旧二维码/会话/DTO/Owner/profile或Native OneBot材料。
- 本次仅resident登录SIGN本地operation预算120，仍受原global/phase限制；global600/SDK480/parent720、原11累计/inflight/heartbeat/buffer/MAX_FRAME/绝对deadline保持。目标先越过a3本地postcheck生成真实新QR，用户确认accepted后正常退休login core、同raw交current Fresh，非匹配seq同步保存未处理/ACKunknown后等待真正SDK匹配回包，原认证/安装/confirm/后续同Owner SIGN及有限刷新流程保持。失败真实保存，不把非空签名或推送状态当成功，不新ACK/重发/重连/逐请求续期/自动重跑。
- 允许原公共QR/WTLogin/InfoSync、SDK端点及Source自然Qimei https://snowflake.qq.com:443/ola/v2 POST；QQProtect仅原HKCU installFlag/installStatus授权，Seconfig写/NetBIOS RESET false；不改用户QQ/OneBot/代理/TLS/hosts。原始TLV/key/frame仅私有G，Source/test/manifest/本Doc冻结到本次终态；写权只本次a4目录和T新capture。
- 原只读QR叶/root/resident_qr_display_a2只按本次新PID/birth/capture取fetch.accepted原PNG，核length/SHA后立即给Root贴图，不生成/重编码/复用旧图，观察命令退出；异常/过期报出不自动换码。执行者持原Popen监督至reap/handleclose，正常Source close/债务与OS资源分开确认，不把进程退出冒充材料/close成功。

### RESIDENT-ACTUAL/a4 已终态：QR已生成但过期，失败关闭未完成

- 运行代码/HEAD4026ef820e620385dbaf134e30c43c5c647d0f32已正常push/远端一致，原工作树干净；DocSHA07e320c91eae803e381f0b8e46a18e745b2ec016108f8dccb73e6133e14ed973，97Source/DLL及目标10file一致。capture T/20261205-114942-u_66ylz0。
- fetch.accepted17确实生成147x147原PNG590B（SHA5e1f244419f0ea327128e766f7c0b1478f068df1320bdd474b100990dc22041c），QR_ISSUED33808.848，Root已贴原图；用户反馈过期，event37 poll2状态17/event38 EXPIRED在33950.53558已证。未accepted/未SDK，不能当分流/材料验收。
- session.cleanup.end33950.54327后login.cleanup.begin33950.56082无end；event42 ExceptionGroup为AUTH_ONLINE_REQUIRED及Windows signer cleanup failed→PrimarySemanticUnavailable('SDK native worker termination is unproved: 258')。event41物理socket close/closed真、close_unknown假，connect1/heartbeat1/frames4。最终进程退出0xC0000005/395.967s，非监督terminate，原父6860/子32308均reap/handleclosed且不存在、OS0；AV原因UNKNOWN，不能用OS回收冲销worker债务。
- capture42事件available/closed真、failures0/unserialized11，不能标完整；原执行者完成私有终态摘要/绑定，不改Source或自动重跑。本次only预算修复已实际越过此前postcheck并生成QR，尚未证明登录/SDK材料新闭环。

### RESIDENT-ACTUAL/a5：用户再次可扫码，一次同代码新QR条件GO

- 用户已再次明确“可以，等新码”，当前未离开/暂停；只授权原执行者/root/resident_actual_execute（6.1Sol high）先完成a4终态/OS0证据，再准备新的私有a5纯Source入口/argv/原supervisor。程序/97Source/DLL及代码HEAD4026ef8保持原a4绑定；完整argv仅把a4输入/storage/timing路径换成a5，其他参数和supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8不变，不复制运行材料/profile/Owner。先写私有launch/INPUTS/pins并回报精确SHA，不必等额外Root批准即可在相同代码、原a4进程已gone、本Doc最终SHA及必要绑定核符后一次执行；任何不符即停，不改源码/重试。当前仅RootDoc可dirty，Source/Git不改。
- 边界完全沿a4：resident登录SIGN120且原global/phase限制保留，global600/SDK480/parent720，原11累计/inflight/heartbeat/buffer/MAX_FRAME和同raw跨core顺序不变；用户确认前只原公共QR/登录，之后current Fresh原SDK认证安装/confirm/后续SIGN及有限刷新。非匹配seq同步保存未处理/ACKunknown后等match，其他错误保持；不新ACK/重发/重连/自动换码或逐请求续期。
- QQProtect仅原HKCU两值授权，Seconfig写/NetBIOS RESET false；只Source自然Qimei POST，不动用户QQ/OneBot/代理/TLS/hosts，原始材料只私有a5/T。保留a4worker关闭未证分支作为未决，不假定已修复；本次新隔离进程必须从已确认OS0开始，终态另记正常close/债务与回收。
- Root本轮直接只读监测执行者已核新PID/birth映射的capture fetch.accepted原PNG，按原长/SHA核对后在内存放大显示，原blob不改/不重新生成二维码。此为LIGHT显示操作；只读观察器至图出现/原进程终态/有限期限即退出，Root负责回收。原二维码叶可提供元数据但不作为展示必经链，减少模型往返延迟。执行者立即报告新capture/PID及二维码出现元数据，不等终态；Source/test/manifest/本Doc自此冻结到a5终态。

### RESIDENT-ACTUAL/a5 已终态：真实bootstrap材料→同Owner SIGN消费通过；proof后停滞

- 同代码HEAD4026ef8，97Source无变化，INPUTS SHA72bff2539028aa628262e6131b2bdbf65a0c2e002e9d1870f1f7103377d1c959，launch SHAa3be478ea46d31932ab85b209df5f9bc72ae28c174bce092e347b7da605591ab，supervisor SHA5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8；运行DocSHA2220d40868b6dc4ebaa854159bced90a72fe1e0b307bd33b8a4d58500026168a。capture T/20261205-120052-lp2ua4p4，原session80616、父18860/子22504。
- Root只读显示观察器31320校原PNG601B/SHA4152153186bbb1373383194d976fabda81f884dbd771d05c4203bab548438ac3后内存放大4倍直接展示，原图未改，观察器exit0无后台资源。本次poll1真实CONFIRMED34534.23848；ticket60、registration71、handoff74均accepted，login.cleanup.end34617.229（耗3.932s）正常完成，随后Fresh identity96。用户图序/过期描述不能覆盖该真实accepted链，也不再要求扫码。
- 已核真实typed结果：completion153 SDKseq1的transport_success/pending_consumed/decryption_authenticated/verification_performed/material_accepted/business_success/business_parsed/cache_timestamp_written/cache_value_touched/cache_bound_touched/cache_nonempty/operation_completed均真，failure/observation_failure_type无；confirmed154 route_match真。installed_cache155、sign_result156 metadata.cache_selected/observer.available/branch/returned真，proof157 verified_install/next_sign_consumed真。这是本轮公共新Own会话、同raw/current Fresh/同Owner的真实业务成功，不能升格为全部SIGN数学/任意业务接受或全服务完成。
- 非匹配帧实际共17枚，全部同步保存为pending_unhandled/ACKunknown、header_error无：PushParams1、InfoSyncPush4、MsgPush11、ConfigPushSvc.PushReq1；不当SDK回包，不宣称这些通知已处理/无需ACK，逐blob/事件locator由执行者收敛到私有摘要。
- 最后仍proof157，未观测刷新send/receive、entry最终JSON或Source close。原parent720.064s TimeoutExpired按原身份terminate、reap/handleclosed，returncode1，父子OS均不存在；stdout/stderr为空。manifest仍open/events0、实际events.jsonl157完整行，未finalize，不能据初始manifest判最终完整性/无失败。SDK已完成的成功证据保留；刷新明确NOT_REACHED，之后阻塞点UNKNOWN、正常Source/raw close未证，OS回收不冲销债务。
- `POST-PROOF-BLOCK/a5` 原执行者仅只读实际proof事件发出处/返回路径及随后首个可能阻塞调用，最多3个直接方法，列精确调用顺序、原global/phase能否在内部生效、现证据能/不能判定的范围；只写私有a5证据。若无stack不能猜卡在哪一行，只返最小必要前后事件/栈采样建议，不新Source/测试/Git改动、Native/网络/QR、合成Owner或重新重放已证材料链。Root等待具体断点后再授权集中修改。
- 最终私有摘要execution/observed-summary.private.json SHAab11367a0f0f89a8bc6d8f9fb82d86bd3ec6e76cb373429cc3ab756307a1ac76；157连续JSONL/473个blob引用核长/SHA通过，事件内44次unsupported，原manifest未finalize不能标complete。请求与真正匹配回包均SsoEstablishShareKey、SDKseq1/wire7982568，匹配receive152/SSO0、外层encryption2/空routing；17外帧使用各自实帧header，未用expected伪造received。材料12B、completion/install/SIGN/proof同runtime/Owner/SDKseq/receipt及选材hash+length关联通过。离线metadata SHA22936ae632f1b85606c094ebd69f3adea2aee72e1ab2ef8d65ffee3bb32bb38b。
- 已知控制流：Fresh.run在_prove_sign后先_drain，再读natural_refresh_pending，只有_normal.unsettled_count非零才_exchange_refresh_batch，否则返回Result；CLI随后finally执行phase.close/activation.exit/core.close/resident.finish。本轮无这些边界/stack，故不能说默认无刷新或已进入刷新，更不能指认卡在下一行。已批准原执行者仅扩读Fresh._drain核内部deadline；当前不授权Source修改/Native/新QR。
- 补读结果：Fresh._drain只在入口_live检查并向Owner.drain传min(60000,remaining_ms)，WindowsSigner.drain仅前置检查后转线程服务。该参数不证明内部回调可中断；本轮没有stack，不能区分_prove_sign尾部/postproof_drain/条件返回/finally.close。补充证据SHA0622fd641f3afa45dcab8765d1b688d65af6bd9195fbb04872622770a8a703bc。

### 当前本地工作：补足真实停滞取证，不再盲扫复现

- `POST-PROOF-DIAGNOSTICS/a5` 单一实现者原/root/resident_actual_execute（6.1Sol high）：仅C/run_authenticated_sdk_session.py、src/qq_nt_replica/primary_authenticated_sdk_session.py、必要既有tests/test_primary_authenticated_sdk_session.py及Session对应manifest行/sidecar，私有a5/checks。补_prove_sign确已返回/postproof_drain begin-end-error/条件刷新进入或跳过/run返回，以及CLI现有各close阶段begin-end-error；仅记录已有局部值/绝对deadline和时间，不能额外取Native快照/队列、移动业务调用或持capture锁跨业务调用。保留原返回、异常组、关闭顺序、预算/失败语义，不把日志改动计为签名算法进展。
- 同合同在公共CLI既有私有capture生命周期内使用安装CPython faulthandler的有限间隔只读Python全线程栈日志（私有G），涵盖业务与finally关闭直至返回/终止；先核实际API。不启用额外Native异常处理器、不进程注入、不更改QQ SDK/Source线程或增加CLI开关/重试。正常路径必须取消定时转储后再关闭文件，异常保原业务因果；本任务创建的timer/file均由实现者负责结束。可用纯Python受控检查确认真实写栈、注册/取消/file顺序及业务错误保真；无QQ Native/网络/QR。诊断无法建立则在开始原Native前真实报错，不伪装有可用栈；不新通用日志框架。
- `DRAIN-TIMEOUT-CONTRACT/a5` 原只读研究叶/root/resident_qr_display_a2（6.1Sol high）改接具体源码问题：定位本次WindowsSigner._threads的实际类型/构造及其drain实现，最多该方法+一个直接helper，核timeout_ms对循环/回调/Native等待的真实约束。不得重复已查Fresh/CLI材料/17帧，不刷新已知过时图谱；只读已知代码有界检索。遇Native边界给确切符号/已有实现路径和unknown，不擅自扩成调试/新Native执行，无写权。与实现者文件责任不重叠，不能因名称相同查错另一个drain。
- 当前没有新实际运行GO；本地候选和检查就绪后再判断必要验证，不自动复制a5成功链/请求新扫码，不以无stack猜根因或延长超时。
- 线程契约只读结论已收敛：实际WindowsSDKThreadService，drain→_quiesce对每row分别使用完整timeout_ms，普通WaitForSingleObject、secondary多个checkpoint皆如此；没有整次drain统一monotonic期限，部分局部deadline只在同步操作返回后检查。故≤60000不是整次≤60s/可中断callback保证。尚未展开的Native/helper内部及本次命中位置仍UNKNOWN；不据此直接改线程API或延长限额，先用已授权边界与栈取证。
- `OFFLINE-SDK-DIAGNOSTIC-READINESS/a5` 交原只读6.1Sol high研究叶：限定核当前Fresh.from_authenticated_session等现成显式offline DTO接缝、既有12月4日成功诊断脚本的入口/API，以及a5自身accepted material/profile必要子树是否完整/身份一致。只读、最多3直接方法及已有精确元数据指针；可先按HEAD4026ef8不受本次诊断修改影响的方法核，注明版本，不读17消息业务内容。目标仅判断能否不用重新扫码来复现SDK proof后drain/close，仍须以a5自身合法profile/DTO发新SDK请求并认证安装，禁止把旧SDK缓存/Token直接拼入新Owner、借Native OneBot、伪造来源或称新连接为resident。若可行给具体入口/必要输入/资格边界，不写脚本/代码/Doc/Git，不Native/网络；此非兼容降级或实际GO。
- `POST-PROOF-DIAGNOSTICS/a5` 候选已静止5文件：CLI99a8fc42e5e2b2c16f88daa15f03931f7475e039425d0341ff0b90c9295a95b7、Sessionc2fcea6518bbace2849fd4cb99f74e05dbb804de2b851e6a365683e66e5ff653、test8da35bf013610904c073ef25984b11304cc649c22220e235a03ef5d85d0d7146、manifest81831a3acbf761a2668730aa308d6abf90ba1f4561445b87307dc22bdb607c31、sidecarc90ec8c3b03ba9f770d0d037d6ebb953eda1b96200c4cc4f094be49f7f57b7fc。a5/checks/diagnostics-candidate.json SHAdf8217f22df57461dffdf084fc33ee80f5404d203842dae60f0fdada9c120001，diagnostics-execution.json SHA271841720b09a7b7f043db7987e02a404a1f5e9d8f417d65d7dd9cb0fbefd5b9。实际9定向MODEL通过，真实CPython短时探针写544B栈/cancel后无新增，timer/file结束；原pending getter AST4→4，manifest仅Session行/sidecar。无QQNative/网络/QR，资源0，未修复或指认实际停滞原因。
- `POST-PROOF-DIAGNOSTICS-REVIEW/a5` 交原独立6.1Sol high审查叶，仅核冻结5文件诊断增量/现事件与异常/预算/读取次数不变；检查timer在Native前建立、栈只私有G、涵盖run及现关闭finally、cancel先于file.close/所有路径回收、不新Native handler及原失败因果。复用当前输入的9MODEL/真实Python探针及旧业务证据，不全树/全套复跑，不写文件/Git/Native/网络/QR。RootDoc可写协调状态但不改验收。
- 该诊断增量独立审查已approve：5文件/证据/探针SHA匹配，业务/异常组/读取次数及关闭顺序保持，timer在业务前注册、覆盖run/关闭finally、最终cancel后close，未启Native异常handler；复用9MODEL+真实544B栈探针，无新增业务成功资格。无Native/网络/QR/后台资源。
- offline readiness只读已证：HEAD4026ef8不存在from_authenticated_session方法，真实入口为FreshNormalSdkSession(material, profile, connector=callable, carrier=None, ...)。现成DTO恢复器run_own_profile_sdk_candidate.reconstruct_inputs可由a5 event3 session.inputs/71 registration.accepted/72 session.final取得本次自身DesktopQrProfile(9.9.33-51728)及material；必要树无unserialized/ref，D2 88B/key16B/TGT72B及event1/3/71的16B GUID blob长/SHA匹配且三GUID相同。当前服务器有效性UNKNOWN，不等于新的auth资格。旧Dec4 actual-a5/resume_fresh.py展示同类新连接接缝但pins绑定Origin20/整体FAILED，禁止原样运行或称全程成功。
- `POST-PROOF-DIAGNOSTICS-GIT/a5` 授原交付叶定向提交冻结5文件和本Doc共6文件，正常push原签名分支并核remote=HEAD/worktree clean；不改内容/业务预算/其他Source/main/force/reset/stash/add-all/私有数据，不重跑检查。Root写本Doc此处静止，源码已静止。
- `SDK-ONLY-BLOCK-PREPARE/a5` 授原执行者仅新的私有A/sdk-postproof-diagnostic-20261205/a1/入口/绑定/监督准备。以a5自身capture/events哈希efdbfd169c23a1b83633d89c8a6341e09d87ba8e2f77c05090c051c34c39a48f及所消费blob/helper/login-entry版本重建合法DTO/profile；原存储/GUID/TGT/D2/key只作本方会话输入，不直接装旧SDK材料/cache、不借Native OneBot/其他profile。复用已有显式offline接缝，启当前诊断事件及私有栈timer、新storage、新连接、当前隔离core，须真实新SDK请求→认证安装后才到proof/drain。纯Source/DTO恢复/语法检查允许，不能激活QQNative/网络；先回完整argv/端点/有限预算/输入SHA/资格边界。Source/Doc/Git写禁，无实际GO；这不是resident回退或其刷新资格证明。
- 诊断代码已交付9e7f4e2e1aba9581dd2e2c65b0a79247015144a5，原签名分支正常push后remote=HEAD、index/worktree clean；仅冻结5文件及本Doc，无新Native/网络。SDK-only准备绑定该版本，并须显式复用CLI栈timer上下文覆盖run及finally关闭，不能因绕过main漏启。
- a5时间补证：proof157 monotonic34688.5521375，SDK/global deadline34836.8894413，parent截止34956.1463086；当时分别余148.337304s和267.594171s。不是proof刚产生就到期，但仍无法凭末条label定位drain/刷新条件/close。独立补证位于a5/execution/proof-deadline-supplement.private.json，原summary未覆盖。
- SDK-only准备已静止：私有A/sdk-postproof-diagnostic-20261205/a1，HEAD9e7f4e2；INPUTS SHA3e25a0bb5c53185d98b5dd411da28d8ac106ff5f1f02b42539d1de46a3e7e80c、ORIGIN SHA41d80a3df3f04418872caceb94fb9216a27aab732ce59ecd80a05cd5b4d1f5e0、launch SHAb23f0bcfe687b5053ad9230a5254c24df73ed81f7a11f999252a8c9e7b4521f8、sdk_only.py SHAb92fc8e5f7d659f1e851e19943d84e0c83ff75e1abbb4066b95603752e24b229，supervisor仍5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8。97Source仅当前4行更新，其余93复用；绑定a5自身events/35个必要角色blob及真实恢复器/helper，不含旧SDK cache。纯DTO恢复exit0及3脚本语法pass，checks/preparation-checks.json SHA453841f21a5ac699ad802edf03e66e1539691be4670d89e197e7c1154c8a2f59；未Native/网络/QR，资源0。
- `SDK-ONLY-ENTRY-REVIEW/a5` 交原独立/root/resident_demux_review（6.1Sol high）仅只读上述新私有入口/launch/INPUTS及必要当前CLI上下文：判断a5自身DTO/profile恢复且无旧SDK材料装入、正常新连接一次、实际Native前启栈timer且覆盖run及关闭、异常/资源/原监督及有限预算是否保持。复用既有Source诊断审查/原监督证据，不查全树或重跑旧测试、不读非必要秘密、不改文件/Git、不Native/网络/QR。此为新私有入口的集成判断，不重复Source审查；尚无实际GO。
- 该新私有入口已获独立approve：入口/INPUTS/ORIGIN/launch/checks SHA及HEAD匹配；a5自身DTO→当前admission→新Owner无旧SDK cache安装，新连接一次与身份边界明确，栈timer覆盖Native激活前至Source清理后，cancel先于file.close，原错误及600/480/720预算保持。复用纯DTO与语法证据，无新增Native/网络；票据有效性和能否复现停滞留实际判断。

### SDK-ONLY-BLOCK-ACTUAL/a1：已扫成功会话的一次独立SDK诊断GO

- 授原执行者/root/resident_actual_execute（6.1Sol high）一次运行上述已冻结私有a1/supervise.py `--root-go`；child为`C:\Python314\python.exe -X utf8 -B <a1>\sdk_only.py --run --inputs <a1>\ENTRY-INPUTS.json`，完整argv以launch SHAb23f0bcfe687b5053ad9230a5254c24df73ed81f7a11f999252a8c9e7b4521f8为准。启动前仅核HEAD9e7f4e2/97条必要Source和已备DLL/helper/material绑定、当前DocSHA及原进程OS0；不符停止，不边跑改代码。更新私有状态为APPROVED/本GO及当前DocSHA，不重跑旧检查。
- 目的为定位a5 proof后的drain/刷新条件/关闭边界：只用本次Own登录DTO/profile，创建新隔离core/新storage/新Owner并真实发新SDK请求；必须取得本次新认证安装及SIGN证据，不能直接装旧SDK缓存。TCP仅现有受限connector一次至msfwifi.3g.qq.com:8080；Qimei仅Source自然https://snowflake.qq.com:443/ola/v2 POST。新连接是独立诊断，不能称同accepted resident或宣布旧-10003解决。
- 仍global600/SDK480/parent720一次绝对预算及原Source限制；不延长、不重试/重连/换票据或自动新QR。共享授权仅HKCU QQProtect installFlag/installStatus；Seconfig写及NetBIOS RESET false，不改QQ/OneBot/代理/TLS/hosts。仅写本私有a1及T新capture，密钥/帧/栈不入Git或聊天；C Source/测试/manifest冻结，Root仅可写协调状态。
- 执行者持原Popen/PID/birth/image监督到reap/handleclose，timer/file正常取消关闭与Source实际close/retained debt、OS回收分别报告。启动即回身份/capture，关键阶段变化或首次异常栈及时摘要；确认进入阻塞后仅依现日志和只读stack定位，不擅改执行中Source或注入。当前无需用户扫码；若本次认证拒绝，保存真实失败，不自动换码。
- 已一次启动：UTC12:55:35、session17727、parent38892/child5500、birth134409489358477191、image C:\Python314\python.exe；capture T/20261205-125536-v67wp33o。原supervisor先核97Source/DLL/helper/35角色blob/入口及HEAD9e7f4e2，GO DocSHA03c61ad887a7c40d1a2fde25c3f400bbeae25acb9b2abd1e9e9d6b63644011d9；启动时仅Doc dirty。原Popen监督中，无需扫码。
- 本次新completion32及proof36真实通过认证/安装/同Owner新材料SIGN；新增37 prove_sign.returned、38 postproof_drain.begin37562.6148094已证，SDKdeadline38000.9846663，进入时余438.370s，尚无drain end/error/刷新分支。此处是新连接诊断成功，不冒充resident刷新资格。
- `SDK-DRAIN-STACK-READ/a1` 预留一名6.1Sol high只读workflow_research：只读本次明确capture的python-stacks.private.log及必要事件边界，若已有栈则对应当前HEAD9e7f4e2中相关直接函数/最多3个helper，解释主等待及其依赖线程；复用已证WindowsSDKThreadService与无整次drain截止结论，不重复材料/Source全树调查。无文件/Source/Git写权、不Native/网络/注入/终止进程，不轮询无关进程、不重复实际运行；栈暂缺如实回报。原执行者仅负责实时事实、原Popen监督与清理，双方不重叠源码调查。仅给精确frame/证据位置/可证因果及unknown，不凭单栈猜死锁或更改执行中Source。
- 本次已自然终态：54events，39 drain.end证实40.3795593s返回；42 refresh_branch.enter count2，45 send/47 receive。device SDKseq2/wire4795023真实外层SSO -10003，completion_attempted/head/snapshot/binding均真、verified/install/consume假；不是deadline。53/54关闭失败仍为runtime_tls_base域不一致：saved_state_has_tls_base真、saved_base_matches_domain假、restored_base_matches_saved真，业务及cleanup双异常保留。原监督93.431s自然退出、child0xC0000005、未terminate、reap/handleclosed真、parent38892/child5500已gone；正常phase/activation/core close均未证。执行者继续仅收敛完整性及既有Application事件。
- 最终证据A/sdk-postproof-diagnostic-20261205/a1/execution/observed-summary.private.json SHA7c7c2a7699b99b4aa8d81664746c7c67cc600f01b2b3874106b2d4bbf86c1449、terminal-locators.private.json SHA52a9319d596e9ef69ad9922925fa8f2e351dcca6ac0c65bb968b8342b2d6a77f。capture available/closed真、54events/82blob长SHA通过、0unsupported/0capturefailure；不据此冒称正常Sourceclose。失败时SDK余394.430s/global513.811s/parent633.535s；online seq3未开始。仅有一次60s栈，timer取消/fileclose没有完成checkpoint，OS退出已释放。限定本时窗Application1000/1001无匹配，AV module/cause仍unknown。Source必要绑定未变，执行者write_quiesced、资源0，无自动重跑。
- 栈只读已收敛：60s样本主线程在_execution_scope的threading.Lock.acquire（无timeout），但其后drain实际返回，不能称死锁/永久停滞或AV现场。两个secondary在resident_checkpoint中已release执行锁后等resume，不能指认为锁持有者；残缺notification.call帧的API/持锁者/AV指令仍UNKNOWN。不改锁/延长超时。
- `TLS-STATE-WRITER-READ/a1` 改派原只读/root/sdk_drain_stack_read（6.1Sol high）：针对本次saved_base_matches_domain=false、restored_base_matches_saved=true，在C当前Source有界定位runtime_tls_base的写入/creator state更新及执行锁覆盖，找可能将worker域保存到creator state的具体路径。复用已证_save_domain确有新dict/base/epoch、restore逐项、safe_restore不改alias及creator_crt_context退出重存事实，不重复验证这些结论；从实际抛错点和最相关直接调用链展开，若无法判定给最少缺失观测，不猜删除guard/重绑/默认base或整套线程重构。不改文件、不Native/网络/QR；源文件写权仍冻结。
- `A2-NATIVE-REFERENCE-GAP/a1` 预留原/root/resident_actual_execute（6.1Sol high，只读阶段）：只核本次新Own刷新请求与既有、版本/请求key绑定可核的Native type1成功参考之间是否已有可复用字段对照及真正未查差异。优先读现成type1-issuer-readiness/sdk-type1-peer-origin/onebot-observe-20261204既有摘要；已证D2/TGT/key映射、header字段来源、SIGN command/body/wire绑定及arg4停止项直接复用，不重做机械映射或猜改appid/票据。若已有合格Native对照，给最小公开字段差异及其资格；若没有，给精确缺项与现成可用证据，不发新Native请求/采集、不重跑Own/扫码。只读Source/私有既有资料，无文件/Doc/Git写权，不读不相关消息/材料，不把跨build/key样本或-10003直接当因果。
- TLS静态结果：public operation取得execution锁/lease但不切creator TLS，_caller_mode1_context按当前tid选_crt_domains中的creator，public分支未限定runtime alias；caller_mode1_srw_acquire随后把当前runtime snapshot写进所选domain.state，可在持锁下把root/其他域状态存给creator。sleep另要求secondary owner，不直接计公共路径。本次关闭notes在finally重存之前已不一致，证明此前已有坏state，尚不能证明实际命中该候选写点或等同AV根因。精确Source链由只读叶报告：signer481–488/setup109–146/public lifecycle1017–1020→logger65–71→threads799/838–840/856–858。
- `TLS-PUBLIC-DOMAIN-DESIGN/a1` 预留6.1Sol high workflow_architect，只读当前Source与上项已证事实，判断public caller mode1合法当前域及现有lease/state归属接缝，确定最小语义修复和必要验收。不得将已证映射/锁调查重做、仅加guard提前失败、强行重绑TLS/禁检查或另造线程框架。只查选择状态归属所需直接上下游；区分静态可达缺陷、本次因果和需要Native证据范围。无文件/Source/Doc/Git写权、无Native/网络/测试或QR；交明确文件/接口契约及原错误/资源/预算保持约束，Root据此决定实现。
- A2参考缺口已核清：现有Native是52230、SDK key/mode绑定合格，14请求/3非空回复已有认证证据；最近device样本a2/newfamily-history-events/000149→000190是SDK status0/12B token。历史只存cmd/echo/pb/seq，outer_sso_status明确NOT_EXPOSED_BY_CAPTURE；没有同请求实际type1外层header appid/selected peer来源。a8-type1-self-read hit=false/hits0，a6现成只读器只有SDK guard/key/generation/mode，不具MSF实例/+2C8/selected-peer接口。故不能拿SDK AES成功补外层D2/peer资格，也不支持猜改Own appid/票据/arg4。本项停止重复字段映射；原报告onebot-observe-20261204/{a5-analysis,a6-live-key,a8-type1-self-read}及type1-issuer-readiness/sdk-type1-peer-origin可复用，无新Native/网络/改动。
- TLS架构已收敛：public mode1应使用现有creator域；lease仅线程/串行授权，域由原factory/service发行对象决定。修复接缝为signer._operation在原registrar.operation内进入_creator_crt_context，覆盖phase/setup/调用/detach finally后先退出creator，再退出lease/执行权；保持SRW按native tid选域，不按当前alias猜域。为保留原无事件/无calls InputError可恢复性，CRT激活后取调用段基线；仅原谓词成立且signer未failed的同一InputError暂存原对象/traceback，让CRT正常退出后在lease内重抛，外层仅CRT退出成功的同对象获原open分类。其他异常或CRT进入/退出失败不豁免，叠加退出失败保留原输入错因果。Source内失败原public_call已置signer.failed，无新策略参数。
- `TLS-PUBLIC-CREATOR-IMPLEMENT/a1` 授原/root/resident_actual_execute（6.1Sol high）单一写者：仅C/src/qq_nt_replica/primary_windows_signer.py、tests/test_primary_creator_domain.py、tests/test_primary_caller_mode1_resident.py及必要signer manifest行/sidecar，私有A/tls-public-creator-context-20261205/a1/证据。按上述接口/错误契约修复真实公共入口，其他Source保持冻结，不写RootDoc/L/Git，不删除guard/重绑TLS/改SRW或lease、不改网络/预算/重试。
- 必要受控验收只覆盖本改动：真实_operation→creator发行/receipt→caller SRW保存恢复接缝，替代物理QQ Native边界，证进入及SRW后creator alias/PTD正确、creator.state不混root/worker、退出恢复域外状态、连续第二次调用/受控close；无副作用InputError原对象传播且域/owner可继续，Source内SRW失败仍failed及unknown锁/债务保留，输入错叠加CRT退出失败保留双原因。复用有效未变证据，不跑此前超时的creator-domain整文件/第三轮旧检查，不QQ SDK Native/网络/QR。若受控factory无法隔离固定QQ Native则回报具体缺口，不擅自扩大实际验证。
- 实现者先取得失败再修复的必要行为证据并集中完成最小候选，记录精确文件SHA/命令/结果/输入范围并静止；这是已证静态可达缺陷的修复，不先宣称本次TLS或AV因果已证。完成后仅对实际增量安排一次独立审查；无新实际GO。
- 新受控case的factory初始化曾两次未到断言/超时，均保留原证据，不计red/pass；短Python栈已定位MagicMock.fallback无限生成链（_adapter_observer→runtime._allocate），不是QQ Native等待。仅给新case受控observer的fallback有限None是具体fixture修正，可作一次有限目标检查；原默认不变，不再重跑旧超时。
- 测试边界修订经架构确认：若完整factory仍不能有限运行，允许真实_operation+协议级受控CRTcontext检查本次编排/异常语义（lease内上下文覆盖原finally、纯InputError同对象/traceback、Source失败分类、退出失败双因果），不发行receipt、不复制issuer或增加生产测试接缝；这类MODEL不证明真实TLS/PTD/保存恢复/close资格，未变SRW证据仅按原覆盖复用，新Own实际另验。不能为追求red继续投入重型fixture。
- TLS候选已静止4文件：signer352caf8292d1260aac762c1a0dc62c963b2014f4c0f93cbcf7020c586f430f4f、creator test d4ff5ee6fe51ae3d7579cb198d7f03f6c253945c237c45acdbb5fc024de6344e、manifest8505c4ce3c5922543e1530c6b6007975d332c2a07d6f3235ab235bac5f0f612c、sidecar865d35ff7c0174e4bbc79a8bfdd2fa1897af852bf5f221e20642969826deae3e；caller-mode1测试/threads/lease未改。私有A/tls-public-creator-context-20261205/a1/candidate.json SHA33c9faf927c3e77a95e64eb9ce7ecbde93f2176b49002bf6a9c7ce7310f6bd6d，final-checks.json SHA513b9448ad298489717e1668f30f2adbdb0ea54cb7f7527795a812266d1a50d1。原协议级case实际red1failed/0.28s；修复后PublicCreatorOperation 6passed/0.14s，语法/CRLF-aware/manifest通过，最终仅CRLF按LF规范化输入续绑。完整factory遇owners未适配后已停止并移除试验，相关失败不计生产red。无QQ Native/网络，资源0、write_quiesced。
- `TLS-PUBLIC-CREATOR-REVIEW/a1` 交原独立/root/resident_demux_review（6.1Sol high）：只核上述冻结4文件/当前diff及必要实际上下文，判断creator归属/各受支持Signer路径、lease及phase/setup/detach顺序、基线/纯InputError同对象与traceback/open、CRT或Source失败及双因果、manifest范围；复用当前6MODEL和原未改Source证据，不重跑旧factory/全套，不夸大模型TLS资格。无文件/Git写权、QQ Native/网络/QR。
- `SDK-ONLY-CREATOR-PREPARE/a2` 授原实现者仅私有A/sdk-postproof-diagnostic-20261205/a2/：复用a1同一合法Own a5 DTO/profile、原入口行为/受限端点/600-480-720预算及原supervisor，更新本次路径与当前冻结Source必要绑定，显式绑定本TLS候选但HEAD先标待Git最终值。禁止复制旧SDK cache/Token、改entry业务/Source/Doc/Git或实际启动；先回新argv/pins/SHA。准备可与独立review并行；实际GO另记。
- TLS增量review已approve：冻结4文件/红绿证据/manifest匹配；execution→lease→creator→原phase/setup/调用/detach及退出顺序正确，无新增直接嵌套重入；supplied signer无threads仍nullcontext。基线/同对象traceback/原open与失败/双因果均符合合同。复用6MODEL，无重跑，无新实际TLS/close资格。
- SDK-only a2已备：INPUTS919e8bc2f1443e109bc75807dc36481764fd73048b85cf37503fd2b386e1d3ca、launchcf7a69ed139b6c8dc183325bfee858b149ed46a909dac8934eed93bf55f4efdf、entry1e332820b55b9b3c55b5c2011f62b74573594ceecdc12a8615d9a414967e98c0；supervisor仍5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8、ORIGIN仍41d80a3df3f04418872caceb94fb9216a27aab732ce59ecd80a05cd5b4d1f5e0。97Source仅signer/manifest/sidecar三行更新、94复用；entry只合同标签变化，反替换后业务bytes与a1相同，预算/端点/loader/DLL及35角色blob不变。两脚本语法pass，无新storage/execution/QQ Native/网络/QR；原PENDING仅准备状态，最终Git后更新。
- `TLS-PUBLIC-CREATOR-GIT/a1` 授原/root/resident_demux_git（6.1Sol high）仅定向提交冻结4文件+本Doc共5文件，正常push原签名分支并核远端=HEAD/index/worktree clean。不改文件内容/main/force/reset/stash/add-all/私有材料，不重跑检查/Native/网络。Root此处Doc静止供交付；源码写者静止。

### SDK-ONLY-CREATOR-ACTUAL/a2：修复后一次有条件实际GO

- 授原/root/resident_actual_execute（6.1Sol high）仅在上述Git完成、原签名分支远端=本地新HEAD且包含冻结4文件+本Doc、必要97Source/原DLL/helper/材料绑定精确匹配、前次原PID均gone后一次执行a2/supervise.py `--root-go`。不符停止，不改源码/续期/重试。最终HEAD实报后允许仅更新私有ENTRY.head为该真实HEAD，并同步launch.inputs_sha256；这是必要的Git身份绑定，不改变Source/材料/业务参数。须先回新两SHA由Root登记，再按本GO执行，entry/supervisor/ORIGIN保持既定SHA。APPROVED另绑定启动时本DocSHA，当前允许仅RootDoc协调更新dirty。
- 完整child argv：`C:\Python314\python.exe -X utf8 -B <A>\sdk-postproof-diagnostic-20261205\a2\sdk_only.py --run --inputs <A>\sdk-postproof-diagnostic-20261205\a2\ENTRY-INPUTS.json`，最终精确argv及输入绑定见launch SHA d7300280a13edbfa249b18e7b0c9e429faf224bab9cf271526a34f4596ee5074。新隔离core/storage/Owner，用a5本方合法DTO/profile重新请求认证安装及SIGN；不装旧SDK cache，目的核修复后的公共执行与实际关闭，业务状态和TLS/Sourceclose/AV分别记录。当前type1 -10003仍未解决，不强求服务端成功掩盖失败。
- 外部目标仍TCP一次msfwifi.3g.qq.com:8080及Source自然Qimei https://snowflake.qq.com:443/ola/v2 POST；global600/SDK480/parent720原绝对预算，index1/loader10.0.26100.9974不变。共享仅原HKCU QQProtect installFlag/installStatus授权；Seconfig写/NetBIOS RESET false；不改用户QQ/OneBot/代理/TLS/hosts。无需扫码，不自动新QR/换票据/重连。
- 原Popen/PID/birth/image监督至reap/handleclose，启动即回身份/capture，重点回auth/install/SIGN/proof、drain/刷新状态、phase.close/activation.exit/core.close及资源债务实际结果。栈timer覆盖run及关闭，cancel/fileclose与OS回收分开。写权仅私有a2和T新capture，Source/测试/manifest冻结，Root仅协调状态；失败真实保留，不据模型或guard未触发就宣称全部TLS/AV根因解决。
- Git已实报167f3b442a46b808ba83dabd04a3122f134af54b，原远端相同、提交时index/worktree clean，恰冻结4文件+Doc（当时DocSHA3757368cc37b442a8482b791a25399e72b28e586f1096ba835f3452ef35240c0）。启动前发现准备ENTRY.head仍PENDING_FINAL_GIT_HEAD，入口checked会拒绝，实际未启动。Root修订上述身份元数据绑定限制，源于原GO误将待最终化HEAD也冻结；不能删入口身份检查或称已发请求。
- 最终身份元数据已就绪：ENTRY.head=167f3b442a46b808ba83dabd04a3122f134af54b，新INPUTS SHA d4023b63ddbfe464f3d51902af14f3728ad69c29bc6be2ecb56d26b16216a1df、新launch SHA d7300280a13edbfa249b18e7b0c9e429faf224bab9cf271526a34f4596ee5074；JSON差异仅head及inputs_sha256。entry/supervisor/ORIGIN及业务参数未变，尚无execution/Native/网络。Root登记后本次原有条件GO可执行，仅核必要输入和当前DocSHA，不重测或自动重试。
- 已一次启动：UTC13:23:15Z、session69000、parent27712/child32388、birth134409505957480345、image C:\Python314\python.exe；capture T/20261205-132315-916wma_r。预检HEAD167f3b4、4candidate/5私有入口及97Source/DLL/helper/roleblob匹配，启动时仅Doc dirty，GO DocSHA79e6ef1dca3b65640e7c87195a1cc7b5d25d522690ca8e208d6463f37330ce7d。原Popen监督中，无新扫码。
- a2已自然终态：completion32/confirm33/install34/SIGN35/proof36成功，drain39耗34.221s后返回，2项pending进入刷新42/send45/receive47/failure50；关闭52→53失败、activation.exit/core.close未到。此次内层为NORMAL_SDK_RECEIVER_IDENTITY，trace为registrar.close→destroy_task/stop_checkpoint→_issue_ticket('close')→worker caller submit→RequestTransportBinding.type→Normal._type；错误树未见原runtime_tls_base/D78失败，不据此宣称所有TLS或AV根因解决。监督自然108.815s、child0xC0000005、未terminate、reaped/handleclosed真；执行者仅收敛OS0/capture/最终异常及绑定，无自动重启。
- `NORMAL-RECEIVER-CLOSE-READ/a2` 预留只读6.1Sol high workflow_research：用本次精确trace/child-result和当前C有界核Normal.close/_type/receiver校验、RequestTransportBinding.type及Fresh.close原顺序，解释逻辑关闭与Owner任务销毁回调的实际生命期，具体是closed导致还是对象身份不同。只读必要直接路径/既有固定Source证据，复用前项TLS调查、不扩成线程重构或猜AV/改appid。不得简单放宽身份检查/闭后返回默认type/换关闭顺序；先给真实契约及最小修复选择/所缺证据。无写权/Native/网络/QR，不重复实际run，原执行者只收敛终态。
- a2最终摘要execution/observed-summary.private.json SHA38f3ebe22dd1e376a03bf9adec02953d4b4821a4c4fa88833f4640fada97b709；events SHA528b75840d9ad2c24a79e17b5c41845b495c5bad3da60af99aa895b7104f5032，54events/82blob长SHA通过、available/closed真、0unsupported/0capturefailure。device SDKseq2/wire7460772，业务失败时global498.907s/SDK379.282s/parent618.670s尚余，online seq3未开始。parent27712/child32388已gone、原handle关闭；正常timer/file关闭无checkpoint、OS退出释放，AV原因unknown。5必要Source绑定未变、实现者静止、资源0，无新运行。
- receiver调查已证：Normal._type的guard合并receiver身份及_closed两条件；Fresh.close先normal.close再owner.close，而normal.close无条件_closed=true且未解除binding。因此closed足以解释此次校验失败，不证明对象变了。不能只删该getter的closed检查：close ticket经submit_cached/handoff/dispatch，type之后只有duplicate分支提前返回，否则注册pending并send→Normal._enqueue，后者仍拒绝closed。是否此ticket必定duplicate尚未证，需先收敛生命周期合同，不逐guard试补。
- receiver只读最终校正：caller_queue.consume构造metadata command/tag为空，而当前dispatch要求非空command，故其duplicate判据为false，正常路径确实会走send/_enqueue。_issue_ticket('close')当前帧是在重抛已保存的worker failure，不能把异常发生时点归为新close ticket发行。实际失败瞬间receiver相等与closed两条件未分别保存；事后closed=true不能补写该瞬间。Source binding强引用存活至其Native receiver析构，与carrier逻辑关闭不等同。直接放行_type/改close顺序均无完整合同依据。
- `NORMAL-RECEIVER-FAILURE-NOTES/a2` 授原/root/resident_actual_execute（6.1Sol high）局部诊断写权：仅C/src/qq_nt_replica/primary_normal_sdk_transport.py的原_type失败分支及该行manifest/sidecar，私有A/normal-receiver-failure-notes-20261205/a1/。原guard/错误类型/返回/关闭/producer语义不变；在实际抛InputError时附receiver_matches_expected、normal_closed两条bool note（不含地址/密钥，不新logger）。必要纯受控验证仅区分两种原失败并经现有异常组/capture编码读回notes；不跑重型factory/Native/网络/QR，不先做receiver生命周期修复。此为避免误判故障时点的必要观测，非签名算法进展，不安排机械Source重审。实现者静止回精确候选/证据，Root另给Git及一次实际诊断GO。
- 两bool诊断已静止3文件：Normal f532ad6cda6c7c8f22067b177a691f41be6f2995345b03d101f2b1ddf945288e、manifest0a1895934ff93154c3747f70424e743ab0768d612b993b1177084d0d49cdbfe8、sidecar76270bb0691519a95b085e423d64e5c1948d449d0b1d8f0933ac150790531cb3。A/normal-receiver-failure-notes-20261205/a1/candidate.json SHA31040fe6c176e3d9d6928282823781204b63f3b580d2df305dc89adbd6a8deca，final-checks SHA9c0d65b82d1072ac17175f555ba96f6c6697f6d32921691f59431ff38f885976。两原失败经ExceptionGroup→现有capture→JSON读回通过，错误type/args与成功return0不变，语法/manifest/CRLF-aware通过。首个私有fixture因capture根拒绝已保留，后仅fixture把根设授权A目录，无生产根变化；无新持久测试文件/QQ Native/网络，资源0。
- `NORMAL-RECEIVER-NOTES-GIT/a1` 授原交付叶仅定向提交上述冻结3文件+本Doc共4文件，正常push原签名分支并核远端=HEAD/index/worktree clean；不改内容/main/私有材料、不重跑检查、不Native/网络。RootDoc此处静止供交付；Source写者已静止。

### SDK-ONLY-RECEIVER-DIAGNOSTIC/a3：仅两项现场值的一次条件GO

- 授原执行者仅私有A/sdk-postproof-diagnostic-20261205/a3/准备并在条件满足后一次运行：复用a2业务bytes（私有合同标签/目录可换a3）、原supervisor5e17949baa33fd0281cde81d02a9654428cc21f849b0b51817ebe889690fc1a8、ORIGIN41d80a3df3f04418872caceb94fb9216a27aab732ce59ecd80a05cd5b4d1f5e0及Own a5 event3/71/72/35blob，禁止旧SDK缓存。97Source仅Normal/manifest/sidecar三项增量重绑，其余94复用，entry业务须与a2反标签归一相等。先报告准备精确hash，无实际启动。
- 仅在Git交付者实报最终HEAD/原远端一致/工作树clean、冻结3Source与原候选及必要DLL/helper/材料/前次OS0核符后，允许把a3 ENTRY.head最终化、同步launch.inputs_sha256并写私有APPROVED/最终HEAD/本DocSHA；实际两SHA及entrySHA保存preparation并立即回报，无需Root再冻结身份占位符。完整child argv固定为`C:\Python314\python.exe -X utf8 -B <A>\sdk-postproof-diagnostic-20261205\a3\sdk_only.py --run --inputs <A>\sdk-postproof-diagnostic-20261205\a3\ENTRY-INPUTS.json`，parent同Python运行a3/supervise.py `--root-go`。必要绑定不符停止，不改Source/测试/私有entry业务/重试。
- 本次只定位worker首次InputError的receiver_matches_expected/normal_closed，原guard与关闭顺序不改；SDK新auth/install/SIGN、刷新及close仍据实保存，不把诊断重复当算法进展。TCP一次msfwifi.3g.qq.com:8080及Source自然Qimei https://snowflake.qq.com:443/ola/v2 POST，global600/SDK480/parent720/index1/原loader/DLL保持。原QQProtect两值范围，Seconfig写/NetBIOS RESET false；不改QQ/OneBot/代理/TLS/hosts，无扫码/新QR/换票据/重连。写仅本私有a3/T新capture，Source冻结、Root只协调Doc。原Popen全程监督到reap/handleclose，启动即回身份/capture和最终元数据SHA；Source close/栈timer清理/OS退出分开报告。
- 两bool代码已交付1a41018c596bbe7055c95e327004b78409f663aa，原远端相同、提交时clean、恰冻结3文件+Doc。a3已一次启动UTC13:38:52Z/session4266/parent36460/child27788/birth134409515322514699；capture T/20261205-133852-0_r9i8hy。最终INPUTS b25ee67d3d99c51e827315eb96cc1b2de766eb2160d0629df8baf7729f8acb8d、launch59e1633a37bb9a93b15ed78ed698f7f173bda14031f6a35418aef940ed6e7fe4、entrye151d45e3c975449584234b8c50a55109172c7ad6baa7840d349129691761b5b；final-run-pins SHAa7a78668a637145c6d9f22e22e97e5cef836d70a085eff92f6c23e0866b17af2，supervisor/ORIGIN原样。启动前97Source/原bindings/前次OS0均核符，DocSHA2311da9590a89e4506e74e8917fb875cfed9c349a01bdf152e22a2b44e4c3c17，无新QR。
- `LOGIN52230-CURRENT-LOCATION/a1` 预留6.1Sol high explorer，只读有界核是否已有更新的52230登录profile/现成handoff，避免持续以旧51728快照推断资格。只查C当前仓库及其origin分支refs、P/replica-primary-sign-core-20261019下登录相关顶层目录及命中源码；已知L冻结/51728、当前签名回调已有、字段映射已证均复用。不得读取其他工作区任务账本或接管登录开发，不修改仓库/refs、不fetch/checkout/切分支/新登录/网络业务；git ls-remote只读refs允许。只回实际命中新版本的源码/接口/构建绑定，找不到仅报告所查范围，不以文件名或52230字样冒充已证登录材料。
- a3最终现场：同一InputError原失败body附两note为receiver_matches_expected=True/normal_closed=True（event54及child-result原traceback一致）；证明失败时身份正确且已逻辑关闭，event54记录时间不是首次throw时间。bootstrap认证/安装/消费仍通过，drain24.577121s返回；device SDKseq2/wire8106956外层-10003，online seq3未开始。phase.close失败、activation/core未到，尚余global516.217s/SDK396.648s/parent635.989s，不是deadline。原父36460/子27788自然91.994830s/0xC0000005、未terminate、reaped/handleclosed、两PID gone，资源0。A/sdk-postproof-diagnostic-20261205/a3/execution/observed-summary.private.json SHA8d0c64f5377a6fbea04527e37dbbded84092f39320f76ce46988b31e715323dd，events SHAa69d55fc05aa4da740596f2363adcb6563d23c727010a5fe252615252fce974f；54events/82blob长SHA通过、available/closed真/0unsupported/0capturefailure。1栈8873B SHA04a3c11ca3c07dd9aad5d5386575f3b18b70b5610ecf56a9c437da615a7a076e；6必要Source及5私有输入未变。Source close/timer正常完成未证，OS已回收，AV因果仍unknown。
- 更新登录实现检索已结束：C当前入口仍加载L/G/entry并沿现有on_authenticated，L profile/QUA/LoginProfile/RegistrationProfile均明确experimental51728，require_production始终拒绝；C packet_inputs亦限定experimental51728。origin仅当前签名分支及README main，没有额外登录分支；限定根内未找到新版52230登录实现，不据此断言其他位置不存在，也不把跨版本视为-10003已证原因。现成交接API无需重造，未读密钥/未新登录或修改L。

### 当前行动边界（覆盖前面的已消费GO）

- 本轮resident a1–a5及SDK-only a1–a3实际GO均已消费、所有对应任务进程已退出，不能重复执行；Source写者与只读叶均已静止，无后台资源。无需用户再扫这轮二维码。
- 业务状态：bootstrap材料链Own-real通过；device刷新已收发但外层鉴权-10003；online刷新未执行；整体签名服务NOT_COMPLETE。所有四SDK命令/模式/通知、protocolTokenHex、全SIGN数学或任意业务接受的原缺口没有被本轮主链成功覆盖。
- 关闭的已知工程问题保留：Normal终态拒绝submit应保持，需明确停止Source producer、处理最后pending、再终结已发布binding的次序。不能只删_type检查、返回默认type、反转整个close或伪清债务。尚无生命周期修复候选或新Native/网络/QR授权；当前优先外层鉴权诊断，不让清理路径修补替代签名服务主目标。
- 本文最终同步授原Git交付叶仅定向commit/push此Doc并核远端同值/工作树clean，不改任何Source/私有数据或重复行为检查。

### -10003策略澄清：真实服务端提示与可判别对照

- 本轮仅只读诊断。a3 event47真实184B回包blob-00047-0002.bin，SHA464c545e65d9edb55869f1ed32c58da229ad882448187af8c1e3a22660fcee67，严格既有codec解出wire8106956、SSO -10003、SsoSecureA2Access；first_string为47B UTF8“身份验证失败，请你重新登录。(s21)”，third_string/payload空。extension有标量9=4/21=0/25=2，另header_word及payload后4B非零数据语义未明，不猜trace id。此前Normal仅包装status而未显现该文字，摘要也遗漏；不把(s21)与SDK内层1003或登录TLV21混用。
- 基于原文，当前优先核认证SSO路径中的签名提供者及会话绑定。SDK内层材料认证/后续SIGN消费成功不证明该SIGN已被带票据SSO接受；51728登录与52230 Source资格仍unknown，不猜改appid/票据或用反复扫码代替定位。
- 只读可行性已核：L的LoginContinuation.prepare_registration(sign_result=provider)/common.sign_request可注入当前SIGN，原Envelope保留现有登录封包；当前owner.sign_result有raw入口。候选诊断是保留已成功注册链的profile/材料/编码约定、只替换签名提供者，先检验当前SIGN在既有认证入口的接受情况；仅设计，未实现/未发包，不声称能直接沿现成Fresh执行。
- 限制明确：Fresh SourceCold12Encoder仅接受4个SDK命令，没有普通控制插槽；现有InfoSync是注册请求，原continuation仅在CREDENTIALS_BOUND允许、ONLINE不允许重注册，无证据可当无状态ping；startup heartbeat是UIN0/type0，不能验证登录态。两套encoder字段来源也不相同，不能称严格同encoder对照。需在现有签名provider接缝设计一次合法注册对照，不直接重复InfoSync或篡改状态。当前尚无新实现/Native/网络/扫码GO。
