# 签名工程：唯一当前状态

更新：2026-12-04。**Own bootstrap→confirm→sameOwner SIGN已实证；整体NOT_COMPLETE。旧a5刷新外层SSO -10003；本轮同accepted连接的resident组合已实现、MODEL及独立审查通过，真实验证待新扫码。** 当前空SDK缓存关闭及一次SIGN/drain后关闭已有实际正例，a5带材料路径TLS问题未复现/未宣称修复。不使用“接近完成”百分比。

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
| capture manifest／异常事件 | 保存采集available、closed、complete、unserialized与异常因果/堆栈；此次候选补独立status字段，不把SSO -10003与SDK 1003混成code=null。notes保留关闭失败瞬间三关系，不写原始指针 |

capture完整与业务成功分开判断；写盘失败/不支持对象如实影响采集状态，不用进程已退冒充正常close。原始TLV、密钥、收发及详细异常仅存私有G，不入Git或聊天。此处日志改动及既有轻量检查只证明可诊断性，不算新材料签名闭环进展。

## 已有能力与边界

| 能力 | 已有实现／现成入口 | 已证范围 | 未完成边界与证据 |
| --- | --- | --- | --- |
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime | implemented、MODEL；Own-real 已返回 SIGN，且成功基线证明后续 SIGN 与已安装 SDK材料、extra、digest、runtime 关联 | 不证明全 SIGN 数学等价或任意业务接受。证据：`A/qimei-sdk-sign-vertical-20261201/a5/{execution/,verification/offline-verification.private.json}` |
| Normal SDK 请求→认证→安装／发布→选材→sameOwner SIGN | [NormalSdkTransport.step_once](../src/qq_nt_replica/primary_normal_sdk_transport.py)；[FreshNormalSdkSession](../src/qq_nt_replica/primary_authenticated_sdk_session.py) 是已实现的认证来源组合入口 | Own-real cold a5 及 restore a1 已有同 Owner SDK回包认证、验签／业务解析、cache空→非空、后续独立业务 SIGN消费；本轮Fresh a2至a5另证Origin20自身身份非A2 bootstrap安装12B材料、confirm与sameOwner消费；Fresh a5刷新type1实际收发并得到外层SSO -10003，未安装新材料 | 仅报告所绑定分支，不覆盖所有四命令、secure/empty/mode1、全部刷新与通知。证据：上述 a5、`A/qimei-restore-20261201/actual/a1/` 及其 `verification/`，本轮 `A/fresh-bootstrap-composition-20261204/nonwait-init/actual-a5/execution/` |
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

当前代码提交为 **`7c2b895af101bf81fdae3dd725ade2c160eb3d53`**（5个resident组合代码/测试/manifest文件），签名分支 `codex/signature-material-b-20261120`，main未改。前置5eaf068交付nonwait/FIFO/原批生命周期修复，ef78381追加D78失败原因细分，ee26ec6补原日志字段/异常调用链/关闭notes。本次保留原accepted连接并按顺序切换core；没有改SIGN数学或登录算法，尚未证明解决-10003。后续纯文档提交不改变此代码标识；远端交付由同名origin ref核对。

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

## 下一步：等待新扫码后验证resident组合

1. 已实现/已证明的bootstrap、选材、SIG消费、锁序/原批生命周期及限定close不再重复装配。新交付只解决同一accepted连接的组合能力，MODEL与独立审查不能替代远端验收。
2. 公共脚本 `run_authenticated_sdk_session.py` 通过 `--qimei-worker-bridge <DLL Path>` 配对 `--connection-index <uint32>`选择Fresh，再配既有 `--trusted-capture-root`。DLL Path不是活worker，真实SDK Owner在current core内创建；非Fresh legacy及显式offline DTO脚本仍是各自原范围，不能冒充resident。
3. 下一次实际GO须绑定本代码/Source及DLL/sidecar、真实Own profile/新accepted会话和有限预算，记录原连接身份/原11累计剩余、认证安装/刷新及同Owner消费、完整异常和正常关闭。不能照旧a5的offline resume或旧pins启动，不因上次phase120s失败而隐含逐请求续期。
4. 当前公共入口必新建transport并无条件发QR，没有免扫码resume/导入其他live accepted连接路径；本任务旧socket均已关闭。用户此前要求“暂时离开，需要扫码时暂停goal”，本方代码/检查/交付就绪后在此等待扫码，不提前发码。全范围其他未决项保持原范围，不缩减Goal。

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
