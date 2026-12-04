# 签名工程：唯一当前状态

更新：2026-12-04。**分段 Own-real 已成功；整体 NOT_COMPLETE；Goal PAUSED；最新 3 个生产文件候选因 P1 锁风险不可运行，尚未 actual。** 不使用“接近完成”百分比。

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
| Normal SDK 请求→认证→安装／发布→选材→sameOwner SIGN | [NormalSdkTransport.step_once](../src/qq_nt_replica/primary_normal_sdk_transport.py)；[FreshNormalSdkSession](../src/qq_nt_replica/primary_authenticated_sdk_session.py) 是已实现的认证来源组合入口 | Own-real cold a5 及 restore a1 已有同 Owner SDK回包认证、验签／业务解析、cache空→非空、后续独立业务 SIGN消费；无需重写 adapter 或核心链 | 仅报告所绑定分支，不覆盖所有四命令、secure/empty/mode1、全部刷新与通知。证据：上述 a5、`A/qimei-restore-20261201/actual/a1/` 及其 `verification/` |
| Own Qimei cold＋restore | [Qimei factory](../src/qq_nt_replica/primary_windows_qimei_composition.py)、[module backend](../src/qq_nt_replica/primary_qimei_module_backend.py)；原 producer/codec/Store/getter | Own-real cold carrier→解析→提交／持久化→getter/config→SDK key28；合法密文缓存恢复→SDK→SIGN 已分别取得限定独立资格 | 当前缓存 TTL、跨环境绑定未知；不能借另一 profile，也不能把首次配置复制或空文件当服务器发行。证据：cold a5、`A/qimei-restore-20261201/actual/a1/{ACTUAL-RESULT.md,execution/,verification/}` |
| UIN配置、通知、刷新 | `confirm_uin`、`request_device_refresh`、`drain`；[module_sync](../src/qq_nt_replica/primary_module_sync.py) 与 notification/worker 路径已经实现 | Own-real run4：baseline SDK成功，SAME_CONTEXT_NOOP→FULL_NOTIFY 配置及公开身份匹配，postconfig SIGN材料关系通过；部分 warm同值及通知 MODEL/实际阶段证据可复用 | run4 第二 exchange／刷新后最终 SIGN未到。run4 暴露的 module_sync worker绑定后来已实现并在 run5 越过，**不是待写功能**；完整 FULL_NOTIFY target-task、刷新新材料及最终 SIGN仍缺。证据：`A/uin-notification-assembly-20261202/run4/{actual-result.md,execution/,verification/}`、`run5/actual-result.md`、`run19-prep/actual-result.json`、`A/normal-source-warm-refresh-20261201/` |
| protocolTokenHex 与 Token角色 | 现有已装 wrapper 的异步 acquire/sign 包装是参考；不是新建接口的依据 | 静态参考可见 await、falsy/empty、UTF8→hex投影；SDK材料 cache→consumer→序列化路径已有 Own实现及有限实际证据 | protocolTokenHex 的固定 Native producer/consumer、Owner绑定、None/空/非法值尚未闭合；不能按名字等同其他 Token。证据：`A/{PROTOCOL-HEX-ORIGIN.md,PROTOCOL-HEX-PROXY-QUALIFICATION.md}` |
| close 与失败债务 | 原 Normal/Owner/Qimei worker/IO、activation/core close；失败保持 retained/debt，禁止伪清零 | 有 Own-real 正常 close、healthy pending close及 late no_pending有限正例；Qimei timer停止、join、IO债务保留已有实现／MODEL | 部分旧失败只能由进程回收；并发 inflight、全异常展开、逐 DLL卸载与所有 pending/node债务未全证。证据：`A/healthy-pending-close-20261201/a1/`、run4 actual-result、`A/actual20-normal-resume-20261203/a6/actual-result.json` |

Token角色必须保留：登录 d2/tgt/d2key/21TLV 是会话输入；Qimei main 是设备材料并在已证链进入 SDK key28；SDK响应 Token 是安装缓存材料；SIGN.extra 在限定基线与选中材料关联；SIGN.token 是调用上下文输出；protocolTokenHex 是尚未完成绑定的另一个接口输入。它们不能互相代填。Native 后续 SDK请求复用响应 Token，也不等于 Own SIGN消费或 protocolTokenHex完成。

## 材料库存：文件还在，身份链不能拼接

| 资产／来源 | 位置 | 已证用途 | 当前限制 |
| --- | --- | --- | --- |
| Own Origin20 登录 | `T/20261203-140652-ajy__03p/`；DTO来源绑定 `A/actual20-normal-resume-20261203/a6/{ORIGIN-INPUTS,ENTRY-INPUTS,input-pins}.json` | accepted/ONLINE、InfoSync成功、21TLV、sessionDTO与其原 GUID/profile 仍在；必要 DTO子树已核 | 票据当前有效性 UNKNOWN；整体 capture有旧 unsupported项不等于必要 DTO丢失。它不是 SDK材料，且已证与 run4 Own profile不同 |
| 其他已知 accepted登录 | `T/20261124-094010-4mbxfr34/`、`T/20261127-230826-8avs4h50/` | 已知成功 capture列表 | 不据同账号认定同设备；本轮未恢复或重新比对，不新增可复用会话结论 |
| Own Qimei缓存＋profile | `A/uin-notification-assembly-20261202/run4/{restore-input/,restore-input.json,execution/qimei/}`；来源 `A/qimei-restore-20261201/cache-preflight/a1/data/`；profile来源 `A/qimei-sdk-sign-vertical-20261201/a3/preowner/identity/own-device.json` | main/identity1/settings/RanMgr持久材料及合法 Source恢复基线保留 | profile与 Origin20不同；当前 TTL、机器／context绑定及是否自然刷新未验证。不能复制 GUID、合并身份或把 Origin20认证配给该缓存 |
| Own SDK已关闭基线 | `A/uin-notification-assembly-20261202/run4/execution/` 的请求、回包、认证明文、key28、qualification、postconfig SIGN等私有文件 | SDK安装、选材及 sameOwner SIGN阶段证据仍在 | Owner/runtime已 close、进程已退出，不能声称仍 resident；保存的 cache/Token证据不等于新 runtime可合法恢复的会话。run4 Normal细项债务未全采 |
| Native QQ／OneBot参考 | `A/onebot-observe-20261204/a2/{private-history-events/,newfamily-history-events/}`、`a5-analysis/`、`a6-live-key/` | 已保存 SDK收发、当前 key/selector私有快照；14请求及3非空回复离线认证；下一 device请求携带前一回复 Token | 不能拼入 Own。初期 capture未保存其 AES key，field3只是 device_random；actual26缺请求绑定 mode0 key/明文。后来 mode1当前 key不能补写早期 ShareKey事实；Native业务 SIGN消费未证 |
| Fresh第一次失败 | `A/fresh-bootstrap-composition-20261204/a1/execution/`；`T/20261204-130120-rkxgxldu/` | 两次自然 Qimei POST及 traceback/raw保留 | HttpSendRequestA失败；嵌套异常属性当时漏存，原错误码不可恢复，capture incomplete。main64B/RanMgr190B不是 server-issued证明；SDK/confirm/SIGN均未到 |
| Fresh诊断失败 | `A/fresh-bootstrap-composition-20261204/capture-fix/diagnostic-run/execution/`；`T/20261204-132245-vzymtfci/` | 两次自然 POST均报错；传播异常叶真实 error12029、发送标志、三个 Internet句柄关闭已保存；capture complete、failures0、unserialized0 | 另一被 Source处理的错误没有数值码，不补写。无成功 Qimei业务回包、无 SDK/confirm/SIGN。生成的缓存文件不是服务器发行材料；资源已清零 |

因此，“材料丢了”不是当前总解释：成功登录、Own Qimei恢复、Own SDK消费及 Native参考材料均保留，但没有证据可将 Origin20认证与 run4另一设备 profile直接接为同一身份链。当前真正缺的是正确身份组合下的成功业务回包与后续消费，不是缺工具／权限，也没有证据证明必须重新扫码。

## 三类业务失败，不能混成同一原因

| 日期／范围 | 实际失败层 | 已知与未知 |
| --- | --- | --- |
| 2026-11-28/29 fresh nonA2 | 外层 SSO0；内层 SDK **1003**，Source标签“下游服务失败” | 有真实请求／关联回包，未安装／发布新材料，后续新材料 SIGN未到。具体下游原因 UNKNOWN；改单个 appid曾进入 wire但未解决，不能归因 SIGN、Qimei或扫码。证据：`A/own-fresh-nona2-sdk-noprofile-20261128/RESULT.json`、`A/own-fresh-nona2-sdk-hostappid-20261129/RESULT.json`、`A/SDK1003-STATUS-PROVENANCE-20261129.md` |
| 2026-12-03 actual26 A2 | 外层 SSO **-10003**；SDK验签／安装未到 | 与内层1003不同。Origin20同票据 InfoSync曾 SSO0，当前票据有效性仍 UNKNOWN；不能从“身份验证失败”自动推导过期或需要扫码。证据：`A/actual20-normal-resume-20261203/a6/actual-result.json`、原 capture与票据对照 |
| 2026-12-04 两次 Fresh | Qimei WinInet **12029 / ERROR_INTERNET_CANNOT_CONNECT**（仅诊断传播叶有数值） | 失败在 Qimei发送阶段，尚未到 SDK。DNS/TCP可达不等于 HTTPS或业务成功；direct/proxy HEAD均未建立成功 HTTPS，代理 CONNECT200不算到源站。实际路由 UNKNOWN，不据此改 TLS／代理或再 POST。证据：上述两个 Fresh执行目录、`A/fresh-bootstrap-composition-20261204/connection-check/` |

这三类结果不能串成“同一算法错误”，也不能串成“重新扫码即可解决”。首次 Fresh丢失的错误属性与诊断日志修复分别保留，修好日志不算算法进展。

## 代码交付与被冻结候选

生产代码已交付基线为 **`e8fe52f`**；此标识指代码基线，即使后来只有本文件的文档提交也仍成立。基线已有 Fresh组合及 Capture异常树保存修复；历史 SDK/Qimei成功入口不需要重写。

未提交代码候选为下列 **8文件**（本文件文档另计），当前继续冻结、不回滚：

- `src/qq_nt_replica/primary_qimei_module_backend.py`
- `src/qq_nt_replica/primary_windows_qimei_composition.py`
- `src/qq_nt_replica/primary_authenticated_sdk_session.py`
- `tests/test_primary_qimei_module_backend.py`
- `tests/test_primary_windows_qimei_composition.py`
- `tests/test_primary_authenticated_sdk_session.py`
- `source-manifest.json`
- `source-manifest.sha256`

候选只调用既有 `globals.config` 补 empty-AUX Source分支、用局部0x70导出实现 empty-primary ret1/no caller write，并添加显式 nonwait（factory默认 wait保持；Fresh选 nonwait）。**没有新 SIGN算法，也没有 actual业务证据。**

独立审查结论是 **changes_requested / P1，未修**：`_fill` 持 settings锁调用 globals.config，而后台 globals.model持 globals锁再进入 settings.flag/refresh，形成 **settings→globals / globals→settings 的 ABBA锁环**；非等待冷启动可能永久阻塞。46项针对 MODEL检查通过但没有覆盖该并发锁序，不能当集成通过或运行许可。模块／worker／IO持续持有至 close的要求不变。检查记录：`A/fresh-bootstrap-composition-20261204/nonwait-init/checks.json`。

## 为什么反复，以及哪些方向已经停止

- 旧文档长期追加编年，旧 pending/NOT_RUN没有归并，已被实现或后续实际越过的门仍像当前待办；这导致重复查找、接线和恢复。
- 已完成组件的再次装配、重新恢复旧 Owner输入及本地工具修复，被过多描述为算法进展；应只把新的真实业务证据算作该范围进展。
- 登录身份、Qimei profile和 SDK Owner生命周期没有始终放在同一张事实表上；“各段都成功”不能替代同一合法身份／有效 runtime的因果链。
- 局部测试绿与独立静态审查不能替代集成证据；最新候选的锁环说明并发风险检查不足。46 PASS必须与 P1并列，不得用数量盖过缺陷。
- PMHQ运行时 cache／映像／loader找指针、延长盲等、反复重启旧探针及连接基础设施旁支收益已不足，**这些方向停止，不得依据旧报告重启**；已有 Own缓存恢复基线作为证据保留，不再重做。

Root对范围收敛、事实归并和当前状态质量负责；不能把停滞归咎于用户、扫码或额度。本次只留下一个当前状态文档，旧报告承担可追溯证据职责。

## 用户恢复后才可安排的最小顺序（本段不是 GO）

1. 先处理候选锁序风险，补覆盖该并发行为及失败 close保留语义的必要检查；不新造框架、不重跑无关基线。未解决前候选不可运行。
2. 复用已有入口，先确认同一合法身份／profile和有效 Owner生命周期；与旧 nonA2失败输入做具体业务对照。只有有区别、可判定的一次真实实验才值得执行，不凭 nonwait或换命令盲试1003。
3. 按网络→外层 SSO→SDK业务→安装／发布→选材→后续 SIGN逐层判回复，保存真实失败；不混用 Native材料、不填缓存／gate／receipt、不自动重试。
4. 后续 Qimei结果是否自然更新 SDK metadata仍 UNKNOWN；protocolTokenHex、完整通知／刷新、secure/empty/mode1、过期／失败保旧、取消／迟到／部分发布及剩余 close债务保持未完成，按实际依赖处理。

**Goal仍为 PAUSED，只能用户恢复。** 当前没有“必须扫码”的证据；只有下一步确实必须取得新扫码会话时才请求用户参与。旧 GO、网络预算、pin绑定和命令均不得自行恢复执行。
