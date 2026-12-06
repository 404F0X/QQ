# 签名工程：唯一当前状态

更新：2026-12-06。**Goal ACTIVE，整体 NOT_COMPLETE。** 关闭生命周期 R1 已推送 cef1ddf；policy3 正常早退完成域遗漏也已在原代码窄修、独立 approve。最新轻量本地 GO1 同一新 Owner 公共返回96B/28B、Source close正常返回、自然退出0且资源0，原始证据冻结，独立核验限定范围通过。算法侧147轮实际PRNG状态复算已匹配；完整71上游及总体服务尚未完成。当前无需扫码。

固定目标：QQ 9.9.33-52230、自有会话连续 SIGN、合法材料更新及正常 Source 关闭，补齐命令、UIN/config/通知、Token/protocolTokenHex 与失败/取消契约。实跑是 direct 语义实现＋VM 运行时＋Windows 宿主适配。局部数学通过、手机确认和 SSO0 均不能证明整体等价。先静态与既有材料，动态只回答具体缺口；真正需要新扫码且用户不在时暂停 Goal。

## 当前事实与下一增量

- **材料获取与消费已有实际闭环**：Source923abe4 的 SDK-RESUME/GO1 中，E157 认证解密/材料/业务完成，E162 安装新12B，E208 同 Owner/runtime/receipt 的后续96B SIGN 实际选中该材料，E209 proof 真；独立核验该子范围 pass。profile 仍为 experimental51728、production_qualified=false，不能据此宣称 Native52230 资格。
- **完整账号链未通过**：实际顺序 bootstrap→proof SIGN→postproof drain→显式注册准备。drain 结束506.702秒，超过480秒预算；注册 provider 抛 FRESH_NORMAL_DEADLINE，未发注册请求，不是服务器拒绝。旧登录 Owner 和网络均已终态，不重复扫码掩盖本地耗时。
- **真实关闭缺陷已改原代码并交付**：Source923abe4 的 stop 让出执行后重读已可合法释放的 control，且 acquire 成功后的复核异常漏释放锁。R1 在合法关闭观察后绑定关闭记录，分别验证内/外 lease，保留其他身份链；一次性释放覆盖恢复/复核/record 失败，首异常保留。49项相关 MODEL、4项 isolation、R1八项受影响检查及独立 approve 有效；creator 双 lease 行为 NOT_RUN，真实 Native 修复资格与原异常退出同因仍未知。
- **71B 数学进展有明确边界**：旧实际两次 mode4/policy2 的熵48B与 clock→R16/salt/table/V16/encoded16 匹配8快照；给定 post45584 六字段与节点的完整71B装配2/2匹配。完整上游仍未闭合，旧 capture 缺 B35..43 真正存在性和独立 material context 生产状态；新本地capture已补：E517/E1243/E1253 K35..43明确不存在，两组101..110/129..138各10存在；294条实际PRNG访问、875条storage访问、5次完整singleton标量、material guard0→1→2及出生table/key/control已存。8个material封套前10B定义、后6B未知保持；完整producer数学仍未重算，不能按 expected 拟合随机推进。
- **完整输入采集 N/GO1**：Sourcecef1ddf，新公共 Windows Owner/direct，只计算 SDK opaque 向量和 InfoSync 本地向量，无登录、SDK/Qimei/SSO transport 或发包。factory 已返回，取得一个公共 SIGN 结果；第二次公共调用 E1442 实际 prefix_one 正常早退 pc66548/block3/predecessor1；E1446 在 `primary_windows_host129_source.complete_main` 以 InputError 拒绝完成域。源码只接受经过 Host129 的两完整域，遗漏该真实 policy3 正常域；正直接修原代码。不是 metadata 日志别名失败。E1448 close ExceptionGroup 当前所见 InputError 位于 stop ticket→sdk_worker_call 的原生上下文校验。E75 实际 mode4/policy2，E1415 实际 mode4/policy3；policy3 仅进入尚未公共返回，不能记通过。close 栈可能重抛已有 worker failure，首发原因待时序核对。
- **修复后本地复验 J/GO1**：独立approve的policy3候选，轻量记录7函数；同Owner先96B再28B公共返回、extra均12B/token141B与107B，Owner正常close、无primary/cleanup异常，父子自然退出0、无terminate、Job/原handle/reap通过、资源0。约10.04秒仅本轮耗时；不直接归因或当跨身份基准。原始109事件/270文件清单冻结，独立VERIFY限定范围通过；runtime相同、generation1→2，显式epoch/serial未采。5task joined/signaled/handle_closed/source_completed真、18cleanup无failed；task mode未采，不借此补旧R1 race精确交错资格。Source.failed=true为close主动终态失效，不单独当异常。
- **新算法证据**：旧N actual `_random` 从Main初态按真实word执行96+9+32+10=147轮，294真实load/store全部匹配；nonce9执行但K35..43全缺无发布/消费。新entropy48/QPC/elapsed→R16/table/V16/encoded16纯Source组件链通过。G10已生成但尚缺有效现场比较，不能拿prefix返回已清零的cell129作expected；适配失败保留，不登记Source差异。material context出生table/key/control与record参数齐；numeric kernel对同输入固定material-block.bin的2782条正常VM指令一致，但编码/发布helper的现场首条payload不匹配（seed/length匹配），正在区分适配/后段差异，尚不是已证Source算术FAIL。完整六字段→71仍unknown，未用expected填输入。
- **下一步**：J两公共返回与Source正常close已独立限定通过，正在交付已审原代码；算法优先查清material记录payload差异，继续N完整producer纯离线复算。自然后批、完整policy3数学、UIN/通知、Token/protocolTokenHex及真实失败/取消仍属总Goal，不重做登录前缀。

## 活跃合同与所有权

| 合同 | 执行者 | 当前范围与状态 |
| --- | --- | --- |
| WINDOWS-LOCAL-SIGN-INPUTS-20261206/a1/GO1 | /root/own_fresh_qr_prepare，已完成静止/资源0 | GO 已消费，N/GO1-RESULT.md 与全部 execution/capture/派生摘要冻结。第一96B，第二/关闭失败；不得重用 GO 或旧 Owner |
| WINDOWS-LOCAL-SIGN-INPUTS-VERIFY-20261206/a1 | /root/current_mt_diff，已完成只读/资源0 | 整体 fail；首次公共96B有效，第二policy3完成域拒绝，close失败。输入已补采但完整producer数学未复算；3412blob有效检查复用 |
| LOCAL-SIGN-DOMAIN-CLOSE-DIAGNOSIS-20261206/a1 | /root/close_port_lifetime_review，已完成只读/资源0 | 冻结 cef1ddf 与 N 终态：准确追踪第二次 Main domain 和 close native context 拒绝，区分 Source 契约/实际状态/采集干扰。确认正常policy3 prefix早退漏于完成域；Main失败置_active_failed可导致close worker runtime-state失效，但首false未采。修复仅完成域，关闭guard本轮不改；只读资源0 |

| LOCAL-MAIN71-PRODUCER-REPLAY-20261206/a1 | GPT-6.1 Sol /root/own_fresh_qr_prepare，执行中 | 只拥有 A/local-main71-producer-replay-20261206/a1 私有离线脚本/证据。冻结 cef1ddf 与本地 GO1 的实际 policy2 输入，从真实外部输入/最早生产状态沿 Source 复算71上游；区别生产闭包与checkpoint重放。禁止以 expected 字段填输入或拟合推进，无 Owner/Native/网络/Source 修改，复用有限原 helper 证明；缺输入即精确报告 |

| POLICY3-EARLY-MAIN-COMPLETION-FIX-20261206/a1 | /root/policy3_early_completion_fix，完成静止/资源0 | 独占 C/src/qq_nt_replica/primary_windows_host129_source.py、现有 tests/test_windows_business_provider_setup.py 及必要 canonical Source manifest/sidecar；私有证据 A/policy3-early-main-completion-fix-20261206/a1。只补生产 policy3 prefix_one 正常早退的 codebound 完成域，保留 _live/Owner/epoch/原两完整域与共同收尾，不改 close/数学/公共API。4文件已冻结/write_quiesced，13项MODEL及manifest/load_core/diff已通过，独立增量审查 approve；无 Owner/Native/网络/提交推送 |

| POLICY3-LOCAL-RECHECK-PREPARE-20261206/a1 | /root/policy3_local_recheck_prepare，READY/冻结/资源0 | 只写 A/policy3-local-recheck-20261206/a1 新私有包；复用已审R1监督器，准备同序列两次无账号公共SIGN及close轻量复验，不再重复完整producer采集。候选Source冻结并独立approve后Root另记单次GO；准备阶段不得运行Owner/桥/Native/网络 |

| POLICY3-EARLY-MAIN-COMPLETION-REVIEW-20261206/a1 | /root/close_port_lifetime_review，approve/只读资源0 | K=A/policy3-early-main-completion-fix-20261206/a1，candidate-pins.json/candidate.patch绑定4文件；只读独立审新增早退域是否严格绑定生产状态、原两域/失败语义/公共serial与清理是否保留，复用13项MODEL和loader/manifest/diff证据；不重跑Owner/Native/网络/全树hash、不改文件。独立approve后才可安排本地GO |

| POLICY3-LOCAL-RECHECK-20261206/a1/GO1 | /root/policy3_local_recheck_prepare，已完成静止/资源0 | 按J固定入口已执行一次，96/28公共返回与Sourceclose正常，全部GO1结果/资源确认已冻结；无后台或未决操作，不重试/第三次SIGN，不改Source/Doc/Git |
| POLICY3-LOCAL-RECHECK-VERIFY-20261206/a1 | /root/current_mt_diff，限定pass/只读资源0 | J原始终态已冻结，核正确候选与两个实际公共结果/真实Main完成域/同Owner连续epoch及Source close，和退出/Job/reap分开；不重跑算法/Native/网络或全树hash |

| POLICY3-EARLY-MAIN-COMPLETION-DELIVERY-20261206/a1 | GPT-6.1 Sol /root/policy3_completion_delivery，已授权执行 | 仅将独立approve的K四文件与Root冻结Doc共5文件精确add/commit/正常快进push到origin 404F0X/QQ、codex/signature-material-b-20261120；不含私有材料、不改Source/Doc、不新跑测试/Native/业务网络，不force/rebase/切分支。先核pins/远端快进，J独立限定pass，Root在本次交付窗口Doc write_quiesced，直接执行后核远端/本地与工作树；收据限K/delivery，具体commit以Git历史为准，不为反写自身SHA另造提交 |

Root 只协调和维护本文件。所有职责叶子均 GPT-6.1 Sol；保留其他修改，不静默换模型。图谱固定 C@291d6b6 已过时，无索引写入所有权，不刷新；必要代码查证用有界 rg。原始 TLV/密钥/帧和详细日志只保存在私有 G，不入聊天/Git。所有工具输出采用固定字段白名单，不整体展开 JSON/list/异常 args。

## 本轮证据与已消费运行

`R/A/T` 路径定义见下文。`N=A/windows-local-sign-inputs-20261206/a1`。

- **本地 GO1 冻结与授权**：完整 cef1ddf archive、550 Source manifest 成员；ENTRY SHA `36658d1497982a65cb7b314d8bedfcc79c9f4d17aca75103d4624befa68fb1d8`，launch SHA `a02b0a5c099787f5342be563d0aa2797781d11c533d5193fcc8daaf4d7acdb74`。R0监督器 P2 已在 R1 修正，9项全 mock 清理故障通过，独立 ready_to_go。600秒仅边界协作；父720秒与同一15秒清理预算。Job 仅本 Popen 子孙，admission 在 Owner 前。原 PE 只当数据，不执行原生 QQ/OneBot，不导入 SessionMaterial/旧 cache/旧 Owner。仅既有 QQProtect 两值授权，其余禁项保持。
- **本地 GO1 终态快报**：监督会话56161，parent31360/child45208、creation134410450015899365，capture `N/execution/capture/20261206-153641-5fwfri2z`。约400秒自然异常退出，supervisor exit1，child RC3221225477/0xC0000005；未 terminate，reap、Job 和原 Popen handle 关闭已记录。退出码不证明原因，进程回收不等于 Source close。原始 execution/capture 已冻结：1451连续事件、3412 blob引用长度/SHA通过，capture failure/unserialized/unresolved0，profile恢复；E1408 实际公共返回96B（extra12/token141）；第二公共结果缺失。GO1报告与资源确认也已冻结，Source/Doc/Git未被执行者修改，600秒定时栈未触发。独立 VERIFY 整体 fail，首个公共96B及有限采集有效。d12为本地 ProviderMaterial fallback，同Owner/runtime两调用相同、首 extra相同；cache_selected=None，不是SDK安装消费。value→provider_token→d事件未直接采，不能把d已保存称其生产数学通过。
- **SDK 接续 H=A/fresh-ticket-sdk-resume-20261206/a1**：Source923abe4，T/20261206-141719-43mrf_30，244 events/648 blobs/103同事件refs完整；capture closed/available，probe failure0/profile恢复，2个异常 locals unsupported；整体 fail、SDK业务子范围独立 pass。71完整 producer closure 未证。
- **SDK 接续关闭失败**：E237 before_destroy validated；control+8 未映射路径经 acquire suspend/resume。worker 正常返回可释放 control，窗口成立但缺实际 free 采样；原异常退出0xC000001D原因未知，窄窗 WER/Application 无匹配。父子已自然退出/reap，未 terminate。异常 serializer 未选 wait_failure/sdk_threads，不从缺字段推运行时不存在。
- **二维码历史已终态**：前 GO1 UNKNOWN_STATUS 48×5→49，原语义未知；GO2 T/20261206-135515-hj1269kq 真 CONFIRMED/ONLINE/SSO0，必要 DTO 完整，旧 L Owner wait258 后异常退出。新 DTO 已用于上述 SDK 接续。旧 GO 均消费，临时放大图已清理，不自动注册/发码。

**本地复验单次 GO：POLICY3-LOCAL-RECHECK-20261206/a1/GO1。** J=A/policy3-local-recheck-20261206/a1，候选 Source SHA9188eb0c466e202cfd5a34a26cba1057b0f0e925888782c0ca0b804b547c101c；ENTRY1da557feb7ebd8c240ba19eb1037e7f316b5c65f8032da06aa8fa8cf9ad59612、launch f526aaa2940545f852040878fa6dae5d22f43bde9f44b310dc27a441ad7d4b32。执行一次 `C:/Python314/python.exe -X utf8 -B J/supervise.py --root-go`，所有输出重定向J/supervisor-go.private.log。监督器SHA5051d0cb6b20ac7c3e9c94886ed76cbf157d164a45c1313b282c4a6f68f9f5bb与N R1逐字相同，复用9项mock与独立清理审查；550清单可信差异仅1个Source。轻量7函数本地监控的frame/异常传播/恢复纯检查通过，未预热Owner/Native。一个新公共Owner/新metadata-store与identity、field18 b'0'，先SDK opaque向量后InfoSync本地向量各一次，无SessionMaterial/cache恢复、无SDK/Qimei/SSO transport/登录/发包/第三调用。PE仅数据，原生QQ/OneBot与其进程不操作；QQProtect仍只既有两值授权，其他禁项不变。600秒仅边界协作、父720秒＋同一15秒清理预算，Popen确权/Job admission先于Owner，Job仅本次子孙；未知保债不猜PID。仅写J新execution/capture/终态，失败原语义、不改guard/延时/重试。查询依据原Popen creation/handle、Job与Source阶段，进程回收不冒Sourceclose，缺mode1 row不补R1 race Native资格。此GO基于已有本机必要验证授权，无需用户重新扫码或许可；命令启动即消费，不复用。

## 可复用结论与证据入口

- 关闭 R1：`A/sdk-close-port-lifetime-fix-20261206/a1/R1/`，六 Source/测试/manifest文件独立 approve，连同本 Doc 共七文件正常快进提交/推送 cef1ddf。`delivery/push-receipt.json` 记录远端/本地一致与换行规范化；本次新 Doc 状态不触发行为重测。
- 当前 MT：`A/current-mt-diff-20261206/a1/RESULT.md`，13目标＋198自然推进=211调用，12B/2504B状态/pointer/flag 对固定原函数全等，独立 approve；OS/heap/CRT 显式模型，不是实际 policy3/真实 OS 资格。
- policy3 seed：`A/policy3-seed-diff-20261206/a1/RESULT.md`，6有限原完整函数对照全等，2项 Source 异常传播/once检查；不是原 OS RNG 失败资格，复用旧输出不证明失败本次写入。
- 实际71 producer：`A/own-main71-producer-offline-20261206/a1/{RESULT.md,STATIC-NEXT.md,final-summary.json}`。R16构造/45584后装配 pass，完整上游 unknown。两项 Source 映射已完成：control=B38，cell118/113/116/119消费B37/B41/B42/B43，cell122消费B39，tag混B35；第二次 Main a16 可由同调用 d/context/payload 正常生成。独立 material context/状态连续性仍需新实际输入。条件96次随机推进不默认每调用均执行。
- HOST97 whole-helper 仅 reference 合法入口已定位，未运行；不能代替生产 direct Main scope。纯模型完整 Main 夹具的真实权限来源未闭合，保持 NOT_READY，不手填权限。旧 a3 材料刷新/消费和 a2 真实正常关闭/71→96 有效资格保持原 Source 绑定。
- 先前一次通用 list 展开误把异常索引内 GUID/请求 payload 带入工具输出，无 Git/Doc 原值写入，已停止此输出方式；不重述字节，也不因未见独立票据字段宣称全部无票据。

## 当前技术路线：实跑为direct混合复刻，保留reference VM

停止前按当前代码核对，不能把现状笼统称为“整套原VM字节码逐条解释”。

| 层 | 当前实际作用与边界 |
| --- | --- |
| reference VM | `primary_vm.py`保留指令解释器；`primary_sign.py`的reference分支仍可进入`vm.run`。这不等于全部原程序/宿主语义已完成 |
| direct业务后端 | 公共Fresh在`primary_authenticated_sdk_session.py:183`明确选择`primary_backend='direct'`；`PrimaryRuntime._execute_continued`走`direct_scope.execute_program`，使用已还原程序实现，同时保留VM内存、程序/帧和宿主调用模型；缺失实现报不可用，不能记作完整纯VM解释 |
| 签名前端与材料 | `primary_signer.sign_result → _sign_body → caller adapter`完成命令、payload、材料/context等关联，再进入上述runtime；SDK/Qimei收发与缓存是运行输入/更新链，不是VM解释器自动提供的功能 |
| Windows宿主层 | 现有Python/C桥适配线程、同步、回调及Windows API。近期Tk阻塞和关闭债务属于这层及外层调度；修它们不代表已完成全部签名数学 |

准确表述为“direct语义实现＋VM运行时模型＋Windows宿主适配”。此前只说VM路线还在而没有说明当前实跑选择direct，不够准确。何时/为何逐项转换后端的完整历史本次未追溯，不补写推测。

## 当前入口与阅读规则

**只有本文件说明 current state。** COORDINATION、原 HANDOFF、旧 reports、旧 GO、pins 和旧命令均为历史证据或导航，不得据此自动运行。后续协调结论也在本文件合并，不另造一套当前状态机或收据；历史细节查 Git、原始 evidence 和归档。

路径简写（均为本机私有 G 盘，不是发布资产或自动执行入口）：

- `R` = `G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119`
- `A` = `R/overall-signing-service`
- `T` = `R/trusted-local-captures`
- 原文原字节归档：[HISTORICAL 状态全文](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/state-before-consolidation-20261204/HISTORICAL-signature-state-before-consolidation-20261204.md)。其中旧 ACTIVE、pending、NOT_RUN、GO 只属于当时，不是当前待办或授权。

证据层严格区分：implemented 是代码存在；MODEL 是绑定输入下的受控检查；Own-real 是本方实际运行及真实回包；Native参考是原生程序观察。PASS 仅覆盖原报告绑定的输入、分支和环境。进程退出不等于 Source 正常 close，字段非空不等于有效材料，初次发包 SIGN 不等于消费新安装材料。

### supplied纯模型构造入口（9项MODEL及delta审查通过）

`open_supplied_signer` 新增可选关键字 `model_allocator_material=None`。纯模型调用须从与 signer 相同的 core namespace 构造精确 `FileSelectorMaterial`，来源严格为 `synthetic-test-input`；来源身份、字节/指针与hash仍使用原验证，跨namespace对象或捕获材料不能替代它。默认None保留原行为，不自动补合成材料。

模型allocator在真实registrar绑定后、notification statics前安装；通用construction_setup仍在statics后。正常close先执行原guest析构，退出作用域后再按精确ModelAllocatorIssuer释放模型存储，其他issuer仍走原retire。guest析构失败保留原异常、引用及存储债，不以dispose代替Source关闭。

该入口仅证公共构造、实际模型分配/释放与成功及失败关闭分支；未运行sign_result/Main。模型合成输入不代表真实a2调用的缺失熵值，也不证明完整算法等价。现MainEnvironmentIdentity仍要求实际入口来源，setup双读已注入字段不能补该证明，故本轮纯模型完整SIGN夹具停止在NOT_READY，不照填两True。a2实际public Main已运行的事实与此纯模型夹具缺口分开判断。

### 公共Own UID入口（无本地窗口＋独立显示的Own主链已实测）

- [公共CLI](../run_authenticated_sdk_session.py) 沿原Fresh resident参数追加 `--use-login-session-uid`；必须同时提供合法 `--qimei-worker-bridge <路径>` 与 `--connection-index 1`，不支持注入自定义bootstrap factory。开关默认关闭，不接受手填UID；只在真实登录 `_require_online`、同material/profile交接及resident.bind通过后取material.uid，selector能力不代表认证。
- [Fresh](../src/qq_nt_replica/primary_authenticated_sdk_session.py) 可显式提供 `session_uid=material.uid`，默认None；值必须关联同material。应用点为原bootstrap/confirm/proof/drain之后、首refresh之前，匿名bootstrap仍无UID。此参数只表达Own关联配置，不授予accepted或Native SessionInit资格。
- [Normal](../src/qq_nt_replica/primary_normal_sdk_transport.py) 的 `configure_session_uid(uid_bytes)` 仅在open/idle安全点替换不可变options的reserve16；同值不重复改、单会话不切换另一非空UID。诊断入口已改用该接口，不再直接覆盖内部options；编码器/fresh_options/SIGN数学/有限批及关闭流程未改。
- `--no-local-qr-window` 让main完全跳过Tk/Tcl初始化、PhotoImage/attention，QR原始PNG排他写入本次capture的`qr.png`，由`normal.qr_saved.png_path`暴露；保存失败如实退出。下一次本任务固定启用此flag。默认GUI保留，但其SDK同步阶段消息泵限制未解决，不应拿默认GUI通过发码当SDK可运行证明。
- 公共a1/a2/a3均已消费并终态，不得复用launch或旧GO。a3独立显示helper曾实际显示其新QR且用户扫码，显示进程已回收；历史Source关闭失败保留，462a87a的正常关闭由2026-12-06独立a2实证补充。后续用户已重新授权联网；GO2新材料SDK接续GO1也已消费，当前无可执行账号GO，不预先生成二维码，不借旧SDK cache冒新安装。

## 调试日志入口

公共 `run_authenticated_sdk_session.py` 必须传 `--trusted-capture-root`，本任务固定使用上面的私有 `T` 根；不是另开日志服务或依赖屏幕输出。每次运行新目录，实际目录从该次 `child-result.private.json` 的 `private_capture_directory` 取得。

| 文件／字段 | 调试用途及边界 |
| --- | --- |
| `normal.qr_saved.png_path`／本次capture的`qr.png` | 新无本地窗口模式直接保存原QR bytes并记录明确路径；Root读取同一PNG展示，不创建同进程Tk。写失败保持原异常/清理；没有窗口绘制，不伪造paint.return |
| `events.jsonl` | 结构化事件逐条flush；用command、SDK sequence、receipt serial及runtime/Owner关联请求和完成。此次候选补原batch row的实际wire_sequence，未编码仍为null |
| `blob-*.bin` | 原始字节及对应长度/SHA引用，可离线重解码；不是完整TCP抓包 |
| `private-output.log` | Python及原Source fd输出，与结构化事件互补 |
| `python-stacks.private.log` | 当前诊断版本在Native前注册60秒间隔Python全线程栈转储，覆盖run及finally关闭；正常退出先取消timer再关文件。旧4026ef8的a5没有该文件，不能回补现场 |
| capture manifest／异常事件 | 保存采集available、closed、complete、unserialized与异常因果/堆栈；此次候选补独立status字段，不把SSO -10003与SDK 1003混成code=null。notes保留关闭失败瞬间三关系，不写原始指针 |
| `fresh_normal.pending_queue`、`fresh_normal.batch`、`fresh_normal.batch_handoff` | 新公共候选保存同一快照的remaining_pending/remaining_items；含cmd、sdkseq、已有domain/producer与snapshot身份、enqueued_monotonic、started/completion_attempted/wireseq。缺失来源为unknown，时刻仅观测，不参与授权/相等判定；未实际发包的wireseq仍null。此日志不能回补a4缺失第三项 |
| 公共 `raw_event_tap` | 已修共享provider setup向新Host129 delegate丢回调的问题；typed independent与business均复用传入tap，原事件/异常语义保持。外层core与借入delegate的sequence各自计数，不能当全局连续号或据重号丢事件。此tap仍不自动构成完整singleton/Main输入tape，真实采集只写私有G |

capture完整与业务成功分开判断；写盘失败/不支持对象如实影响采集状态，不用进程已退冒充正常close。原始TLV、密钥、收发及详细异常仅存私有G，不入Git或聊天。此处日志改动及既有轻量检查只证明可诊断性，不算新材料签名闭环进展。

## 已有能力与边界

| 能力 | 已有实现／现成入口 | 已证范围 | 未完成边界与证据 |
| --- | --- | --- | --- |
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime；[诊断接线](../registration_control_diagnostic.py) | implemented、MODEL、Own-real；本轮J同Owner/runtime generation1policy2公共96B→generation2policy3公共28B、d12/extra/metadata关联和正常close已独立限定通过；非SDK材料刷新。a4 strict policy3/两次不同12B消费及公共a3同Owner不同材料消费证据保留。最新a2实际mode4/policy2、15stage，71→96B后半重算=内部=发布=返回，五组原x64 M16模拟全等；0c75b51模型公共构造/关闭已补齐 | 不扩大所有命令资格。SDK独立SIGNmetadata、71B前端/完整数学、服务端强制验SIGN/任意业务仍未证；历史失败不抹除。a2关闭成功另见close行，不能仍把正常close一概记未修复 |
| 71B材料装配 | 现有六payload组件；固定Main word45055..62638前指令body | 两synthetic向量完整71B、六段外部knownness/写集/清零/出口全等，独立只读审查approve，初始unknown保留 | 未证明所有输入/真实67B producer/a2完整71；基础memory、标量与once语义共享。原令与pins见A/main71-assembly-diff-20261206/a1，装配通过不等于完整服务 |
| PRNG→key35..43 | `refresh_primary_nonce_material`真实前缀；固定Main循环 | 5显式初态/节点向量逐轮状态、9B发布及侧效应相等，精确finish前调试中断/恢复获独立approve；固定PE loader尾部冷DWORD0及六增量写点已核 | 不是正常finish/其他globals路径/a2稍后真实初态资格；不排除未知间接写。A/main71-prng-producer-diff-20261206/a1及A/prng-host-origin-20261206/a1 |
| V16/T5及时间数学 | 实际buffer/singleton小helper；固定两bin/六个原x64时钟函数 | 三synthetic向量R16/table/V16/encoded16与通用VM全等，独立approve；QPC/FILETIME/elapsed共27有限整数转换相等 | Host间编排仍为私有harness，未跑完整构造或真实OS失败路径；实际同调用producer输入尚需新会话采集，不从expected71拟合。证据分别A/v16-producer-source-check-20261206/a1与A/producer-clock-math-20261206/a1 |
| policy3 MT12B生产 | 当前PrimaryRuntime.invoke/2DE4EB1；固定PE完整原函数 | 13目标case＋198自然推进共211调用的12B/2504B状态/pointer/flag全等；首次TLS分配/seed/发布和621→3回绕，独立approve。当前.py无pyc绑定，原函数457B/helper PE匹配 | OS整数/heap/CRT为显式模型；原atexit真实指令登记而Source普通路径只记event，不是真实OS/活跃policy3/raw时钟或线程析构资格。A/current-mt-diff-20261206/a1/RESULT.md。旧e774 Runtime未找到仍unknown，不借旧绑定冒当前整体pass |
| policy3 28B装配 | host97/Cocos现有真实helpers、assemble与尾4发布函数 | 给定材料前24B私有helpers编排对固定VM3向量全等；尾4B另有实际a3 E66重算及固定VM全等。cocos文件与原word/core8/MT等有限证明绑定相同 | 整体assemble当前未执行，前24B不冒真实a3输入/生产者证明。word45时间/熵真实handler六组有限对照已approve；whole-helper合法reference诊断接口已核但未跑，不等价生产direct。A/policy3-assembly-diff-20261206/a1、A/sign-policy3-tail-check-20261206/a1 |
| 目标命令分类与secure编码 | `primary_caller`、`primary_material`、`primary_signer`；固定PE原指令模型 | 默认feature1的四SDK/secure、InfoSync及两边界共7项与原x64分类全等；两历史原包context/MD5及12非空parser边界全等；原空payload冷/暖共享32B及producer1/0已观测 | 不是全268/所有feature/完整SIGN资格。feature0/absent/other无合法配置接口故未跑；当前空helper公共Owner/producer动态资格、超长/溢出/全异常与材料生产未全证。A/sign-command-branch-audit-20261206/a1、A/source-classifier-oracle-20261206/a1、A/secure-payload-edge-audit-20261206/a1 |
| Normal SDK 请求→认证→安装／发布→选材→sameOwner SIGN | [NormalSdkTransport.step_once](../src/qq_nt_replica/primary_normal_sdk_transport.py)；[FreshNormalSdkSession](../src/qq_nt_replica/primary_authenticated_sdk_session.py) | 公共a3真实同accepted连接bootstrap、公开UID、两项刷新、不同材料后续消费及remaining0独立pass；最新a2重复限定业务链并正常close，真实刷新bound_changed→async/backoff/安装后none已存。合法同Owner新批接续已实现并通过定向MODEL | 自然第二批实跑未到；历史a5 sdkseq4缺原predicate不能回填原因，a4第三项身份unknown。Native资格/四命令/secure/empty/全部通知等仍缺；不能再用旧关闭债务或事件丢失当当前实现待办 |
| Own Qimei cold＋restore | [Qimei factory](../src/qq_nt_replica/primary_windows_qimei_composition.py)、[module backend](../src/qq_nt_replica/primary_qimei_module_backend.py)；原 producer/codec/Store/getter | Own-real cold carrier→解析→提交／持久化→getter/config→SDK key28；合法密文缓存恢复→SDK→SIGN 已分别取得限定独立资格 | 当前缓存 TTL、跨环境绑定未知；不能借另一 profile，也不能把首次配置复制或空文件当服务器发行。证据：cold a5、`A/qimei-restore-20261201/actual/a1/{ACTUAL-RESULT.md,execution/,verification/}` |
| UIN配置、通知、刷新 | `confirm_uin`、`request_device_refresh`、`drain`；[module_sync](../src/qq_nt_replica/primary_module_sync.py) 与 notification/worker 路径已经实现 | Own-real run4：baseline SDK成功，SAME_CONTEXT_NOOP→FULL_NOTIFY 配置及公开身份匹配，postconfig SIGN材料关系通过；部分 warm同值及通知 MODEL/实际阶段证据可复用 | run4 第二 exchange／刷新后最终 SIGN未到。run4 暴露的 module_sync worker绑定后来已实现并在 run5 越过，**不是待写功能**；完整 FULL_NOTIFY target-task、刷新新材料及最终 SIGN仍缺。证据：`A/uin-notification-assembly-20261202/run4/{actual-result.md,execution/,verification/}`、`run5/actual-result.md`、`run19-prep/actual-result.json`、`A/normal-source-warm-refresh-20261201/` |
| protocolTokenHex 与 Token角色 | 现有已装 wrapper 的异步 acquire/sign 包装是参考；不是新建接口的依据 | 静态参考可见 await、falsy/empty、UTF8→hex投影；SDK材料 cache→consumer→序列化路径已有 Own实现及有限实际证据 | protocolTokenHex 的固定 Native producer/consumer、Owner绑定、None/空/非法值尚未闭合；不能按名字等同其他 Token。证据：`A/{PROTOCOL-HEX-ORIGIN.md,PROTOCOL-HEX-PROXY-QUALIFICATION.md}` |
| close 与失败债务 | 原 Normal/Owner/Qimei worker/IO、activation/core close；462a87a补每Owner私有mode1任务的Source析构；失败保持 retained/debt | 最新a2实际row4 before/after映射及joined/handle_closed/source_completed/launch_retired全true，phase/activation/core返回、父子自然0、retained0，无terminate/AV；旧healthy pending、late no_pending正例及MODEL可复用 | 仅证明本次正常关闭；旧AV根因未证，并发inflight、非空队列/取消、全异常展开和逐DLL卸载未全证。证据：`A/authenticated-registration-control-20261206/a2/RESULT.md`及旧`A/healthy-pending-close-20261201/a1/`；631c8bf非空私有任务取消已MODEL/审查通过、实际Windows取消仍未跑，0c75b51模型guest失败继续保留原债 |

Token角色必须保留：登录 d2/tgt/d2key/21TLV 是会话输入；Qimei main 是设备材料并在已证链进入 SDK key28；SDK响应 Token 是安装缓存材料；SIGN.extra 在限定基线与选中材料关联；SIGN.token 是调用上下文输出；protocolTokenHex 是尚未完成绑定的另一个接口输入。它们不能互相代填。Native 后续 SDK请求复用响应 Token，也不等于 Own SIGN消费或 protocolTokenHex完成。

## 材料库存：文件还在，身份链不能拼接

| 资产／来源 | 位置 | 已证用途 | 当前限制 |
| --- | --- | --- | --- |
| 最新Own公共a3登录/刷新 | `T/20261205-182917-qiv64of7/`；`A/public-session-uid-20261205/a3/execution/` | 真实accepted/同身份交接、bootstrap与刷新不同12B、公开UID/真实请求关联/后续消费及最终remaining0独立pass；a3 E3/E75/E77整组在2026-12-06 a2重新注册及限定业务成功 | a3原Sourceclose失败/childAV、全部进程已回收；a2虽自然close亦非仍在线。此历史复用不再执行；当前单独GO只用GO2刚扫码的新身份材料，注册仍可能挤掉现有QQ；不拼设备、不安装旧cache、不以曾接受证明未来票据有效 |
| Own公共a1历史登录 | `T/20261205-170027-k6licunw/`；`A/public-session-uid-20261205/a1/execution/` | 程序registration.accepted/session.final/resident_login_handoff；新Owner匿名SDK安装及sameOwner SIGN proof已达 | postproof_drain卡住，UID应用/刷新/remaining投影未到；720秒后强终结，进程均回收，capture最终closed=false/available unknown，183事件及518引用blob长度SHA通过。此历史失败不替代a3成功 |
| Own resident a5登录/刷新正例来源 | `T/20261205-120052-lp2ua4p4/`；绑定`A/authenticated-registration-control-20261205/a4/` | 手机确认、ticket/registration accepted；必要DTO/profile/GUID完整。a4同DTO在新Owner/新TCP注册接受，UID输入后SDK刷新认证、安装另一材料及后续SIGN消费成功 | 所有原进程已回收，不能称仍在线；限定Own组合成功不等于所有SDK命令/Native绑定资格或原resident刷新已修复。不直接安装历史SDK缓存 |
| Own Origin20 登录 | `T/20261203-140652-ajy__03p/`；DTO来源绑定 `A/actual20-normal-resume-20261203/a6/{ORIGIN-INPUTS,ENTRY-INPUTS,input-pins}.json` | accepted/ONLINE、InfoSync成功、21TLV、sessionDTO与其原 GUID/profile 仍在；必要 DTO子树已核 | 自身GUID/profile已用于a2/a3成功Fresh bootstrap；登录票据当前有效性仍UNKNOWN，非A2成功不证明type1票据被接受。整体capture旧unsupported项不等于必要DTO丢失；与run4 profile不同 |
| 其他已知 accepted登录 | `T/20261124-094010-4mbxfr34/`、`T/20261127-230826-8avs4h50/` | 已知成功 capture列表 | 不据同账号认定同设备；本轮未恢复或重新比对，不新增可复用会话结论 |
| Own Qimei缓存＋profile | `A/uin-notification-assembly-20261202/run4/{restore-input/,restore-input.json,execution/qimei/}`；来源 `A/qimei-restore-20261201/cache-preflight/a1/data/`；profile来源 `A/qimei-sdk-sign-vertical-20261201/a3/preowner/identity/own-device.json` | main/identity1/settings/RanMgr持久材料及合法 Source恢复基线保留 | profile与 Origin20不同；当前 TTL、机器／context绑定及是否自然刷新未验证。不能复制 GUID、合并身份或把 Origin20认证配给该缓存 |
| Own SDK已关闭基线 | `A/uin-notification-assembly-20261202/run4/execution/` 的请求、回包、认证明文、key28、qualification、postconfig SIGN等私有文件 | SDK安装、选材及 sameOwner SIGN阶段证据仍在 | Owner/runtime已 close、进程已退出，不能声称仍 resident；保存的 cache/Token证据不等于新 runtime可合法恢复的会话。run4 Normal细项债务未全采 |
| Native QQ／OneBot参考 | `A/onebot-observe-20261204/a2/{private-history-events/,newfamily-history-events/}`、`a5-analysis/`、`a6-live-key/` | 已保存 SDK收发、当前 key/selector私有快照；14请求及3非空回复离线认证；下一 device请求携带前一回复 Token | 不能拼入 Own。初期 capture未保存其 AES key，field3只是 device_random；actual26缺请求绑定 mode0 key/明文。后来 mode1当前 key不能补写早期 ShareKey事实；Native业务 SIGN消费未证 |
| Fresh第一次失败 | `A/fresh-bootstrap-composition-20261204/a1/execution/`；`T/20261204-130120-rkxgxldu/` | 两次自然 Qimei POST及 traceback/raw保留 | HttpSendRequestA失败；嵌套异常属性当时漏存，原错误码不可恢复，capture incomplete。main64B/RanMgr190B不是 server-issued证明；SDK/confirm/SIGN均未到 |
| Fresh诊断失败 | `A/fresh-bootstrap-composition-20261204/capture-fix/diagnostic-run/execution/`；`T/20261204-132245-vzymtfci/` | 两次自然 POST均报错；传播异常叶真实 error12029、发送标志、三个 Internet句柄关闭已保存；capture complete、failures0、unserialized0 | 另一被 Source处理的错误没有数值码，不补写。无成功 Qimei业务回包、无 SDK/confirm/SIGN。生成的缓存文件不是服务器发行材料；资源已清零 |

因此，“材料丢了”不是当前总解释。历史SDK -10003负例保留，公共a3的UID接线/刷新/消费及最新a2的正常Source关闭已取得。当前剩余为SIGN完整计算和目标分支契约、自然后批实证、通知/Token与失败取消路径；不再把已完成接线、旧关闭残留或缺日志当待写功能。历史Origin20/run4各自保留资格，不拼设备/Owner，也不以旧扫码待办否定新成功。

## 三类业务失败，不能混成同一原因

| 日期／范围 | 实际失败层 | 已知与未知 |
| --- | --- | --- |
| 2026-11-28/29 fresh nonA2 | 外层 SSO0；内层 SDK **1003**，Source标签“下游服务失败” | 有真实请求／关联回包，未安装／发布新材料，后续新材料 SIGN未到。具体下游原因 UNKNOWN；改单个 appid曾进入 wire但未解决，不能归因 SIGN、Qimei或扫码。证据：`A/own-fresh-nona2-sdk-noprofile-20261128/RESULT.json`、`A/own-fresh-nona2-sdk-hostappid-20261129/RESULT.json`、`A/SDK1003-STATUS-PROVENANCE-20261129.md` |
| 2026-12-03 actual26 A2 | 外层 SSO **-10003**；SDK验签／安装未到 | 与内层1003不同。Origin20同票据 InfoSync曾 SSO0，当前票据有效性仍 UNKNOWN；不能从“身份验证失败”自动推导过期或需要扫码。证据：`A/actual20-normal-resume-20261203/a6/actual-result.json`、原 capture与票据对照 |
| 2026-12-04 Fresh a1及capture-fix诊断 | Qimei WinInet **12029 / ERROR_INTERNET_CANNOT_CONNECT**（仅诊断传播叶有数值） | 失败在 Qimei发送阶段，尚未到 SDK。DNS/TCP可达不等于 HTTPS或业务成功；direct/proxy HEAD均未建立成功 HTTPS，代理 CONNECT200不算到源站。实际路由 UNKNOWN，不据此改 TLS／代理或再 POST。证据：上述两个 Fresh执行目录、`A/fresh-bootstrap-composition-20261204/connection-check/` |

这三类结果不能串成“同一算法错误”，也不能串成“重新扫码即可解决”。首次 Fresh丢失的错误属性与诊断日志修复分别保留，修好日志不算算法进展。

## 代码基线与当前候选

既有 SDK 实跑/数学证据固定的 Source 提交为 **`923abe469f77154d1f844e8070d97a6645b05946`**，primary_sign SHA **`834c4b7f49977071f2ee0af21f4dda56d8d9bedfb1cf080cab49c3f462aef745`**、manifest **`bd8882e0b34fe077daa0472fb0dca740b185d0869ed68fdb3bca547d28ffb917`**，唯一测试/sidecar pins见R1证据。新扫码GO1精确冻结前Source **`0c75b51818d22c1c19686c3b5b9c4bc23dcc6236`** 及其manifest29049fe9…d488f，未用新窄修；两项资格不混用。当前分支精确HEAD以Git实际记录为准，不用Doc自报其所在提交SHA；后续纯状态Doc不触发Source行为重测，所有权和已消费运行只按当前合同及终态。

| Source版本 | 增量及证据边界 |
| --- | --- |
| policy3早退域修复（本次授权交付，具体commit见Git） | Source9188eb0c…47c101c；13 MODEL及manifest/loadcore/diff通过；J实际96/28公共返回及正常close独立限定通过；完整数学未证 |
| 本轮关闭R1（具体提交见Git历史） | threads851f2f5f…96499a及lifecycle d2317c85…da937；控制块关闭快照与SRW一次性释放，49相关MODEL/4 isolation及R1八项增量、独立approve；creator双lease行为和真实Native关闭未证，原0xC000001D因果unknown |
| 923abe4 | MODEL_NATIVE随机设备once复用真实String24/construct_device，构造成功才发布，按Source EH保留失败与释放；2定向methods及独立R1 approve，仅受控边界，不是真实OS/完整policy3资格 |
| 0c75b51 | supplied显式模型allocator及成功guest关闭后模型存储退休；9 MODEL及独立approve，未SIGN/Main |
| 4a7fc35 | 共享provider rawtap转发；7 MODEL，非完整Main tape |
| 631c8bf | 合法wait的本Owner私有任务队列取消；6 MODEL及独立approve，实际Windows取消未跑 |
| 462a87a | 私有mode1任务真实Source stop/join/retire；a2实际正常关闭，单次mode4/policy2后半计算离线全等 |

a2实跑与71→96数学检查绑定462a87a；上述后续变更没有改数学文件，不因提交角色或报告变化重复这些检查。更早版本及已消费运行见历史归档，不是当前候选或下一次运行许可。既有Qimei锁序修复和原10项MODEL/独立复核证据保留在 `A/fresh-bootstrap-composition-20261204/nonwait-init/lock-order-fix/`，不重新作为待写功能。

## 为什么反复，以及哪些方向已经停止

- 旧文档长期追加编年，旧 pending/NOT_RUN没有归并，已被实现或后续实际越过的门仍像当前待办；这导致重复查找、接线和恢复。
- 已完成组件的再次装配、重新恢复旧 Owner输入及本地工具修复，被过多描述为算法进展；应只把新的真实业务证据算作该范围进展。
- 登录身份、Qimei profile和 SDK Owner生命周期没有始终放在同一张事实表上；“各段都成功”不能替代同一合法身份／有效 runtime的因果链。
- 局部测试绿与独立静态审查不能替代集成证据；本轮曾漏掉的锁环说明并发风险检查不足；现已补针对检查并获复核，但46 PASS和修锁均不能当真实集成成功。
- PMHQ运行时 cache／映像／loader找指针、延长盲等、反复重启旧探针及连接基础设施旁支收益已不足，**这些方向停止，不得依据旧报告重启**；已有 Own缓存恢复基线作为证据保留，不再重做。

Root对范围收敛、事实归并和当前状态质量负责；不能把停滞归咎于用户、扫码或额度。本次只留下一个当前状态文档，旧报告承担可追溯证据职责。Claude Opus此前已拒绝本具体用途，须尊重该咨询边界；不宣称其参与本轮技术决策，也不通过改写请求规避其拒绝。

下一算法步骤以本文顶部的活跃合同为准：最新本地计算已终态，复用其真实上游输入；先查清第二次 Main domain 与 close context 拒绝，不重做已通过的登录/材料前缀。完整 producer、自然后批、UIN/通知、Token/protocolTokenHex、完整 policy3 与实际失败取消仍未完成。

## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 用户本轮明确允许继续联网并偏好新扫码；已说明可能挤掉现有QQ。刚确认GO2的新会话材料已用于本次单次SDK接续并终态，当前无新账号执行，具体输入、目标、有限预算和清理方式已记录，旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 历史材料

此前逐次运行的完整过程、旧GO及旧停止快照已移出当前状态正文，原字节保存在 [HISTORICAL归档](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/HISTORICAL-signature-state-before-20261206-current-consolidation.md)，Git中亦有原提交。归档只供追溯，不授予执行权；旧pending/运行许可/故障断点不得恢复为当前任务。
