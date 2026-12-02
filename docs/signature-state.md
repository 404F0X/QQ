# 签名业务状态机、当前进度与验收
Healthy pending close（MATERIAL-B-PENDING-CLOSE-STATE/a1）：独立 MATERIAL-B-HEALTHY-PENDING-CLOSE-VERIFY/a1 核心 **QUALIFIED_PASS**、完整本次限定合同 **PASS**。基线 `acadf539c0e63bf974a33ea5d68a72599ab82706` 的87项 pins／脚本离线核对、check.py exit0；actual Windows healthy Owner 自然首次 Normal pending queue1／cache空，经一次公开 Normal.close 调用原 receiver failure callback（success0／error900）并 dispatched，随后 erase／两次 release_record／node free，queue归0。同 Owner 仍健康，同 seq 一次公开 late failure completion 提前返回 no_pending，不新增 callback，cache仍空。这不是新的 SDK 签名成功链：无 step_once／SDK exchange／新 business SIGN，也不证明 Tencent 显式 cancel、真实网络迟到、旧非空 cache 保留或并发 inflight close。

本次 Source.close RETURNED，自然 exit0／reap／原 handle close，无强制终止；Seconfig 前后原始 bytes 与各自 SHA／length、registry 两个 exact 值均独立一致。本次证据不补写上次 restore 的 Seconfig 历史，也不修复 a2 failed-Owner／Normal queue1 debt；per-DLL unload 未单采，仍 UNKNOWN。证据 `A/overall-signing-service/healthy-pending-close-20261201/a1/{ACTUAL-RESULT.md,actual-result.private.json,execution/pending-close.private.json,verification/}`。完整 Goal **ACTIVE／NOT_COMPLETE**；无对应请求的外部主动推送材料入口是否存在尚无证据，不将其假设为必须新造的功能；通知／回调仍须按真实 SDK 关联回包、内部 settings 和 material 发布等适用分支核验。已有 SDK field5 settings 内部 logger notify 位于该次 material 验签前，不证明外来材料安装；protocolTokenHex 仅有 LLBot await／falsy-empty／UTF8-hex 包装，尚无 fixed native consumer 绑定。动态 UIN 核心配置现接入 `PrimarySigner.confirm_uin(bytes)`／同 Owner `WindowsSigner.confirm_uin(bytes)`：严格 canonical ASCII 十进制 uint64，0／1／12 合法并保留源短输入 no-op、config108 比较及 receiver flag 交换；holder／输入映射保持到同步 source2582 通知结束，claim 先撤销再释放。公开 Own 身份读取实际 config08，失败不发布新正常身份。这是配置应用，不代表认证或登录成功；不同账号 continuation、旧 AuthenticatedSDKSession 固定 request inputs／carrier／pending 归属不变；未新增 SIGN UIN／field18 字段，不主动清旧 cache。实际同 Owner SDK→confirm→SIGN a1 FAILED 保留：baseline SDK/cache及SIGN通过，短0 no-op及target config08／公开身份、source2582 pc129／setter pc1936完成；下一SIGN因Host129合法间隔遗漏confirm_uin被拒，并误附安装前binding changed note。补该间隔及安装阶段检查后的 a2 已于2026-12-02执行一次，结果 **FAILED**：首次真实 SDK auth／cache 成功，same 为 SAME_CONTEXT_NOOP、target 为 FULL_NOTIFY，config08／公开身份／target一致，full holder事件已新采集。postconfig SIGN 的公开 sign_result／completed／callcount3证明调用返回，但返回对象及其 metadata／cache／extra／digest 未落盘，不能称该 SIGN 材料资格通过。随后 drain 报 `notification mandatory environment observations are missing`；second exchange／final SIGN **NOT_REACHED**。只读定位 lifecycle729–735 的 parent=`getattr(runtime, notification_environment_observations, None)` 为 None，尚未调用 mandatory_service／DirectScope／1C29910；a2构造沿用 notification_environment=False、ownimage_module=None，属于现有 provider／环境接口未装配，不是某具体 OS API 缺数据或临时 scope 撤走，不可默认补对象。

Source.close RETURNED／diagnostics closed，parent actual returncode1，child reaped、原 handle closed／no Force，父子 PID 已不存在。4个 SDK threads signaled／joined／handle closed、files pending0／FLS threads[]／callbacks0／CRT pending0／worker bridge unloaded，19项 cleanup completed；notification UnknownMemory、secondary ordinal2 InputError 及两行 native_still_active=true 保留。Normal 无 close error 字段，但 queue／pending／node free 未保存，债务及单项释放 **UNKNOWN**，不能由 Source.close 推为0。注册表两个 exact 值及 Seconfig 前后一致，未恢复；实际失败证据 `A/overall-signing-service/uin-sdk-sign-vertical-20261201/a2/{resume-result.md,execution/child-result.private.json,execution/uin-vertical.private.json,execution/parent-result.private.json}`。

当前通知装配（RUN4-STATE/a1）：source_kind／stable origin 候选8文件已提交于 `ff4082e1a7324ef958db0403454e5538defd5625`，既有 MODEL 5＋3 检查保留其有限范围，不等于 Native 同步。原 a2 后的 NOT_RUN 规划已被实际尝试推进；run3 强制退出历史保持，不能由本次正常清理反填。run4 已执行一次，终态 **FAILED**：baseline SDK 作者资格成功；same 为 SAME_CONTEXT_NOOP、target 为 FULL_NOTIFY，config／public／target一致。配置后实际 SIGN bytes、12B cache、extra、metadata、digest及 runtime 关系已有独立离线 **PASS（阶段限定）**。locale 三个阶段 record 为 basic-observed，source／epoch／issuer／ptr／descriptor稳定，holder读取与 producer record一致；这不证明 full facets、current consumer TLS 或 callback TLS 合格。

后续 drain 主错 `module synchronization birth/runtime identity changed`，exact失败为 module_sync.validate112 的 thread tuple != _thread，而非同文案92的 runtime birth：_validate_birth 的稳定对象检查已返回；tuple具体数值未保存，只知 creator 与 notification worker 角色不同。default MODEL_ONLY 资源由 creator 初始化，实际 notification worker 的 full facet.initialize_identifier 需在同 D4D0／D4D8 锁上 acquire／release／wake 及 once 写，不能套用11/30 metadata-only跨 thread 读修复。outer_sync_permit 未给，native factory又需要 outer_login_config；下一步仅只读制定有界 worker 消费权限与同步语义，尚无实现或新 GO。第二 exchange／final SIGN **NOT_REACHED**，完整 Goal **ACTIVE／NOT_COMPLETE**，尚非自洽完整服务。

run4 Source.close RETURNED，21项 cleanup completed；provider owned reference released（含文件 FreeLibrary 相关记录）、file pin closed、environment资源0、CRT retained0。自然 exit1、child reaped、原handle closed／no Force，作者终态观察父子PID不存在；独立核验复用该观察而未新查进程。共享 registry两个 exact记录及 Seconfig前后原 bytes／hash／length一致，未恢复。Normal queue／pending／node free未保存，仍 **UNKNOWN**，不泛化 per-DLL释放；原 a2 metadata缺失／cleanup UNKNOWN 和 run3强制退出不被本次覆盖。证据 `A/overall-signing-service/uin-notification-assembly-20261202/run4/{actual-result.md,child-result.private.json,verification/RESULT.md}`。

独立 run4 核验离线 PASS 覆盖97个G盘 pins／9个scripts输入、SDK body GCM与保存明文、postconfig SIGN字节材料关系、holder record／读取、teardown及shared。完整 Qimei→baseline具体 callback bytechain、用户输入393→actual config值未独立重建，仍 **INCONCLUSIVE**，不称整链 qualified。范围限 Own protocol＋actual Windows backend＋fixed source Model，非 Tencent DLL oracle、完整 SIGN 数学等价或所有业务服务端接受。既有固定 wrapper数据 provider采用 `OwnImageModuleSpec.for_loader_profile('10.0.26100.9974')`＋notification_environment；固定Spec验证不得放宽。LoadLibraryExW flags1 DONT_RESOLVE仅映射参考镜像，不执行 DllMain／依赖解析；cap消费者限只读文件／模块／版本／字节，GetProcAddress仅取固定5个system kernel32／ntdll导出地址读代码字节，不调用Tencent导出或执行函数指针。签名仍由复刻runtime计算；用户禁止oracle，不禁止只读固定源数据。protocolTokenHex async／fixed native绑定仍未完成，完整签名材料 B Goal **ACTIVE／NOT_COMPLETE**。

Restored startup actual qualification (QIMEI-RESTORE-STATE-SYNC/a1): the core restore→SDK→SIGN business chain is independently **QUALIFIED_PASS** under QIMEI-RESTORED-SIGN-VERIFY/a1. At source `ac26e65de5c48c82201bfd7efe8870ef8d04f2c2`, offline verification checked 86 bound input pins, four original/frozen cipher snapshots and binary hashes for all 22 raw provenance rows. The actual identity1→main ciphertext reads use the original codec/parser/Store-return path with a legal selector; both records are accepted/applied, without cold-route/reply substitution. The same Owner/runtime/appid getter, unique metadata and actual configuration copy bind the restored 36B main to the current SDK request. Independent AES-GCM authentication of that request's captured raw168/SDK body yields a unique key28 equal to the restored main. The real Normal dispatch/exchange receipt verifies authentication, SDK verification/material acceptance and business parsing; business cache changes empty→nonempty. The subsequent final business SIGN satisfies the original material/extra/digest/runtime assertions. Independent verification reused these actual assertions and records; it did not execute another SIGN or prove the complete SIGN mathematics.

Private evidence: `A/overall-signing-service/qimei-restore-20261201/actual/a1/{ACTUAL-RESULT.md,actual-result.json,execution/}` and `verification/{REPORT.txt,CLARIFICATION.txt,result.json}`. Full delegated conjunction remains **inconclusive only for independent historical Seconfig comparison**: the author reports a contemporaneous temporary command read post Seconfig and compared SHA256 plus length with the before record, recording seconfig_unchanged=true. That command and post bytes/hash/length were not frozen: **NOT_INDEPENDENTLY_REPLAYABLE**, rather than independently proved equal, unexecuted or a proven placeholder. The two exact registry values independently compare equal before/after. Source.close RETURNED with closed diagnostics; natural exit0, child reaped and original handle closed, without forced termination. Per-item DLL unload remains UNKNOWN. No retry or background operation remains.

Top-level sdk_exchange/sign=0 are inherited unmaintained placeholders; actual exchange and final SIGN evidence comes from the vertical receipts/assertions. HTTP status remains NOT_OBSERVED; 200 is only BODY_NONEMPTY_ADAPTER. Qualification covers Own protocol on the actual Windows backend and fixed QQ source model, not a Tencent original-DLL oracle, bitwise SIGN equivalence or arbitrary business-server acceptance. Prior cold a5, warm evidence and failure history retain their scopes. Notifications, protocolTokenHex, dynamic UIN/config, refresh failure/expiry and cancellation/close ownership gaps are not upgraded. Complete Goal remains **ACTIVE／NOT_COMPLETE**.

Qimei 当前进展（QIMEI-A2-STATE/a1）：actual-first-copy/a2 一次真实运行 FIRST_COPY_OBSERVED，已越过旧 MAC6 断点；已保存 checks 全 true，6B01C／6A923 两个 accepted tasks 均 done、无 errors。实际 main／AUX／query／getter 与唯一首次 metadata、appid、同 runtime 对应，configure 后 actual String(image+6751708)=main，ready ptr(image+6751828) byte1=1；SDK sends／exchange／SIGN 均0，仅证明首次复制，不证明后续 SIGN 消费。

来源限 fresh OwnRoot 与 Source producer／transport，无旧 Qimei 注入；6A923 reply_success、36B reply 与 main 对应，main／identity1 cache 新存在。但 HTTP request／reply／安装轨迹与 store 来源链未保存，本地生成、HTTP 与 store 各自贡献 UNKNOWN，不能断言服务端新签发，也不能因缺少 HTTP 观测断言网络未发生或业务失败。fixed system file SHA=MATCH，actual_adapter_call_module_identity=NOT_OBSERVED。Windows 输出 known 修复仍仅由当前 fixed iphlpapi 静态 full-capacity 写覆盖资格支持，不推广所有 OS；既有4项 fake／loader 检查按原范围复用。

Source.close RETURNED、Owner closed、construction_setup_owned completed；SDK bridge unloaded、workers joined／handles closed；Qimei 独立 bridge 逐项 unload 未持久化，UNKNOWN。父子 exit0、child reaped、原 handle closed，无 terminate；共享 installFlag 相同、installStatus 前后不存在、Seconfig 相同，未恢复。a1 unknown MAC6 失败保留为历史，其 NOT_REACHED 只对应 a1。a2 证据：`A/overall-signing-service/qimei-canonical-assembly-20261201/actual-first-copy/a2/execution/{child-result.private.json,parent-result.private.json,postcheck.private.json}`。

下一业务链静态定位为 provider config+58 → primary_device_records.produce sdk30 clone／key28 → worker_consumer feature46 1BF7620；下一步需同 Owner 经公开 request_device_refresh（按实际 feature25 选择 sync／async）消费设备材料，保留来源，收到 SDK／getToken 业务回包后再 SIGN。遥测读取同字段不能证明 SIGN 消费；首次复制不等于 Qimei 全闭环。protocolTokenHex／通知／UIN配置及失败、取消、关闭原 scope 尚未全部完成，完整 Goal **ACTIVE／NOT_COMPLETE**。


SDK 等待策略增量（SDK-DRAIN-WAIT-IMPLEMENT/a1）：公开 `WindowsSigner.drain(*, timeout_ms=None)` 与线程服务 drain 可为本次各 Host wait 指定有限 DWORD 毫秒值（仅严格 int，0≤值<0xFFFFFFFF）；None 沿用服务配置每 wait 默认10000ms，close仍用原配置。覆盖 primary wait、secondary 两次 checkpoint 与 launch.join，非整体 deadline，不能抢占 native body 或 execution lock；超时原异常及 draining 保留，未清 failure／重试或改 Source heartbeat。helper 已随 e50bbf574c4b76ec4d00cce3279c0feba479a5fe 交付；11项 MODEL／close 与一次 loader bind＋close 的作者工具输出已整理于 `A/overall-signing-service/sdk-drain-wait-20261201/CHECK-EVIDENCE.json`，没有原独立日志，compile／diff 未单采退出码。有限 MODEL 不证明真实 warm 闭环；后续真实证据见下段，a3 10s 当刻与 close 后晚到错误的边界保持。

当前 warm 推进（WARM-A5-STATE/a1，2026-12-01）：a4 首次 cold 默认 drain 于10.7150746s失败；冻结旧 probe 在 WAITING 后仍有 finalize／第二次 drain 并继续业务，与本轮约束矛盾，Root据此取消。取消前 matching cold实际回包已经发生，不记作未发生，也不将该准备失误算作进展。按身份／handle终止并reap，child1223／parent1；正常 Source close UNKNOWN。后续核对两注册值与cache同fresh backup，未执行恢复；旧失败历史保留。证据：`A/overall-signing-service/normal-source-warm-refresh-20261201/a4/{CANCEL-RESULT,CANCEL-FOLLOWUP}.json`。

a5仅修私有probe：初次／warm各一次 `drain(timeout_ms=60000)`，失败进入原finally，删除失败后继续路径。真实首次drain48.2848049s RETURNED，自然等待65.0002204s后warm drain RETURNED，同carrier cold／warm各1；receipt2已consume，unsettled0。warm outer decode0／full223B／payload86B，business_parsed／business_success为true，但verification_performed=false／material_accepted=null，cache仍同值。现有a5证据进一步确认warm receipt serial／seq2认证解密及business_parsed／business_success=true，timestamp／value／bound实际写入均true、cache非空、operation completed且无failure，warm前后publication增量返回。final SIGN在同runtime选中该cache，material／extra SHA与warm_after缓存一致，digest独立重算匹配。因此已证明真实warm业务结果同值重写及后续SIGN选择该缓存。cold／warm token均12B，token SHA／bound SHA／expiry相同；未观察token换值或expiry延期，无版本标记，不能宣称可区分新版本或新SDKcrypto材料安装，也不扩为完整Goal闭环。

同run离线绑定确认本次命令为 `trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess`，当前实现 transport907–912／`_COMMANDS[0]` 选择mode1，response325–329认证解密后走finishplain，跳过的是SDKcrypto材料parse／验签。认证plain仍经transport928–943业务callback→worker_response330／344–351→apply_parsed_cache296–314写getToken业务token／timestamp／bound，并于355发布；业务消费者已实现，verification=false不能推出业务token未更新或刷新失败，也不构成强改mode0的依据。已有 `A/overall-signing-service/a2-material-business-contract/CONTRACT.md` 绑定的QQ52230研究报告支持首次认证后自然mode1，但本轮未独立取得原始asm片段，研究报告与当前实现证据边界分别保留。20B plaintext没有落盘；已有pending-material-0仅属seq1，不得借冷AES推断warm内容，内层code／SDKcrypto材料presence仍UNKNOWN。现有实际写入／publication及SIGN证据已证明上述同值业务刷新分支。冻结probe的warm_verified_cache（995–997）经signer453–459 verified_cache强求SDKcrypto验签／接受，而mode1本来绕过该SDK分支；其false是混淆两类材料产生的假阴性判据，不能据此判业务失败。原a5脚本与原值保留，不要求服务端返回不同token才认可已证的同值重写；未证换值／延期／新SDKcrypto安装及Qimei／protocol等完整Goal缺口仍保留。停止增加Host wait，无a6。a5 Normal／Source close均RETURNED，13项true／5项观察UNKNOWN不是已证泄漏；原supervisor按身份terminate／reap／handleclosed，child与命令RC1。已知父子退出，其他后代未记录、UNKNOWN；共享installFlag／installStatus／Seconfig.dat同fresh backup，未恢复，运行后e50工作树clean。真实证据：`A/overall-signing-service/normal-source-warm-refresh-20261201/a5/EXECUTION-RESULT.json`、`execution/normal-vertical.private.json`、`lifecycle-evidence.private.json`、`parent-result.private.json`。上述新事实不回填旧观察缺口，原核心限定实证保持；完整Goal仍 **ACTIVE／NOT_COMPLETE**。[WARM-REFRESH]

唯一权威标识：`SIGNATURE-STATE`；更新日期：2026-12-01。

Qimei 应用装配增量（QIMEI-COMPOSITION-IMPLEMENT/a1）：新增显式入口 `primary_windows_qimei_composition.open_windows_qimei_signer`，返回原 `WindowsSigner`，可直接用于 `with`／原公开签名接口。调用方必须显式提供 caller／SDK worker／Qimei worker helper 路径及其既有 manifest（两 worker DLL 须不同加载路径，可来自同一合法 build）、signer／Qimei Own 存储根、业务 UIN／machine_id、`QimeiApplicationInputs`（含实际原始 startup observations、同一 codec／context producer）、Own epoch／accessor／permit、IPC／schedule namespace、counter 命名 tag、ANSI conversion、CRT 初态、签名开关和有限 `readiness_timeout`。本入口显式选择现有 Qimei WinInet／Own 文件写入路径，必须由调用方授权实际执行；不会加载原 Tencent Qimei DLL。counter tag 是非空无 NUL 的 caller 命名输入，不要求与 appid 相等。其他原 signer 选项可按关键字传递，业务配置及构造接缝由该入口管理。

入口先把同一个空 getter 放进原业务配置，再在原 construction hook 内用该 signer runtime 构造 canonical startup／SDK contexts／settings／pipeline／dispatch／IPC／schedule／专属 worker bridge／Windows IO。初始化返回后每轮检查当前已接受任务的 done／error，按实际 main／启用的 AUX store 取得 getter 候选后再复查当前已接受任务；polling takeover 后提交的 config／key producer 同样纳入，两次检查均完成无错才允许原 `prepare_business` 首次复制；第二次快照之后的新独立工作不阻塞该候选；不提前缓存只有 main 的结果，不动态推送或二次初始化 SDK。原工厂新增成对 `construction_cleanup` 参数，要求同时提供 setup；接管后在所有 SDK／guest／runtime 清理之前关闭本次资源。清理失败保留 callback／module／依赖，阻断后续释放并保存原首因；默认 None 不新增清理阶段。该参数不改变旧 setup 返回值语义。

R2生产装配已入库c1266486，有限STATIC／MODEL及源码完整性证据见 `A/overall-signing-service/qimei-canonical-assembly-20261201/implementation/{RESULT-R2.md,R2-pins-and-checks.json}`，不把旧组检查泛称当前actual。随后首次真实入口单次a1（session16775／RC1）已执行，但**Qimei acquire→live getter→同runtime SDK首次复制 NOT_REACHED**；不追认旧acquire-store运行通过此入口，原核心getToken认证／安装发布／后续SIGN限定独立PASS及完整Goal ACTIVE／NOT_COMPLETE保持。

Qimei first-copy a1真实WindowsSigner进入construction hook，getter.initialize call／return后开始readiness wait；6A923 key任务在payload field42的extension_7f67a→adapter._node→StorageBuffer.read报ContextObservationError（unknown storage output consumed），未到该key任务dispatch、getter.get／query／metadata／configure或首次SDKcopy，SDK send／exchange／SIGN均0。其它config／kind4 HTTP是否发出及次数未采，total HTTP UNKNOWN，不能写0；新G根只见settings与RanMgr.db，未见persisted main／identity文件不反推内存Store。只读定位：GetAdaptersInfo返回0，固定Source在Description／Type后读取IP_ADAPTER_INFO+408六字节，而mask仅将AddressLength(count≤8)标known；因此推断失败节点count<6，实际node／base／count及未报告尾部／preimage来源仍UNKNOWN。不是旧8B／OS6B差异、次指针越界或已证adapter/API失败；不补0／全标known／跳短node／改consumer长度／喂旧MAC，停止该方向扩硬件与重复新Qimei Owner。此次constructor诊断state=closed，18项journal全completed且construction_setup_owned第一项RETURNED，成对Qimei清理先于SDK teardown；QimeiBridge未单采close_status，只能说原module.close经既有final-unload guard返回。caller／SDK worker bridges已见unloaded、SDKthreads closed，CRT slots／pending／locks／modules与五类retained worker counters均0，不外推所有Qimei路径资源全验收。原parent40028／child39940 creation已采、child reaped／retained handle closed、parent RC1且无termination_requested；无另行TCP扫描或postrun QQProtect查询，Seconfig260B与fresh backup相同、预export RC0及运行后HEADc1266486／Source clean／原probe685c…未改证据保留。仅一次运行、无重试；成对cleanup实测限本次构造失败，firstcopy与其它Qimei／Token／协议／warm剩余边界仍未证。安全结果：`A/overall-signing-service/qimei-canonical-assembly-20261201/actual-first-copy/a1/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`；原始数据只留私有G，完整Goal ACTIVE／NOT_COMPLETE。

本文件是签名业务状态、进度和验收的唯一现行入口。完整 Goal **ACTIVE／NOT_COMPLETE**，真实新材料→同一有效runtime后续正常SIGN消费已有 **1条限定核心正例**（Normal a5 Establish mode0／SDK-getToken cache），此前已识别SDK内层结果1003保留，最新a4回复内层码UNKNOWN。用户exact QQProtect两值与APPDATA缓存目录／文件权限持续，allow_capi_creation=False保留。a17真实Source capture／同owner校验与正常close已证；新Normal vertical a1／a2均取得本次真实snapshot，但均在完整SIGN前失败，未connect／ping／exchange／reply／安装／publication／新材料消费，实际endpoint额度未消耗。a1首drain失败后draining=true阻止SIGN及失败completion；a2在13项实际fence条件全true后的一次public drain于CRT FLS quiesce失败、retained domains2。该open creator分类缺口的两Source最小候选已完成，3项MODEL／19拒绝子场景获当前输入绑定PASS，有限STATIC独审APPROVE；后续a3真实一次public drain已跨过旧CRT gate、首次本地完整SIGN及encoder.prepare均RETURNED，a3当时break转为post-SIGN Normal.step_once:159的_idle拒绝，尚未encode_signed／connect／ping／exchange／reply／安装消费，不证明服务器验证成功。两次Source close均17cleanup／18checks PASS、has_debt=false；Normal queue1债务独立保留，监督identity terminate／reap非Source close失败。a3原首drain失败亦保留，单次session21347 RC1；其Normal.close RETURNED／queue0，Source close17／18 PASS、has_debt=false，进程已reap／resources0；失败瞬间idle两operands与postclose completion receipt未采样，UNKNOWN。a4随后已完成首次SIGN后public drain／encode／matching ping1／SDKexchange1（8458B发／295B收），SSO outer status0／seq关联／appbody153B，SDK内层码UNKNOWN；原completion因response0x338与共享materialstate0x448尺寸契约不符而FAIL，未verify／install／publish／consume。Normal.close queue1及Source第三cleanup失败债务与OS回收分别保留；新frame修复当时仅获MODEL证据；a5后续已完成真实fresh owner核心链并获独立验收PASS，见下段。前四次均无材料B进展；已关闭owner／snapshot不能跨run续作completion。[NORMAL-VERTICAL]
Normal a5核心实际链已获独立 A5-CORE-VERTICAL-VERIFY/a1 **PASS**：真实Source owner的EstablishShareKey mode0请求，经matching ping1／exchange1（8450B发／295B收）、outer status0／原command与wire关联，将153B application body交给原SDKseq1 pending。原receipt的pending_consumed／decryption_authenticated／verification_performed／material_accepted／business_success／business_parsed／cache timestamp-value-bound写入／cache_nonempty／operation_completed均true，failure及observation_failure均null；SDK-getToken cache从空到新材料，原kind2/key0x2583 response-token publication返回。随后同一owner／runtime第二次正常SIGN返回，cache_selected=true、material SHA与extra SHA均等于新cache SHA，digest经原运行重算匹配；首次SIGN cache_selected=null不是消费证据。状态为REAL_INSTALL_PUBLISH_SUBSEQUENT_SIGN_OBSERVED。未单独采样全部内层SDK数值码，不称所有SDK code均0，也不证明任意普通业务服务器接受、完整SIGN独立数学、Qimei或全部Token分支。原首default drain10.4841597s FAIL／session48800 RC1保留；随后host finalization前后13／13 true、public drain及原snapshot post-validation RETURNED，vertical RETURNED。Normal.close queue0／errors[]，Source.close一次17stages／18checks PASS、has_debt=false，原child reaped／handle closed／目标进程及helper／TCP0；reg helper历史PID身份仍未采，RC0事实保留。运行前51实际pins匹配、运行后HEAD8524b070／Source clean；磁盘cache与fresh backup相同不代替runtime材料观测。a4异常completion及failed-close债务未被修复或改标；FAILED-PRECALLBACK-UNWIND/a1已形成两个局部异常候选：respond仅在_MaterialState构造抛出时释放本层已完整持有的cipher／details、本次材料锁递归引用和原frame；normal _complete仅在响应调用抛出且尚未进入业务callback时释放本层wire／临时record引用／本次receiver锁／局部audit event和frame，保留原pending map／node／SDKseq／原record与callback，不补偿回调、不消费或重试。cleanup每项本层仅尝试一次，失败附注原异常、首因对象不替换；原public registered-frame身份回收机制保留，audit.begin全局日志／通知不回滚。2项轻量MODEL方法／4子场景PASS（真实respond与_complete，材料锁原3→4→3／receiver锁原4→5→4、pending/ref／一次释放与cleanup失败首因保留）；修前相同模型4子场景FAIL，原证据保留。普通finish(code)／已返回输出转移及正常callback消费路径未改；helper部分构造、decrypt副作用、audit submit／consume及callback进入后的部分安装／publication、失败关闭仍无本增量完整保证，不能从a5正常关闭外推。该候选当时尚无真实异常关闭验证；后续failure-close a2的限定实测见下段，a4债务历史不改标；原a5核心独立PASS保持，无新Owner／SDK网络探针。后续零网络真实Owner受控失败关闭a1单次RC1在计划注入前停止：原drain于0.6062582s因GetCursorPos未初始化输出guard失败，capture0／注入NOT_REACHED／SIGN0／connector-start-exchange均0；Source.close一次17阶段RETURNED，原18项聚合13true／5因缺原worker observer为UNKNOWN，probe以not all(checks)合成has_debt=true，不据此称实际泄漏或全通过。原监督于5.6485671s保守terminate／identity reap／handleclosed，OS进程／socket0事实保留，不洗白覆盖缺口。当前CURSOR-BOOL-OUTPUT/a1仅将GetCursorPos BOOL=false作为原合法返回(0,b'',actual_last_error)，不输出零POINT或伪造初始化；原consumer在false不复制POINT至原cursor字段。成功完整8B及GetWindowRect错误门禁保持，_dispatch不改。3项局部MODEL（false丢弃已触碰本地输出／lastError保真及provider不写mapped POINT、true8B、WindowRect原错误）PASS；本次实际BOOL0可由旧raise分支确定，但last_error数值／输出是否触碰及桌面原因UNKNOWN，不猜锁屏、不重试或造默认输入。该BOOL修正MODEL报告时尚无freshOwner验证；后续failure-close a2已越过原早期collector断点并命中计划host fault，原a5核心1条限定独立PASS、a4债务和FullGoal ACTIVE／NOT_COMPLETE保持。完整Goal **ACTIVE／NOT_COMPLETE**，既有Opus停止进一步咨询及撤回full-SIGN真值前置的边界保持。[NORMAL-VERTICAL]

零网络failure-close a2（session37106／RC1）已获独立 SOURCE-FAILURE-CLOSE-VERIFY/a1 **PASS**，严格限真实Source factory／原snapshot进入一次原Normal public complete后，在response构造点注入显式MODEL host fault：命中1次、同一异常对象传播、hook在finally恢复，11项检查全true，材料／receiver锁恢复其故障前原0，原pending node／record／alias／ref／SDKseq保留；无consume／verify／install／publication，SIGN／prepare／encode及connector-start-exchange均0。Normal.close一次FAILED／OWNER_NOT_IDLE／queue1保留，receipt失败且未completed，其_idle拒绝发生在第二次public completion之前，未重试或伪清债务。Source.close一次RETURNED，17stages／18checks PASS、has_debt=false，registrar51／51析构记录completed（含原a4 seq39／BCEDF0），原worker／adapter／system／registry／cache等observer资源释放、CRT domains0／threads closed／bridges unloaded。after-close材料锁entry absent而count NOT_RECORDED，receiver精确entry未另采，不能补称所有锁count0或直接采得node已free。原首drain10.575513s FAIL／RC1保留，后续13pre／13post host finalization及原snapshot校验RETURNED；原监督18.0477s因Normal债务保守handoff并核原child身份terminate／reap／handleclose，OS进程／helper／TCP0不洗白queue1。parent／shell／reg helper历史birth未采UNKNOWN；原52pins、运行后HEADe64c4a50／Source clean及cache等于fresh backup证据复用。该正例不是服务器失败／Native fault或callback进入后及全部异常展开成功；a1早期Cursor失败／NOT_REACHED、13true／5coverage UNKNOWN与a5核心1条PASS均保持。证据：`A/overall-signing-service/normal-source-failure-close-20261201/a2/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`；真实运行和独立验收分别按其合同限定，完整Goal **ACTIVE／NOT_COMPLETE**，无新Owner／网络GO。[NORMAL-VERTICAL]

自然warm-refresh a1（session14593／RC1）观察到一次真实async feature下的公开request_device_refresh_async与随后public drain均RETURNED；原cold合法材料前提已安装发布并由baseline SIGN选中。实际refresh locals为busy0／retries0／interval60／threshold60／elapsed18，18<60证实BACKOFF_OBSERVED；pending0／capture_delta0、无warm exchange／新receipt／publication。最终同owner／runtime本地SIGN仍选中同一cache，value／timestamp／bound保持，material SHA与extra SHA匹配原cache且digest重算相符，qualified_preservation=true／warm_success_proven=false。全程3次SIGN（cold request／baseline／final）、仅cold ping1／exchange1；这是自然backoff跳过后的材料保留，不是空回包、刷新失败或warm更新成功。本次首次default drain在7.5980656s正常RETURNED，failure-only host finalization如实SKIPPED，未强改clock／feature／cache、等待轮询或重试。Normal.close一次RETURNED／queue0／errors[]，Source.close一次RETURNED／17stages completed、registrar53completed、threads／CRT closed／pending0／domains0／bridges unloaded；原18flags仅13true／5项因缺原worker adapter／system-WLAN／QQProtect／cache observer而coverage UNKNOWN，聚合has_debt=true不是已证实际资源滞留，也不能补记全部物理资源释放PASS。creator已见QQProtect／files released与cachebackend=None／NOT_CREATED不替代缺失worker observer；a5或failure-close a2的18项PASS亦不回填本次。原监督28.0081s保守handoff后核child身份terminate／reap／handleclose，OS进程／helper／TCP0；parent／child／shell启动creation已采，reg helper历史PID／birth仍UNKNOWN、同步RC0保留。原52pins及运行后HEAD4c1c957a／Source clean／cache260B等于fresh backup证据复用。独立WARM-BACKOFF-PRESERVATION-VERIFY/a1已PASS，限自然backoff skip后同runtime材料保留及最终SIGN实际使用；overall_settled仅queue空，不代表warm更新，真实warm更新／回复仍NOT_PROVEN，完整Goal ACTIVE／NOT_COMPLETE；该a1报告时尚无后续运行GO；随后a2／a3自然等待实测及当前停止决定另见下段。证据：`A/overall-signing-service/normal-source-warm-refresh-20261201/a1/{EXECUTION-RESULT.md,EXECUTION-RESULT.json,chain-binding.private.json}`，原始材料与摘要值仅留私有G。[WARM-REFRESH]

自然warm等待a2在65s／elapsed89≥60后暴露的produce旧树wrong-family回收已由本模块匹配_destroy_record_tree修复，1项MODEL／custom-CRT两case及有限STATIC批准入库67197e4e；后续a3（session42349／RC1）自然等65.0003s、elapsed91≥threshold60后ONE async refresh RETURNED，原default10s public drain却未回Source checkpoint，warm exchange0／新receipt-publication无／final SIGN未到。after-drain时first_service_failure=null、ordinal1仍running且未signal／join、ordinal2 parked_at_BD4B60，两者均无host／dispatch failure；after-close才均retired／joined／handleclosed，并分别记录晚到的getToken-handoff-audit原running资格错与paired parked-domain／fresh-ticket错，不能将晚到错误倒填成10秒超时当刻原因，也不把超时当算法失败。a3未再遇a2旧wrong-family错误，不外推全部tree正确；a2 partial-tree释放、a3 post-refresh capture总量及两次故障后runtime材料状态未采，UNKNOWN保留。Normal.close queue0／errors[]、Source.close一次17stages RETURNED／CRT0／bridges unloaded／registrar53completed；原18flags为13true／5observer coverage UNKNOWN，不借a5或failure-close a2的18PASS回填。原110.0817s监督保守handoff后核child身份terminate／reap／handleclose，OS进程／helper／TCP0；原52pins、运行后HEAD67197e4e／script-input clean及磁盘cache260B等于fresh backup证据复用。当前停止重复cold＋65s warm运行，未准备a4；Qimei已真实取得材料的live getter→SDK config首个边界仅做只读定位，不预写未来成功，不继续遍历内部guard。warm更新仍未证，a1自然backoff保留限定PASS、a5核心1条PASS及受控failure Source17／18 PASS各按原范围保持，完整Goal ACTIVE／NOT_COMPLETE；原Opus新会话[cyber]拒绝边界保持，不再调用。[WARM-REFRESH]

用户要求另开新对话继续统筹后，Root先遇MCP Transport closed，再用本机Claude CLI实际创建一个全新session（非resume／continue，tools关闭／strict空MCP）并提交既有拒绝与完整Goal简报；该调用exit1、stop_reason=refusal，Opus明确按[cyber]类别拒绝，未提供实质意见。不能称其已接管，亦不归因为额度或上下文问题；随后未改写提示或换模型重试。统筹请求尚未满足，已授权签名工作继续按Root裁决。私有原结果：`A/overall-signing-service/opus-fresh-governance-20261201/stdout.json`；旧顾问意见、退出及full-SIGN真值前置撤回仍按原范围保留。

旧 HANDOFF、报告、输入快照及 Git 历史只作历史证据，不是现行状态入口。
COORDINATION 只记录调度和操作，不另立业务状态机。
原长篇过程记录已由 Git 历史及既有 before/input-versions 快照保留，不再复制归档。

## 本方 fresh nonA2 推进（2026-11-28／29 实测；现行结论）

早先“只能等外部接口／无公开 API 就停止”是当时 PMHQ／authenticated 受限路线的判断，现已撤回其作为全局前置的效力；原失败、证据与停止范围保留。用户已要求继续本方工程，runtime Goal 工具最近读取仍为 blocked，Root 无法通过现有工具 resume；此处不伪记 runtime Goal 已 ACTIVE。下文旧段落中的“当前／等待／ACTIVE”按其原时点和分支范围理解，现行工程判断以本节与第7节为准。完整材料→同一有效 runtime 后续正常 SIGN 实际消费已有Normal a5的一条Establish mode0限定核心正例；其余原范围仍须分别验收。

固定52230 Source 解锁：真正 fresh、无 override 的 SsoEstablishShareKey／SsoSecureAccess 为 class2，2BB5B88 分支跳过 peer lookup，3E00959 显式加载16字节零 TEA key 并传 keylen16；这是原生分支策略，不是缺 key 的兜底。不能强制 A2、删除旧 type1 guard、强写 external_a2_selection 或把旧51728 DTO/session 当作此路前置。SourceCold12Options.dword0 是 appid 字段名，不是常量0；typed None／0 使用 Source fallback 0x20067C69，非零取同 owner 合法配置；routing0／空 String 与业务 UIN 独立。当前 Host ordinary 所选对象的 appid 已有下述有界实测；Host 最终 wire／完整 lease／未来值及 Native connection-index 生成仍 UNKNOWN，Own index 只是显式 uint32 输入策略。见 [nonA2 type2 Source 契约](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/NONA2-TYPE2-SOURCE-CONTRACT-20261128.md) 与 [fresh 会话实施契约](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FRESH-NONA2-SESSION-IMPLEMENT-CONTRACT.md)。

原独立 fresh full-frame 会话已形成8文件候选，正常 Own owner／真实137 producers、已有 cold12 codec／一次原 command/body SIGN、matching ping、完整 TCP frame、原 pending 的关联回包／completion 及成功后才同 owner SIGN 均有正常 Source 路径；没有截断 body 或改写 crypto。23项 focused 检查与 OWN 9004B loopback、AST／隔离 import-close 已通过，独立审查结论为 APPROVE_for_bounded_actual_readiness。这些只覆盖 CODE／MODEL／自有 local IO，不能证明真实 Windows137、服务器接受、安装／publication 或新材料消费；冻结 PINS 绑定原实现输入；后续数据接口候选与新实测分别见下文，不重绑原实际证据。见 [实现交接](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/fresh-nona2-session-impl/HANDOFF.md)、[原候选 PINS](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/fresh-nona2-session-impl/PINS.json) 与 [独立代码审查](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FRESH-NONA2-CODE-REVIEW.md)。

最新实际证据分别保留，不拼成一次成功：

- [fresh SDK actual](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-sdk-actual-20261128/RESULT.json)：240.1288s 外部 wall timeout 后强清 Own job；仅入口记录与空 sdk 目录，无137／original／frame／reply／install／publication／SIGN 捕获。**实发 UNKNOWN**，不能因没有记录说未发送；正常 SDK close 未证明。已观察 job empty、5个监控句柄关闭，原额度 CLOSED_NO_RETRY。
- [owner-only 诊断](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-local-diagnostic-20261128/ACTUAL-RESULT.json)：owner-only 在 prepare_business 进入后，总计30.228s 以 0xC0000005 异常退出；无正常 owner close／core retirement 证明，根因 UNKNOWN。非强杀退出不等于正常关闭；job 已空、监控句柄关闭。
- [纯 Python 组合复现](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-observer-combination-20261128/RESULT.json)：纯 Python 组合约36.110s 也出现 invalid-frame 文本，未复现 AV；这不能把旧坏栈归产品，也不能单独归因 profiler／faulthandler／CPython。Own child 退出已补证，后台0。
- [bare owner 实测](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-bare-owner-20261128/RESULT.json)：未安装 global profiler／periodic dump，owner 6.010s 返回、close 0.639s，core／activation 正常退休、helper exit0，无 AV／timeout。launcher exit1 是残留 Own child 强清，最终 job empty、5句柄关闭；本轮未操作用户 QQ 服务。此结果不是 profiler 有罪或 SDK 成功证明，未调用 Resources／fresh session／original／SIGN。

- [无 profile fresh SDK actual a2](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-sdk-noprofile-20261128/RESULT.json)：真实137 records，original SDK body7950B／decode material168B，完整 frame8426B、class2／空 route。实际 appid0x20067C69 符合已证 Source fallback，不是 Native host 实测配置；SDK sequence1 与 wire4872058 分开关联。保存 frame 解密后 command／body 与 original 逐 byte 匹配，reserve field24 的 SIGN三字段 bytes 与正常结果一致。收到143B reply，version12／encryption2，wire／command 匹配且 **SSO status0**；正常 SDK completion 返回 **failed／sdk_status／1003**。这是实际通道及 SDK 业务回包进展；1003 源标签现已核定为“下游服务失败”（见下述独立 Source 澄清），具体下游／原因仍 UNKNOWN，不能归因 SIGN／Qimei／appid 或声称服务器已完整验证 SIGN。matching ping 仅由正常 carrier guard 返回后的控制流支持，没有独立 raw ping 捕获或外部 packet trace。

该 a2 的业务原始数据仅由私有 G caller 经正常同步 sink write／flush／fsync 保存，raw reply 在 receive／decode 前落盘，无 global profile。cache_before／cache_after 实际均为 `b''`；installed／publication／followup SIGN 均为 None，consume **UNKNOWN**，无新材料 SIGN。初次编码 SIGN 的实际输入 metadata 不是新材料消费证据。run_live 正常 return 且 finally 完成，无 Python error／报告的 cleanup debt；helper exit1 表示 SDK negative，launcher 另清 Own conhost，非 AV／timeout。两个受监控进程最终 wait0、job empty、5个监控句柄关闭；不据此补称所有 Native handle 均已逐项验证。旧 a1 timeout／owner诊断／bare owner 的结果和输入绑定不被本轮覆写。

[Host MSF appid 有界实测](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qq52230-host-msf-scalar-20261129/RESULT.json)（2026-11-29）：两轮 ordinary selected（mode0、guard 完成域）及 Source guards／所选 root／vtable／目标身份前后稳定，parsed appid 为非零 **537379411／0x2007C253**；按已证 Source ordinary 非零选择，effective 同值，与 a2 实际 wire fallback **537295977／0x20067C69** 不同。14次 RPM 共114B、4个句柄全闭，无 SDK 业务发送。这只是当前外部只读快照；未取得共享引用，不是原子快照、完整 lifetime lease、ABA 排除或未来保证，也没有观察 Host 最终 wire/header；不证明1003原因或 SIGN 正确。

[Host appid 配置纠正后的一次 fresh SDK 实测](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/own-fresh-nona2-sdk-hostappid-20261129/RESULT.json)（2026-11-29）：仅有意将正常 MSF appid 配置改为537379411，经同 owner 配置→service DWORD→SourceCold12Options.dword0→SSO header；137 records 的其他字段、profile 与 SDK application identifier 未另行改写，时钟／熵／材料等本轮 fresh 值正常生成，没有移植旧交易。复用当前无 profiler 的正常 candidate／driver／launcher，一次137 records、original body7937B／frame8418B、class2／空 route；离线确认实际 wire appid537379411，SDK sequence1 与本轮 wire sequence 独立关联，原 command／body 及 field24 SIGN 三字段 bytes 均匹配正常业务数据。真实143B reply 的 command／sequence 匹配、**SSO status0**，正常 SDK completion 仍为 **failed／sdk_status／1003**、cache_updated=False／publication=None。cache 前后空，无 install／publication／followup SIGN，consume **UNKNOWN**，真实新材料消费正例仍为0。只证明这项纠正已进入实际请求且未解决本次失败；不能称已排除 appid 原因、证明完整 SIGN 正确或解释1003。

本次 run_live 正常 return／finally close，无 AV／timeout／Python error 或报告的 cleanup debt；helper exit1 是真实 SDK 业务失败。launcher 45.539s，另清 owned conhost，两个监控进程最终 wait0、job empty、5个监控句柄关闭、monitor errors=[]，后台及待处理资源0；不扩大为全部 Native handle 逐项验证。两次实测额度均 CLOSED_NO_RETRY，旧 a2 默认 appid 负例与原始输入绑定保留；本次初次编码 SIGN metadata 也不是新材料消费证据。

正常业务数据接口及 SIGN 实际输入 metadata/hash 增量已 **CODE 完成／独审 APPROVE_for_one_normal_actual**：正常 full-frame exchange 纯数据 snapshot、失败 partial、解码前 raw reply sink 与正常 SIGN 实际 d／runtime／command／body／digest metadata 均已接入；fresh helper 不再依赖旧 observe_sign／sys.setprofile，不遍历 owner，不猜值。原10文件候选 [HANDOFF](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/fresh-nona2-data-return-impl/HANDOFF.md)／[PINS](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/fresh-nona2-data-return-impl/PINS.json)（SHAf49cbb01…31fd84e1）及 [独立审查](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FRESH-NONA2-DATA-CODE-REVIEW.md) 绑定35项有效 MODEL 与可复用原 OWN 9004B 检查；[物理 EOL 派生绑定](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/fresh-nona2-data-return-impl/physical-eol-align/DERIVED-PINS.json)（SHA55a1e66b…accdf5f1，manifest3050b755…677fbb0）只作已核定的 CRLF 物理派生，原35项／独审有效复用，未重跑。CODE 结果不证明 Native 算法全等；空值／共享 fallback 消费保持 UNKNOWN。observer6 工具仍仅离线、未 actual，旧模块及其限定保留。[正常业务数据建议](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FRESH-EXCHANGE-DATA-OPUS-20261128.md) 仍是建议而非行为证据；a2 与本次 Host appid 纠正实测分别绑定各自真实结果。

[1003 独立 Source 溯源](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/SDK1003-STATUS-PROVENANCE-20261129.md) 已确认：真实 reply SDK field2 为1003（外层 SSO 仍0），固定 Source 原标签是“下游服务失败”；现有 decoder／状态映射与该分支一致，1003 保留原材料、不清空 current 的行为也一致，本轮未发现需修补的 decoder／保留逻辑。具体下游、服务端触发条件和完整 SIGN 正确性仍 UNKNOWN，不能把标签当作本次根因。[业务阶段对照](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/SDK-BUSINESS-STAGE-COMPARE-20261129.md) 证明冷 getToken→Establish 是编码器允许分支，没有据此识别出阶段修补；该有限链不等于整个 Native 启动顺序已全部证明。

本方 feature4=1 的 `1C41C20` 已由硬断点推进为部分候选：`primary_feature4_worker.py` 接入通知、七 factory 注册、M／W 启动、队列及 Source clone／release，七 typed tasks 为 Est／KeyExchange／AntiIsolate／DeviceToken／DeviceCheck／LightSignTail／DeviceModuleCheck；仅 Est execute 已实现，其余六个仍显式 `UnsupportedTaskExecute`，不是七个 device137 采集回调。`primary_heartbeat_codec.py` 与 `primary_normal_sdk_transport.py` 已加入，具体接线、局部检查和未完成边界见第5节 M／W 候选状态及 [MW]。初版独审发现的线程 MaterialStateScope 交接 P1 已修复并获限定增量独审批准；完整通知／实际 pending／原 completion 尚未验证，不能据此称已越过 cache 安装或完整生命周期门禁。Qimei prefix STOP7／未合并 WIP565d、fault8／9、SDK／Token／Qimei 发行与全部通知、protocolTokenHex 异步及空值、UIN/config、刷新失败、取消关闭、full SIGN 数学及真实消费均保留未完成；完整 Goal 各分支仍 **ACTIVE／NOT_COMPLETE**，完成标准仍为第7节五项连续证据与第6节全部适用验收。

[Est／KeyExchange Source 澄清](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/SDK-EST-PREREQUISITE-SOURCE-20261129.md)：Est 的9B执行只返回空任务 String，后续报告仍可携 descriptor metadata；KeyExchange 从 BMP-LSB 数据更新 interval-state6751D60，不发送 SDK，也不建立 SDK key，不能凭名称补网络 bootstrap。所有间接消费者未全部追完，未绝对排除全局间接依赖；这不是 SDK1003 修复或新运行依据。

## Qimei 通知回调注册整组（QIMEI-CALLBACK-REGISTRATION-IMPLEMENT/a1，CODE／MODEL 域独立审查 APPROVE）

`OwnQimeiModuleBackend.register_notification(appid, callback)` 对应固定 qimei.dll export c=7B602 → CString strlen／owning String → 6BB06 canonical app lookup/create → 6B9C0。appid 使用 bytes 并取首个 NUL 前缀；注册与正常 initialize 共享同一 canonical app，允许 a2 前注册，不标记 initialized／getter-ready，不配置 SDK、不创建材料或排队、调用回调、检查 IsBadCodePtr、重放通知。Python 的 None／整数0表示 NULL；整数 callback 按地址值比较，显式 Own MODEL callback 对象按身份比较，不执行用户相等操作。生产 Windows IO 仍要求实际整数地址；Python callable 仅是注入 MODEL IO 的自有测试对象，不是实际 Native callback 来源证明。

注册在与 notify 相同的应用 RLock 下从 slot0..7 扫描：遇相同 pointer／identity 立即停止，否则遇首个 NULL 就写入并停止，八槽满不改；不越过首个空槽全局去重。NULL 不取消、不清旧槽，API 不返回注册成功／已满布尔结果。沿用 live epoch／seal 准入，不增加 creator-only 限制；取得 canonical app 后先取 app lock，再重检 epoch／seal，阻止等待锁期间已关闭的注册写入。notify 的同锁 IsBadCodePtr／invoke／仅正常返回才清槽行为保留，异常保留该槽。callback 由既有 Python slot 强持有；正常 close 仍 seal → timer quiescence → worker drain/join → 最后 clear applications，cleanup debt 保留原 owner／backing，不新增 unsubscribe／free 框架，Source 全局 app pool 最终销毁仍 UNKNOWN。

本候选35项 focused backend MODEL 检查通过，含公开注册→preinit→正常 initialize 同对象／槽保留、八槽／首空槽／NULL／无重放、worker notify 重入并发注册、等待应用锁时 close 拒绝迟到写入、Python backing 强持有与失败 join debt。只使用既有 fake APIs／carrier／Python worker bridge；Native／网络／进程启动由测试 guard 禁止。实际命令、当前输入指纹与 frozen diff 见 `A/overall-signing-service/qimei-callback-registration-impl/`。独立 Source／lifetime 审查 [QIMEI-CALLBACK-REGISTRATION-REVIEW/a1](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/QIMEI-CALLBACK-REGISTRATION-REVIEW.md) 已 APPROVE，严格限 CODE／MODEL 域，不构成 Native 等价、真实材料安装、合法通知或下一 SIGN 消费证据。

已查 wrapper5974F8 只证 a2；597798 是 log callback，不能替代本通知 callback。实际官方 wrapper call c 的 caller／callback provenance／卸载时机仍 UNKNOWN，合法 main／AUX／OwnerEpoch 正输入和完整 acquisition／publication／notification 仍无新增实际正例。此前 nonA2 实测仍只绑定历史 HEAD5732／manifesta6ed，daemon API `-2 build scratch failed` 负证据与 CLOSED 实际额度保持，不重标为本候选运行。prefix STOP7／未合并 WIP565d、fault8／9、Token／SDK 与原 Goal 全部分支继续 ACTIVE／NOT_COMPLETE；本次不是第三次 prefix patch，无任何 Native／API／SDK／QR／registry 实际执行授权扩张。

## Qimei kind13 固定 QQ 报告整组（QIMEI-KIND13-QQ-IMPL/a1，固定 QQ 正常 CODE／MODEL 域独立审查 APPROVE）

`OwnQimeiModuleBackend.request_report(appid)` 通过同一已准入 canonical app／epoch／provider／executor 提交 Source6BBCE。每次真实 FIRST settings.flag14 refresh 后按 signed32 判断：<=0 在采集前跳过，>0 采集且仅值2令 force 为真。当前 Source APPLICATION_OWNER=`0WIN053OA34CY6NK` 唯一匹配 case6；其余七个互斥产品与未知 owner 明确 unsupported，不默认 QQ 或空结果。此适用面由固定 Source owner 分派确定，不是按测试便利缩减 Goal。

新增 lazy ANSI Windows metadata 端口保留共同 CSIDL0x1A/createTRUE，再取 CSIDL5/createTRUE；后者失败仍使用根相对 `\Tencent Files`。按 FindFirst/NextFileA 顺序过滤数字目录，优先 nt_qq/nt_db，缺失才尝试 QQGuild/nt_db；选中路径 stat 失败不回退，Source 时间0保留。uint64 时间为 map key，重复首插保留，unsigned 降序取10后才截 uint32 交 Source80588 本地时间格式化。只采目录名和 mtime 元数据，不读聊天数据库内容或其他产品 token。FindClose 与 worker IO close／失败债务保留；原50项 MODEL 检查仅注入 fake API，未读取实际用户目录，未触发真实 folder-create 副作用；其范围与下述后续 Windows fixture 检查分开保留。Source formatter 异常未定义域显式 unsupported，不填空或默认成功。

DIL 是 map 非空，serialize 保留全部六个 byte String keys1..6（QQ 只填 key3），复用 Source JSON 的字节／NUL／排序语义；DIL false 的 {} 经 len<=9 清空。空 S／force false 跳过，空 S／force true 发 `0A03312E3012001A0132`；非空 S 经 PKCS7、AES128CBC（ASCII key `18845cac36195f4a`、IV `2a77ed84a51b0b2e`）、标准 Base64，组成原始三字段 ver/E/mode，非 request-cell-array。内层 AES 与共同外层材料分开。同一 provider 直接 kind13/context0 复用 sequence、mode2、nonce／time／缓存、matching pending 与共同响应解码／正常清理；context0 只跳过派生 request handler，不跳过共同解码。正常错误可观察、无 retry/barrier；异常沿用既有 dispatcher pending 保留边界。不发布 kind13 success bit、不写 Store 或安装 settings／材料。

新增整组和受影响回归共50项受控检查通过，fake OS／carrier／Python worker bridge 配合真实 Python collector/composer/AES/common codec；不构成 Source Native、真实服务器接受或实际采集证明。证据及最终检查输入／指纹见 `A/overall-signing-service/qimei-kind13-qq/`。静态 Source 为独立 qimei.dll SHA a6100bce…26ebcc6，wrapper.node 是另一文件 SHA63112ab9…6187a5f0；不宣称 wrapper→DLL 完整加载绑定。本次新模块隔离 loader 检查结果另见同目录 manifest-load.json，旧 CURRENT admission 的历史 manifest／34/64/46 检查绑定不重标为当前实际资格。

独立审查 `QIMEI-KIND13-QQ-REVIEW/a1` 已实际 APPROVE，严格限固定 QQ 正常 CODE／MODEL 域，记录为 `A/overall-signing-service/qimei-kind13-qq/REVIEW.md`。审查核定34个当前输入指纹、50项检查的有效复用与三个新模块的既有隔离 loader gate；未重跑测试、未新增实质 Source fault。该次独审未执行真实 Windows API；后续 fixture 的窄域实测见下段，实际用户目录采集、Native／服务器行为及完整 wrapper→qimei.dll 关联仍未验证。此批准不升级 Source 成功／材料资格，不构成实际操作或交付执行 GO，旧 CURRENT admission34 与64／46等历史证据绑定保持原样。

后续 `QIMEI-REPORT-WINDOWS-FIXTURE-VERIFY/a1` 已实际 PASS，严格限 **mixed real Windows＋controlled fixtures port ABI**：一次执行、10项精确检查、28次真实 kernel32／ucrtbase API 调用，另有受控 CSIDL0x1A→5/createTRUE 两次回调；没有真实 Shell folder lookup。生产 collector／port 未修改，通过现有 api 注入执行受控目录的 metadata 枚举、56字节 stat／mtime+0x28、CRT 本地时间及完整六字段输出，正常 FindClose 一次成功，port close 完成；当次18个相关输入前后未变。fixture 已删除、句柄债务／新增线程／后台／未决操作均0。证据：[RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qimei-report-windows-fixture/RESULT.md)、[result.json](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qimei-report-windows-fixture/result.json)。这只补充受控 fixture 的真实 Windows ABI／正常资源路径，不是实际 QQ 数据采集、Source DLL／完整 wrapper→DLL 绑定、服务器或材料闭环证明；原50项 MODEL 证据未重跑、未重标，Native 异常／清理债务等域仍按原证据限定。

这是非整链材料进度：固定 QQ kind13 业务组件闭合仍不等于 Qimei acquisition 成功；未自动接入 full-a2 自然续段或冒充 getter-ready。commit 后 publication／notification／timer／6A840／6AD70、kind2/config publication、P1#1、SDK／Token 新 token→新 d、当前 Auth 有效性／跨 build／Native peer 和完整 Goal 保持 OPEN／UNKNOWN。fault5 与旧 STOP 保留，所有真实 QQNative／HTTP／SDK／QR／Auth／实际 OS 采集配额关闭；无实际执行授权扩张。

## Qimei kind7 状态请求整组（QIMEI-KIND7-GROUP-IMPL/a1，受控 MODEL 范围独立审查 APPROVE）

现有 OwnQimeiModuleBackend.request_status(appid, subtype, status=None) 可在同一已初始化 canonical app／epoch／provider 上提交完整 kind7 subtype1/2/3 业务组。FIRST settings.flag13 每次真实 refresh 后分别检查 bit1／2／4，关闭 gate 不读时间／adapter、不发送、不推进 sequence。subtype1／3 的 status 必须由真实 Source caller 提供 signed32 状态（54211：最终 main 非空0／空1；54411：kind2 success XOR1，或 gate skip2）；subtype2 入口542E3固定 b'0'，拒绝外传 status。四个 payload cell 为 subtype DWORD、同 schedule 的 Source local-calendar／_mktime64 毫秒时间、canonical compound adapter 的 IP String、status String；合法空 IP 沿用 Source 空 String 省略编码，不补默认地址或 MAC。

整组沿既有 executor admission／accepted-task drain、worker IO、material／envelope／transport、sequence 和 matching pending／completion。复用 kind2 的单槽52D66解析与通用 net／sever／local 错误，响应恒 TRUE 不代替传输／解码成功；仅实际 request.success 才发布 kind7 request-state bit。正常发送失败保留 request.error 并返回外层，不重试、不增加成功 barrier；异常按既有 dispatcher 保留匹配 pending 与原错误。没有 material install／settings 响应写入。一个 backend／epoch 仅创建一个 QimeiModuleRequestState(0) 供三 subtype 共享，投影 Source 全局122570 零填充初值及3FE14锁内OR语义；既有 kind2 独立组件接受显式 module_state，当前未接到 backend，未来接入须使用此同一对象；既有 config helper 的未建模 publication 未被本候选补齐或冒称完成。

46项受控 MODEL 检查通过：三个真实 gate、四槽值、相同 config／codec／pending／error／success-state、合法空 IP 和失败 join 后 backing 保留／drain。使用既有 fake IO／Python worker bridge 与真实 Python 业务、AES、envelope、transport；不证明 Original Native 等价或网络协议接受。一次测试预期误把空 IP 当成必有 wire field，原失败保留，按既有 Source 空 String 语义修正测试后通过。Source事实、实际命令、输入绑定和冻结差异见 A/overall-signing-service/qimei-kind7-group/。

本入口只完成状态请求组的 Source 组件，不截断 full-a2 并宣称 acquisition 成功；未把它接到未完成的6A923／6A3D4续段。P1#1早退、kind13／flag14后续、publication／notification、完整材料链与完整 Goal 仍 OPEN，getter-ready／新 Qimei／SDK install／下一 SIGN 消费均无新增完成证据。此前 subtype2 映射和 compound owner 修复保持，不再视作整组 unknown。独立审查 QIMEI-KIND7-GROUP-REVIEW/a1 已实际 APPROVE，限整个受控 MODEL 状态请求组；没有发现阻断缺陷或新增实质 Source fault。审查独立核对了 Source 空 IP 省略语义、单一 backend／epoch 共享 state、任务权限与 drain，并复用上述46项有效检查，未重跑测试。该 state 仅证明当前 backend／epoch 投影，不证明任意实例之间的全局等价。fault5／旧 full-a2与login STOP保留，所有实际 QQ／Native／HTTP／SDK／QR 调用关闭。

另已完成一次现有 manifest-pinned 隔离 load／import／core-close 检查：绑定 manifest1fad9f1721e43036d379b8866ae36e4930d87e2d2acffbfaa08bfc25fdd821d8，新 status module 通过真实 _Source loader 加载，core 正常关闭、finder 与隔离模块移除、新增线程0，未创建业务 owner、未触发 Native／网络。证据为同目录 REVIEW.md、manifest-load.log／manifest-load.json；这只建立模块可加载性，不建立材料正例、实际服务器接受或 Native 等价。历史 CURRENT admission 仍只绑定旧 manifest34eb1，未重绑到1fad9f、未复测或重标当前资格。本次仅同步文档，最终八文件绑定见 DELIVERY-PINS.json／DELIVERY-HANDOFF.md；其余七文件保持已审查字节，完整 Goal 仍 OPEN。

## CURRENT profile-bound SDK caller（SDK-CURRENT-PROFILE-CALLER/a1，代码候选独立审查 APPROVE）

仓库根 `run_own_profile_sdk_candidate.py` 是本方 CURRENT Auth/profile full-frame channel/phase 分支的唯一维护实现；下述公开 original／OneBot body caller 是另一个受限候选，不替换此分支或改写其实际结果。`CurrentProfilePhase` 从本方历史 driver 提升，保留原 Native producers、137 records、单次原始 SDK transaction、正 publication/cache 后才进行的同 runtime 后续 SIGN、完整字节选择/digest 观测和失败 close 停止/保留 backing 顺序；正常 `OwnBootstrapSdkSession` 构造显式传 `appid_override=None, bind_profile_appid=True`。Source API 的默认 False 未变。历史 `A/overall-signing-service/sdk-own-bootstrap/actual-preparation/driver.py` 仅为不可变档案，旧 consumer/main、69 pins、captures 没有修改或重新绑定。

入口复用历史 consumer 公开 `reconstruct(..., reader=...)` / DTO helpers 与 `run_sdk(..., phase_factory=CurrentProfilePhase)`，不调用旧 validate_inputs/events/main/canonical_apis/packet_admission，也不重绑 HERE/T/L。reader 从本次显式 capture_root 读取并检查 resolved scope，旧 blob helper 继续检查 basename/length/SHA；其 T 在 reader 模式中只参与旧 lexical scope 检查，不从旧 T 隐式读取字节。canonical Q/T/G 由显式 login_entry 的正常 load_api 提供；当前 C 的 signature_core/manifest 负责 SDK activation，真实 packet_inputs 在 activation 内、任何 Native owner 前执行。历史 DTO/schema 证据与64项 API 检查在相关输入未变时复用；新 caller 受控检查不构成 Native 运行证明。

只读帮助：`python -B run_own_profile_sdk_candidate.py --help`。本地 typed admission：`python -B run_own_profile_sdk_candidate.py --inputs <private-current-inputs.json> --admit`。只有另获明确执行授权后才可改用 `--run`；程序化接口 `run_candidate(inputs, execute=False)` 默认仅 admission。已分别完成原始历史 capture 的结构 admission 与一次具名 CURRENT SDK 实际执行（各自范围见下）；单次实际额度已耗用并关闭，任何后续 Native/network/SDK/QR 执行须有实质新证据及新的 Root 明确决定。没有随代码提供材料或可冒充当前输入的样例。

输入 JSON 的每一项由调用方显式提供：`source_manifest_sha256` 是当前 C/source-manifest.json 的 SHA256；`current_files` 是四项相对文件名到 SHA256 的 map（本 caller、signature_core.py、run_authenticated_sdk_session.py、trusted_login_capture.py）；`dto_helper` / `login_entry` 各为 `{path, sha256}`，分别指向经审阅的公开 consumer helper 与 canonical G/entry.py。G loader 沿用自己的 Q/T/G dependency binding，不注入旧 overlay。`capture_root` / `events_sha256` 指向同一真实来源的 events.jsonl；`blobs` 为该来源使用的 basename → `{length, sha256}` map。复用 schema 明确要求 E3 session.inputs、E71 registration.accepted、E72 session.final，保存的历史事件相关性不能成为当前 ONLINE/callback 或 freshness 证明；其他 capture schema 不自动适配。实际 caller 不读取旧 INPUTS.json 或旧69清单。

其余显式配置为 `policy: {session_id, state_id, ping_index}`（均为本次本方策略，state_id 使用现有 own store 合法命名）；`bridge_path`、`worker_bridge_path`、`loader_profile`；`sdk_timeout`（有限正值，至多120秒）；`storage_root`（不存在的全新自有目录）；`output_capture_root`（现有 trusted_login_capture 接受的私有根）。仅执行分支才创建 storage/capture/network domain。输入及新 capture 都包含敏感材料，只能保留在可信私有位置；仓库与公共报告不存原始凭据。输入绑定是本地来源核对，不是新的资格凭证。

代码候选已获独立审查 APPROVE（仅代码候选，`A/overall-signing-service/sdk-current-profile-caller/REVIEW.md`）。另行独立执行的一次 CURRENT CLI `--admit` 已获 `PASS_STRUCTURAL_HISTORICAL_ADMISSION`，exit0，返回 `CURRENT_TYPED_ADMISSION_ONLY` / `actual_sdk=NOT_RUN` / `current_validity=UNKNOWN`；见同目录 `historical-admission/RESULT.md`。原始真实历史 E3/E71/E72 及 blobs 经显式 reader → 七种 canonical DTO → require_session → CURRENT core activation/真实 packet_inputs → core close，通过过程中没有 source_ref/origin 改写、缺字段补值或旧全局重绑；13项针对性输入绑定前后相同。该结果仅证明保存的历史结构可以通过当前本地准入，不证明当前 Auth 有效性、freshness、跨 build、issuer、Native peer 或 SDK 资格。该历史结构 admission 不能证明当前服务器资格，输出保持 `current_validity=UNKNOWN`；在该 admission 中 Native owner、transport、SDK transaction、安装、后续 SIGN 和正常 close 均未运行，后续单次 actual 另按下述新证据记录，不回填旧 admission34 或旧 a39 交易。Auth 有效性、跨 build、Native peer 与完整 selection/close 资格仍 UNKNOWN，不能宣称 Auth 是唯一 gate。full Goal OPEN，旧 full-a2/login STOP、Original VT80 硬停与全部实际额度 CLOSED 保留；无登录恢复/注册/刷新服务。

`SDK-CURRENT-PROFILE-ACTUAL-ONCE/a1` 已完成一次实际 CURRENT profile 调用，结果 **NEGATIVE／外层 SSO -10003**。绑定 Source74311df／manifest a6ed99，新闭合 capture 为 `20261128-060339-ikeigyz5`；实际 captured request 经离线解码确认 header appid **537376767**，由正常 `bind_profile_appid=True / appid_override=None` 进入，不是字面 header override。一次 matching ping＋一次原始 SDK frame 发送／回复，E8 为 `cache_updated=False / publication_present=False`；内层 SDK／Auth／token stages **NOT_REACHED**，E9 是原请求签名而非后续 SIGN，E10 后续 SIGN／selection／digest 消费 **NOT_RUN**。没有新 SDK 材料、安装／publication 或同 runtime 新材料 SIGN 证明。详见 [RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/sdk-current-profile-actual-once-20261128/RESULT.md)。

E12 `independent.normal_close` 的 phase_created/completed 均为 True，Source owner／session／producers／activation／core 正常关闭；capture closed／available=True、12 events、无 capture failures。实际 Python PID17936 及 StartTime 曾核对，随后该 PID 已退出、无子进程，未执行 termination；**精确 OS exit code／退出时刻 UNKNOWN**，不能将 E12 与 OS 退出混为一项证明。实际 runtime identity pointers 未单独持久记录；一次 DNS／first-address／socket／connect 仅由完成的交换与 pinned one-use guards 推得，没有新增持久 numeric counter。本次资源／后台／未决操作0；不抹除旧登录 owner258／AV 的独立失败历史，也不证明所有 owner close 已合格。

当次51项显式 binding 前后未变；新输入相对旧输入只更新 candidate-code `source_manifest_sha256` 从34eb1…到 a6ed99…及 fresh storage path，前者不是改写 capture origin。原 Auth snapshot／DTO／provenance／33个 blob 引用保持原值，没有刷新或新 QR。原 snapshot 到本次运行约6h55，当前 Auth 有效性与51728 protocol→52230 Native 资格仍 **UNKNOWN**；时间跨度不是 TTL 证据，负结果也不能证明 header 不是原因、Auth 已过期或任何拒绝根因。此 actual 与旧34结构 admission、旧 a39 SDK 交易分别保留；不计新的 Source fault8。单次额度已关闭，无 materially new evidence／新 Root 明确决定前不计划重试；SDK／Token／Qimei／protocolHex／通知／config UIN／failure-cancel-close 等原始必需分支与完整 Goal 均保持 ACTIVE／NOT_COMPLETE。

### 公开 original／OneBot body caller（真实绑定与一次实际 NEGATIVE）

公开 SDK original 生产另已取得 **Source public-composition READY** 契约：正常 `open_windows_signer` business 初始化／Creator／public scope 可在没有 AuthDTO、完整 Own A2、SID 或 fake sender 时初始化并创建 original；初始 flags0／receiverNone、默认 `external_a2_selection=None` 自然走 non-A2，首命令为 `SsoEstablishShareKey`，不是手动强制分支。original 对象及 encoded／decode_material 保留于同一 owner 的 pending；公开 complete 接 application body bytes 与 TRANSPORT status，随后由已有真实 decoder 判定 SDK、cache／publication及后续 SIGN，消费同一 original 一次。Auth／SID／A2 是独立可选分支，不能再把它当作 original 生产的必需前置；该 READY 结论本身只证明 Source 契约；后续实际 original 生产见下，不代表材料成功。证据：[ONEBOT-OWN-SDK-PUBLIC-COMPOSITION-RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/ONEBOT-OWN-SDK-PUBLIC-COMPOSITION-RESULT.md)。

原 `run_own_sdk_onebot_candidate.py` 曾获独立 **APPROVE，严格限 injection-only CODE／MODEL**，见 [replan1/REVIEW.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-caller-candidate/replan1/REVIEW.md) 与 [HANDOFF.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-caller-candidate/replan1/HANDOFF.md)。19项 MODEL PASS 绑定 caller SHA `4e2a33ba7ccd80bef31a3a20b4e2ee40a3df774f32223cf22887e4379c7bdbfe`、test SHA `0708233b80f4fcbf26f79dae6fadca31a29faa46ef8d9d4398f13b0800c2fb0d`；检查 UIN0／missing／mismatch 在 factory／send_pb 前拒绝、Source完整 bytes command 与 OneBot JSON string 边界、same-owner original／completion、显式 empty body 完成一次、API error 取消、正 cache＋publication observer／同 owner SIGN、close 顺序和债务。completion 结果在 MODEL 中注入，未证明 Native 空 body 的 decoder 结果或实际新材料消费。初审发现的 command bytes/JSON 类型错配及 explicit-empty guard 两个 P2 已记 fault8并经唯一有界修复，原16项 MODEL、原失败与初审保持历史，不以19项通过抹除；详见 [原 REVIEW.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-caller-candidate/REVIEW.md)。当时 CLI 仅支持 metadata 离线检查，没有 live WS／默认 factory／`--run`；该 injection-only 限制是历史候选范围，现由下述真实 deferred bindings 增量接续，原失败与证据不改写。

当前 `run_own_sdk_onebot_candidate.py`＋`own_sdk_onebot_bindings.py` 已有 deferred public Windows factory／正常 producers／WS 及 `run_live(config)`，显式 `--run --live-config` 的入口、完整私有配置 schema、OWN 路径／registry 限制见[现有 README](../README.md)。caller SHA `a91e9434…448ab`／bindings SHA `73b05525…d9ff` 及其余三文件绑定见 [candidate-pins.json](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-live-bindings/replan1/candidate-pins.json)。transport repair 代码已独立 APPROVE；32项 scoped MODEL 证据为5项新 transport mocks＋10项未变检查＋17项先前检查有效复用，非32项真实 Native 检查，见 [HANDOFF.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-live-bindings/replan1/HANDOFF.md)／[REVIEW.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-live-bindings/replan1/REVIEW.md)。旧 websocket-client 接收 deadline 缺陷 fault9 与旧13项 mock 的局限保留于 stop9／replan1，不因修复通过抹除。

后续两个真实 owned loopback case 已 PASS：持续 PING/PONG 与持续 non-FIN fragments 下，冻结 WSAction 分别约0.7597s／0.7543s触发0.75s action timeout，观测到各自线程／socket 正常退出；仅证明这两个 whole-message wait／cleanup case，不是 send／OS／final join 的绝对墙钟界限，见 [fixture RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-ws-deadline-fixture/RESULT.md)。[observer Source 核对](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-live-observer-source-verify/RESULT.md)仅获有限 compatibility／actual pure digest PASS，且在 replan1 中核定相关输入未变；没有实际 full observer／同 owner 新材料 SIGN 或消费证明。

`ONEBOT-NONA2-SDK-ACTUAL-ONCE/a1` 一次公开 `run_live` 实际结果为 **NEGATIVE**：`get_login_info` 身份门通过，正常 Own factory／producers 自然使用 `external_a2_selection=None` 生成 nonA2 original（`trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey`），原 seq1／body8187B；一次 `send_pb` 的完整 command／body 与 original 精确一致。API 约0.2315s返回 **status=failed／retcode1200／data=null**，消息为 `pmhq 发包失败: Error: PMHQ send failed: cmd=trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey code=-2 build scratch failed pb=<empty>`。该错误不是 SSO／SDK status，`pb=<empty>` 不是已接受的 empty-body completion。见 [actual RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-sdk-live-actual-20261128/RESULT.md)。

Own request-generation 已实际执行；API error 分支未调用 decoder complete，SDK／SSO inner status 无结果，installation／publication／后续新材料 SIGN 均 NOT_RUN，cache before／installed／after 为 NOT_CAPTURED。原独立 `OneBotAPIError` 无附加 cause／context／cleanup debt，结合冻结 Source cancel／finally 流程仅能**推断** public cancel、owner／resources／WS／core close 均返回；没有直接 Native-close hook。PID31836（start `2026-11-28T08:21:41.3050661Z`）由原 Process handle 在 `08:22:04.3066226Z` 观察 exit1，约23s、未 kill，children／pending／debt0；进程退出与 Source cleanup 推断分开。OWN 文件／key 为复现保留，persistence delete=False／write=True／complete=UNKNOWN 原样保留，不宣称成功 barrier。

该负结果不判定 signing 正确／错误、Auth 过期或 SDK body／服务器拒绝；实际 Native 网络副作用仍 UNKNOWN，不能声称未发包。运行时主文档将 code=-2 定义为 daemon internal error，并非 SSO／SDK／业务 retCode，见 [runtime doc RESULT](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-RUNTIME-DOC-READ-RESULT.md)。此前 [REUSED_OPAQUE 诊断](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-SCRATCH-BOUNDARY-REUSE-RESULT.md)保留为历史结果；现已取得当前 daemon 的只读冻结 mapped code，范围与非原子、非失败时刻等限制见 [mapped-code acceptance](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-MAPPED-CODE-CAPTURE-ROOT-ACCEPTANCE.md)。该有限代码静态证据已证明 scratch consumer 对 record body length>4096、cmd length>160 均进入共享 `-2 build scratch failed` 出口；分配／写入失败也汇入同一错误，故错误文本不能唯一确定原因。见 [scratch branch RESULT](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-MAPPED-SCRATCH-BRANCH-STATIC-RESULT.md)。

进一步的离线 Source 路径已证明 JSON pb 的 typed hex decode／hex roundtrip 保留完整8187B，未压缩、截断或分块，64B publisher record+0x28 保存该长度；但 producer Root+0x120 queue 与 scratch consumer Ctx+0x10 的实例接线仍未证实，缺口位于未捕获 .q'u 的 constructor 边界，且没有失败时刻 record snapshot。**若该8187B记录进入已知 scratch consumer，4096限制必然拒绝；不能据此无条件断言历史那次调用命中了长度检查或排除其他失败入口。** Root+0x130 的替代 channel 选择确实存在；后续已恢复 proxy send 的有限整组及 Root+0x150 parent-manager fallback，本地协议能表达完整8187B，但正常公开选择与实例接线尚未闭合。原 queue 缺口见 [pb queue／capacity RESULT](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PB-QUEUE-CAPACITY-STATIC-RESULT.md)，后续路径边界汇总如下。

本地容量事实、公开入口与签名／生命周期资格分别保留，不以换 endpoint、session 或猜测 mode 作为当前请求的已证替代路线。

| 当前路径 | 已证范围与尚缺契约 |
| --- | --- |
| HTTP `/send` 与 `/` 的 send 分支 | 静态路由均进入同一 JSON send／backend selection；改用另一个 HTTP endpoint 不绕过容量或选择边界。WS 本轮未重新绑定，不能把此结论外推为三者实例相同。[HTTP route](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-HTTP-SEND-ROUTE-STATIC-RESULT.md) |
| Proxy send group | 本地 u32 长度＋完整 body 帧可容纳8187B，写循环保留剩余字节；但签名 provider 明确依赖外部 HTTP `/api/sign/compute`、auth SDK／proxy `--auth-token`，与 OneBot API access_token 不同。实际 session／SDK 状态、外部 signer 对该 SDK command／载荷的契约、底层 write／reply-close 及正常公开选择仍未证。[Proxy group](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PROXY-SEND-GROUP-STATIC-RESULT.md) |
| DLL cmd pipe／Parent control | DLL 是连接具名 parent pipe 的 client，4096是读取块长，完整 hex decode／owned copy 可容纳8187B；不是供外部 caller 接管的公开 server。Root+0x150 的 parent-manager fallback 与 DLL 的 path／JSON 协议匹配，但正常公开 selector、manager／server 实例与 construction 接线仍未证，实际 loaded DLL／service 状态也未知。[DLL pipe](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-DLL-CMDPIPE-STATIC-RESULT.md)、[Parent control](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-DLL-PARENT-CONTROL-STATIC-RESULT.md) |
| DLL command／callback 边界 | 目标长命令的 marker 在 lower-send trampoline 前有恢复路径，依赖实际 hook／guard，不能证明在 Native Sign 前已恢复或实际 QQ 接受原命令／8187B。callback fallback 最多复制16MiB且可截断，完整 SSO／回包资格仍缺；60秒定时回收不依赖 Native 最后引用／terminal callback，不能当取消或最终生命周期保证。[CmdTag／lifetime](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-DLL-CMDTAG-LIFETIME-STATIC-RESULT.md) |
| LLBOT Direct | checked JS 路径保留完整 body，但使用独立 login／persisted session／TCP 与 signer provider；并非当前 PMHQ／QQ session 的合法复用入口。下游容量、SDK command permission 与 provider 内部契约未证。[Direct send](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/LLBOT-DIRECT-SEND-READ-RESULT.md) |
| 当前健康元数据／mode | 一次只读 health 返回身份匹配、QQ52230、status=ok；其中 mode=`pure` 已由该 build 的 health handler 静态路径证明为硬编码固定字符串，不来自配置、enum 或当前发送后端状态。不能据此推断无注入、DLL不存在、Root120／130／150选择或SDK能力；大载荷、Native Sign 与实际route资格仍未证。已读官方文档的 `--attach-existing`／`--pid` 是注入选项，`sub_cmd` 是启动子命令，均未执行或证明SDK路线，不能由该标签猜模式切换。[Current health](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-CURRENT-HEALTH-RESULT.md)、[Pure label provenance](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PURE-MODE-PROVENANCE-STATIC-RESULT.md)、[Public config docs](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PURE-MODE-DOC-RESULT.md) |


当前缺口是 build-bound queue／parent construction 与正常公开 selector、完整载荷路径的签名／session 依赖及 Native callback／reply-close 契约；部分 producer／scratch／proxy／parent 代码已取得，不能统称 daemon Native 代码不可得，也不能由本地8k容量推出当前可运行资格。历史 nonA2 actual 仍只绑定 HEAD5732／manifesta6ed；当前 Source c 候选 manifestb92 与35项 MODEL／独立审查不重标该实际运行，也不补 SDK completion／installation／publication／后续新材料 SIGN。载荷必须保持完整，不以截断、feature flag、Auth 改写或新 carrier 试发绕过容量边界；实际 Native header／signing／peer 与 Source c wrapper caller／callback ABI 仍 UNKNOWN。mapped-code 读取与全部 SDK／API／Native 实际额度 **CLOSED**，无 retry／QR／其他登录或新探针；prefix STOP7／fault8／9／WIP565d、SDK／Token／Qimei／合法通知／protocolTokenHex 异步及空值／UIN config／refresh／failure-cancel-close 全部原验收分支与完整 Goal 继续 **ACTIVE／NOT_COMPLETE**。

## Own profile appid 配置投影（SDK-PROFILE-CONFIG-IMPL/a1，独立审查 APPROVE）

`OwnBootstrapSdkSession(..., bind_profile_appid=False)` 新增显式 opt-in。默认 False 保留既有 `appid_override`／Source fallback 路径；True 在既有 `packet_inputs(material, profile)`／`require_experimental51728()` 准入后，取同一 canonical profile 的 `sub_app_id` 字段并转换为 ASCII 十进制 String。True 与任何非 None `appid_override`（包括0）冲突并报 `OWN_BOOTSTRAP_APPID_CONFLICT`；非 bool flag 报 `OWN_BOOTSTRAP_EXPLICIT_INPUTS`。profile 偏离直接保留原准入错误，均先于 SIGN、connector 或 encoder entropy。

独立 Own host 只建模 Source 已证 appid 配置切片：`init_config['appid']` → 自有 optional String／config+2A8 copy → canonical uint32 parse → 同 binding 持有的 service+2C8 DWORD（初值0）→ `fresh_options(..., appid_service=...)` 的正常72F286非零选择 → Options → 原 encoder。`WindowsSigner.bind_own_cold12(..., init_config=None)` 转交该配置；不是将已解析数值交回 legacy override，也不改最终 header。绑定的 owner／runtime 检查沿用现有生命周期；成功 close 释放配置引用，owned inputs close 失败保留真实 backing／cleanup debt，不能将失败包装为成功或重试端口关闭。

该有限配置 API 接受 dict，appid absent／None／present empty 分别保留 optional 输入语义；record 初始空、service DWORD 初始0，均经正常 Options 得到原 Source fallback。present `'0'` 写 DWORD0；`'1'` 至 `'4294967295'` 的无前导零 ASCII 十进制 String 写相应 DWORD。只支持这一已证 canonical 域；符号、空白、前缀、前导零、Unicode 数字、NUL、overflow 或非 String 显式 `InputError`。这不声称 Native 完整词法拒绝所有这些输入。String 类型失败前无 copy；支持 String copy 后的域／解析失败保留已复制 config，DWORD不写、encoder／Options不产生；失败构造按既有 inputs 清理规则处理。String 使用 Python immutable 值保存，未声称重现 Native String 分配器／OOM 前缀。无 warm update API。Own profile opt-in 仍要求 canonical51728准入，不能用底层配置支持域放宽 profile 资格。

底层 API 调用示意（CURRENT 正常接线见上节；本片段不创建 owner 或执行）：

```python
future_inputs = dict(existing_explicit_own_bootstrap_inputs)
future_inputs['appid_override'] = None
phase = OwnBootstrapSdkSession(
    material, profile, **future_inputs, bind_profile_appid=True)
```

`existing_explicit_own_bootstrap_inputs` 是现有工厂提供的全部其余必需 owner／records／provider／cold12 inputs／connector／deadline／ownership 参数；此处不创建 owner、不调用 run 或连接。低层已初始化 Own owner 可用 `owner.bind_own_cold12(inputs, own_inputs=True, appid_override=None, env_setting=DisabledEnvironment(), init_config={'appid': '19'})` 配置有限域。现有 `A/overall-signing-service/sdk-own-bootstrap/actual-preparation/driver.py` 和依赖它的旧独立 consumer 保持冻结／未改动／未启用；API 候选 ready 不表示 actual 入口 ready，不重标旧69输入、旧manifest或旧交易。

Original public `initConfig` 的 VT80／72EC24 硬停原样保留，未调用、解除或宣称完成。选择 profile.sub_app_id 是显式 Own policy 候选，不是已证明服务器要求该相等关系。当前 Auth 有效性、51728→52230 跨build适用性、Native peer、旧SSO拒绝根因继续 UNKNOWN；Qimei 必要／充分性未证。本增量不创建登录注册／restore bridge。fault5／STOP保留，所有实际 QQ／Native／SDK／HTTP／QR 调用关闭，无新实际执行 GO。完整 Goal OPEN，同 runtime 新材料安装及后续 SIGN 消费未证。受控检查与限定输入指纹见 `A/overall-signing-service/sdk-profile-config-impl/`。该精确 Source API 候选已获独立审查 APPROVE（`SDK-PROFILE-CONFIG-REVIEW/a1`），实际审查记录见同目录 `REVIEW.md`；审查复用64项有效受控检查，不代表 actual 入口 ready、执行 GO 或完整 Goal 完成。最终文档状态同步与九文件交付绑定见同目录 `DELIVERY-PINS.json`、`DELIVERY-HANDOFF.md`。

## Experimental Own bootstrap session 增量（SDK-OWN-BOOTSTRAP-IMPL/a3，独立审查 APPROVE）

现有 authenticated entry 的 `run(..., own_bootstrap_factory=None)` 增加显式工厂接点。省略时沿用原流程，CLI 没有新增发包选项。工厂接收实际 ONLINE、恰好一次 `on_authenticated` 留下的同一份 material/profile，以及现有 paths、restricted connector 和有限 deadline；登录连接仍先清理，再创建独立连接。显式工厂须返回具体 session，并负责把已有 `open_windows_signer(own_business_config=...)` 初始化的同进程 business owner 及下列必需输入传给 `OwnBootstrapSdkSession`。

`OwnBootstrapSdkSession(material, profile, *, owner, records, session_id, request_capi, clock_inputs, random_environment, state17_owner, cold12_inputs, own_cold12_inputs, appid_override, env_setting, connector, ping_index, deadline, own_owner, clock=..., bind_profile_appid=False)` 是一次有限 Own 实验。`state17_owner`、`appid_override`、`env_setting`、`ping_index` 都须显式提供；默认未 opt-in 时 None appid 使用既有 Source fallback；显式配置投影见上节。feature46 仍由实际状态决定，不补 state17。owner 核对实际成功 business setup 后保存的 UIN/machine identity；GUID 来自本次 material.device，machine policy 为 GUID lowercase hex，routing/lookup policy 为 positive UIN decimal ASCII。SID 是独立本地 label，不是 UIN/UID、header 或协议 identity。

`set_own_session_id(session_id, *, sender)` 经现有串行 wrapper 保存 SID、发布持有实际 sender 的 receiver（type 返回0），再以 `(flags & ~255) | 1` 复现 Source gate 低字节交换，之后才连接并做 matching ping。混合 configured transport、重绑、已有 pending、foreign sender/thread 均拒绝；绑定后任何非 None external_a2_selection（包括 False）都拒绝。原 external bool 仅保留未绑定 controlled 域。setter 部分失败保留真实 String/receiver/gate 前缀，停止新请求，不伪造回滚。

raw TGT/D2/D2key16 仅作为 Own wire candidate，经 `store_own_type1_peer(..., lookup_key=...)` 共享长度 mask／EF 变换为 stored 三字段，再由既有 consumer 还原到 inner18/outer48/key78。不是完整88h／history setter，也不证明 TGT 语义等同 Native52230 a2。fresh52230 header 使用同 GUID machine bytes 与显式 appid/env；不用51728 fixed header 或旧 REPLY_ONLY outgoing 材料。

新 carrier 使用独立 socket owner、真实同步 send 在途状态、线程／deadline fence；Source21B ping 模板按本次 UIN low32BE 与显式 uint32 index 关联，允许合格长回复／非05 byte16，保留分片与 coalesced bytes。完整 SSO frame 保留 BE32 prefix，hardmax0x500000，处理 partial write／recv chunks。没有额外 MSF application envelope、第二 SIGN 或 legacy SsoTransport dispatch。实际 received routing 选择唯一 current peer（previous=None），未知 routing 拒绝；既有 create→encode/一次 SIGN→receive 原 pending 的 wire32／SDK64／完整 command 关联与完成语义复用。

实现阶段检查限定为注入 fake socket/API、controlled Python thread 和真实纯 request/codec/pending 的 MODEL／自然入口；合成 SDKERROR 只证明原结算及失败传播，未伪造正材料。close 按停止新请求→carrier→尚存原 pending→owned encoder inputs→owned owner，成功 close 释放 component／original／encoded／binding／已关闭 carrier 的引用，保留在 owner 上的 closed sender 先按生命周期状态拒绝调用；失败保留必要 backing 与真实 cleanup debt，不能重复取消已 take 的请求或以 close 清空未知 pending。当前 a3 指纹、命令和结果见 `A/overall-signing-service/sdk-own-bootstrap/implementation-a3/`；a1/a2 冻结与全部失败日志原样保存在 `implementation/`、`implementation-a2/`。

a2 独立审查 REQUEST_CHANGES 的 receiver→send 同 original 重入 P1 已由单场景独立复现：第二次 SIGN／wire 消耗并覆盖 encoded，首回复随后关联失败。count4 STOP／Opus重规划后，a3 仅在 encode/SIGN 前占用既有 sending phase，拒绝嵌套进入，保留首 encoded／sequence／原 pending 的单次结算；新增精确 socket.on_send→published receiver 回归保留确定性 SDK 错误。同一独立审查者已对 a3 实际复审 APPROVE，范围仅为 experimental Own bootstrap SDK 增量，见 `A/overall-signing-service/sdk-own-bootstrap/REVIEW-A3.md`。不将受控修复／单测／审查通过作为真实 SDK 材料闭环；a2 原拒绝候选、P1 与复现证据保留。四项旧 pipeline 基线失败仍未通过，不包含在本增量通过范围内。

**Auth51728 已有真实 ONLINE／注册 SSO0；独立SDK consumer 已实现并经独立 APPROVE，随后一次实际交易完成新SDK owner／matching ping／原SIGN封帧与回复关联，远端SSO status=-10003、stage=sso。SDK正材料／安装未达，后续SIGN跳过；server validity、拒绝原因及跨build适用性仍 UNKNOWN。** Source算法／ABI52230 资格与Auth51728／当前服务器接受性分开。 无 TTL、刷新、撤销、rotation/reconnect 接口；本地 deadline 不是票据期限。SDK源码的 experimental 增量 APPROVE 仍仅限上述范围，旧四项 pipeline 基线失败、Qimei全a2与P1#1保持；P1#2关闭／所有权受控修复已获独立APPROVE，范围见下文；完整 Goal OPEN。实际 cleanup 故障计入 direction fault5（此前4次composition＋本次实际cleanup），同进程集成路线 STOP，计数不清零，当前无新的 Native／网络／登录执行 GO。

### 三次实际登录与保存的Auth候选

三次实际运行均绑定 Source `a39b1127957b7682aabfef77735625716fed0491`、manifest `451d1c5a062235b4191940997a4d1c3afa67f50b2aee9a8768295ee23a2ce9e6`，不把后续文档提交当作实际执行版本。

- actual a1：实际 poll 已走 PHONE_CONFIRMED，随后 Root 依据用户当时的停止要求发出窗口关闭，触发 AUTH_CANCELLED；不是协议自然过期，未到 ONLINE／callback。用户最初手机过期显示的原因仍 UNKNOWN。
- actual a2：实际 poll 状态48／48／48／17，协议结果 EXPIRED；未确认、未到 ONLINE／callback，无 SDK 交易。
- actual a3：真实 getface／ticket／registration accepted、注册 SSO0、ONLINE；现有正常路径／guard 证明唯一 RAM callback1（非新增身份遥测）。旧登录 product-overlay signer.close 随后报 `SDK native worker termination is unproved: 258`，异常清空捕获列表，_login_phase 未返回，handoff0。之后进程退出 `0xC0000005`；AV原因及其与close故障的关系 UNKNOWN。正常close仍为失败，进程已退出不能记为cleanup PASS。

上述三次同进程登录尝试的 Own SDK factory／request／ping／原SDK SIGN 均0，无 SDK远端拒绝或业务错误码；登录 SIGN 不计为 SDK SIGN。当前无存活的本次 owned进程／后台或 SDK pending，历史cleanup失败及证据保留。结果见 `A/overall-signing-service/sdk-own-bootstrap/{actual-run,actual-run-a2,actual-run-a3}/RESULT.md`；direction fault5 与登录依赖交接见同目录 `FIFTH-FAULT-REPLAN.md`、`LOGIN-CLEANUP-HANDOFF.md`。

fresh a3 的 Auth material／profile／device provenance 已完整保存在可信本地capture，并获只读审计 `COMPLETE_LOCAL_CANDIDATE`（同目录 `CAPTURE-AUDIT.md`）。独立runtime架构设计随后形成 `FEASIBLE_FOR_BOUNDED_IMPLEMENTATION`（`INDEPENDENT-DESIGN.md`），私有consumer已实现并获独立 `APPROVE / READY_FOR_SEPARATE_ROOT_DECISION`（`INDEPENDENT-REVIEW.md`）；下述另行授权实际运行已完成真实保存值的typed重建／admission与一次消费，不冒充新的ONLINE／callback。保存的Auth仍不是SDK材料、当前server validity证明或Native52230 issuer。

### 独立SDK consumer：一次实际远端SSO拒绝

另行授权的一次实际运行同样绑定上述 Source `a39b1127957b7682aabfef77735625716fed0491` 与manifest451d，不把后续文档提交当作执行版本。全新独立SDK owner及genuine137 records／providers门已通过；21B无签名matching ping收到合格25B响应。冻结single-encode路径记录1份原SDK signature／nonce artifact，发送唯一8628B SDK frame（与encoded frame相同）；184B回复通过实际routing／完整command／wire关联后，远端有符号SSO status `-10003` 在 `stage=sso` 原样传播。它发生在SDK payload completion之前，**不是SDK2000归一化或payload parser失败**；没有额外逐call Native计数遥测。详见 `A/overall-signing-service/sdk-own-bootstrap/independent-sdk-actual/RESULT.md`。

本次cache_updated=false／publication_present=false，安装未达，success-only后续SIGN明确跳过。仅一次unsigned ping与一次SDK frame发送，无retry、fallback、新登录／QR／刷新或Source改动；SSO拒绝原因、当前票据有效性与51728认证材料／52230 header跨build适用性均 UNKNOWN。保存Auth距本次运行约41分钟仅为时间跨度，不能据此判定过期或解释拒绝。

该次新owner的 `independent.normal_close` 事件completed=true，phase／owner／resources／activation／core正常关闭；执行会话已结束，已跟踪shell／子进程及匹配consumer均无存活，当前已知cleanup debt0（Python PID未采样的跟踪缺口保留在原报告）。这不修复、不抹除旧登录owner258／后续AV的独立失败历史，也不证明所有新owner关闭均合格。direction fault5保持，同进程集成仍STOP；此次远端SSO错误不新增实现fault，SDK正材料与完整Goal仍OPEN。

最后两项只读审计已结束：`SSO-AUDIT.md` 的结论为 `NO_LOCAL_DEVIATION_FOUND_WITHIN_SCOPE`，本次outgoing符合已覆盖的fixed52230 Source与显式Own policy，未发现编码／routing／sequence／材料混用偏差，不外推为全域无bug。184B实际回复为version12／encryption2，经Source的ZERO16Bkey路径解密，47B UTF8文本含失败／重新登录提示与数字21；21的服务端含义未证，不能当TTL／过期根因。该回复不使用保存的D2key，故不证明服务器接受或使用了D2key；仍是直接SSO -10003，不是SDK2000或SDK payload parser失败。

`APPID-PROVENANCE.md` 的结论为 `CALLER_OR_UNBOUND_AT_COVERED_BOUNDARY`：已覆盖的public `NodeIKernelLoginService.initConfig.appid` → config+2A8 → MSF+2C8 → header DWORD，非零取caller值、零取537295977。该字段链与Auth peer输入分开，未证明此处必须等于profile.sub_app_id；上节显式Own配置policy不将该相等关系声称为Source或服务器要求。这不证明其他上层／warm／type1路径没有约束。调查停在public caller的上层选择边界；剩余缺口是目标issuer／header／Auth appid-account-build组合的权威caller契约，或保留该关系的受控同build成功reference，单一成功也只限定其实际条件。当前票据有效性、TTL、跨build适用性与拒绝根因继续UNKNOWN；不再扩Source函数树、猜字段、追加Native额度或重试。已实现／审查的consumer、原capture与本次交易证据保持可复用，无新增执行GO；完整Goal仍OPEN。

## 前期结论与历史探针（实际探针分别绑定版本；后续 fresh nonA2 进展见文首）

实际 Qimei 启动运行绑定源码 `e846a5b9afaf84886262f7bc8e7ac8b2da7e0480`；后续自有存储Native I/O探针绑定 `6ecfc5338ebd46e1edd4b4bc4b6ca9c364ae7676`。Own硬件GUID实际探针另绑定 `831027cf87963a6fd2c0abe41f0053354146298d`，有限新设备身份生成／持久恢复通过，不改写前两个实际运行版本。该版本承接 `2cee40dc888f26bca62c537de7ca28edd3fca3b5` 的 selected12 reply 可选 extension 修复。原 Own type1 实际收到184B，当时止于旧 parser；修复后对同一保存 frame 的离线解包得到关联 command/wire、SSO -10003 与空 payload，不追记为当时已完成 public completion。该 SSO 负状态与历史143B的 SDK1003分属不同层，均无已证根因。

公开 OneBot `send_pb(cmd:string, hex:string)` 已有受支持契约，`PBData.pb` 为 application body hex 的层次兼容已由 Source consumer 证明；API retcode不是SSO，API ok也不是SDK／材料成功。Native内部 header／signing／peer 的完整契约仍 UNKNOWN；已取得的 daemon producer／scratch 容量事实与尚缺的 queue instance 接线见文首，不是 Own MSF／登录或 fixed52230 Native绑定资格；该接口不接收 Own original SIGN，不能宣称 Native使用了它。证据：[ONEBOT-AUTHENTICATED-SSO-CARRIER-READ-RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/ONEBOT-AUTHENTICATED-SSO-CARRIER-READ-RESULT.md)；后续公开 complete 的 body 接线见上文 Source composition。历史一次实际 NativeEnvelope SDK-body 控制失败：OneBot status=failed／retcode1200，携带 PMHQ code=-2／`build scratch failed`，data=null；outer echo 匹配，回复 command 关联未建立，无 SDK reply。1200不是 SDK retcode；也不能据此断言 SDK 请求未上网或服务器未检查 body。该控制绕过 Own SSO/header/initial SIGN，Native 是否改写／再签未知，可能依赖 Original SIGN，不能作为 fullOwn 证明。

该历史控制 genuine137、Source f7 call/return 各1，CAPI acquire/generate/release 各2，CREATE1、运输初始 Own SIGN0、completion0、next SIGN0，真实认证／安装／发布／消费均未达，install/consume仍0。Local pending cancel1→0；socket、owner、core及4个借用采集资源 close 返回，child已reap，session87493已退出。仅本地资源静止，remote Native pending UNKNOWN。

该历史控制的安全结果及错误补充见 `A/overall-signing-service/native-sdk-body-control/OUTCOME.md`、`OUTCOME.json`。既定一次 exact error boundary 只读核对已完成，见 `A/overall-signing-service/PMHQ-SCRATCH-ERROR-BOUNDARY.md`：公开／已装JS与已知binary ASCII未找到确切literal／-2出处；llbot.js:72789–72794仅封装收到的res.code/message，未发现可实施的caller contract修复，实际Native失败步骤仍opaque，不能证明未发送。后续 natural nonA2 实际负结果与当前边界复用结论见文首；根因仍 opaque，现有证据未给出可实施的 caller 修复。无SDK重试或新GO。取舍背景见 `A/overall-signing-service/POST-NATIVE-FAILURE-OPUS.md`。完整 Goal ACTIVE；SDK／Token／Qimei、合法通知及 protocolTokenHex 异步消费者仍待完整验收，禁止将 SIGN.token 别名为 protocolTokenHex。

最新真实里程碑 `QIMEI-COLD-ACTUAL-REGISTRY-REPAIRED-20261127/a1` 绑定Source `21691d2194ecfaf65dfc6d4c660a40a7ea74824c`、manifest `039d9435604a79ff969693976704859447c65e293a088e9032fc84c9989e6ee6`。Root在完整端口表、集中修复及review后明确授权第三次具名exception，使用fresh独立Own store，旧两场景原样保留。唯一parent／perform／send为1／1／1，exit0，无重试；原pending保留的key／IV及请求context完成原回复decode与Source接受gates，accepted=true且Qimei非空，随后commit到Own StartupState.main.record1并按main→identity1→identity1有序持久化；总prefix为[mainGUIDinit,mainreply,identity1,identity1]。pending空、failure0、13项cleanup全成功，两writer的streams／allocations均0、child reaped、资源0，实际运行后C clean。独立证据review APPROVE；见`A/overall-signing-service/qimei-cold-actual-probe/registry-domain-fix/actual/OUTCOME.md`、`RUN-RESULT.json`、`REVIEW.md`。

本次已证明材料网络获取与Own store commit成功；实际HTTP status仍UNKNOWN，逻辑200不是实测HTTP200。runner的“authenticated”仅指上述原decode／accept检查，不是独立密码学发送者认证。public live runtime安装／publication／后续SIGN消费仍0，全Goal未完成。原count2 STOP历史保留；上述具名exception已用完，目前无额外HTTP GO。经Opus咨询，后续继续准备same-live-runtime的有界b初始化读侧／AUX flag12 lifecycle，跨重启材料保留另保持OPEN，两者互不替代；真实store→getter→首次runtime选材尚未实现，原网络成功进程已退出，不声称live reinit或同runtime消费，目前无新HTTP GO；fresh OwnHost 实现候选见下文，尚无实际纵向验收资格。

最新只读恢复核对仍绑定Source21691／manifest039d：normal readonly restart的identity解密accepted、context初始化正常、Own profile同path恢复，但selector mismatch触发Source清除内存identity并skip main；postrestore record1为空不代表磁盘为空。清除前actual identity1.record1（AUX）非空为TRUE，flag12默认true，内容本身可进入既有AUX分支，getter／startup资格却未通过。最终attempt4排除hex大小写／reverse表示差异，旧record0未匹配本次唯一actual adapter候选；历史成功时selector／API观察未保存，不能证明硬件变化或caller bug，不强制predicate、不以disk expected回填、不继续采样。跨重启材料保留仍OPEN；原文件未写入，必要资源close正常、无进程债务。初次pure-only审计过严及activation cleanup失败保留为已退出的历史尝试，不冒充外部策略／OS失败。集中证据：`A/overall-signing-service/QIMEI-ACTUAL-RESTORE-RESULT-20261127.md`。

普通first initialize的a2契约已进一步核定：IPC→settings/config→startup→AUX refresh→provider once→executor与任务提交正常return0后，wrapper才发布appid／ready1；cold material job成功不是a2普通返回。50B58可复用既有default settings；61B84是module once构造并发布619C2共享provider，不是arg7 String copy；2CE00(...,5)初始化5个worker，不是等待5秒。619C2有限provider ctor／module once／shared pair及现有retained dispatch的关联已由后续Source补正闭合；当前fresh OwnHost候选实现见下表，Native实际纵向仍未执行。不得手置ready1或增加材料成功barrier。来源：`A/overall-signing-service/QIMEI-A2-ORDINARY-CALL-CONTRACT-20261127.md`。

fresh OwnHost 本地候选 `QIMEI-A2-GETTER-VERTICAL-IMPL/a1` 为 **WIP / REQUEST_CHANGES**，已作为WIP存档于feature commit `c5f59a7`，不是批准的功能交付。最后批准feature版本仍为 `653f7a0`，main `27ad5508` 不动。P1#1仍未修：6A923缺完整成功／空／失败续段。P1#2原受控复现确认timer quiescence提前禁用accepted worker drain所需mutex IO；本轮隔离关闭／所有权修复已获独立APPROVE，限定检查与证据见下一段。实际Native纵向 **NOT_RUN**，failed composition count保持 **3**，Native GO资格撤销、观察准备停止。有限材料因果盘点已完成；完整生命周期 Source 契约进一步判为 NOT_ESTABLISHED，最新缺口与停止范围见下段，full a2组装继续撤下优先路线。既有固定 QQ kind7／13 CODE／MODEL 增量保持各自已证范围；AD488与52359等续段不能因fresh未触发就省略，后台未等待不等于无副作用。full SIGN、SDK/Token发行与通知安装消费、跨restore selector mismatch、empty AUX690A5、nonNULL curl仍OPEN，Goal保持ACTIVE。

完整 acquisition 生命周期结论为 **NOT_ESTABLISHED**，来源为 [QIMEI-ACQUISITION-LIFECYCLE-RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/QIMEI-ACQUISITION-LIFECYCLE-RESULT.md)。现有 `run_cold_material_job` 明确是单 attempt／completion 内 commit 的旧合同，不是完整6A923，也不能直接套尾续段当作完成。Source 同步边界包括一次 payload／最多3次发送预算、安装前 w1／w2 诊断、非空 main→identity→settings 有序安装持久化、kind7／13、IPC 发布或空值事件清理、子任务交接、timer、6A840、6AD70通知、最终54211；成功542E3常量0与 private54367错误 String 路径须分开。该顺序是静态 Source 事实；后续同步 prefix 曾实施并取得受控 MODEL 证据，但独审未批准，现已 fault7 方向 STOP，不能仍称从未尝试或已完成。旧单 attempt 范围与历史失败保持原义，不能将其当作完整6A923。

剩余三组缺口为：①6A3D4中的完整 kind2 producer／52359 全字段及 OS 谓词、共享 worker IO 投影；②周期 w3 四个 String 与资源投影，独立 due10000、period=`uint32(FIRST17*60000)` 及清理尚未成为完整现行实现；③AD488 本地→远端 relay，以及 listener／connection worker 的承载、接受所有权和 host 生命周期。必须区分 acquisition 任务返回、后台任务所有权、runtime 关闭：relay 业务结果没有被 Source 用作安装／notify／return 前置，但真实接受的交接不能丢弃或假排队。现有 Own executor 整任务持单一 IO 锁，不能据此假定 Source 也有相同锁；长期 listener 直接放入会阻塞后续请求与关闭。Source continuation predicate 的清0／停止路径未建立，未来 OwnHost 停止策略只能标 host policy，不能冒称已恢复 Source shutdown。

依 [POST-LIFECYCLE-SCOPE-OPUS-20261128.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/POST-LIFECYCLE-SCOPE-OPUS-20261128.md) 的建议及 Root 限定，relay／telemetry／host 基础设施继续推迟。同步 prefix 已有一次实现及同 a1 的唯一 replan1：31项受控 MODEL 检查通过＋18项有效复用＝49项 MODEL 覆盖，范围与原失败均保留，见 [replan1/HANDOFF.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qimei-acquisition-prefix/replan1/HANDOFF.md)。Source 归因已明确纠正：stored main 经3F58E/402F8按 length−1 投影，不是 firstNUL／strlen，也不检查被去掉的尾字节；37NUL→36NUL仍非空，其他 gates false 时应 skip 请求并按 length/backing 发布。原“37NUL必须请求并安装 r×36”的 Source 归因撤回，fault6 的 record1 投影缺陷及旧日志历史保留；只有 newreply98CCA 是明确 CString 入口。

独审 [REVIEW.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qimei-acquisition-prefix/REVIEW.md) 的结论是 **changes_requested／P2／NOT_APPROVED**：prefix 用 `ljust(36, zero)` 把短 final 未知 backing 补成确定零，而 Source A5532…A5543 按 backing 固定读取36字节，不依据逻辑 length 补零。len1–34尾部尚未证明，len35已知终止 NUL 的情况不能外推；49项 MODEL 中相同零尾断言不构成 Source 等价性证明。该实质边界缺陷记为 **fault7，整个6A923 prefix方向 STOP**；不第三次 patch、不扩 full CRT、不通过改断言或 guard 伪装完成。完整 acquisition／accepted handoff／kind2／w3／relay／notify 与 short backing 仍 OPEN／NOT_ESTABLISHED；没有 timer／final-ready／新材料 SIGN 闭环。

十个 code/test 文件仅保存在本地 WIP branch `wip/qimei-prefix-stop7-20261128`，commit `565d77e43bdea76e4338622d189a338cb43c134a`（parent74311df），**未 push、未 merge、未批准、未交付**，旧 manifest 对这份 WIP 未资格化。保护与恢复证据见 [git-preserve/RESULT.json](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/qimei-acquisition-prefix/git-preserve/RESULT.json)；active C 的 Source/test 已恢复74311df／manifest a6ed99，prefix WIP 未进入后续 CURRENT SDK 运行。纠正后的 Source 契约见 [QIMEI-ACQUISITION-PREFIX-CONTRACT-RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/QIMEI-ACQUISITION-PREFIX-CONTRACT-RESULT.md)。原 kind7／固定 QQ kind13 CODE／MODEL、Windows fixture 及旧 one-attempt 各按原输入／范围保留；固定 QQ APPID 产品域不重开。fault5旧 full-a2与login STOP、fault6历史、fault7方向STOP、qimei.dll(a610)与 wrapper(631) 身份区分、noQR与全部实际 Native／SDK／HTTP／用户数据采集额度 CLOSED 均保留；完整 Goal、P1#1及所有原必需分支未完成。

`QIMEI-SHUTDOWN-DRAIN-IMPL/a1` 仅修关闭／所有权分支：沿用module先封锁新提交、同步停止／等待timer queue、再执行实际executor drain／join、最后close_mutexes的顺序。queue quiescent与整个schedule retired分开；已accepted任务在drain期间仍可进行同epoch的实际mutex／instance-count IO，不预热cache、不补默认计数。新timer与已关闭queue的unregister仍拒绝；最终API退休后包括缓存路径在内的schedule IO均拒绝。queue停止或join未证时保留所需API／mutex／timer thunk与既有module backing及真实debt。25项受控fake API／Python线程检查通过，含原public submit屏障回归（正文尾部、counter IO、completion／release各一次、正常close）及实际零等待join失败的backing保留／清理；独立 `QIMEI-SHUTDOWN-DRAIN-REVIEW/a1` 已实际 **APPROVE**，仅确认此关闭／所有权增量；P1#2受控缺陷已修复，不是Native、真实HTTP／新材料、full a2或完整Goal验收。原P1#1、kind7／13 Unknown、完整Goal OPEN与direction fault5保留；无Native／SDK／登录／QR GO。证据：`A/overall-signing-service/qimei-shutdown-drain-impl/{HANDOFF.md,execution.log,PINS.json,REVIEW.md,DELIVERY-HANDOFF.md}`；原失败复现`qimei-shutdown-drain-repro/`及旧review不改写。当前Source manifest随本候选schedule变更；旧SDK frozen consumer绑定manifest451d仍仅是原版本历史证据，不自动成为新C readiness，未重绑或重跑SDK交易。


`QIMEI-SELECTOR-OWNER-IMPL/a1` 的复合状态保存增量已获独立 `QIMEI-SELECTOR-OWNER-REVIEW/a1` 实际 **APPROVE**，批准仅限该输入正确性修复：既有测试中的真实共享selector先select、adapter再refresh，在未改生产代码时已实际RED，选中MAC及同次临时IP／index／type正确，canonical adapter却仍为空／0／0，且只枚举一次。三处现有源码集中修正：raw selector observation在同一选中节点产出复合字段；canonical selector在同一锁内保存MAC及伴随selected_effects；adapter refresh在同一selector锁内读取该持久状态，保留非零cache、原0.0.0.0处理及NetBIOS／compiled fallback合法空IP，不二次枚举、不填默认IP。原RED回归未改期望，修复后50项相关受控检查PASS，含优先级选择非末项时字段不串位、cache不重读及fallback边界。证据：`A/overall-signing-service/qimei-selector-owner-impl/{HANDOFF.md,red.log,green.log,PINS.json,REVIEW.md,DELIVERY-HANDOFF.md}`。原full-factory NOT_RUN／INCONCLUSIVE及两次独立组件harness失败永久保留，未执行第三次旧harness；本轮只复用既有成功runner的stdlib初始化／定向guard，未加全局socket规则或platform metadata。该修复不实现kind7 subtype2 builder／completion或提高材料正循环资格；kind1成功／失败续段、kind13的73F09与两payload、kind2的52359、AD488、timer44E69、空AUX690A5、liveupdate及实际SIGN选中新材料关系仍是既有广度缺口，不因本轮自动推进。完整Goal OPEN、fault5与旧STOPs、SDK资格及protocolHex原范围保持；无Native／网络／SDK／QR GO。当前manifest仅更新这三份源码的current hash，历史source_sha256／origin及旧执行版本保留。

| Source family | 材料因果分类／当前范围 |
| --- | --- |
| **kind1，51 payload／3 reply，6A923** | 有直接Qimei安装证据：特定response先填request，6A923外层commit到同main.record1／identity1并persist，随后还有settings／publish／业务／timer／notify续段。Source发送预算3且有成功／失败分支；当前cold-only实现仅单attempt／commit，未实现全续段。旧Source21691 actual保留原run版本／范围；本轮仅静态明确Source安装路径为kind1，未重新观测或重命名旧capture的请求kind，不追改历史原始观测 |
| **kind2，48／1，6A3D4后续producer** | 特定response52D66本身无install；完整52359、b70→AD488及helpers／后续排队仍PotentialImpact，不能称整个family无影响或可省略。不是安装server Qimei的kind1 |
| **kind3，16／1，ig／w1／w2／w3** | response本身无install；identity_3fafa可能生成main.record0并persist，ig还有usage／instance effects。当前新C只接ig，未覆盖w1失败／w2成功采样／w3定时向量全部变体 |
| **kind4，5／22；kind5，5／16** | 分别更新FIRST／SECOND settings及timestamp／flags并persist，改变后续材料输入和合法分支；不直接安装main.record1仍不能省略 |
| **kind7，4／1** | 虽52D66特定response无install，整个family仍Unknown／PotentialImpact；FIRST flag13 mask0x01／0x02／0x04三条gate均在图内，不归类为无影响telemetry |
| **kind13，大payload直接发送** | producer／平台文件helpers与间接effects仍Unknown；无固定request-object cell／reply槽目录，不能以context0推导无材料影响 |

首次SDK输入的静态链已明确：getter main CString→metadata.field08→SDK context+30→非空copy至SDK config+58→device-record schema sdk30（key28）。**首次初始化后Store变更不会自动更新SDK config**，该链也不等于SDKToken安装或后续SIGN实际选择消费；不得虚构live reinit或用材料barrier／手ready取得正例。所有family还共享sequence／matching pending、header缓存／settings refresh、envelope、random/time等effects；kind1／2另用mode1 RSA-CRT路径，特定response无install不抵消这些影响。

原216项fixture检查继续是实际局部覆盖的有效证据，含自然入口与辅助路径，并非全manual或全部无效；部分内部_submit不能证明缺失的6A923自然成功续段。它们不构成本候选Native或full a2验收。有限分类来源：`A/overall-signing-service/qimei-material-causality/MAP.md`、`RESULT.md` §1／2／7／8；原失败审查及纠偏unknown见`qimei-a2-vertical/REVIEW.md`、`correction/RESULT.md`，均保留历史。旧WIP-ARCHIVE pins和doc hash不重写；本次仅DOC状态同步，证据指针在`qimei-a2-vertical/causality-doc/`，无A/T原始资料上传。

此前两次 cold actual 均绑定源码 `7c169b1eb8b87b37b2bf96d3fc66fa5dba9c7942`，各一次parent均exit1，perform/send均0、HTTP无发送、accepted服务材料0，install/publication/同runtime新材料SIGN消费仍0。首次在adapter的GetSystemDirectoryW调用前因错误观察端口拒绝，persist prefix为空；随后仅A内driver改接windows adapter端口及独立extension端口，受控assembly检查与whole-port-map review已完成，不据此声称所有真实Windows路径已验。第二次经req/system进入advertising_id，在OS调用前被registry path guard拒绝；actual prefix `['main']` 仅首次运输GUID main0持久化，不是server材料install。两次child均reaped，cleanup分别12/12、13/13成功，writer stream/allocation债务0，资源0。历史初始preflight NOT_RUN及两次真实失败均保留。证据：`A/overall-signing-service/qimei-cold-actual-probe/OUTCOME.md`、`RUN-RESULT.json`及其`port-wiring-fix/OUTCOME.md`、`RUN-RESULT.json`、`PORT-MAP.md`。

第二次归入本方集成缺口，累计count2，当时所有actual operation **STOP**；不得以backend/domain别名排除计数或换名继续。System必须覆盖父Extra的advertising/id与Edge域契约，不能只放开open或泛化guard。广告字段的固定52230原始Source provenance现已核定：原README映射advertising_id到96737、edge_id到96B60；固定qimei.dll的96737..96AF1解码AdvertisingInfo路径与id字段，96A85..96A95经8001A／8002C的HKCU路径调用7FD87，保留RegOpen的0／access101契约。先前明文搜索未命中是路径编码所致，不能证明无Source；依据为`R/replica-primary-sign-core-20261019/bounded-prior-main-natural-replay-implementation-20261101/README-before.md:1197`及上述固定PE地址。随后集中修复已按Source96737／96B60核定域修复System对父Extra广告／Edge的open与owned-handle query分派，保留System原域及父级值／缓冲／关闭检查；22项MODEL检查通过（新增2项真实Request→System→Extra/helper分派检查、5项model顺序／首非空停止／cache检查及15项受影响既有检查，只有底层API leaf受控），不是realOS或实际Qimei成功证据。初次错误cwd解析另一旧包的失败记录保留，正确检查绑定当时集中候选源码。audit发现的条件model域亦已按Source40131／8669D／86D30..86D7B／7FD72..7FD87核定：HKLM、HardwareConfig Current与BIOS两条精确路径、SystemFamily／SystemVersion两值，保留原BIOS_VALUES与access101约束；同候选已修有限guard，原查询顺序／缓存语义不变。来源见`A/overall-signing-service/QIMEI-REGISTRY-DOMAINS-SOURCE-20261127.md`。这些静态及MODEL闭合不声称DEFAULT实际ready。重建代码本身不充当Source证据。既往12项DEFAULT MODEL及6ec实际Own I/O、831实际Own GUID仍只适用于各自原版本与范围，不能替代本次实际失败。

原Source静态新进展见 `A/overall-signing-service/QIMEI-COMMIT-GETTER-SOURCE-SEAM-20261127.md`：flag0开启时DLL导出b读取commit写入的同一共享record1；wrapper空cache可以在后续publication后再查询，startup once不阻断该内存读取。独立AUX flag12路径、b完整返回、非空wrapper cache刷新、有效runtime配置更新及后续SIGN消费仍未知；该静态报告本身不证明实际服务材料成功，也不把replica的getter stub当作原Source缺失证明。

Own IPC适配现要求显式ASCII namespace，四个Open/Create统一转换为Local命名空间的QQReplicaOwnIPC私有名，逻辑owner/appid及Source MD5名称不变；这是Own环境政策，不声称Original名称行为相同。terminal后仅同thread／epoch的HOST清理可重试，失败leases保留，Source initialize／consume／publish仍拒绝。16项受控ABI检查通过；随后Root另行授权的一次Own Native IPC小实验实际PASS：两个随机Own名称initial Open均error2，实际initialize后cache42／shared41为零，36B publish／consume相等，HOST dispose后leases空、两个名称post Open均error2，parent／child均0且reaped，无timeout kill或资源债务。证据见`A/overall-signing-service/qimei-own-ipc-adapter/actual/OUTCOME.md`、`RUN-RESULT.json`。本次捕获版本是base882597f32295e5ed1897d69040ef5fbd62e3ef53加冻结IPC源码／测试／manifest指纹，不把后续文档commit当作当时执行版本。没有逐call Native trace或CreateLastError观测，不声称严格new-created、race-free或完整原始API序列遥测。event wrapper与42B cache为Python内存，不是Native HeapAlloc／Free；Own物理名称不等于Original。结果只证明Own Native IPC依赖实测可用，runtime／epoch harness只用于lease上下文，不证明a2-ready、getter、live publication或SIGN消费；授权仅此一次IPC实验，无新网络／材料请求或Native qimei调用GO。该增量不改变上述Source21691网络材料成功、selector mismatch／preclear AUX非空及a2尚未组合的边界。

有限Own真实executor适配现已实现key1／同pool与epoch复用、五个保留WorkerBridge launch成功后发布、FIFO invoke→completion→release，以及Own Host seal／drain／join／retire；submit不等待材料任务。22项受控检查通过（新增6项与既有IPC16），这些检查使用Python测试线程／受控ABI；随后独立授权的observable Native实验已在Own Host范围PASS。worker权限仅在已验证launch／当前同owner任务的public publish active operation范围，逻辑owner按bytes字符串值匹配，任务保留实际传参backing，不把bytes对象身份当作Source RawE0身份；跨pool／外线程／不同值owner／过期epoch／terminal及worker consume均拒绝；A54B6 publish已有Source调用依据，A4A0C仅事件清理，不等于A4FDA consume，后者worker线程来源仍未闭合。旧次运行因private诊断bytes序列化失败未保存safe／effects，永久保持inconclusive／Native UNKNOWN及第二本方pipeline fault历史；经6项stdlib capture离线检查修复后，新具名实验`QIMEI-REAL-EXECUTOR-OBSERVABLE-20261127/a1`单独执行成功，不倒改旧结果。新实验一次parent／child均exit0、child reaped，无timeout／retry；五个unique Native TID与callback ID一致，任务在其中一个worker完成body→completion→release门禁，等值异对象owner的worker publish＋creator consume36B往返及各项拒绝门禁通过。五launch均join exit0／handle close／retire，leases0，两个Own名称post Open均error2，FreeLibrary成功；capture_ok、errors空、stderr空。Creator TID未单独输出，noncreator／active scope／seal-drain只由固定实现成功gates及snapshot支持，不宣称独立完整遥测。证据见`A/overall-signing-service/qimei-own-real-executor/actual-observable/OUTCOME.md`、`RUN-RESULT.json`，独立验收结果已由Root接受。运行版本绑定base5da1a248及当时冻结源码／输入hash，后续commit仅关联相同代码，不倒写历史HEAD；当前无额外Native／HTTP GO。runtime／epoch借用现有typed pool，Python owner backing pin不冒充Source retain；Own FIFO序列化与Host drain／shutdown不是完整Original C++析构／EH证明；Source worker A4FDA、跨重启材料保留、full a2／getter／live SIGN仍OPEN。新module是本项目编写的Source-derived适配器，来源快照与证据在`A/overall-signing-service/qimei-own-real-executor/`；不表示a2-ready、getter／provider组合或业务SIGN进度完成，也不追记为前述IPC小实验已执行的新源码。

历史 metadata-only 外部 transport 尝试未满足身份门：选定本地配置为 `ws://127.0.0.1:23001`，HTTP disabled；一次连接仅发 `get_login_info`，匹配 echo 的回复为 status=ok／retcode0／user_id=0，**不匹配3932244601，已立即停止**。get_version_info／get_status 均 NOT_RUN，online/good 与实际 Native QQ build UNKNOWN；`node --pmhq-port` 仅证启动模式，已装 LLOneBot8.3.2／PMHQ9.0.6 不证明实际加载版本。没有 send_pb／SDK／材料请求、新 Native owner或新登录／QR；客户端已正常关闭并退出，未动原服务。user_id0 不能诊断底层退出登录原因，不能回填393；后续具名 actual 的身份门已通过，见文首；不回填本次 user_id0，也不据后续身份门通过证明 Native build／header／peer 合格。证据：[ws-readonly/RESULT.md](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/onebot-metadata-only-20261128/ws-readonly/RESULT.md)。旧两次WS握手timeout／API0仅保留其原尝试范围；本次也不解释旧SDK失败或后续 PMHQ -2。metadata额度已关闭，无新的 actual 授权，完整Goal仍ACTIVE。

## Qimei startup 组合增量（Source／MODEL）

`primary_qimei_application_binding.start_application` 现消费原 ApplicationBinding 与调用方共享 StartupState、context／selector／raw-cipher observations，cold mode1显式folder API先0x23、仅失败再0x1A，成功路径追加Tencent/qimei并检查／创建目录。复用原StartupState、codec及identity parser，main.profile_records实际进入assemble_provider_profile；返回bool仅指identity未变，普通缺失／坏文件可正常置once，异常保留前缀且不强制once。callback引用由调用方跨appid共享、非NULL首次获胜，arg7仅NULL gate；无callback调用／Native注册证明。

该组合实现的原证据为Source／MODEL输入链；后续实际identity1读取见下节，不将其外推为非空record1恢复、Qimei发行或完整a2。getter.initialize/restore及cold bootstrap保持原Boundary；697FA及后续有限cold job组合见下节；完整任务调度、AUX690A5、ready与模块生命周期仍未闭合。SDK认证安装发布／同runtime新材料消费仍0，Full Goal ACTIVE。实现证据：`A/overall-signing-service/qimei-startup-composition-implementation/`。

## Qimei 实际启动：identity changed，main 按 Source 跳过

`OP-QIMEI-OWN-STARTUP-01` 在上述 e846 源码完成一次实际 Own 配置启动。输入域明确为 OWN_KNOWN_ZERO_BEFORE_API：11264B在GetAdaptersInfo前由本方实际初始化为零，已知性来源与API写覆盖分开，不冒充OriginalQQ未知preimage。GetAdaptersInfo调用1次，primary adapter分支产出非零6B selected6，fresh producer经实际classifier/storage流程得到空context；NetBIOS调用0，未到RESET或compiled fallback。

合法所选identity1文件读取144B，经原raw codec与identity projection产生3次更新；随后Source比较判identity changed并清空3个identity记录，跳过main读取，正常置once1。identity0未读，identity0与main文件存在性均UNKNOWN。record1未恢复；profile_associated=true仅表示None==None，不是非空profile、材料认证或消费。所选adapter AddressLength未记录，原比较identity在clear前未保存，不能把不匹配归因于Own preimage或某个adapter。

backend/context/core显式close返回，child RC0并已reap；folder WinDLL引用由child退出释放，没有explicit close。本地静止，无cache内容写入、SDK／网络调用或本探针Native pending。实际1次special-folder createTRUE及1次directory check，无CreateDirectory调用；special-folder原先是否存在／是否由该调用创建UNKNOWN，Source持久目录效果按授权保留，实际路径仅在T。未生成Qimei发行材料，fulla2／getter initialize/restore／AUX／ready仍未闭合，真实install/publication/next SIGN新材料消费仍0，Full Goal ACTIVE。

证据与身份补充：`A/overall-signing-service/qimei-actual-startup-probe/OUTCOME.md`、`OUTCOME.json`。最新取舍见 `A/overall-signing-service/QIMEI-POSTSTARTUP-PRIORITY-OPUS.md`：后续Source研究已闭合有限cold material job接口并实现下节组合；真实材料仍要求合法当前请求的匹配服务回复，不是新actual GO，不读取被跳过main、不换key／MAC或绕过identity changed。既有14项Source／MODEL测试按原输入范围复用，不将其重标为此次实际材料验收。

## 有限 Own cold material job 与 Windows carrier（Source／MODEL）

原 `QimeiRequestPipeline.run_cold_material_job` 现组合单次同步任务：要求原ApplicationBinding、同settings/context、shared startup.once1且main逻辑空、原pipeline/dispatch组件与未完成reply，错绑或warm状态在IO前拒绝。实际beacon globals.refresh_config先行；50D00语义直接调用同settings.refresh，再读record[1:9]，随后调用Source日历秒时钟；unsigned64 elapsed>=86400先判断，未达才读mainempty。原producer.populate/ANSI encode生成body，固定Source logical kind1（不是attempt budget3），仅一次既有dispatch保留原sequence/key/context；原reply.receive的accepted非空结果才commit_server_reply，main persist后identity依次persist，异常保留已发生前缀及原pending。persist由调用方显式绑定授权存储，无默认写QQ系统cache；借用资源由调用方负责，不隐式取消或重试。

新增WindowsQimeiCarrier提供独立permit约定下的同步clean-EOF WinINet载体，own域curl_table=None。每请求沿用Source flags 0x80E03000（包含忽略证书CN/date的Source标志，仅此请求句柄，不修改全局设置），固定请求字段与原body长度。调用方须在最后一次perform返回或抛出后、在创建线程显式关闭借用NativeWinInetPort；close通过_ctypes.FreeLibrary释放自有模块引用，幂等关闭；释放失败保留所有权，未清HINTERNET债务阻止卸载，关闭后拒绝调用。不能以Python引用回收冒充卸载。send_attempted与send_return_success分别记录尝试和返回值，HttpSendRequest false或抛出均保守保留remote-send uncertainty，不能据false断言未发送；原异常cause和partial bytes保留。没有查询HTTP status，不把API/source_status与HTTP状态等同；read失败即使已有partial bytes也抛出并保留失败/关闭证据，不作为正常completion。未实现Source curl fallback、certificate diagnostic bookkeeping、CreateThread/软等待/线程状态映射；同步API可能阻塞，不声称完整Source传输或scheduler生命周期。

容器关联修正：material.sdk必须是原producer.sdk_contexts，且get(owner)返回原binding.context。旧guard误把material.sdk要求为单个context，与实际material.produce内部get(owner)矛盾；旧MODEL将material.produce替换为受控port，未覆盖此实际工厂接口。现新增完整生产类型工厂MODEL：原producer.populate、实际material.produce/header serialize、envelope/transport编码、原dispatch保留请求key/context、原reply/commit均执行；仅OS API结果、熵/时钟和carrier服务回复为显式MODEL，非真实GUID或服务材料证明。保留原owner/settings/signaturegate/dispatch identity检查，错容器在IO前拒绝。

验证仅为Source／MODEL：当前7项job测试通过（原5项组合及2项真实工厂接口MODEL）；既有dispatch4项与carrier14项在未变输入范围复用，共25项有效检查。旧9项组合/dispatch记录保留原范围，不补写为实际material接口已证。manifest guarded loader只导入新入口与carrier类并关闭core，不实例化载体或加载Windows库。既有e846的144B identity changed／main skip实际证据保持原范围，无新增OS／HTTP／用户文件／SDK／Native调用；真实Qimei材料、SDK安装发布及同runtime新材料SIGN消费仍0，Full Goal ACTIVE。fulla2 scheduler／callback mutex／retry budget3／getter-ready／AUX与独立Own SDK缺口仍未闭合。证据：`A/overall-signing-service/qimei-cold-job-implementation/`、`qimei-wininet-carrier-implementation/`。

## Store 序列化与显式 Own 存储（Source／MODEL＋自有临时文件IO）

`serialize_store_payload`／`persist_store` 现接通Source4044C有限写格式与既有MainWriter。mode0按原vector顺序复制，按signed capacity截断／补零，保留重复记录及内部NUL，canonical main输出53B；已知空b-empty不是未知None，首次main0生成后空record1仍可合法写53B。mode1先读并解码整个旧plaintext对象再取原store锁，在锁内合并／序列化／写入；支持旧及当前canonical keys0/1/2的String对象，后重复覆盖，保留未覆盖键，无capacity截断。严格Source字节转义（含slash、控制符大写hex及nonASCII原字节），不借通用JSON默认编码、不加header／magic。未知、NUL、不支持tree／key／escape或失败／不完整decode均Boundary，不当作缺文件。总capacity0无写入返回None；实际写入返回原writer int，commit调用方必须区分None／0／非零，不得伪成功。

OwnQimeiMainWriterObservations与typed factory复用原MainWriter／codec／context：逻辑Source path精确映射到调用方专用Own root下固定物理文件，仅改物理归属，不改明文／加密语义。main与identity可用分别显式绑定的Own writer/root；原commit仍main后identity，失败保留实际前缀，无事务回滚。Own beacon也有typed factory，生产profile读取为惰性Windows原API，文件名在调用ANSI API前使用严格mbcs编码并要求无NUL及无损roundtrip；不能表示／best-fit／缺codec均报错，不冒充缺失或默认值，测试profile明确scripted。既有Own ACL路径仍限ASCII，不声称一般Unicode ACL支持。无QQ数据扫描、原共享cache写入或父目录ACL授权；调用方须保持专用root独占，检查symlink/junction/hardlink的有限域不覆盖恶意并发路径替换。

新验证为serializer9项与storage12个唯一case（各自输入指纹绑定；profile编码修复后仅重跑2项、10项deselected，其他有效证据复用，并非21项全新执行），含Source identity_3fafa接受MODEL CoCreateGuid后首次main53B经真实MainWriter／codec写Own临时文件、旧cipher decode／identity合并、ordered commit部分失败；不是actualDeviceGUID来源证明。完整ACL成功链MODEL通过真实factory和NativeOwnedAclPort逐API typed buffers执行，Source IsAdmin TRUE，NetApiBufferFree＋4 HeapFree及解密53B核对通过；仅替换底层API函数，无实际Native ACL/profile调用。旧DACL的ACE复制／control-mask分支仍待验。调用方在所属epoch/thread显式close_native，heap/net/FILE债务阻止卸载，模块FreeLibrary失败保留所有权；原MainWriter忽略fclose状态，返回0不等于无句柄债务，须核对audit/cleanup。

证据：`A/overall-signing-service/qimei-store-serialization-implementation/`、`qimei-owned-storage-implementation/`。manifest guarded loader仅导入serializer／persist／Own factories并关闭core，无Native后端实例化。既有pipeline/carrier25项证据按未变范围复用；e846实际144B identity changed/main skip历史不变，本增量没有新actual probe。仅测试专有临时文件IO；没有原用户cache、硬件、Native ACL、HTTP或SDK实际调用。该存储增量本身不证明actual GUID；后续Own硬件GUID实际结果见下节。完整生命周期、getter／fulla2、真实发行／安装／发布／新材料SIGN消费仍未达，Full Goal ACTIVE。

## Own fresh hardware GUID 与已完成自有I/O资格

新增公开 `OwnFreshHardwareIdentity(profile_path,machine_info_path,hardware)` 与 `WindowsFreshIdentityHardware(cpu_source,api=None)` 两步组合，不新增假工厂或改旧consumer。Windows后端使用既有WindowsDeviceHardwareAPIBackend.request，CPU输入兼容既有WindowsDeviceCollectionObservations.cpuid。cold disk0沿固定Source磁盘请求，ordinary open/query失败取SPACE；成功descriptor使用实际写覆盖、offset/CString边界及固定C表ASCII0x107 alnum判断，非ASCII边界不冒充Unicode分类。CPU三叶48B寄存器字节保持Source顺序／NUL语义、不trim空白；adapter111→0查询保留OS首adapter/IP顺序、不排序，实际写覆盖中地址扩展为raw8再hex，Source三段MD5进入原QimeiApplication。

这是显式Own新设备profile策略，不是Legacy／Registry20／Native GUID恢复。构造不做IO；有效Own profile先复用，不再采样硬件；首次仅允许已确认缺失的machine-info，existing/unknown或malformed profile均Boundary。profile带版本／Source policy及路径绑定，exclusive创建并fsync后才返回；首次硬件／持久化失败锁存，保留已写前缀，无覆盖／重采样。调用方负责资源关闭与独占设备归属。9项Own临时文件／scripted硬件测试按准确文件指纹复用；Source/测试已独立审查并完成manifest及导入绑定。后续 `OP-QIMEI-OWN-FRESH-GUID-01` 在831027完成一次真实Own硬件采集：磁盘IOCTL成功、GetAdaptersInfo实际111→0、CPUID固定三叶，Source顺序MD5得到raw16并进入原QimeiApplication的GUID hex32（业务map43B）。磁盘具体SPACE谓词分支未记录，不能声称磁盘字符串非空格。配置的Own machine-info实际缺失，Own profile经exclusive写入及fsync返回后才返回application（按固定源码执行路径，不是独立syscall计数）；同actor缓存和新actor恢复保持同GUID，第二次硬件采样0且backend未创建。磁盘CloseHandle与模块FreeLibrary各成功1次，actor/hardware/backend及借用CPU关闭，child RC0并已reap；没有详细资源余额数字。该NEW策略不证明Legacy导入失败、Registry20恢复、当前QQ Native GUID相等或Qimei发行材料；main0运输UUID、application硬件GUID及QimeiMainMaterial互不等同。未调用HTTP／SDK／SIGN，新材料install/publication/SIGN消费仍0，Full Goal ACTIVE。后续Own settings initializer路径适配仍为架构设计，不据此声称真实HTTP已就绪。证据：`A/overall-signing-service/qimei-fresh-guid-implementation/`、`qimei-fresh-guid-integration/`、`qimei-fresh-guid-actual-probe/OUTCOME.md`及`OUTCOME.json`。

另外，`OP-QIMEI-OWN-STORAGE-NATIVE-01` 在上述6ec源码实际完成有限Own I/O资格：原identity_3fafa调用真实CoCreateGuid得到16B transport main0，record1仍已知空，原formatter／MainWriter写53B plaintext对应64B ciphertext，实际Own文件读取解密逐bytes匹配。辅助beacon raw16／hex32与新actor native profile读回一致；仅证重读结果一致，未观察cache accepted还是重新生成，不是Qimei issuer或非空record1。自然ordinal680后ACL未进入，gate BOOL未单独记录（按fresh状态及无子API／last_acl_code推断skip），ACE/control未知。6个资源及core关闭返回、child RC0已reap、所记录file/allocation债务0；不扩大为所有WinDLL GC卸载证明。仅专用Own文件，原cache/服务未动；SourceHTTP／SDK／SIGN调用0。安全证据：`A/overall-signing-service/qimei-owned-storage-actual-probe/OUTCOME.md`、`OUTCOME.json`。e846实际identity144B changed/main skip历史原样保留；完整getter／fulla2、真实发行／安装／发布／新材料SIGN消费仍未闭合，Full Goal ACTIVE。

## 显式 Own settings 初始化（Source／MODEL＋自有文件IO）

`QimeiSettings.initialize_owned_path(*,path,...)` 与原 `initialize(owner,observations,...)` 共用最小初始化helper：原constructor的03＋zero record、固定default_flag_arrays及有符号count／backing边界不变，按path→first copy→second copy→initialized最后发布的顺序执行；重复初始化返回False，不改loaded/dirty，异常保留已完成前缀。原入口仍使用原Shell路径流程，Own入口只是明确替换位置策略，不伪造SHGetSpecialFolderPathA结果或冒称Source folder lifecycle已执行。

`create_owned_qimei_settings` 返回原 `(settings, settings_dependencies)`，调用方显式配置专用Own root，限定settings子目录及Source owner-MD5 basename；runtime／epoch／线程／permit和目录身份在IO前核对。原Source settings路径仅用于文件归属，不参与record/context加密；Own依赖只读该精确物理文件，真实缺失返回b-empty并保留Source默认record／flags，权限／读长变化／坏cipher不转为缺失默认。目录失败不发布已初始化settings，仍由原refresh→record[1:9]→Source calendar clock进入cold job，不手工置ready、loaded/dirty或强制flag16。借用codec/context/observations由调用方负责，没有额外manager／bundle或原QQ目录写入／ACL效果。

10项检查（7新Own settings＋3原Windows settings回归）按未变输入复用：真实Own临时文件cipher refresh／timestamp／flags、原producer/material/header/envelope/dispatch/reply的完整工厂MODEL接线通过；底层API／熵／service回复为显式MODEL，不是Native I/O重跑或当前服务器settings证明。既有实际硬件GUID的831运行及Own I/O的6ec运行保持原范围，不重标到本次集成版本。没有新actual API／collector／HTTP／SDK／SIGN调用；真实Qimei服务材料、安装发布及新材料SIGN消费仍未证明，Full Goal ACTIVE。证据：`A/overall-signing-service/qimei-owned-settings-implementation/`。

## Fresh-default settings 依赖图与完整纵向 MODEL

当前有限cold job统一同一个原Own settings dependencies字典：producer的timestamp／flags／extras与material共用，material逐次传入globals.model再传flag9；globals不保存appid专属依赖。cold入口保留原owner/settings/context/signature/dispatch约束，并在IO前拒绝不同deps对象。真实缺失Own settings文件仍返回Source2、loaded保持0，后续getter按原语义重复读同一端口；不能预载配置、置loaded1或关默认flags掩盖错误，后续真实IO失败直接传播。QimeiRequestSources.firmware_strings只转发原inner六字段getter；原请求extension_93ade仍为前五字段投影，material取第六字段，无新算法或空值兜底。

此前默认链失败及第四错重排见 `A/overall-signing-service/qimei-default-firmware-facade-implementation/` 和 `qimei-cold-settings-dependency-implementation/`，旧失败按其版本保留。当前12项受影响检查通过：5项fresh-default完整链／边界＋7项既有job。settings由Own工厂真实初始化默认数组（flag9=1、无预载MODEL settings），fresh context通过原classifier／NT storage处理明确的底层MODEL结果初始化；原producer、header/material、envelope、transport crypto、dispatch保留sequence/key/IV、原reply/commit均执行。SMBIOS原parser六个可区分字符串分别进入material第六项及请求前五；Source首次main0接受MODEL CoCreateGuid后53B经原MainWriter写真实Own临时文件，非空MODEL回复在原shared store上按main→identity→identity持久化并进入原profile assembler。bad reply不commit；部分persist失败保留前缀及pending；错deps在IO前拒绝；合法missing后重复读遇PermissionError不变成默认成功。

这里的OS API结果、熵／时钟／服务回复均明确MODEL，部分硬件分支为合法ordinary失败结果；不是完整Windows分支验证或实际服务材料。没有替换高层produce／model／populate，没有新HTTP／SDK／Native／硬件调用。6ec实际Own I/O与831实际Own GUID证据不重标；fulla2/getter/真实HTTP材料认证、安装发布及新材料SIGN消费仍未证，Full Goal ACTIVE。manifest/core导入检查不实例化实际载体，文档／manifest集成不触发重复行为检查。

## Own completion 的可观察结果

`complete_own_device_request` 返回 frozen `OwnCompletionResult(outcome, stage, code, cache_updated, publication)`；outcome为failed／processed。stage仅覆盖现有transport、sdk_envelope、sdk_status、auth、material、token_parse、publication路径，code按stage区分namespace，无源数值时为None。非法envelope不再把mode冒充状态码。1003经原状态树规范化后返回failed/sdk_status/1003，保留current及其他pending；不新增retry／refresh／callback／owner关闭策略。

processed仅表示publication wrapper返回，原dict详情完整保留，不代表setter／expire或后续消费成功。真实异常仍抛出并保留部分副作用。旧Pure Own reply MODEL close FAIL不变；没有decoder／receiver接线或新actual执行。证据：`A/overall-signing-service/failure-observability-implementation/`。

## 有限 source cold12 reply 纯解包

`decode_source_cold12_reply(frame)` 接受包含4B总长的单个完整immutable bytes frame，返回frozen `Cold12Reply`：version、encryption、flag、routing、uint32 wire_sequence、int32 status、三个header Strings（command是第二个）、compression、immutable有限extension字段、header_word及payload。总长精确相等是本方wholeframe边界，不声称原decoder本身做了该比较。

已实现received12、type0明文／type2 zero-key TEA＋7zero、BE/L32、GrayUinPro.Check条件skip4、compression0、空extension及源正向证明的top9/21/22/25/27、child1/2小varint＋child3 present-empty结构。值不是私有hash／固定值匹配。其他version／type1／mode、compression、extension重复／类型／group／overflow或多字节值域明确unsupported；畸形支持域抛InputError，未实现源分支抛PrimarySemanticUnavailable。header最后DWORD读取失败的源输出未闭合，也保留精确Boundary。

B已通过独立source review及6项MODEL检查；正式纯decoder现已对保存的真实143B完成CPU-only offline验证，16项逐值比较（header／wire／完整command／20B extension／3B payload等）全部匹配，SSO status0／SDK1003。此证明仅是正式纯解包器处理旧实际bytes，无owner admission／认证／安装／Native／新网络，C receiver编排现已实现MODEL检查，本轮真实owner已到sdk_status1003，响应认证／安装未达[RF]；旧1003根因unknown与Pure Own reply MODEL close FAIL均不变。证据：`A/overall-signing-service/source-cold12-reply-implementation/`、`A/overall-signing-service/source-cold12-reply-offline-actual/RESULT.json`。

## Own cold12 接收编排

`WindowsSigner.receive_own_cold12(encoded, frame)` 现复用原pending identity、encoded wire32／SDK64与原完整command，调用正式puredecoder后精确关联。closed／cross-owner／late／cancelled、畸形／unsupported／不匹配均在stateful fatal scope外拒绝，不消费pending、不污染健康；无新增encoded集合或receiptregistry。SSO0仅调用一次现有public complete并原样返回OwnCompletionResult；非零signed SSO仅public cancel目标，返回failed/sso/真实code，保留其他pending。取消只本地终结；无callback／retry／reSIGN／send／drain策略。

binding active finally始终清理，不嵌套既有public operation；真实complete／cancel异常按原fence抛出，部分副作用不回滚、不转成功DTO。MODEL使用实际Bparser及原pending检查、明确公共操作ports doubles；尚未在真实owner执行该receiver。A15MODEL、B6MODEL／16项保存实际wire offline验证分别复用其原范围，不等于真实认证／安装／发布／后续消费。旧Pure Own reply MODEL close FAIL及SDK1003根因unknown保留。证据：`A/overall-signing-service/own-cold12-receive-implementation/`。

## record137 空value的source ABI

feature46 ON 的默认路径 `encode_record_request→encrypt_device_records→RecordCipherHost→PrimaryVM` 已核对。fixed source BD69BB..BD69CB 对空value写NULL／len0；adapter现按此投影，不再为空bytes分配非NULL backing。非空值仍按显式len复制并追加NUL，embeddedNUL与原清理所有权不变。该NULL修复已获独立review APPROVE及4项检查PASS。原1105B固定MODEL fixture含key0＋empty，修改前后逐bytes相同，不向actual外推；另以actual137 records＋明确MODEL host参数做baseline／candidate独立CPU各一次，两者均4491B且逐bytes相同。这是HYBRID／MODEL敏感性对照，不是原actual cipher复现或独立cipher真值。

既存actual安全报告确认firstsnapshot137有2条empty、无key0＋empty，savedtuple与plainrecords一致；原值仅在可信本地分析中使用。zero-keyempty PB差异不在本次修复范围，未改。旧唯一网络交易的actual cipher调用state17／PID／wall_seconds／formatter_options未进入snapshot，因此该旧交易的actual137-counterfactual仍UNKNOWN，不能用新离线交易回填；虽有records及cipher输出，也不等于保存全部原始inputs。未拿监督PID、currenttime或默认值补齐。VM是否在其他输入观察NULL差别、实际cipher／1003因果仍未证。证据：`A/overall-signing-service/request-independent-points/record137-empty-abi-implementation/{RESULT.md,sensitivity.json}`。

## 请求生产独立检查的当前边界

P256原受控检查0/24在首个scalar1 raw-scalar oracle差异停止，原FAIL保留。后续known peer private7的6/6 server-side ECDH／HKDF一致；非均匀／highbit的4个正常域case也匹配raw-scalar oracle。旧网络交易保存的client public精确对应sentbody field2，client／decodedpeer两点均合法；这不证明该旧交易ECDH key正确。source co-Z scalar1 bitcount映射仍未闭合，finding归档、不改算法，不声称QQ故意非标准或已排除所有ECDH问题。Opus先前系统性猜测已撤回，顾问意见不作source证明 [RI]。

fresh command selector值匹配已证，不等于执行原callback或传输资格。137／profile确实进入AEAD/body及SIGN，不是未使用输入；但其完整独立正确性及1003因果仍unknown。原采集方案经修正、审查后已整合进一次新的完全离线actual：完整137／真正四cipher参数、实际CAPI private／blinding、原helper返回sharedX及request／SIGN／frame已完整采集，并完成下述密码与数据绑定核对 [OFF]。旧唯一网络交易的四参／private仍缺且不可回填；以后实际运行仍须保留版本绑定的producer全参及必要CAPI输入，不能只存成品DTO。该新离线运行不授予新的网络probe GO。既有VM trace feasibility已确认局部观察接口，尚未执行算法trace；静态mix bridge／条件mask用法仅是IR/lower假设，native handler展开暂停，不授权重建VM或扩算法研究 [RI][CUR]。

## 新离线生产请求的完整采集与独立核对

一次NEW actual Windows／SystemRequestCapi生产Own初始化→one CREATE→正常SIGN／sourcecold12封帧已完成，同一有效owner，全程无QQ socket／DNS／connect／send／recv、Original DLL或重试。这是新的离线样本，不是旧143B网络交易。12个完整事件包含真正137及state17／PID／wall_seconds／formatter四参、private／blinding真实CAPI前后knownness、原helper sharedX、全部DTO／pending identity／SIGN／frame。独立cryptography实输入28／28比较PASS：pub／固定peer／sharedX／HKDF、body ASCII field4、GCM、cipher／ordered records／plain及frame等 [OFF]。

环境Python3.14.3 optimize0、cryptography46.0.7；14项analysis／11项source及profile／helpers在运行前后未变。public cancel／close正常return，child实际exit0、parent0，匹配owned进程alive0；没有逐native handle全关闭证明，旧Pure PrimarySigner MODEL close FAIL仍保留。一次准备目录pyc自动写入已按精确路径清理，不能称完全没有意外写入；C源码未改。该样本只证明本方新离线请求的密码学／输入绑定比较，不证明server key、完整SIGN数学、137内容真实性、1003原因或正材料闭环；真实网络正材料仍0、同owner下一SIGN消费新材料未证 [OFF]。

## 本交易AEAD与1003后的请求状态

本笔唯一SDK1003交易现已独立cryptography AESGCM完成41项检查PASS：key32／nonce12／tag16／AAD0，body field5逐bytes等于saved sealed，认证解密逐bytes等于saved plain。该笔证据独立于历史a7 PASS，只证明保存key／plain的本交易对称封装自洽，不证明server key agreement、SIGN、137正确性、1003原因或材料闭环；旧历史报告缺per-input digest等限制不被补写消除 [CUR]。

1003保留的168B current是本地请求crypto状态，不是已安装server材料；1003不设置60s TTL。有效同owner／未过期下一CREATE会复用该状态（regenerated=False但仍mode0），重新序列化并消耗原random流生成nonce，仍可选择Establish，不是新server-confirmed材料或rawbody自动重发。wall-only expiry的native路径是telemetry1BEFC10后AL0复用，不是新throw；Own已有缺clock依赖的Boundary保持，不能把三参runtime helper直接塞给Own一参接口或用noop替代。完整source结论来自leaf；Opus已撤回错误clock patch建议，clock遥测扩张停止 [CUR]。

state17 mix只有静态bridge及有条件的后来byte-mask使用证据，不是native公式、key／IV或finalcipher证明；handler展开暂停。原actual-input-capture-completeness仅是A候选／MODEL证据；后续offline-request-crypto-a1已另行完成一次新离线生产采集及验证，不能反写成旧网络payload当时已接入、旧四参／private已恢复 [OFF]。固定源已确认原称provider+28是可空generic persistence type-erased callable：callsite1BE5A53，activeptr677BE78／inlinebase677BE60，fixed init1BE5CA7置NULL，NULL直接跳过；非空CALL[vt+28](receiver,keyString,&encryptedString)返回值未用，destructor区分inline／heap slots。C worker／caller queue共享持久化，caller仅在未映射时映射fresh NULL，不强制清空已有对象；非空installer／实际vtable仍unknown，不能称永远external或全局不存在。optional持久化不等于in-memory安装发布，也不是所有fresh成功的必要发布Boundary。合法fresh NULL路径目前未建立无条件必经的未实现postinstall函数；真实成功reply字段仍可能先触发settings通知Boundary [PERSIST]。本轮无新网络，业务真实正材料仍0，完整Goal未完成 [CUR]。

## 历史真实fresh诊断：关联completion通过，SDK仍拒绝

本轮ONE真实Own fresh请求保存137条真实records、真正cipher四参、实际CAPI private／blinding／sharedX及全部request／SIGN／frame，发送8850B，收到143B；同一个有效owner的原pending经正式receive_own_cold12完成wire／command关联并进入public complete，正常返回failed/sdk_status/1003、cache_updated=False、publication=None。诊断前缀PASS，真实SDK业务／材料Goal FAIL；这不是异常或正材料 [RF]。

离线读取该真实回复：SDK body精确3B，仅field2／wire0整数1003，无server描述或子码；SSO两个说明String为空。拒绝发生在SDK envelope非零状态分支、响应AEAD／验签／token解析／安装发布之前。SDK cache前后空且未变，清理前bound空／expiry0；非空Own current等于本请求decode_material.raw，是请求crypto状态，不是新SDK安装。没有preinit baseline，不补造其演化。后续SIGN前置不满足，选材／digest观察0，消费未执行，真实安装及sameowner下一SIGN消费仍0 [RF]。

与旧143B只rawcapture、owner关闭后纯decode不同，本轮已真实关联publiccompletion且完整输入可诊断；本轮实际已发送样本另行独立核对28／28 PASS，覆盖P256／ECDH／HKDF／GCM及request／plainrecords绑定；未重用旧offline28冒充本轮结果。另对实际8850B outbound frame有限解封，提取8379B SDK body与原request.body逐bytes相等，wire32／完整command亦匹配。这不验证inner record cipher／完整SIGN数学、server agreement或1003原因 [SENT]。既有OwnFreshCold12Binding链一直存在，不是整体缺adapter或必须等待login入口。旧Sourcefreshframe经51728-origin rawconnector不等于51728完整packetprofile；旧9freshconfig无producer摘要已由fresh-options／listener证据在fresh范围取代。Source U／predicates／send delegate仍UNKNOWN，不升格为server-auth/login门禁或唯一外部阻塞；endpoint资格unknown不等于不可用或已证不兼容。1003也不证明SIGN／cipher／metadata正确或endpoint错误，不自动重试／换参数／发下一网络请求 [RF]。

parent／child均0、原Popen已reap、匹配owned live0，failures=[]只说明诊断及所走cleanup未记录错误；actual cancel次数／pending清除／owner.close返回flag未独立capture，不能补称全部handle关闭，冷0a2的有限close证据保持原域。其余SDK／Token／Qimei／合法通知／protocolTokenHex异步空值／UIN配置／refresh／失败取消关闭所有权及innercipher／SIGN独立真值仍须按完整Goal验收 [RF]。

## 官方 SDK 正状态与 A2 当前边界

2026-11-26 固定官方 QQ9.9.33-52230／PMHQ9.0.6 的SDK-only28条记录构成14组exact command＋sequence配对，回复全部为SDK field2显式0。A2Establish一组send275B／recv485B（cipher480B）；A2Access十三组中十一组为空cipher0，两组cipher48B／details32B且caller为getToken。这是官方真实SDK正外层状态和非空密文材料候选，不是已解密／认证／安装证明，更不是Own同runtime消费证据 [SDKH]。

[当前32B slot＋Access field1 的 Source 可行性](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/SDK-CURRENT-KEY-REFERENCE-FEASIBILITY-20261129.md) 已确认可用纯 AES-GCM 校验完整 tag，只有认证 status0 才能算该 key／cipher tuple 的认证；这只是 Source 可行性，不是已读 key 或已执行认证。[唯一一次当前 history 参考查找](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/current-history-key-auth-20261129/RESULT.json) 实际仅 health／history 各 GET1次、均200，account／module／process 绑定通过；保存1000条（244 send／756 recv）。[同窗口离线四命令补充计数](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/current-history-key-auth-20261129/safe-four-command-supplement.json) 只读同份保存数据，四个完整 SDK 命令（Establish／Access，各 nonA2／A2）的 send／recv 均0，无候选，按约在读 key 前停止：RPM0、keybytes0、auth **NOT_RUN**，未产生认证明文。它不是认证失败或算法失败，也不代表全部历史无 SDK；旧14对未经认证的 A2 密文参考未升级，无 Own 安装／消费。原始数据仅私有 G，HTTP 资源与5个查询句柄全闭，待处理资源／后台0；本轮无新 SDK、hook 或 Native 目标函数执行，额度 CLOSED_NO_RETRY，无自动补查／读 key／认证。

当前Own已有A2／nonA2 body、四命令选择及共用response认证／安装入口；f6是本方生成的device_random32，f7是nonce16＋对SHA256(完整f5)的确定性transform32，并非已证登录凭据要求。官方完整f5／f7提供独立指纹参考点；一次纯生产request_fingerprint(SHA256(完整官方f5), 官方f7前16B)与独立官方f7比较已完成：完整48B及尾32B均不相等，首差异offset16；前16B相等是输入透传，不构成算法验证。该合格官方向量DISAGREEMENT不等于已证Source bug或1003原因。相关输入前后身份一致；首次harness命令selector断言在调用前失败，仅修正selector后执行一次纯函数，未试算法参数。独立静态Original Source核对已证当前内置mode1指纹资产取钥地址错误：冻结r37提取器读RVA41B1CA0，实际内置分支读RVA41B1CF0；当前资产及loader／manifest绑定已按后者修正。AES S-box、BE128当前counter先用后增、SHA256完整f5输入和nonce均未改。运行时provider／hook门状态及实际调用路径仍未知，不能据此证明官方捕获走内置分支或解释1003。修正后的官方同向量独立复核已完成：相同不可变tuple、一次纯函数调用，完整48B及尾32B仍均不相等，首差异offset16；独立expected与修正前失败记录未改。因此内置资产来源修正有效，但未解决官方指纹不一致，SDK install／Own consume仍为0 [A2][FP][FPKEY][FPRECHECK]。

官方A2外层需type1；fixed52230合法selector及transport peer／key／ticket producer实际绑定尚未ready。该历史发送样本的fresh cold12当时仅支持nonA2／type2；现有显式type1及上方Own bootstrap候选不改变该样本资格，不能将experimental51728 reference冒充fixed52230认证证明。官方A2与Own nonA2的场景差异不证明1003原因；登录另有owner，不把未知transport输入泛称登录必需材料。Own真实认证安装及同有效runtime下一SIGN消费仍0／未证，完整Goal保持ACTIVE [A2][RF]。

## 修正内置指纹key后的唯一实际回归

`OP-OWN-SDK-POSTKEY-01` 在候选cf012eb执行一次：实际137条records、发送8866B frame、收到143B reply，同一原pending经public completion返回failed／sdk_status／1003，cache0→0、cache_updated=False、publication=None。响应认证／安装及后续SIGN未达，选材／digest观察0，没有新材料消费；完整Goal仍ACTIVE。相同1003不证明outbound未改变，也不能排除修正与失败的因果关系；未重试，本次actual未另做独立密码数学复核 [POSTKEY]。

本轮实际pending1→0，cancel因无pending而未执行；owner.close、core.close及四个采集资源close均正常返回，failures=[]。parent／child退出0、child已reap、resources0只证明该诊断和所记录清理，不是业务成功或逐handle全量证明 [POSTKEY]。

当前`request_fingerprint`纯函数仅建模内置分支，修正的是该分支41B1CF0 key；合法VM路径使用独立41B1CA0，不能因修正key就称完整Source provider算法已完成。三个当前进程均观察到first predicate1BF81B0、second predicate1C00F90及provider1C00BC0已注册、latch0；但first predicate为false时不论latch都走VM/provider。后续被动读取在身份未变的三个进程中均遍历2个category节点，key0均MISS，故first predicate为FALSE、latch0；按Original控制流，若当前状态调用入口将选择VM/provider。config tree无需读取、state不适用。两个对象均非空，provider／second的实际vfunc分别为wrapper RVA2C5CAA0／2C5CB70；String内容与second返回bool仍unknown。93次／642B读取及关键readset复读稳定，但未持原mutex，非原子快照，不能证明历史SDK caller／分支或1003原因 [FPPROVIDER][FPSTATE]。

现有通用PrimaryVM可复用；796B／85 records及嵌套5428B／638 records已静态解码，具体缺口是class4 opcode body、host1D2AB3E及8192B table绑定、少量parent host adapters与当前动态table输入；静态解码不是执行通过，也未证明需要新建整个VM。按当前取舍暂停VM实现；备选A的被动读取已完成并关闭全部handles／helper，resources0。下一未知为上述两个实际vfunc的provider输入语义Source契约，仍在只读核对；无新增VM实现或SDK请求 [FPVM][FPSTATE]。

## 整体大签名服务

当前交付形态是 Python 库与 Windows 单 owner 的串行运行时；正常 core 已实现并实际产生 SIGN 三字段，不只是接口外壳。限定当前 C 的入口检索未发现 HTTP 服务；这不是新增 HTTP、部署或池化目标 [OS]。

| 层次 | 当前证据与边界 |
| --- | --- |
| ResultProduced | a7 与一次真实 binder 请求已产生正常 SIGN 三字段；后者逐 bytes 核对并实际进入 frame、发送。 |
| 独立数学 Verified | 完整 SIGN 尚无适用的同输入独立真值。reference/direct 共享 PrimaryRuntime、程序及 host 族，reference 也可进入 direct helper，不能自动充当独立 oracle；限定已知材料未找到可立即执行的完整独立点，不代表全历史不存在。旧网络交易P256因缺private scalar／sharedX仍不能同次重算；新离线actual样本的独立pub／固定peer／sharedX／HKDF已通过，不泛化全部ECDH或解释旧scalar1／1003。完整SIGN真值仍未证 [P256][RI][OFF]。 |
| 普通业务 Accepted | 已有两笔分开保存的 SsoEstablishShareKey 关联回复 SDK1003（旧rawcapture与本轮sameowner completion），不能证明服务器校验了全部 SIGN，更不证明普通业务命令已接受。 |

SDK1003 的源消息已知为“下游服务失败”，根因仍 unknown；它不是 owner fatal。上次 actual runtime 已正常返回级关闭，不是当前持续运行中的服务，逐 handle 退出仍 unknown [SA][BR1]。B 的真实新材料认证、安装、发布与同 runtime 后续 SIGN 消费未闭环；它可能影响首次及持续 SIGN，不能只称维护路径。源 counter→BA22B0→signed32 十进制临时量已证，但栈槽多生命周期／alias 传播未闭合，seq 的数学消费仍 unknown，既非已证 bug 也非1003根因；不新增 public seq 参数。

A失败DTO、B正式puredecoder及C接收编排均已交付：A15MODEL、B6MODEL及保存143B的16项逐值offline PASS、C／binder10MODEL分别限定其证明范围。C真实owner接收与public complete已执行，返回SDK1003；响应认证／安装／同runtime后续SIGN仍未达，B的旧actual saved-wire不能替代该新执行 [RF]。大SIGN独立真值与seq alias有界调查已停于上述unknown，不再并行扩大core恢复。下一方向先选择有具体可独立检查输入的请求生产边界／可证伪证据假设，再决定动作。此前 Opus 只依据完整简报给过历史顾问意见，未作source audit；不把“所有合法reply已ready”或“本方已无事可做”当事实 [OS][POST]。完整Goal及下列未验收分支不变。

## 1. 目标、基线和职责

目标：固定 QQ 9.9.33-52230 源码及当前候选，完成材料 B 全链：
真实本方请求 → 真实关联回包，或来源合法通知材料 → 校验解析 → 安装 → 更新发布 → 选材 →
**同一有效 runtime 的后续 SIGN 实际消费新材料**。
SDK、Token、Qimei、通知回调、protocolTokenHex 异步消费者和空值语义、UIN、
配置、刷新、失败、取消、关闭及所有权均在签名验收范围内。

- 137之前的代码基线：`99611c569deb1688a248734ec7d3b31e7f9cb8c7`；本次137实现的输入与证据见 [W]。
- 完整137正常域候选已冻结；CORE 10 pure 与4项 legacy、WMI 5项与 Windows 5项检查按绑定证据复用 [W]。
- wrapper SHA256：`63112ab9161e127f5f7e17998a7196e143808923fb54cbbf7b4e21426187a5f0`。
- qimei SHA256：`a6100bce0de79ea52fe80a85acce2c24c615306fd3c2dedd119b51b0f26ebcc6`。
- 用户优先本方协议自行产出；不能以历史抓取值或伪造 receipt 替代生产链。
- Claude Opus 的历史有界意见保留；本轮已明确拒绝继续 QQ 签名方向咨询，Root 尊重该边界，未重试或换顾问绕过，后续有限已授权 Source 核对及决定由 Root 负责，不宣称仍由 Opus 领导或批准，见 [DRAIN]。
- Root 负责工程协调、Git 和唯一调度记录；技术结论由职责执行者提供证据。
- 登录算法由另一负责人维护；签名侧核对会话交接与 SDK 消费，不接管登录算法。
- 既有实际 ONLINE 只属于 experimental51728/protocol12，不可重标为 52230 互操作。

## 2. 阅读证据的规则

`A` 是本地证据根：
`G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119`。
下文 `A/…` 是安全报告定位，不是发布资产或运行时依赖。
不把原始密钥、UID/UIN、主机名、profile 内容或私人捕获路径写入本文件。

| 证据层 | 能说明什么 | 不能替代什么 |
| --- | --- | --- |
| 固定源码 | 语义、调用顺序、依赖与边界 | 当前代码实现、实际执行 |
| 当前代码 | 接线和可表达行为 | 执行成功、真实来源 |
| 受控模型 / pure | 明确输入下的分支和计算 | 真实 OS、COM、网络 |
| 真实本地执行 | 所绑定本方 OS 输入和持久化 | 服务器材料、网络接受 |
| 真实网络 | 所绑定请求、响应与会话 | 解析安装、后续消费 |
| 同 runtime 消费 | 有效 owner 内的更新到 SIGN 因果链 | 其他未覆盖业务分支 |

PASS 只适用于报告绑定的输入、分支和环境；源码变化后按影响判断能否复用。
旧内部 A2 等里程碑、组件 receipt、输出非空或长度改变均不等于完整 SIGN 完成。
分析工具已补齐 Ghidra12.2／固定52230 Program 的六个只读 MCP 工具与 codebase graph v0.8.1 的五个只读工具，CLI MCP 桥已实测可用；未观察到当前会话原生 namespace 自动重载。图谱已实际完成一次官方 incremental 刷新，绑定22d8458／554 files、10672 nodes／91341 edges，新符号 MCP 查询已验；本轮 Source 修改又使该绑定 stale，不自动刷新；见 `A/overall-signing-service/tooling-setup-20261129/`，本次刷新／只读查询／资源证据为其 `graph/refresh-22d8458/{coverage.json,readonly-verification.json,resources.json}`。工具可用性不计签名业务进度。
下图与安全不变量是**逻辑目标契约**，未证明的边不得理解为已实现或已实测。

## 3. Runtime 生命周期（目标契约）

```mermaid
stateDiagram-v2
    [*] --> Uninitialized
    Uninitialized --> Configured: 固定版本与显式配置
    Configured --> LocalReady: 本方输入与所有权就绪
    LocalReady --> Active: 会话及合法业务入口就绪
    Active --> Active: 请求、通知、刷新与SIGN
    Configured --> Failed: 初始化失败
    LocalReady --> Failed: 依赖缺失或真实失败
    Active --> Failed: 不可继续的业务失败
    Active --> Closing: 关闭runtime
    Failed --> Closing: 保留失败原因后清理
    Configured --> Closing: 关闭runtime
    LocalReady --> Closing: 关闭runtime
    Uninitialized --> Closing: 放弃构造
    Closing --> Closed: 停止消费者并释放自有资源
    Closing --> CloseBlocked: 仍有租约或关闭失败
    CloseBlocked --> Closing: 依真实状态协调
    Closed --> [*]
```

| 状态 | 进入条件 / 数据 | 退出条件 | 当前证据 |
| --- | --- | --- | --- |
| Uninitialized | 显式新 owner，尚无初始化成功资格 | 有效配置或关闭 | Qimei 局部 cold 合同成立 [Q] |
| Configured | 版本、UIN、配置及 owner 身份明确 | 完成本地依赖或真实失败 | 局部配置模型；整体待验收 |
| LocalReady | 完整本方请求输入与生命周期可用 | 合法会话和入口就绪 | a7本地137→codec→同owner SIGN及返回级close局部达成；算法未证 [L7] |
| Active | 当前会话可用且 runtime/epoch 有效 | 正常运行、失败或关闭 | fresh a2 已真实匹配回包 SSO0／SDK1003，见文首；该历史未证明完整 SIGN／材料成功交易 Normal a5已证一条真实Establish mode0安装发布→同runtime SIGN消费；不外推其他业务／会话分支[NORMAL-VERTICAL]。 |
| Failed | 保留原错误、阶段和可恢复性 | 合法恢复或关闭 | key25 真实失败及恢复一例 [D]；fresh a2 正常completion为sdk_status1003，无安装 |
| Closing | 禁止新任务，处理已有消费者和租约 | 资源回收或明确 CloseBlocked | a7 owner及4资源close正常返回；逐handle未知 [L7]；fresh a2 正常finally无报告债务，launcher另清Own conhost |
| Closed | 所有自有资源、任务均退出 | 终态；新工作需新 owner | a7返回级close及进程退出成立；完整B仍未证明 [L7]；fresh a2两进程wait0／jobempty／5监控句柄关闭，非逐Native handle验证 Normal a5正常completion路径Source17／18及OS回收通过；a4异常路径failed close保留，非全域CLOSED[NORMAL-VERTICAL]。 |
| CloseBlocked | 资源仍被使用或清理失败 | 核实后继续清理 | 不得伪报 CLOSED |

目标安全不变量：身份不得跨 runtime 拼接；关闭后不得发布材料或继续消费。
请求取消须按该请求阶段及副作用契约处理，区分已发送、已回包、已安装、未开始；
取消请求不要求关闭整个 runtime，不能把未知副作用改写为成功。
关闭失败须保留仍被租约依赖的资源；这些是待验收约束，非全局已验证结论。

## 4. 材料 B 与 SIGN 生命周期（目标契约）

```mermaid
flowchart TD
    Input[本地请求输入准备] --> Request[真实本方SDK请求]
    Request --> Reply[真实回包]
    Notify[来源合法的真实通知材料] --> Parse
    Reply --> Parse[校验与解析]
    Parse --> Install[安装到有效runtime owner]
    Install --> Publish[发布新材料及更新身份]
    Publish --> Select[后续SIGN按真实分支选材]
    Old[仍有效的旧材料] --> Select
    Select --> Consume[同runtime SIGN实际读取新材料]
    Consume --> Done[该链业务验收成立]
    Publish --> Refresh[到期或真实刷新条件]
    Refresh --> Request
    Parse --> Failure[失败：保留原因及旧状态语义]
    Request --> Failure
    Refresh --> Failure
    Failure --> Boundary[无合法恢复依据时停止]
    Cancel[取消请求] --> RequestState[按请求阶段及副作用契约处理，核实在途状态]
    Close[关闭runtime] --> Quiesce[停止新增与异步发布，核实在途状态]
    Quiesce --> Release[按所有权清理或报告关闭阻塞]
```

| 材料状态 | 进入条件 | 退出条件 / 数据 | 当前证据 |
| --- | --- | --- | --- |
| InputPrepared | 真实本方输入完整 | 编码并经所需 SIGN 发请求 | 本次同owner binder/SIGN/frame一次sendall，command/body/SIGN3/sourcefresh字段逐bytes匹配；a7原无网络证据保持原作用域 [L7][BR1]；fresh a2真实137／body7950B／frame8426B，解密command/body与original及field24三SIGNbytes匹配，见文首 |
| RequestPending | 适用的合法传输 context、完整载荷、真实发送 | 真实响应或明确失败 | 一次发送并收到首143B响应；SDK错误1003，不是正常材料交易成功 [BR1]；fresh a2完整帧经正常carrier exchange发送并取得匹配143B回复，SSO0／SDK1003 |
| ReplyReceived / NotificationReceived | 真实请求关联响应或来源合法通知材料成立 | 直接校验、解析或拒绝 | raw reply的wireseq/cmd匹配；20B extension源接受未知，payload服务错误1003，无材料密文；通知路径未证明 [BR1]；fresh a2解码前保存143B raw reply，version12／encryption2／wireseq／cmd匹配、SSO0，正常completion为sdk_status1003；通知路径未证 |
| Parsed | 格式和业务条件满足 | 安装到正确 owner | Normal a5原回包经认证、材料验签及原device callback业务解析，receipt均true；仅该mode0链[NORMAL-VERTICAL]。 |
| Installed | 新材料写入当前有效 owner | 发布并可供选材 | Normal a5原owner的SDK/getToken cache timestamp／value／bound实际写入，回复前cache空；不等同Qimei或全部Token[NORMAL-VERTICAL]。 |
| Published | 更新对实际消费者可见 | 后续 SIGN 真实选中 | Normal a5原response-token publication返回1次，与实际cache写入及后续选材共同构成证据；非单凭queue/cache写入[NORMAL-VERTICAL]。 |
| Consumed | 同一有效 runtime 后续 SIGN 读取新材料 | 记录因果证据，完成该链 | Normal a5同runtime第二SIGN选中新cache，material／extra SHA及digest因果比较通过，独立核心验收PASS；其余分支未证[NORMAL-VERTICAL]。 |
| RefreshPending | 真实刷新条件、有效 owner | 更新成功或真实失败 | warm 行为与失败分支待全链验收 自然warm a1已证backoff skip后同材料下一SIGN保留，未发生warm请求／回复更新；过期刷新成功及失败／空值真实分支仍未证[WARM-REFRESH]。 |
| Failed / Cancelled | 原因及在途副作用可诊断 | 仅按合法契约恢复 / 关闭 | fresh a2 SDK1003原因UNKNOWN，cache前后真实空bytes、无安装／发布／followup；partial接口已CODE完成，不用默认值伪装成功；取消全域待验收 a4异常completion／failed close债务保留；a5正常成功不覆盖失败unwind／取消全域。 failure-close a2补证一条受控pre-callback真实Owner Source清理，Normal queue1及取消全域仍未验收。 |

SIGN 既是 SDK 交易的前置依赖，也是新材料的后续消费者；不能循环假定二者已成功。
本地设备值、17B、Qimei、SDK metadata/token、protocolTokenHex 是不同数据来源。
关系未证时不得等同，不能用其中一种填补另一种缺口。
刷新失败或空值是否保留旧材料须逐类遵循已核对契约，不能套一个全局兜底。

## 5. 当前已知进度与边界

### 本方本地输入

- `fc79bb8` 的 own cold 17B producer 使用真实 OS、12×4 RNG、6 次 steady 及实际容器地址。
  独立观测重算一致，资源归零 [M]；它是本地加密输入，不是服务器新材料。
  不得拼接不同 PID 捕获来声称 sameRuntime。
- `9af1040` 的 key25 本方 producer 实际使用 494 对象名、1 display 及已有 CAPI method6。
  完整 value/checkpoint 的独立数据流重算一致 [D]；原 QQProtect 与原文件未改。
- key25 a1 因错误 `_rand_s` 真实失败并留下 0B checkpoint；修为 canonical `rand_s` 后，
  a2 在同 root 恢复为有效 1028B，未删状态或另造 cold [D]。
  RESULT 的初始 offline not_run 字段不替代随后 DATAFLOW 的独立重算结果。
- CAPI method5 创建/null DACL 未授权、未 actual；profile fallback 未 actual。
  不得把权限拒绝吞为普通失败后强行走 fallback。

### 同owner共享设备值

- `owner.get_own_device_value() -> bytes` 经 WindowsSigner 原 `_operation`、PrimarySigner `public_call`
  调用 `caller_device_value(runtime)`，返回 owning bytes；它与正常 SIGN 使用同一 SLOT6751838 cached_value/1BE77F0。
  业务collector必须使用该getter返回值作为record25输入，不把provider d/token当设备值，也不注入factory缓存。
- actual a2 standalone producer 返回success并不证明其结果已发布到owner singleton；standalone own-state与owner client根不同，
  时间与rand_s header也可不同。当前结论是共享未绑定、可能不同，未观察到实际mismatch；既有独立producer算法证据仍有效。
  薄getter在a3已返回；a5返回137但SIGN未完成。Native819未覆盖输入仍保留Boundary，不绕guard。
- 存储仍沿用owner factory的显式DirectoryCheckpointStorage root；实际运行须绑定已有可信ownG root并保持
  `allow_capi_creation=False`。既有API允许显式opt-in，路径校验并非全局G盘限制；getter未增改该政策。
  既有WindowsCapiObservations在禁创建时拒绝0x68/GenKey及安全描述符/ACL/SetProvParam创建路径。

### Qimei 与 SDK 缓存

- `99611c` 的 QimeiGetterOwner 显式 UNINITIALIZED：ready0、module0、70B cache 零。
  get 合法 empty，不入 DLL、不 auto-init；不是原 QQ 正常 startup 或已初始化 a2 [Q]。
- fresh SDK config58 的源 constructor 独立零写；非空才 copy，empty 不清 warm 旧值。
  共享 SDK records27/28/89 已接入，3 pure PASS；不是完整 Qimei 或真实服务器接受 [Q]。
- initialized b的fresh Own实现取同main.record1、最多36B/NUL，flag12从同identity1.record1取aux32；合法NEW非空field2支持，empty690A5与restore仍Boundary。
  该句历史fixture边界由本次 vertical a5 的实际同runtime getter/config→SDK key28→SIGN正例补充；restored/initialized启动仍待验证 [Q]。
- 全新 SDK metadata cache pair24 由真实源 ctor 清空；成功解析且 token 非空才更新。
  失败或 empty 不清 warm metadata；它不等同 Qimei、17B 或 protocolTokenHex [S]。
- normal SDK status0 可能更新 channel raw168；SIGN cache6751858 则由 getToken 的 BDCAD0／worker_response 安装。heartbeat 成功、completion DTO 或离线注入均不能证明该 cache 安装及同 runtime 后续正常 SIGN 消费。

### M／W、heartbeat 与 normal transport（SDK核心链已有a5实际正例，通知广度仍未完成）

M／W 部分实现起于 HEAD `98261c9`，初始化／直接关闭增量基线为 `22d8458`，device-drain a1／a2／B after a3 实测基线为 `e52461f`，A R2 冻结候选基于 `05e21`，当前 WLAN／data域修复候选基于 `0530`；已有 feature4 通知／Source once、七 factory、M／W 线程启动与队列、task／callback clone-release；只实现 Est 的9B空任务 String 与 descriptor record 投影，另六 execute 显式 unsupported。heartbeat／taskReport／taskAck codec 已按 Source String **APPEND** 语义接入，report records 为 field10；这些是代码候选，不证明完整 Native CRT／scheduler birth 或完整业务执行；Source 输入见 [M／W 契约](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/MW-SOURCE-CONTRACTS-20261129.md) 与 [codec／释放规则](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/MW-HEARTBEAT-CODEC-20261129.md)。[MW]

normal transport已有真实 `construct_receiver`、pending快照排队及同owner prepare→`sign_result`→SourceCold12→显式carrier→原 `owner.complete_request` 主体。当前三模块增量补入有限device sending-owner准入：原device consume／dispatch／send链、checkpoint后batch／grant／park及原pending／callback backing重验，Normal enqueue传原owner；heartbeat、旧pump receipt及dispatch语义保留，不能再称仅支持heartbeat或device admission尚未实现。R0局部36项MODEL（device negative／checkpoint6＋heartbeat28＋adapter2）保留历史；R1修复Region.data对象identity binding，7项局部MODEL含六类等长同Region换backing反例通过、获限定独审批准，不把旧36重标当前整体pass。getToken正常路线仍是startup mode2→BD6170→BDCA30→BDCAD0；**该段候选当时未覆盖上述真实整链；后续Normal a5已取得原device pending→同owner SIGN／exchange／verified completion／SDK安装发布→下一SIGN消费的限定正例[NORMAL-VERTICAL]，不追认旧MODEL为actual，也不覆盖其余六execute与合法通知来源**。generic RAM没有使用新准入；one-shot脚本只保存callback并最终close，不能跨run拼同runtime闭环。现有Normal step可复用，但仍需真实准入正例、显式carrier及保持同owner，未新增驻留框架。[MW][BUSINESS]

上一交付的检查按各自输入范围保留：codec22 MODEL 及本段其余原行为检查／独审按六文件规范化内容、AST 与含行表编译 code 等价证据复用（仅物理 EOL／授权 EOF 修整，原检查 hash 属原字节）；线程16项（原14＋新增2）MODEL／Host Python 线程检查通过，kernel ports／scheduler birth 仍为 MODEL；adapter4项局部真实 receiver／线程 guard／close 检查通过，但未构造 actual pending。core 自有12项 component MODEL、2项 image birth 检查通过；最终 EOL 绑定后的 manifest54模块隔离 import-only load 通过，没有创建业务 owner。它们均不证明完整 public notify→实际 W pending→离线 carrier→原 completion；该链及其 SDK／wire sequence、status failure、late／duplicate／pending-close 仍 **NOT_RUN**。初版独审 `changes_requested` 的 P1 历史保留：resident `MaterialStateScope` 方法未随 wait 执行域交接，会用 M 的旧 closure 拒绝 W／Main。修复已在 `primary_windows_threads.py` 的 save／enter／restore 保真交接实例 hook／ABSENT，新增真实 scope 检查覆盖 M wait→W scope→Main scope→恢复 M 原 closure／close，获限定增量独审批准；Main 调用只到既有未授权 guard，未证明正常 SIGN。device-drain a1／a2 历史输入 manifest SHA256 为 `e7bc979ac24edafb68961908b557203a700d15ac566430fcefbc4c9327bcee32`，该版 close-quiesce 修复绑定见 [INIT] 的 `own-close-manifest-bind-20261129/{RESULT.md,PINS.json}`，其54模块 import-only 检查通过；本轮 B 修复与 after a3 的新绑定见下文 [DRAIN]；上一交付 EOL 字节绑定仍见 [MW] 的 `mechanical-eol-20261129/PRODUCTION-PINS-EOL.json`；初版 pins／原 `changes_requested` 仍保留历史，不资格化本次修复。[MW]

失败不抹除：旧 CAPI 7个 test methods 中1个 method 的2个 client subcases **FAIL**，停在 sdk-table-init admission；现已在原 `98261c9` 的独立 Git blob 快照上用原 PYTHONPATH unittest 入口实际运行同一 method／3 cases（16.556s），两子项同因 **FAIL**、generate_false **PASS**，故两失败已在 baseline 复现；不证明全 Current 正确或已覆盖目标 CAPI 故障。baseline 独立 manifest-loader 另报 Source pin 不符 **ERROR**，未修 baseline；该 loader 失败不替代已运行的原 unittest 结果。1个更新 feature4 预期的旧 pipeline test 在更早 fingerprint／pre-Main provider caller guard **ERROR**，未达新断言。早先完整离线 fixture 两次尝试分别停于该 pre-Main guard，以及 shared fixture 整体 Mock 真实 `DeviceFactory` 所致 source-binding guard；生产 `DeviceFactory.windows`／`bind_source` 本已实现，当时有界查找未发现完整离线正常 Owner fixture。该历史失败不再意味着生产初始化是否可达仍未知；未删 guard、伪造 owner 或借 cold137 provenance。[MW][INIT]

修复前 a1／a2 两次真实 OS 端口／真实 DeviceFactory 的 public open→`initialize_provider` 均 **RETURNED**，使用隔离 G 自有 storage，无 SDK／global key 创建，SIGN calls0。设备缓存76B、本方 checkpoint1028B；该设备缓存绝非 SIGN cache6751858。两次均17个 cleanup stages 全 completed、两个线程 joined／handle closed、bridges unloaded、CRT／observer／文件 debt0，进程自然 exit0／reaped，资源0；owner.close RETURNED 与完整异步 Source 成功分开：关闭放行 bootstrap 后为 **host_failed**，不能称完整 bootstrap 成功。[INIT]

真实 a2 异常与 Source 顺序核定：`prepare_close` 先 `_closing=True`，再 quiesce 放 bootstrap gate；随后 `_wake_condition` blanket 拒绝 closing。Parent 异常遗留 queue／全局 logger locks，可解释 secondary checkpoint 拒绝；`phase=start_lock` 不证明 child 仍持该 lifecycle lock，未证明独立 startup-transfer 缺陷。最小 Host close-quiesce try/finally 窗口修复已获限定独审批准，3项窄 MODEL／4个负向边界检查通过；仅原 qualified Source wake 可通过，其他 guards／无 Source CV waiter 语义不变，未扩展 Native CV。

修后 a3 对最终绑定候选实际运行一次本方初始化→直接关闭，construction／init／close 均 **RETURNED**，约4.8s自然 exit0／reaped。service.first_failure 为 null；bootstrap returned、secondary retired，均 source_completed=true／exit0；捕获的 host exception／native launch failure／dispatch failure 均 null，原 closing wake 与 checkpoint 异常未出现，未手工清 error。两个线程 joined／handle closed、17项清理 completed、bridges unloaded、CRT closed／file debt0，资源0。condition wake 走原 `serialized_no_source_CV_waiter` 分支，未调用或冒称 Native kernel CV。未 drain／pump／receiver／SDK／SIGN（calls0）；此结果仅验证这条本方初始化＋直接关闭，不证明 Native QQ 绑定、normal pending／BDCAD0、材料更新或完整 SIGN。[INIT]

随后 device-drain a1／a2-live 在真实初始化及 generic RAM receiver 接线通过后，各实际调用一次原 `owner.drain`。a1 真等10.642s失败，close 又等10.010s失败并保留 CRT／bridge／未 join 线程债务，子进程0xC0000005退出／reaped。a2 保持默认 timeout10000ms，drain 10.509s仍失败；8秒 dump 与失败时 stack 都在本地 WMI.Next，之后仅观察同一原 row／event，总42.086s才到真实 host_failed／checkpoint，错误为 `primary_device_adapter_details.py:97` 的 UnknownMemory。没有新 drain／resume／ticket／SDK／SIGN；RAM send callback_count0、pending=false，临时 request crypto 是否执行 **UNKNOWN**。正常 drain **已尝试但在 pending 前失败**，不证明 WMI／同步缺陷。[DRAIN]

a2 随后一次 close 的两个线程均 joined／handle closed，但 guest callback seq47／RVA1BEA4E0 释放全局 adapter cache72B node 经 upper B75029 时，以 `CustomDomainUnsupported: unproved upper free ownership transfer` 失败；CRT／bridge 债务保留，Source 为 cleanup_failed。子进程0xC000001D退出／reaped；两次 native first fault 均 **UNKNOWN**，不归因于 DLL 或收尾，Application／WER 查询0 event不证明未崩溃。supervisor 资源0与进程已回收不等于 Source clean close，sign calls0／无新 SDK 发送。[DRAIN]

固定 Source 已实核实际二进制与 Ghidra 的 wrapper full SHA256 一致：2E24240 固定读取 Address8 并输出16个 hex，3E97020 前端调用 HeapAlloc flags0／不清零。早先 sparse API known-mask 仅证 Length6，Address[6]／偏移0x19E 的未知位置为当时推导、非现场 locals；未缩成6、补0或切 independent Windows。A 当前 R2 已接本方 caller 的同一物理 buffer：有限 scope 绑定实际 malloc／free callee、phase、runtime／memory／frame／thread，GetProcessHeap→HeapAlloc flags0取得 prestate；两次 GetAdaptersInfo 使用原 block，111 分支按 Source 先 free 再按更新 DWORD 重分配，每次 API 返回读取同 block 完整 poststate后再应用原 sparse mask／relocations，仍消费8字节。不把本方 API／flags 对应外推为 QQ 历史 heap 或完整 CRT／startup Native 证明。[DRAIN][APHYS]

A 的初版独审 P1 及旧20项 MODEL 仅绑定 R0，不能标成 R2 整体 pass。R1 已修正为进入 native free 前设置不可重试状态、已知 BOOL 结果先于可能失败的日志记录提交，未知 outcome 保留原错和债务；R2 精确沿实际 worker→WMI→SystemRecords→hardware 包装链，仅对原 WindowsSystemRecordObservations 类型使用 `_fallback`，其余沿公开 fallback，不作任意私有属性遍历。当前 R2 获限定独审批准，8项 focused MODEL 用真实包装类执行 capture 分配／两次 query／free、tail／relocation 与 R1异常窗口检查；OS 操作明确 fake，不充作真实 Windows 或全链行为证据。[APHYS]

另一清理缺口已有 Source 配对：1BE8960 以 B75000 分配72B node、发布 global tree，并注册1BEA4E0→1BED730→B75029 析构。B 修复已获限定独审批准：仅对新建并成功发布的 flags3 全局 node，在既有 Region 绑定 immutable metadata，保留 allocation thread／epoch、原析构调用次序和全部实际 guards，不另建 registry。6项新 MODEL＋6项原相关检查通过；这些检查明确替换 Windows boundary 类型／close.valid，不能当作 genuine Windows 所有权证据，也不外推任意线程／epoch 可释放。[DRAIN]

B 真实 after 为 device-drain a3，执行最终246b…1718e脚本一次，早先55d候选 **NOT_RUN**。默认 timeout10000ms 的 drain 10.532s **FAILED** 保留，同一 ticket 总40.424s后仍为原 Address UnknownMemory；无第二次 drain／resume／ticket。随后 close **RETURNED**，17项清理全 completed，含 guest_callbacks／allocator_storage；12项实际生命周期检查均 true、has_debt=false：双线程 joined／handle closed、CRT closed、双 bridge unloaded、physical／CRT domains、文件与 lookup debt0。旧 upper-free `CustomDomainUnsupported` 未再出现；没有独立逐 pointer free 日志，不补造释放回执。子进程自然 exit1 保留业务失败、EXITED_REAPED／父进程句柄关闭，无强制 terminate，本次未出现此前两种 native 异常退出码，资源0；不反推旧 native first fault。RAM send callback0／pending=false／sign0／无 SDK，此 genuine 结果仅证明限定业务故障后的 Source 关闭完成，不证明材料业务或 Native QQ 绑定。[DRAIN]

A 的旧 a4／R1 实测仍因 Address UnknownMemory 失败，physical observer count0、slot 为 UNKNOWN；Source close 17阶段／12项旧生命周期检查通过后，父进程仍 explicit terminate／reap。该失败既不是已测得 HeapFree 失败，也不是完整 physical clean close，原失败／UNKNOWN 阶段保留。[APHYS]

A R2 的真实 a5 仅执行一次最终 f78c9034…948b1 脚本：默认10s drain 仍 **FAILED**，同一 ticket 后续进入 WLAN，首 worker 错误变为 `PrimarySemanticUnavailable: device WLAN path requires actual nondefault printf/locale semantics`（`primary_device_refresh.py:102 _load_wlan`／cold capture_snapshot414），旧 Address UnknownMemory 未再出现。原 observer 实际保留1个，真实 flags0 HeapAlloc704／4928各1次、两次 Source HeapFree=True／error0、host_free_locale=True；最终 physical slot absent／debt=false、observer／backend closed，native handles／locales／libraries／source refs0。此为本方同物理输入路径的有界消费证据，无逐字节 read receipt 或 QQ 历史 heap 身份证明。close **RETURNED**、17项清理 completed／13项实际生命周期检查均通过；双线程 joined／handle closed、CRT／双 bridge／文件等记录债务0。子进程自然 exit1 保留业务失败、EXITED_REAPED／父句柄关闭，无 AV／强制 terminate／提前 debt handoff，资源0。RAM callback0／pending=false／sign0，无 SDK 网络，材料正例仍0。[APHYS]

WLAN 固定 Source 仍绑定 wrapper SHA63112…a5f0：固定 UTF16 `%s\Wlanapi.dll`、capacity260，默认 modifier 的 `%s` 宽度由 options&4 决定（4／24 wide，0 narrow）；wide 分支按16-bit units复制／计数，不作 locale转换，非零 options／locale globals 不是原生 blanket 拒绝条件。原 Own OR24仍是 MODEL projection，不冒称 Native 启动值。当前两个 Source 模块共享读取实际 context 的固定投影；backend 只保留自己的最后成功 GetSystemDirectoryW 查询、每次新查询先清旧值，Load 分支才传 context keyword并严格比对路径。wide4／24及既有0／default-locale narrow ASCII域受支持，overflow／其他未证明分支显式 unsupported；flags808及 module／export生命周期约束不变。WLAN／filetime10项 focused MODEL通过，OS调用明确 fake，非 genuine。[WLAN]

WLAN 扩展 collector20项执行曾有 **1 FAIL＋3 ERROR**：4个正式 CompleteCollection用例尚未到 WLAN，即因上一 B 无条件要求 Windows publication接口而破坏 production `_StringStorage`；这是产品回归，不能改称 test fake。现已真实修正 `primary_device_adapters` 的 Windows issuer 域限制，data域保留原 alloc／free，不改 `_StringStorage`、不加 noop；Windows域仍调用原 publisher并保留跨线程／epoch／owner／registrar／region等严格校验。修复限定独审批准，23项相关 MODEL通过（collector10含原4失败、cache7含严格negative、provider2、tree4）；Windows正例仍为 synthetic，不重标原失败或充作 genuine 所有权证明。[WLAN]

真实 a6 仅执行一次最终369e…e855脚本。Own before-drain／eligible-checkpoint after的 options均0x24、locale selector均0，是本轮新观察，不追认 a5或Native QQ。旧 WLAN printf guard未再出现；两次原 Source GetSystemDirectoryW成功，其后 LoadLibraryExW在原0x808 flags下各返回0／error1114，未由 Agent重试／改flags，实际分支证明 WLAN client／nativecall **NOT_CREATED／N/A**。默认10s drain 10.630s仍 **FAILED**，同一 ticket后续首worker错误为 `InputError: system record API is outside its fixed read-only source contract: RegOpenKeyExA`，从 provenance.delete_registry／_open_registry进入 SystemRecords._validate／port_validate后拒绝，尚未 Native Reg调用；函数名 delete_registry不证明 OS实际读取或删除。[WLAN]

a6 close **RETURNED**，17项cleanup completed／15项实际状态检查均通过；原硬件physical slot已释放，SystemRecords observer／backend closed，module／exports／libraries／registry keys／SID／power及记录heap债务0，双线程 joined／handle closed、CRT／双bridge释放。子进程自然 exit1保留业务失败、EXITED_REAPED／监督句柄关闭，无AV／terminate／debt handoff，资源0；checkpoint不变。RAM callback0／pending=false／sign0／材料正例0，无SDK网络。a6实际停点仍为 Native调用前的 RegOpenKeyExA验证拒绝；后续静态核验已确认这是QQProtect持久修改授权边界，不是缺一个普通只读RegOpenA实现，该拒绝属于当时未授权阶段；后续本Goal已取得exact键值授权并有a7／a8实测，见下文。[WLAN][REG-AUTH][CACHE]

当前Own refresh→collect_identifiers无条件调用 provenance.delete_registry。固定Source 2E26140正常入口构造 HKCU（FFFFFFFF80000001）／`SOFTWARE\Tencent\QQProtect`／`installStatus` 后调用35F41F0，早于三次persistence读取和required-field检查；helper实际以 RegOpenKeyExA(root,key,0,2)打开，成功则 RegDeleteValueA(handle,installStatus)后close，delete失败也close、open失败log返回，caller不检查bool。这不是“缺标识才删除”。后续Own还有三读installFlag（mask0x20019），缺标识可达Create／Set installFlag（mask0x20006／type1）；随后固定四目标静态核验已闭合具体参数／正常路径guard及Own对应：标识不全才进入fresh；+558必须非空，+5E8已有值跳过Registry写，否则派生／装入+5E8后条件Create／Set固定installFlag，caller不查返回。实际OS读值／分支结果、完整派生算术和异常／并发路径不由此补证；该静态证明不是Native OS执行。旧r54／r56明示 original_native_cpu_execution=false，属受控原指令／Windows API fixture，非真实OS修改证据。[REG-AUTH]

既有 WindowsProtectionRegistryObservations专用adapter的静态scope已获限定审查，**不是启用授权**：explicit True在caller／worker两条链都先于SystemRecords，一并允许exact HKCU\SOFTWARE\Tencent\QQProtect上的read installFlag≤256B、delete installStatus，以及CreateKey／Set installFlag为REG_SZ、NUL结尾1..1MiB；单一开关不能分别启用三类动作。exact key／value／mask／runtime／process／thread／handle校验保留，无service-control／delete-key／security-descriptor API，但不能由此推断这些值对保护功能的作用。必要日志保存授权本身不覆盖共享registry修改；其后用户已为THIS GOAL另行明确同意上述exact键值readFlag／deleteStatus／conditional CreateSetFlag，a7／a8按该许可启用，不扩大到其他key／value／service／SD。授权存在不等于删除或写入成功，无需另造guard或registry设计。[REG-AUTH]

2026-11-29 18:27:48 UTC的独立只读Registry64盘点记录key存在、installStatus缺失、installFlag存在且kind=String，整个exact key的282B export仅存私有证据，不写值或.reg内容入Git；此历史快照不保证未来状态，也不是当时Source mask2实际返回证据；后续a7／a8结果另记。精确QQProtect许可现已取得，未用隔离hive替代Goal。[REG-AUTH]

a7在用户exact scope许可及Root单次GO下实际执行：Open LSTATUS0、Delete LSTATUS2（值不存在，非合成成功）；真实失败日志遇bare `%ld` gate，正常Source Close续段中断，既有host cleanup Close0。原10s drain失败保留，17项cleanup／16项state检查全通过、自然exit1／reaped，无Query／Create／Set。随后logger仅放行无flags／width／precision的单l decimal `%ld`，4项focused MODEL通过；精确30B渲染属于MODEL，不是实际emit证明，Win64 signed32与其他format guards保留。[CACHE]

a8原执行者整理最终报告时因DailyQuota503退出，2026-11-30由恢复者核对10项落盘原证据hash后生成恢复报告，未重跑且不冒充原执行者。实际Open0／Delete2／正常Source Close0、host_cleanup=[]；独立LastError1114是旧loader快照，不是Registry LSTATUS2。未观察到Query／Create／Set，a7／a8 Registry Source均无成功Delete／Set记录。被动logger65事件、logger.output0／stdout stderr空，不能声称实emit30B。原drain10s **FAILED**，后续worker错误为cache default CRT formatting state；Own before／after options24／locale0为同次原执行的前后快照，不是guard-local或Native QQ采样。close17项cleanup／16state全true、has_debt=false，自然child exit1／reaped／监督句柄关闭，无AV／强回收；callback0／pending=false，独立sign整数字段未存，不补写a8实测sign0。父完成时间等缺口按恢复报告UNKNOWN，不借a7补齐。[CACHE]

当前cache路径Source为SHGetFolderPathW APPDATA/CURRENT、固定UTF16 `%s\Tencent\libsdk\` 再追加Seconfig.dat。其secure/count外层wrapper与WLAN不同；仅成功fit域可复用common parser的宽%s options&4选择和16-bit复制／计数，旧r55的CPUfalse／Unicorn OS fixture不升级为真实API。已静止的formatter候选读取实际options／locale／固定format，支持4／24宽分支及原0语义、明确拒绝未证overflow／error effects，5项focused MODEL证据按原范围保留；后续a9真实Source-W读取见下文。现有ANSI checkpoint及G OwnStores不等价。当前Source-W cache／ACP／Sleep实现候选已冻结，限定独审批准；19项focused MODEL贯穿原Source SHFolder→shared cache projection→ACP→WIO及top thread→files→worker Sleep，无手工塞scope，但OS／serialization／logger／client lease等边界仍fake。大SleepLease首项300s为 **TIMEOUT_NOT_COVERED**，原任务进程已结束，不计pass；这不抵消独立19项focused结果，也不证明genuine Windows或完整client集成。[CACHE][CWIO]

公开接口 `open_windows_signer(..., allow_source_cache_write=False)` 将独立bool传到caller／worker文件服务。scope只由本次原cache调用链的SHGetFolderPathW结果、实际context／固定filename派生，限定该APPDATA下Tencent/libsdk目录和Seconfig.dat，普通provider查询不发行cache scope，不扩ANSI旧路径权限或重定向到G OwnStores。默认在CreateDirectoryW／CREATE_ALWAYS写open／WriteFile／Flush前抛明确未授权异常，不合成Win32失败；只有对exact目录／文件的显式写授权后才能启用。actual counts／EOF／short IO保留，失败／未知Close只尝试一次并保留债务，阻止clean teardown。CREATE_ALWAYS打开即截断，短写／失败可留partial；无atomic／rollback承诺、不自动restore，Source异常不冒作正常Source Close。并发替换祖先路径不支持，不扩建全FS防护系统；secure/count wrapper的4／24宽域仅支持成功fit，overflow等未证分支仍explicit unsupported。[CWIO]

当前cache只读盘点由.NET ApplicationData定位（非a8同次Source API）：exact Tencent/libsdk/Seconfig.dat为260B regular，父链无reparse。首次Copy因NoClobber非支持参数在绑定时失败，未作复制；Root单轮更正参数后已成功复制到私有G，源／备份SHA均a910fb3c…8a87b，未写原cache，不公开用户名路径或内容。Source读取入口本身可能mkdir／缺文件时写，flush的CREATE_ALWAYS可截断覆写现有文件；**公开开关默认False；用户现已为THIS GOAL另行明确授权exact `%APPDATA%\Tencent\libsdk\Seconfig.dat` 创建／截断覆写及必要目录，QQProtect两值许可持续**，不是从registry许可推导文件权限。a9起真实Source-W已读取该文件；已记录调用无mkdir／Write／Flush、前后bytes相同，不能把相同bytes当作无调用证明或MD5／解析接受。未手工写回／restore，SDK网络仍关闭；默认未启用时仍在Native前明确拒绝，不伪造Win32失败。缓存formatter和备份不等于材料进度。[CACHE]

a8 logger候选的历史绑定manifest SHA256为 `0e2ee6756388a72717af6fc4acd43c5ffd7861b7303ddfd000bb3db68873502e`，sidecar及logger／test指纹见 [CACHE]；当时 `load_core` 全542项raw完整性通过、未执行protected module。cache formatter／WIO的24fb6b历史绑定见 [CWIO]；ownership／device transport R1的ecdbb历史绑定见 [BUSINESS]；PID R1／completed-options当时集成manifest为 `548203e538e724996a22273b06259da467486922fb414274c54075e41265dc99`，sidecar及3个Source／3个test候选指纹见 [PID-OPTIONS] 的manifest-binding-a1，`load_core` 全542项raw完整性通过、未执行protected module。该绑定不证明transport行为或材料验收，logger／WIO旧实际结果仍各归原输入。WLAN／data域a6的9ac438、A R2／a5的39d7及B a3的560638分别按 [WLAN]／[APHYS]／[DRAIN] 保留。三条窄 `-text` 仓库字节合同及既有attributes未在本文同步中变更；未重跑loader／checkout检查，Git交付状态另由交付记录保存。[CACHE] request CAPI当时增量manifest为 `0f4ed16f9bfc14c69c681f7e302b1225e03a40a3a9efa77bb420fee96ac355aa`，sidecar为 `c29b9e5509da7c3cd545d54050c10446ff7afb3ef71c8ceef7518aecbb4f336e`；原load_core全542项raw PASS仅证明完整性，不是业务验收。[DEVICE-CAPI] 有限device编码程序当时增量manifest为 `d611359189894eb427d63d2bf39d47062a5d265695ba345a1b5c39ab8b390faa`，sidecar为 `f836879efcce119555a16a840114dd7bf3512b525800593d3945e8c27e58c80a`；load_core全542项raw PASS仅属完整性。[DEVICE-PROGRAM] 当前pending payload lifetime增量manifest为 `e80f6b79b96735f92508a8acb4b1f82a11d271c76a27310196e3ccf15b9b0989`，sidecar为 `d4fe9111cf36d91dbfe136f770a60bf87312572008534a1c4667a67b9dc82ad0`；load_core全542项raw PASS仅属完整性，非业务验收。[PENDING-LIFETIME]

同期业务增量：a9已在用户exact缓存权限与Root单次GO下实际读取原260B文件，ReadFile实际16＋244／正常Close1，无mkdir／Write／Flush记录，前后copy逐bytes一致；runtime MD5／XML／digest接受仍UNKNOWN。随后失败位于generate_material的FILETIME固定 `%llX` 材料主体，非可跳过的日志。共享formatter gate现仅增bare `%llX`，6项focused MODEL含production generate_material完整受控vector，clock／random／conversion边界明确MODEL；真实a10已越过此gate，QQProtect又有Query installFlag0／正常Close0、无Create／Set，后续发生WMI错误claim UTF8。[BUSINESS]

WMI修复只把CP0纳入原接收域，不改`_take`严格校验；8项MODEL经真实Source produce／Caller四阶段路由，限单field＋version受控schema，不是genuine完整records。a11旧conversion错误未再现，但先发生snapshot错误free-family，close又在独立BEE430 record-tree析构失败；Source close FAILED，creator CRT／bridge等债务保留，父explicit terminate／reap，非a12的自然关闭。a11被拒pointer／alias未capture仍UNKNOWN；adapter dtor seq47已completed，失败的是record seq46／BEE430，不能写成adapter metadata串用。[BUSINESS]

snapshot局部修复恢复70个String槽中long payload的Source upper B75029删除（r51为69 CALL＋最后tail），13项MODEL执行真copy／long增长、CUSTOM／CRT、末field／data域和negative，不放宽lower free guard。record-tree生命周期另以原global6751D98成功新long payload绑定不可变metadata，原BEE430 ExitRecord／creator close lease／issuer／epoch／Region backing／native pin在upper与CUSTOM双层重验；adapter72B范围不扩，data／transient不获跨线程权限。27项相关MODEL／末5项focused和限定独审按原输入保留，Windows正例用synthetic边界，非Native正例。[BUSINESS]

a12单次真实运行仍用original generic RAM，原default10s drain **FAILED** 保留；同ticket后续在record cipher stage0进程查询经ecrypt native-call→worker_device→rawCore的creator Caller时，以 `InputError: Windows caller provider requires its live owning process and thread` 失败。该a12具体断点为GetCurrentProcessId的caller线程域接线，后续PID R1候选及a13结果另记。a11两旧ownership错误未再现；close **RETURNED**，17项cleanup／17项实际state全true，guest_callbacks／allocator_storage完成，原cache／HKEY／heap／SystemRecords／CRT／bridges／双线程／files债务释放。子进程自然exit1保留业务失败、EXITED_REAPED／监督句柄关闭，无AV／terminate／handoff，资源0。callback0／pending=false／sign0／材料正例0，无SDK网络；cache16＋244读取和同路径／前后字节证据仍不等于MD5／parse接受。此为原生产链局部进展及关闭证据，未实际使用device准入候选或证明后续transport闭环。[BUSINESS]

PID初R0只在不对应实际device callback的SecondaryOwner域取得MODEL结果，原独审P1及旧证据保留。R1改用原task6751C58／nullcontext→run_mode2_batch→device_request_call创建的exact _DeviceRequestOwner，再调用原service／scope／owner.valid与2DE942F GetCurrentProcessId，creator Caller线程约束不删。2项MODEL／15个negative验证此有限组合；checkpoint／grant prestate、CRT-FLS、BD6170主体和OS返回为显式MODEL边界，非完整device／send／cipher正例。真实a13旧thread错误未再现，执行到record cipher stage43后遇module birth／options gate，具体OR操作数未捕获、UNKNOWN，不归因main_generation；原drain10.461s失败保留，close17cleanup／17state通过、自然exit1／reaped。[PID-OPTIONS]

completed-options候选将稳定module birth metadata读取与creator-thread NativeLock变更／cleanup分离；读路径保留原runtime／birth／epoch／backing／locale／profile／seal／同PID及complete phase owner／issuer校验，读取实际8B，不创建／返回native port、不返回默认24。原backend／lock操作仍creatorTid限定，birth／预期线程／epoch不刷新。12项相关MODEL含真实Python worker读三个映射值、worker原backend拒绝及creator原native adapter配fake API锁操作；OS／CRT／allocator边界是MODEL，限定独审不证明完整Native启动／cipher。[PID-OPTIONS]

a14单次真实运行越过旧options异常，经consume_records378→handoff→request_entry encode／produce进入WindowsRequestCapi.begin，**尚未生成材料请求**。原10s drain10.445s **FAILED**，首worker错为 `PrimarySemanticUnavailable: client configuration requires its original running source thread and active lease`（client_configuration_scope381，经request CAPI104／257）。close仅尝试一次且 **FAILED** 于request_capi_early_debt，保留原handle／buffer／operation依赖；secondary host_failed／unjoined、CRT3domains／双bridges及creator资源债务保留，非a13 clean close。父核对原child身份后terminate／PROCESS_REAPED／监督句柄关闭，无AV；OS资源回收不等于Source清理。callback0／pending=false／raw168文件0／sign0／材料正例0，实际request CAPI acquire／random／release未有直接trace，保持UNKNOWN，不因begin拒绝补0。[PID-OPTIONS]

request CAPI device接线候选复用原owner.valid／scope／service／grant batch／lease及retired audit claim，绑定实际handoff→configured→encode／MaterialState／produce frame／Region.data；不伪造client History、不新增registry／receipt。预发布准入拒绝不污染first_error或原tickets／operations／handles／physical，发布后仍保留原债务语义；client／heartbeat原规则及物理逻辑保留。这不是开放所有CAPI许可。Source `60a4f0bf2f90e432b50c2483fdf02cec491a27fa9b6c874f3dc4cfbfa6dfe255`，test `e195f06003390372783e5a6576a56633b4819a04131e5fe5427c733817effc5d`；限定STATIC APPROVE、4项轻量MODEL拒绝PASS及两文件compile／CRLF diff不能证明合法ticket、完整encode、发布后debt正例。旧重factory test未final、session消失及退出原因UNKNOWN，不能写成按时限成功退出。[DEVICE-CAPI]

真实a15保持原script6b136c及Source60a4；fresh exact缓存260B备份及QQProtect64 export先于Owner，两项用户许可持续，用户QQ／OneBot原进程未动。同Provider的private／blinding各acquire→generate→release，六原operation均entered／returned／recorded=true、result1，两handle live=false、ticket inactive、first_error=null；这是实际API前缀成功，不是MODEL或加解密／材料成功，不回填a14的UNKNOWN。公开API未变：固定NULL container／provider、type1、VERIFYCONTEXT flags0xF0000000、random32／release0，不持久NEWKEYSET；allow_capi_creation=False仍约束另域DeviceFactory创建。SDK网络关闭，generic RAM不升级Normal。[DEVICE-CAPI]

原a15 drain10.453s **FAILED** 保留；同一continuation后续首worker错为 `PrimarySemanticUnavailable: device callback does not authorize this program: sdk-table-init`，经request encode→source_request_fingerprint→register_sdk_callbacks。callback_count0／captures[]／dispatch_events[]，未形成可关联SDK seq，不证明整pending树空。真实device Source capture正例、normal step／completion／安装及下一SIGN仍未覆盖；原one-shot RAM只保存close，无same-owner completion，不能跨run认作安装消费。[DEVICE-CAPI]

Source close仅一次且 **FAILED** 于guest_callbacks；首子异常为registrar.close→primary_request_startup→_invoke75B030→runtime787780的 `DeleteCriticalSection needs an initialized unowned critical section`。registrar seq33／RVA1C54B70 failed，seq34–50 completed、seq0–32 pending；与worker程序gate是否同根UNKNOWN，不跳析构、不伪造initialized、不吞错误。CAPI library present／freed=false及provider.closed=false是后续cleanup未到，不是CryptRelease失败（两handle已成功release）。CRT／bridges及其他原债务保留，线程记录本身已join／handle close，不能沿用a14的未join断言。父核对原child身份后约52.45s terminal handoff terminate、PROCESS_REAPED rc1／监督关闭，无AV、非clean close；父／子／backup helper均退出，进程资源0。[DEVICE-CAPI]

有限device编码程序准入候选仅支持sdk-table-init／request-fingerprint／request-fingerprint-nested，复用原live DeviceOwner／lease、实际encoding frames／原锁／retired audit参数及Region；原hash／hosts／parent／fresh reader与public域不扩大，不改lazy ordering／算法／异常锁债务。限定STATIC APPROVE；2项device拒绝测试及10项reference fingerprint／math vectors、4文件compile PASS，向量不是device gate正例，完整direct device reader／direct public授权正例MODEL未覆盖。fixed parent85records仅一次nested call的审查结论只适用当前body，不外推任意VM history。[DEVICE-PROGRAM]

真实a16在fresh exact缓存／QQProtect备份先于Owner后执行，原两scope许可持续，allow_capi_creation=False／SDK network closed保留。原drain10.439008s **FAILED** 后仅观察同一continuation；真实generic RAM callback1，安全命令 `trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey`，完整cmd51B／body7939B／SDKseq1。原pending的getToken／vtable／BDCA30／dispatch等关联checks全true，first_service_failure=null；device ordinal1为parked_at_BD4B60／source_completed=false／无failure，bootstrap ordinal0 completed不归给device worker（原报告行范围勘误见[PENDING-LIFETIME]）；不从局部capture外推整pending树。sdk-table-init completed=true（DIRECT_ENTRY_LITERAL／sourceRecordCount10／referenceRecordCount4／traceComplete=false）；device audit completed=true但materialInitialized=false、scopeRestored=true，aux device records／mix completed。fingerprint／nested无逐程序marker，整体encode返回callback是间接路径证据，非完整cipher／Original Native逐指令正例。Normal capture_pending_request未在该回调调用；无实际reply／completion／安装／publication／后续SIGN，不跨run认作材料消费。[DEVICE-PROGRAM]

a16 Source close一次 **FAILED**：guest_callbacks registrar seq39／RVABCEDF0，经destroy_receiver_tree→pending String.destroy→custom allocator cross-thread→adapter checker，报 `CustomDomainUnsupported: custom allocation domain not implemented: unproved global adapter cache lifetime`；seq40–50 completed／seq0–38 pending。此为pending payload所有权待查，不证明原adapter cache一定坏，不混同a11已修record-tree，也不移除guard或吞错。requestLock B677D048同runtime在after-init／eligible-before-close／after-close均presence=true／count0；a15当时count仍UNKNOWN，a16未走到旧seq33析构，不能宣称它已通过。六次真实CAPI操作再次result1、ticket inactive／两handle not live；library present／provider.closed=false是后cleanup未到，非CryptRelease失败。CRT／bridges等债务保留；父核对原child身份后44.073s terminate／reap／监督关闭，backup helper exit0，三进程均退出、资源0，非clean close。没有重跑／网络／手工restore；真实请求是阶段进展，完整Goal各分支仍未完成。[DEVICE-PROGRAM]

pending payload lifetime候选仅在原新device pending成功publish后／send前，为retained tag／command／selector／callback String的长payload绑定专属Region lifetime；临时body及borrowed record120不绑定。close重验exact BCEDF0 ExitRecord／creator closing lease／live tree；completion重验actual_complete／seq／record／public lease及final release，node erase后不再读node、callback析构后不再读其backing。原family／epoch／pins、CUSTOM lower二次核验与upper→lower顺序保留，不泛化任意String／adapter72B／record-tree。public长cmd临时String恢复B75000→B75029原配对；delete失败保留alive payload／upper／lower，原首因及cleanup error不吞。限定STATIC／MODEL APPROVE；5项focused（含实际dispatch→close及public长cmd的有限empty-response／transport-error分支）、12旧allocator回归／4文件compile PASS。Windows issuer／host／closing validity为synthetic；genuine public complete长cmd、非空合法reply／安装／SIGN、多outstanding及publication异常仍未覆盖。[PENDING-LIFETIME]

真实a17 callback内只作原Source capture入队，snapshot_count1；同一有效owner creator checkpoint下snapshot.validate(owner) is original为true。命令SsoEstablishShareKey完整51B／body7938B／SDKseq1，原pending关联all true；device ordinal1 parked_at_BD4B60／source_completed=false／nofailure，bootstrap ordinal0 completed为另一行。原one drain10.445407s **FAILED**／session exit1保留。Source close一次 **RETURNED**，17cleanup completed／18actual checks全true／has_debt=false；CAPI provider.closed=true／Physical.freed=true，CRT0／bridges unloaded，原父子helper正常退出回收，无terminate。requestLock在init／before-close存在且count0，after-close entry absent／count NOT_RECORDED，不补0。原Source capture及close正例不证明Normal step／SIGN／exchange／completion／reply／材料安装／update／后续SIGN；owner已close，不能跨run续作completion。a16失败heap未capture仍UNKNOWN，错误名不证明adapter cache损坏；a16 failed close与本次正常close严格分开。[PENDING-LIFETIME]

真实Normal vertical a1／a2沿既有Source normal carrier接口准备，不修改Source算法或生命周期guard。两次均在fresh exact缓存／QQProtect备份后构造本次owner并初始化；显式caller profile沿用2026-11-29 Host scalar snapshot的appid537379411、DisabledEnvironment及同provider初始化的machine投影，不是NativeLoginService／current Host wire等价证明；type2无须D2。a1真实snapshot cmd51B／body7947B／SDKseq1，同owner／creator idle／validate identity均true。原drain10.5593631s **FAILED** 后draining=true；step_once进入public SIGN前在before_public_operation被拒，原失败completion亦被同gate拒绝，Normal queue1／NORMAL_SDK_COMPLETION_OUTCOME_UNCERTAIN保留。a2原首drain10.4475225s **FAILED** 保留，本次snapshot cmd51B／body7950B／SDKseq1；既有API的私有harness host finalization在13项实际fence条件全true后仅调用一次public drain：含两Source queues空、原device row／ticket1／seq1／batch／snapshot、sole device及bootstrap returned。随后primary_windows_threads:1536的CRT FLS destruction incomplete失败，retained domains2；只读分类已确认pending FLS分别属于原creator与唯一parked device，bootstrap已join／close且crt_fls_cleanup_completed_after_join；active callbacks0／failure=null，domain map仅存count2，未直接采keys。a2当时_quiesce仅在closing使用已验证creator_ids、open时为空，_retire_joined只退已join线程，因而open creator被错分类；原Source close后实际FLS／domain全0。最小creator open-drain两Source候选现已完成，复用原creator owner／runtime／thread／epoch及原domain／TLS／完整未消费PTD／native关联的身份与静止性校验，保留open／close各自PTD状态及active／failure／foreign／未知extra域拒绝；closing分支与提取前AST等价，close析构未改。3项MODEL／19拒绝子场景已获当前Source／test输入绑定PASS，有限独立STATIC审查APPROVE；MODEL的issued／FLS／STILL_ACTIVE底边为合成，不证明真实Owner准入／drain、完整SIGN／网络或材料消费。旧heavy creator两项ERROR无traceback／最终RC，失败原因UNKNOWN，不能算PASS；未重跑heavy factory。[NORMAL-VERTICAL]

两次Normal实际尝试均未完成full SIGN／encode_signed／carrier connect／ping／exchange／reply decode／安装／publication／新材料消费；实际endpoint额度未消耗。各自Source close一次RETURNED，17cleanup／18actual checks PASS、Source has_debt=false；Normal close各自queue1债务独立保留，不能用Source close覆盖completion outcome。两次监督均核对原child身份后terminal-debt terminate／reap／关闭监督句柄，自有进程资源0；此OS回收不表示Source close失败，也不证明Normal队列成功关闭。a1／a2均无网络连接或材料B进展，不跨run复用snapshot／回包。完整SDK／Token／Qimei／通知／protocolTokenHex／UIN-config／refresh／fail／cancel／close Goal仍ACTIVE／NOT_COMPLETE。[NORMAL-VERTICAL]

Normal vertical a3为新候选的一次真实执行（session21347／RC1），不是将a1／a2失败改标通过。原首drain10.5384224s FAILED保留；随后同一原owner／runtime的snapshot（cmd51B／body7983B／SDKseq1）在真实checkpoint校验通过，13项fence在一次public drain前后均全true，原row／entry／ticket1／seq1／batch／queue／snapshot身份保持、无新batch，public drain RETURNED且post-validation返回原snapshot，旧a2 CRT gate已实际跨过。首次本地完整SIGN返回，call_count1／completed及同runtime metadata／material digest／digest记录已采，encoder.prepare亦RETURNED；cache_selected=null、前后材料cache仍空，不是新材料消费或服务器验证成功。当前首break为Normal.step_once:159的post-SIGN _idle（NORMAL_SDK_WORKER_NOT_IDLE），原操作及立即失败completion均被同gate拒绝；失败瞬间_execution.locked()／_active_owner两operands未采样，原因UNKNOWN。稍后execution unlocked／owner inactive及post-fetch secondary parked不能回填失败时值；Source source_completed=false表示尚在native park，不标作worker失败。encode_signed:161／carrier.exchange:162以及connect／ping／exchange／reply decode／安装／publication／后续SIGN消费均未到，无新outbound capture。[NORMAL-VERTICAL]

a3 Normal.close RETURNED／queue0／errors[]，carrier／encoder／inputs均closed；原snapshot的completion dispatch稍后记录complete_request completed／call_count1，但postclose completion receipt未采样，UNKNOWN，不能当verified reply／安装证明。Source close一次RETURNED，17stages／18checks PASS、has_debt=false。监督记录child已reap／保留handle已closed，原parent／child／shell三目标进程、当前自有reg helper及原PID TCP均0，resources0；reg helper历史PID／creation identity未采，但其同步RC0／已返回回收事实保留。缓存与本次fresh backup相同，未手动restore／writeback；a3运行前49输入pins匹配、运行后HEAD6b17b45／Source状态clean证据复用，不重哈希。针对SIGN返回后的异步交接，Normal.step_once最小产品增量现为保存原signature→同一owner一次无参public drain()→原_idle／原snapshot.validate→encode／exchange；原signature、prepared、wireseq、SDKseq及snapshot不替换，失败沿原completion／ExceptionGroup收尾，不重签、不重建pending、不清flag。drain没有timeout参数，沿用Source内部默认_timeout_ms；真实入口仍受原360s监督／checkpoint起120s含SIGN与drain／connect前剩余预算及30s关闭预留约束，未添加抢占或延期保证。1项局部MODEL方法／3子场景已PASS（SIGN后worker busy至drain、drain失败首因与不encode／exchange／重签、原snapshot stale继续拒绝），fake边界不使用WindowsSigner factory或证明NativeOrigin；本次raw-loader542绑定与close仅证明manifest原始字节集成。该post-SIGN交接增量已由后续a4实际走到编码／一次网络交换；a3 FAIL及其UNKNOWN保持原历史，该a3／a4历史仍无材料消费；后续a5限定核心正例另记，既有顾问退出边界及完整Goal未达保持。[NORMAL-VERTICAL]

a4为单次真实运行（session41006／RC1），不是重标a3：原首drain10.4538266s FAILED保留，条件化host finalization前后13／13且原public drain返回。首次SIGN／prepare返回后，产品post-SIGN无参public drain按固定执行路径已返回，随后encode_signed／matching ping1／SDKfullframeexchange1，8458B发送／295B接收；pure outer decoder status0、wireseq899770／command匹配、application body153B，经原SDKseq1 completion进入响应路径。内层SDK业务码UNKNOWN；receipt serial1／transport_success=true不证明成功，pending_consumed=false／verification_performed=false／operation_completed=false／failure_type=PrimaryMemoryLimit，未verify／install／publication／后续SIGN新材料消费。首因栈为respond→_MaterialState→_span(frame,0x448)：响应原映射0x338，旧共享检查强求encoder0x448，多检0x110；并非已证提前释放或reply body损坏。Normal.close先被NORMAL_SDK_OWNER_NOT_IDLE拒绝、queue1保留；Source.close第三guest_callbacks经destroy_receiver_state的DeleteCriticalSection状态guard失败，仅前2cleanup完成、has_debt=true。该guard检查全局receiver锁是否存在且count0，不是creator／device权限；receiver精确count未采样，不能写成实测1。completion在enter后异常、未到正常leave支持逻辑锁债务，但材料锁+677D048另属一锁；frame修复不证明失败unwind或该closeguard已修复。监督按原child身份terminate／reap／handleclosed，OS进程／socket资源0不洗白Source及Normal债务，缓存与fresh backup相同，raw证据留G私有。RESPONSE-MATERIAL-FRAME/a1候选现以显式fixed frame_size区分encoder0x448／response0x338，保留_span起点／offset／region恰等及原region身份，不加大map、不零填或删检查；真实respond的mapped0x338原baseline复现unmapped1096，修后3项有限MODEL（两个合法尺寸与7拒绝子场景）PASS，raw-loader542单次bind／close仅为字节集成。MODEL不使用NativeOwner或真实回复，不证明解密认证／安装消费；该MODEL报告时修后freshowner仍NOT_RUN，后续a5实际核心链见文首；a1／a2／a3及a4失败历史和顾问停止边界保持，完整Goal ACTIVE／NOT_COMPLETE。[NORMAL-VERTICAL]

Warm自然等待a2单次session53085／RC1在本次真实cold安装／baseline SIGN后完成65.0004s自然等待；原checkpoint剩103.3901→38.3897s／父预算328.3905→263.3901s未重置。真实async refresh返回，已计算elapsed89≥threshold60、busy0／retries0，越过backoff；随后原drain在primary_device_records.produce旧树回收中误以worker_consumer._destroy_tree的B75029释放实际_operator_new(64)节点，报upper delete requires its actual upper allocation family。只有coldexchange1／warm0，最终SIGN未到；partial树释放、post-refresh捕获总量和故障后runtime材料状态UNKNOWN，不能称无新请求、warm更新成功或保旧已证。Normal.close queue0／Source.close17阶段RETURNED，原18检查13true／5因未保留worker observer为UNKNOWN，helper的not all聚合has_debt不代表已证泄漏；原97.176s保守identity terminate／reap／handleclosed／OS0、52pins和HEAD45340558 clean事实保留。DEVICE-RECORD-RECYCLE/a1现仅将produce旧树回收配对至本模块既有_destroy_record_tree(root)，后续begin/root/count清空保持；不改allocator、payload String、epoch/thread门禁或错误语义。1项focused MODEL方法／custom与CRT两子场景PASS：真实insert多节点短长String、produce前段到OS collector入口前止点，节点lower家族／payload原配对各一次、header清空／无关allocation保留。旧helper基线错family及其MODEL teardown重复String释放错误均保留，后者仅改测试dispose顺序；不扩为产品异常展开修复。该修复MODEL报告时尚未真实warm重试；后续a3未再观察到原wrong-family错误，但不证明所有tree分支正确，warm-a1 backoff skip后选材保留和a5核心独立PASS保持；FullGoal ACTIVE／NOT_COMPLETE。Opus新会话[cyber]拒绝边界保留，不再重试咨询，不以额外探针替代这条已定位业务修复。[NORMAL-VERTICAL]

按 [fixture 止损决定](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FIXTURE-STOP-OPUS-20261129.md)，原先经审 WIP／不扩展 Windows／CRT 仿真的止损范围保留；现在已实证越过真实 DeviceFactory／provider 初始化准备，关闭放 bootstrap 后的 wake guard 已经修复并由 a3 实证越过；normal device drain 已实际尝试但在 pending 前失败，B 已发布 cache node 释放生命周期修复获限定独审批准并由真实 after a3 验证故障后关闭，A R2 的同物理 caller 输入已由 a5 实证越过旧 Address UnknownMemory，WLAN固定路径修复和真实a6已越过旧printf边界，原flags808的两次load返回0／1114；a6 registry拒绝保留历史；精确QQProtect授权／固定Native guard核验已完成，a7／a8实际Open0／Delete2，a8正常Source Close0后进入cache formatting guard；exact缓存权限已获，a9真实读取后a10越过FILETIME材料formatter gate、a11越过WMI误claim；两ownership修复后的a12 caller拒绝已由PID R1／a13推进到stage43，completed-options修复后a14到request CAPI begin但误入client域，Source close因early-debt FAILED；device接线修复后a15真实两组CAPI操作成功，后续停在sdk-table-init程序准入，Source close因临界区状态错误FAILED；a16已首次取得真实generic RAM请求及原pending关联[DEVICE-PROGRAM]；a17已取得真实Source capture／同owner creator checkpoint校验及正常close，原capture与close范围见[PENDING-LIFETIME]；新Normal vertical a1／a2在完整SIGN前失败的历史保留；a3已跨旧CRT gate并返回首次本地完整SIGN，其post-SIGN _idle失败保持历史；post-SIGN public drain增量后的a4已完成encode_signed／carrier／一次exchange，a4当时失败在response material-state frame尺寸契约；修后a5已完成verified completion／安装发布与同runtime消费，异常unwind仍待处理[NORMAL-VERTICAL]，后续动作由 Root 按既有授权及真实缺口另行界定。完整离线设备 fixture 仍未建立，但不再以它作为生产初始化可达性的未知前置。direct-inner getToken 安装→SIGN 消费仅是去风险建议，尚未证可行，即使离线注入成功也只属诊断，不降低真实回包／合法通知的 Goal 条件。线程 P1 已关闭，但限定批准不代表整链或业务验收；旧SDK1003内层结果保持历史，a4新exchange的内层SDK码UNKNOWN保持；a5已新增一条限定真实材料同runtime消费正例，完整 Goal **ACTIVE／NOT_COMPLETE**。

### 完整137与 Windows composition（正常域源码及受控集成已通过独立 review）

- CORE 最新执行者报告：受控 normal cold 8 WMI row/longString、
  真实 parser 选择非空 adapter、WLAN22 cold 默认1、ordered137 到既有 encoder 已贯穿。
  warm 仍 refresh；正常域源码及受控集成已通过独立 review，CORE 10 pure 与4项 legacy 检查成立 [W]。
  这些受控结果不是 genuine137 或真实 OS 采集证据。
- Windows composition 已接入既有 random_device/ANSI helpers，5项纯检查成立 [W]；
  actual a2 已进入初始cold snapshot，但止于 GetCursorPos 观察缺失，未取得真实137 snapshot。
- WMI 有5项 fake ABI 检查及独立 review：invalid BSTR 不得 clear，失败 clear 不得 retry。
  它们不证明真实 COM 已执行；阶段安全证据在 [W]。
- adapter ordinary failure 域未实现：ipconfig/all 备份 parser 与第三 backend 仍未知。
  primary 返回 AL 非零不触 fallback；真实 OS 触发未覆盖域时应 Boundary，不能强成功或空 adapter。
- identifier keys72..76 涉及 delete installStatus、3轮补读、FILETIME、randomdevice/MT、
  硬件 strings，以及 raw/digest/double 生成和配置/cache/installFlag 写入 flush。
  OWN_STORES 使用显式 G 配置/XML cache 与本方 HKCU namespace，不冒充原 QQProtect。
  历史actual a2 未完成137；当时原 HKCU Tencent QQProtect 删除或写入不在本方路径授权内，后续本Goal exact键值授权及a7／a8结果见 [CACHE]。
  XML 声明/comment 等未支持输入保留 Boundary，不伪装为空。

### 本方 cold provider/bootstrap 入口

- `open_windows_signer(..., own_business_config={'uin': uint64_int, 'machine_id': persistent_bytes})`
  显式选择本方 cold profile；`host_profile_string` 必须为 `b'V1_WIN_NQ_9.9.33_52230_GW_B'`，
  必须使用 direct backend 与 owned worker bridge；与 outer login、diagnostic metadata 互斥；可选 construction hook 保留在业务初始化前执行。
- 省略qimei_owner时保留本方UNINITIALIZED getter合法empty域；供应qimei_owner时复用construction stage初始化的同runtime/epoch getter。固定源默认 QUA、规范 UIN ASCII、
  required 非空 NUL-free machine_id 构建既有 ProviderInitializationMetadata；不恢复原 QQ effective profile。
  machine_id 是本方持久 caller 配置，provider 与后续 SDK27/login handoff 须保持同值。
- 业务及 diagnostic 分别调用共有 provider-init/Host129 primitive，保留公共 owner operation fencing、
  pending bootstrap 检查及失败清理；不调用 diagnostic prepare 后重标状态。
  actual a2 的业务初始化已返回（控制流证据），不证明 SDKReady、材料安装或 actual SIGN。
  refresh/complete 仍用原公共入口；notify/update 公开映射仍未证明。

### 本方独立 cold SDK request component

- own-business owner 可经 `initialize_own_sdk_request(request_capi=..., clock_inputs=..., random_environment=..., state17_owner=..., transport_context=...)`
  一次绑定，再以 `create_own_device_request(records)` 经原公共 operation fencing 构造请求。
  clocks 显式包含 wall_seconds/monotonic_ns/clock_ns；生产环境借用 SystemRequestCapi、真实时钟及
  WindowsDeviceValueEnvironment.random_bytes(4) 的 canonical rand_s；不使用测试熵或 secrets 替代源证明。
- component 自持 fresh flags0、counter1、zero168B material及连续 MT；不是原SDK receiver/pending资格，
  不访问 receiver_state、不创建原pending、不重置warm metadata。绑定确认实际SDK cache+24 empty，构造时重读当前metadata及feature46。
  命令及getToken解码沿用固定源语义；先编码并固定decode snapshot，再type选择，最后取旧SDK序号并递增。
  编码/type失败不提前消耗SDKcounter，已发生material/MT变化不回滚；当前transport None不表示网络可用。
  feature46 ON要求同owner state17 producer及实际PID/clock/formatter状态，OFF不调用cipher。
- clock/CAPI/observation接口为借用，不由component关闭；client关闭component逻辑生命周期。
  a7已完成实际请求codec及同owner sign_result，输出结构已核且返回级close正常；内容/算法未证，notify/update及完整Goal仍未完成 [L7]。

### actual a2 与 cursor 窄绑定

- actual a1 startup 失败历史保留，不重标为业务完成。actual a2 已返回 owner factory/business初始化、
  SDK cold fields 校验、key25 success、17B producer 和 public request初始化；这些是调用返回证据，
  不是每份材料独立重算。collector已进入初始cold snapshot，GetCursorPos缺观察使其停止；137未完成，encoder及policy2 SIGN未到达。
- 独立 collection `take(data, 'GetCursorPos', ())` 现绑定 lazy user32 GetCursorPos(POINT*)：
  native BOOL + 成功8B POINT（两个signed LONG32）；BOOL0仅返回空effect，不把默认缓冲当真实坐标。
  GetLastError保留在cursor observation；composition负责其自有DLL引用关闭。新增绑定仅经mock FFI及真实consumer相关copy语句检查，未actual查询光标。
- a2所有owned进程已reap、CIM剩余0；close路径被调用，但逐资源关闭未instrument，状态unknown，不能报资源0。
  STATE-SUPPLEMENT仅检查当前attempt树，未识别ownstate/config/cache文件；持久材料可复用性unknown，
  不证明全局不存在，不据此任意创建fresh状态。后续实际运行须另有具体授权并核对可信状态。
  安全证据：`A/own-business-bootstrap-a1/independent-live-a2/{BOUNDARY.json,STATE-SUPPLEMENT.json,RESULT.json}`。

### actual a3 FILETIME frontier

- actual a3 的 `owner.get_own_device_value()` 与 GetCursorPos 已返回（trace控制流证据，非独立材料验证）；
  collector cold snapshot下一处 GetSystemTimeAsFileTime 在composition.filetime因返回形状检查触发InputError。
  真实值未投影，不能断言观测了错误时间。137、encoder、policy2 SIGN均未到达。
- 源码定位：既有native backend按void ABI写入8B缓冲，返回 `(None, (raw8,), error)`；
  SYSTEM/PROCESS ports保留单缓冲tuple，composition原先错误要求flat bytes。filetime现严格解包一个8B输出effect，
  仍要求void None、真实8B，不填零、不更改底层ABI或失败语义。新增mock kernel FFI→backend→SYSTEM→PROCESS→composition检查通过，未actual运行修复。
- a3三个owned进程RC1并reaped、CIM剩余0，515项输入未变；close路径调用但逐资源关闭unknown。
  证据：`A/own-business-bootstrap-a1/independent-live-a3/RESULT.json`。
  后续须另有具体GO并复用可信ownstate，继续遵守ownG与 `allow_capi_creation=False`；完整Goal仍未完成。

### actual a4 与 printf options0x24 有限支持

- actual a4 collector已返回137条且count检查通过；这只是控制流及数量证据，未独立验证内容/顺序。
  actual feature46为ON，record cipher在formatter options非零guard停止；编码未完成，policy2 SIGN未到达，逐资源close细节unknown。
- 固定源printf options存储正常attach为OR0x24；RecordCipherHost现仅接受exact int 0或0x24。
  legacy-wide与standard-rounding bits对当前完整容纳的窄 `%d` signed32输出不改变字节/长度；
  其他options、其他格式、容量不足仍Boundary，不扩大截断语义。完整cipher受控0/24输出一致。
- own request ON路径调用既有 `primary_crt_stdio_options.read_options(runtime)` 获取当前qualified值，
  保留birth/backing/phase/liveowner-thread-epoch检查，不直接load或默认0。修复仅pure验证，未actual运行。
  源依据：`A/mmkv-stdio-state/RESULT.md`、stdio-getter-consumers、stdio-options-ref-closure；
  SDK10.0.26100 corecrt_stdio_config.h的04/20位定义。完整SDK/Token/Qimei异步链及Goal仍未完成。

### actual a5：请求codec完成，SIGN与正常close仍未完成

- a5实际返回137、request encoder完成，并以同owner的request.command/body进入SIGN；
  701774整数formatter因正常global options0x24被拒绝，SIGN未完成，未取得完整SIG。
- 后续OFFLINE-DATAFLOW已核对137 key顺序/schema/types、两个records快照相等、cold command选择、
  初始ordinary SDK序号、immutable168B decode snapshot及body/encoded wire结构关系。
  它不证明独立body解密、记录值语义、服务器接受或完整签名；初始RESULT中的offline not_run不替代后续检查。
- a5 cleanup实际因缺少unsuspended lease失败，最终进程AV退出（-1073741819）；CIM0仅证明进程消失。
  资源释放为failed/unknown，AV因果仍unknown。源码核对定位：stop_checkpoint在suspend内部restore，
  creator_closing在closing lease退出后restore，均不满足既有lease语义。
- 当前close候选只调整两处restore顺序，不改HostServices验证/counter、回调重试或模块释放规则；
  2个pure方法/7个subcase及独立review通过，已随6b4f6f交付；a6未报告旧lease错误，但close仍失败，不能据此宣称AV因果已闭合。
- main701774现从qualified read_options取得GLOBAL exact0/0x24（wrapper有效2/26），
  仅支持精准窄 `%d` signed32、完整容纳、非重叠及NUL语义；未知位/格式/截断仍Boundary。
  3项pure及独立review通过，已随6b4f6f交付；a6的SIGN返回事实另见 [L6]，原完整stdio fixture的PTD失败不是pass。
- 证据：`A/own-business-bootstrap-a1/independent-live-a5/{RESULT.json,OFFLINE-DATAFLOW.json}`、
  `A/own-main-sign-printf24-a1/`、`A/own-failed-close-lease-a1/`。
  a1至a4原记录及证据保留；该离线候选当时不包含C外crashhandler支持，也不授予后续运行权限。

### actual a6：SIGN返回且结构已核，response cache material String关闭失败

- a6 full137及request编码已返回；同owner `sign_result(request.command, request.body)` 已返回，
  结果artifact已保存；offline只读pickle opcode核对确认为PrimarySignatureResult，非pending/None或空物料 [L6]。
  source字段sign96B、extra12B、token141B均为非空bytes，各≤255B；当前类型无protocolTokenHex字段，外部映射未验证。
  这仅证明实际返回及source字段结构契约，长度匹配不等于SIGN算法正确；内容/算法语义及server接受仍unknown。
- 首个cleanup失败位于provider cache destroy_cache → _destroy_string → current runtime `_free_allocation`，
  报告待释放对象不是当前runtime拥有的allocation。已定位为provider response cache+0x18的material value String，
  不是singleton device value本体。源契约要求long>22B独占deep-copy或explicit move；当前受控RCA已确认 response cache 长字符串属于 upper allocator，原析构误走 lower runtime heap free；固定源 BCD2D3 → B75029 支持匹配 upper delete。现已复用 `_String.destroy()`，纯模型回归通过；a6 实际指针家族与非法指令原因仍 unknown，不能外推实际关闭已修复。该修复当时等待独立审查与Root后续授权；其后a7结果见 [L7]。
  先前main temporary cleanup疑点未获实际allocation身份链证明；受控upper/lower析构归属结论不等于a6实际fatal RCA，保留_free_allocation guard。
  不绕freeguard，不把进程消失当作正常close；资源状态FAILED/UNKNOWN。
- 最终退出-1073741795（STATUS_ILLEGAL_INSTRUCTION）；三个owned进程均reaped、CIM0。
  faulthandler文件0B未给出具体nativepoint；fatal原因unknown，不能断言由freeguard导致。
  a6未报告旧lease错误，但不能推广为所有关闭路径已正确。
- a5 offline [L5]的137 schema/order/types、快照相等、request cold command/seq及immutable168B结构证据
  仍只适用于其绑定artifact；a6 records schema/order未另核。记录值语义、独立body解密、server接受仍unknown，不能由SIGN结构验证推导。
  本地“SIGN返回＋正常close”双条件仅前半的控制流达到，完整材料更新→安装→后续SIGN消费Goal未完成。
  当时Native a7 HOLD；后续另获授权的a7结果见 [L7]，不改写本次失败历史。

### actual a7：本地SIGN返回与正常close局部里程碑

- a7 verdict为PASS_LOCAL_MILESTONE：137→request encoder→同owner同request.command/body的SIGN结构结果返回，
  owner.close及四个resource.close均无异常返回，complete/cleanup_ok为true [L7]。
  三个owned进程均RC0、reaped、CIM0，无timeout/retry；515项输入不变并复用同profile/state roots。
- offline结果结构为非空bytes的sign/extra/token（96/12/141B）；逐handle计数未知，debug fd保留至进程退出。
  这是LocalReady层本地局部达成，不代表Active材料业务完成；当前records schema/order未独立核对，
  记录值语义、137内部cipher、key derivation、SIGN算法、server接受及安装→后续SIGN消费仍未证明；历史a7请求AEAD见[AE7]，本笔SDK1003交易的独立AEAD自洽证明另见[CUR]。
  a6的关闭失败及fatal原因unknown保留为历史，不因a7正常退出反推其因果已证。

### SDK、异步消费者与登录

- 四 SDK 命令均消费完整 payload；status0 也加密 payload，没有纯握手空 body 捷径。
  四者均 policy2 SIGN，无合法免签证据；codec 可表达 None 不等于许可 [S]。
- protocolTokenHex 保持原Goal范围。已有具体替代公开异步API参考：已装LLOneBot wrapper的 `acquireSignToken({uin,qua})` 输出token，`signRequest({...protocolTokenHex...})` 消费其UTF8转hex投影；对应候选addon为 `sign-proxy.win-x64.node`。这不是fixed QQ52230 producer／consumer绑定证明；旧“Native12”无具体定义，不能解释为protocol12、12字节或已定位Native函数／V8绑定。
  wrapper要求 `config.authToken` 并有 `setAuthToken`，不能因acquire仅显式uin／qua就推断Auth-free；“12B”命名与86400常量分别不证明实际长度或服务器TTL，实际加载的versioned temp copy未查。None／空／非法值、材料owner、同build关联及消费位置仍待契约；不移植参考JS的补空／旧值fallback，不将SIGN.token、SDKToken或Qimei按名字等同。证据：`A/overall-signing-service/PROTOCOL-HEX-ORIGIN.md`、`PROTOCOL-HEX-PROXY-QUALIFICATION.md`。
- SsoTransport 代码存在不等于整体 SDK、真实网络、安装到 next SIGN 已验收。
- 登录独立 owner 的历史 ONLINE 仅属于 experimental51728/protocol12。
  旧 a6 WMI checkpoint 失败既不证明 native Next 永久挂死，也不证明正常 own137 已通过。

## 6. 原范围验收矩阵

当前增量：2026-12-01 vertical a5 已独立验收实际同 Owner **cold Qimei→SDK key28→Normal receipt/cache→独立业务 SIGN**，详见文末私有证据引用；不提升旧失败、受控 MODEL 或原 SIGN 数学等价资格。下一优先级为合法持久 Qimei 的 restored/initialized 启动→SDK→SIGN，接缝待只读核定。合法通知/callback及 M/W 六 execute、protocolTokenHex 异步/None/空/非法/native 绑定、动态 UIN/config 与 old-cache/pending-epoch 身份、refresh 空/失败保旧与 expiry、cancel/late response/partial publication/剩余 close ownership 仍缺实际覆盖；完整 Goal ACTIVE。

| 范围 | 必须取得的业务证据 | 当前状态 / 最早缺口 |
| --- | --- | --- |
| 固定版本及当前候选 | 固定52230源、候选身份与执行绑定 | 实际startup为e846、Own I/O为6ec、Own硬件GUID为831027；各有限实际结果分别绑定，SDK历史版本保留，不重标实际运行。 fresh nonA2 原8文件候选见文首 PINS／review；数据接口10文件已CODE完成／独审批准，35有效MODEL及原OWN9004B复用；新a2绑定物理派生55a1e66b…／manifest3050b755…，不重绑历史实际证据，见文首。 |
| 本地17B | 真实输入、独立重算、资源退出 | 局部真实 PASS [M]，非材料B |
| key25 | 完整生产、持久恢复、真实分支 | method6 局部真实 PASS [D]；其他分支未 actual |
| 完整137 | 正常采集到编码的真实完整输入 | a7返回137；a5 offline schema/order/types仅适用a5；a7当前schema/order及值语义未独立验证；fresh a2真实137经正常original生成7950B body、frame解密逐bytes匹配，不是全部137 Native算法独立真值 |
| SDK请求 | 完整载荷、所需 SIGN、真实发送 | 历史 SDK1003、Own184B／CURRENT profile 的 SSO -10003及 NativeEnvelope API1200／PMHQ -2分别保留。历史 natural nonA2 public original seq1／8187B已生成并原样交一次 send_pb，历史5732／a6ed为API1200／PMHQ -2。当前 mapped code 已证 body>4096／cmd>160→共享-2；producer 保留8187B，但 Root+120→consumer Ctx+10 queue instance 未证，不能无条件归因该次失败。Proxy／DLL 本地可表达完整8187B，但 proxy 外部 signer、DLL parent公开选择／Native cmd-sign-callback 仍缺契约；两HTTP入口同后端，Direct独立session，mode=pure已证为health硬编码标签，非后端选择状态。Native网络副作用／服务器接受仍 UNKNOWN。 此后独立 fresh nonA2 full-frame Source／CODE 路线已解锁，无需先等外部 API／A2；23 focused＋OWN 9004B loopback 不证明服务器。旧 fresh a1 240.1288s超时、实发UNKNOWN保持；新a2真实body7950B／完整frame8426B经正常SIGN发送，解密逐bytes匹配original与field24三字段，收到匹配143B回包，非外部packet总数证明。 a16真实generic RAM请求历史见[DEVICE-PROGRAM]；a17完整cmd51B／body7938B／SDKseq1，原Source snapshot capture1／同owner creator checkpoint验证返回原对象，pending关联全true。a17无实际网络发送／reply[PENDING-LIFETIME]。新Normal vertical a1的step_once在public SIGN admission失败，a2在前置public drain的CRT FLS quiesce失败；两次完整SIGN／encode／carrier／exchange／reply／completion均未达；a3一次真实public drain跨旧CRT gate后首次本地完整SIGN／encoder.prepare返回，继于post-SIGN _idle拒绝，未encode_signed／connect／exchange，不代表服务器验证，三次endpoint额度均未消耗[NORMAL-VERTICAL]。 Normal a5实际Establish mode0 matching ping1／exchange1，8450B发／295B收；仅此正例，不推及Secure／A2及全部SDK命令[NORMAL-VERTICAL]。 |
| SDK回包 / Token | 真实关联回包、校验、解析、安装 | optional extension修复后184B离线为SSO -10003／空payload，历史143B SDK1003仅限原交易。历史 natural nonA2为API failed／data=null／`pb=<empty>`错误标记，无SDK completion；安装／publication／新材料SIGN NOT_RUN，实际cache值NOT_CAPTURED，不能填空作证。 旧fresh a1无reply捕获保持；新a2 version12／encryption2／SSO0、wire/cmd匹配，正常completion失败sdk_status1003；数据接口已CODE完成／独审。cache前后实际b''、installed/pub/followup=None、consumeUNKNOWN，无材料闭环，1003源标签为“下游服务失败”，具体下游／原因仍未知；本轮Source澄清与history无候选／认证NOT_RUN见对应段落。 以上均为原负例。后续Normal a5原pending消费、认证验签、业务解析、SDK/getToken cache安装发布及同runtime后SIGN消费获独立PASS；未单独采样全部SDK数值码，Secure／A2／warm分支仍缺[NORMAL-VERTICAL]。 |
| Qimei | cold / initialized / restored 各自真实契约 | e846启动identity changed/main跳过；6ec有限Native Own I/O通过但record1仍空。831027 Own hardware GUID实际raw16／hex32配置、持久化／无硬件重采样恢复通过，9项MODEL证据复用；该硬件GUID探针非Native恢复或服务材料，磁盘SPACE具体分支UNKNOWN；fulla2/getter/AUX仍未证。 后续实际Qimei获取并写Own store已证，见A/overall-signing-service/qimei-cold-actual-probe/registry-domain-fix/actual/{OUTCOME.md,RUN-RESULT.json,REVIEW.md}；live getter→AUX→SDK配置／SIGN及restore仍缺，a5 SDK cache不能代替该链。 新canonical装配R2已交付，首次实际a1在6A923 key payload的adapter known-mask消费前置失败；get/query／SDK首次copy未到，kind4 HTTP总量UNKNOWN，停止扩硬件与重复此Owner；见文首actual-first-copy/a1安全结果。 |
| 通知与回调 | 来源合法、注册、分发、生命周期、安装 | feature4=1 七 factory／M／W／队列及 clone-release、heartbeat codec／normal transport 已有部分候选；仅 Est execute，其余六个显式 unsupported。线程 MaterialStateScope 交接 P1 已修复／限定增量独审批准，16项局部检查通过但不含正常 SIGN；完整 notify→actual W pending→离线 carrier→原 completion NOT_RUN。真实生产初始化可达已实证，close-quiesce 修复获限定独审批准，a3 初始化→直接关闭通过；device-drain a1／a2 与 B after a3 均在 pending 前失败；B 的故障后关闭已实证完成；A R2／a5 已越过旧 adapter UnknownMemory，a5的 WLAN printf／locale失败保留；修后a6已越过旧guard，原flags808的load均返回0／1114，a6被RegOpenKeyExA在Native前拒绝、未到pending；exact QQProtect／缓存权限均获，a9真实读16＋244，a10 Query installFlag0／Close0，无CreateSet；PID R1／options候选限定批准后，a14的client域拒绝及failed close保留；a15两组真实CAPI前缀成功后在sdk-table-init准入失败，Source close另因临界区状态失败，尚未生成材料请求／关联SDK seq，不证明整pending树空[DEVICE-CAPI]；a16已到真实generic RAM callback1／原pending关联[DEVICE-PROGRAM]；a17真实Source capture1／同owner校验已证，device此时仍parked、无failure；capture证据限[PENDING-LIFETIME]；Normal a1／a2到SIGN前ownership／CRT quiesce即失败，a3已返回首次本地完整SIGN后停在_idle；exchange／verified completion／安装／新材料后续SIGN仍NOT_COVERED，稍后close中的completion dispatch记录不是安装receipt[NORMAL-VERTICAL]；Qimei注册组件批准不等于真实通知全链。 前述a1–a3未覆盖为历史范围；Normal a5补证SDK原reply callback→安装消费，不能替代合法外来通知issuer／payload及其余六种execute实际链[NORMAL-VERTICAL]。 |
| protocolTokenHex | 异步真实消费者及绑定、空/非法语义 | 存在替代公开异步API参考；fixed52230映射未证，Native12未定义；Auth-free／12B／服务器TTL未证 a5 SDK/getToken cache不是protocolTokenHex；fixed-build实际producer／consumer、Auth／owner及None／空／非法语义仍缺，见PROTOCOL-HEX-ORIGIN／PROTOCOL-HEX-PROXY-QUALIFICATION。 |
| UIN与配置 | 显式配置到实际消费者，身份一致 | freshOptions源投影及本次已安装machine identity进frame逐bytes匹配；历史 OneBot actual 的正 UIN 身份门仅在 factory 前通过；后续health身份匹配／QQ52230是元数据；mode=pure已证为硬编码标签，不表示配置／当前后端或SDK能力；UIN config／warm／完整消费者运行仍不足，不输出原值 [BR1]。fresh route0与业务UIN分开；appid None／0 fallback0x20067C69／非零同owner配置已具契约与MODEL，fresh a2实际appid0x20067C69与Source fallback一致、route空、SDKseq1／wire4872058分开关联，保留为历史负例；当前Host ordinary parsed／Source effective有界实测537379411，本方仅纠正该配置后实际wire同值仍SDK1003。Host最终wire／完整lease／未来值及Native index生成仍UNKNOWN，证据见文首。 a5仅证该次显式配置下核心链；动态配置／warm／跨恢复后的旧cache与pending、epoch及全部消费者一致性仍未验收。 |
| 刷新 | 真实触发、更新、失败保旧语义 | 自然warm a1真实async公开调用一次，elapsed18<60导致BACKOFF_OBSERVED，pending／warm exchange／新receipt／publication均0；同runtime最终SIGN保持原材料，qualified_preservation=true／warm_success=false。不是空回复或刷新失败；实际warm更新、过期触发及空／失败保旧仍未证，原接口／a5核心证据分别限定[WARM-REFRESH]。 后续a2／a3均自然等65s并越过backoff，a2树回收失败已局部修复，a3转为10s drain未回checkpoint；warm更新仍未证，当前停止重复该运行，无a4准备[WARM-REFRESH]。 |
| 失败与恢复 | 原错误可见，同对象恢复且不伪成功 | key25 一例 [D]，不外推全域。fresh timeout／owner诊断AV／纯Python invalid-frame／bare owner正常close分别保留；旧根因未定，不把日志缺失或坏栈作归因；新a2正常返回SDK1003，无Pythonerror，不能归因SIGN／Qimei／appid，也不证明旧AV已修复。 Normal a4异常completion及failed close仍是实质缺口；a5正常路径PASS不证明异常锁／pending／callback unwind已修。 failure-close a2真实Source owner的受控构造点fault／首因与pending保留／Source17+18清理获独立PASS；Normal queue1仍失败，不覆盖真实server／Native fault或callback后副作用。 Qimei first-copy a1实际constructor失败后成对construction_setup_owned先完成、18项journal均completed及已见SDK/CRT/worker资源清理；QimeiBridge仅经原guard返回，无单独close_status采样，不外推其它故障路径。 |
| 取消 | 在途状态明确、停止异步副作用 | 历史local cancel正常return [BR1]；最新 natural nonA2 public cancel返回仅由原独立API error＋冻结Source流推断，无直接Native hook，不证明外部网络中止；DLL静态60秒回收不是Native取消契约，全业务路径待验收。 cancel_own_device_request只承诺本地取消；healthy Owner 的单一自然 pending 经 Normal.close 清除及随后同 seq late failure no_pending 已由本次限定实测证明（见入口）；并发在途、duplicate／真实网络迟到及其它关闭后不发布仍须按所有权核对，不能从a5正常成功推得。 |
| 关闭与所有权 | 有序停止、自有资源退出、租约正确 | 历史socket／owner close与drain证据限[L7][BR1]，旧Pure Own reply MODEL close FAIL保留。历史actual PID31836 exit1／children0／无kill已观察，owner／resources close返回仅由Source流推断，非Native逐handle证明；OWN文件／key与persistence False／UNKNOWN保留；DLL定时callback回收与Native最后引用／reply-close仍无资格证明。 旧fresh a1强清不证明正常close；owner诊断AV无normalclose；bare owner正常close、core/activation退休、helper0，launcher1因Own child强清，最终jobempty／5handlesclosed。新a2 run_live正常return／finally无报告cleanupdebt，helper1是SDKnegative，launcher另清Own conhost而非AV／timeout；两进程wait0／jobempty／5监控句柄关闭。各域不互相外推。a1／a2 真实 init 返回但 bootstrap host_failed 的历史保留；修后 a3 本方初始化→直接关闭通过、双线程 source_completed／exit0、17项清理完成，范围限第5节所述路径。device-drain a1／a2 close 失败及 native first fault UNKNOWN 保留；B after a3 的限定 Address 故障后 close RETURNED、17阶段完成／has_debt=false，子进程自然 exit1／reaped，旧 cache upper-free 错误未再出现，不等于业务成功。A 旧 a4 的 observer／slot UNKNOWN 与 explicit terminate保留；R2／a5 则有物理 observer实证、17阶段／13检查完成及自然exit1／reap，仍保留 WLAN业务失败；本轮a6又有17阶段／15实际状态检查通过、SystemRecords／硬件物理slot等记录债务0及自然exit1／reap，仍保留drain／registry端口业务失败。a7／a8又记录17cleanup／16state全true、自然exit1／reaped；a8为原落盘证据恢复，保持完成时间等UNKNOWN。后续a11 snapshot／record-tree两故障及creator debt／explicit terminate保留；修后a12及a13 Source close正常17cleanup／17state、自然exit1／reaped。a14却于request_capi_early_debt停止，secondary未join／CRT3domains／bridges保留，父terminate／reap非clean close；a15另在guest_callbacks／DeleteCriticalSection失败，CAPI两handle已release但库／provider后续cleanup未到；线程记录已join，CRT／bridges等债务保留，父terminate／reap非clean close。a16在seq39／RVABCEDF0的pending String跨线程allocator guard失败；seq40–50 completed、seq0–38 pending。requestLock三时点实际count0不证明未走到的a15 seq33析构通过；44.073s父terminate／reap非clean close。a17 Source close一次RETURNED／17cleanup完成／18actual checks全true／has_debt=false，CAPI provider closed／Physical freed、CRT0／bridges unloaded；父子helper正常退出回收、无terminate。after-close requestLock entry absent／count未记录不补0。新Normal vertical a1／a2均Source close RETURNED／17cleanup／18checks PASS／has_debt=false，但各自Normal queue1 outcome债务保留，监督核对原child身份后terminate／reap；OS回收与Source正常close分开，不称全链clean close。a3 Normal.close RETURNED／queue0／errors[]、Source close一次17／18 PASS／has_debt=false；postclose completion receipt UNKNOWN，原child reaped／监督handle closed／目标三进程及TCP／helper0，reg helper历史PID身份未采但RC0，不据此补写。各次结果严格分开，见第5节[DEVICE-CAPI][DEVICE-PROGRAM][PENDING-LIFETIME][NORMAL-VERTICAL]。 Normal a4 queue1／Source第三cleanup失败债务另见原报告；a5只证该正常路径Normal queue0／Source17+18 PASS／has_debt=false／OS0。failure-close a2已获SOURCE-FAILURE-CLOSE-VERIFY/a1独立PASS，限真实Source owner的受控pre-callback host fault后17／18物理清理；Normal queue1／OWNER_NOT_IDLE债务未解决，不声明全部异常unwind或Normal关闭通过。 自然warm a1 Normal／Source close均RETURNED且17stages完成；其18flags为13true／5coverage UNKNOWN，聚合has_debt与OS0均不能改写为实际泄漏或全部资源释放通过[WARM-REFRESH]。 本次 healthy pending close／late no_pending 限定实测独立 PASS 见入口；不覆盖上述历史失败、非空 cache 或并发 inflight close。 |
| SIGN消费 | 同runtime选中新材料并实际读取 | Normal a5已有1条真实Establish mode0核心正例：首次cache空，原认证验签及业务解析安装发布后，同runtime第二SIGN cache_selected=true、material SHA／extra SHA匹配新cache且digest重算一致，独立A5-CORE-VERTICAL-VERIFY/a1 PASS。空值／fallback不算消费；自然warm a1另证backoff skip后的原材料保留，不新增warm更新成功；其他SDK／Secure-A2／warm更新、Qimei、通知及protocolTokenHex等仍未覆盖，完整SIGN独立数学不由此证明[NORMAL-VERTICAL][WARM-REFRESH]。 |
| 登录交接 | 合法会话交给签名owner，版本不混淆 | R7公开摘要曾声明注册ACCEPTED／SSO0／ONLINE后关闭；非本轮raw复验。SDK无正材料／qualified adapter，51728不证明52230；LLBOT Direct需要独立session／signer，不能视作当前PMHQ会话复用 [LOGIN] |

## 7. 最早断点、下一步与完成标准

选中TCP路径的Source readiness现已部分闭合：U为`MSFChannelTCP`（ctor3C3CEB8／vtbl4595A38）；VT20表示发送completion仍在途，发送要求AL0，并非SSO reply pending或login枚举；VT28仅表示U+10下层socket owner非空。Source factory先connect，再收到匹配magic／UIN／index的ping，才经callback发布U；不能把raw connect、socket存在或该ping等同账号认证。此结论仅限已核定TCP路径，issuer／account／refresh／expiry／header／endpoint／当前selector仍未闭，旧REPLY_ONLY不升级。[TR] 后续固定52230 fresh class2已证明可复用该 opaque full-frame carrier，routing0／empty、显式 Own index及 matching ping契约已落入独立 fresh 会话；Native当前selector／index生成仍不由此补证。

全局最早未达闭环仍是本方真实成功的SDK材料reply及其后认证、安装、发布与同runtime下一SIGN选材。已有_decode／tokenparse／cache／publish代码不等于这些成功分支已真实通过或全域行为验收；新a2及Host appid纠正后实测分别取得匹配真实SSO0／SDK1003业务回包，推进通道／关联completion与输入落线证据，尚非成功材料。1003源标签已核定为“下游服务失败”，具体下游／原因UNKNOWN，不能归因SIGN／Qimei／appid或声称服务器完整验SIGN；完整a2必要性／充分性均未建立。Qimei目录、P1#1未修、P1#2隔离关闭／所有权受控修复独立APPROVE（不含full a2／新材料／Native）、原composition count3及direction fault5、WIP未通过、Native资格撤销与full SIGN等OPEN保持；full a2下一实施合同未定，无自动GO。

**历史 PMHQ 受限路线决定（继续保留其停止范围）**：本轮最后一次固定官方 README／doc 有界检查并复用完整 runtime API 文档覆盖，未发现区别于已查 send backend 的受支持 generic／raw call／eval；不同入口的完整8187B容量与 QQ／session ownership 仍 UNKNOWN。这只说明已检查覆盖，不能外推全局无接口，见 [API final read](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PUBLIC-API-FINAL-READ-RESULT.md)。按 [Opus 咨询的 Root 采纳与限定](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/PMHQ-PUBLIC-API-FINAL-OPUS-20261128.md)，本轮停止继续深逆当前 PMHQ／DLL carrier 选路，不以追加纯 MODEL 分支、guard 或 proof 机制替代真实材料推进；不宣称本方全部实现完成。全部 runtime 额度继续 CLOSED，无 retry／attach／injection／QR。 后续 [fresh 主线决定](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/FRESH-NONA2-MAINLINE-OPUS-20261128.md) 已转向本方独立 fresh nonA2，会话已有局部检查与独审；这里的“无新公开入口”不再意味着本方全部工程停止。

**已被 supersede 的路线前置，仅存历史**：当前 SDK 推进的前置（二择一，非全 Goal 成功保证）是：具备 provenance／profile／ownership 和可用生命周期的合格 current52230 session／transport export，含 peer／A2 selection／reply keys；或受支持的 current-QQ 调用入口，能携带原样完整 cmd＋8187B body，明确 signing 责任、当前实例及 response／callback ownership 与生命周期。原始秘密只留私有 G，不进入公开文档；Root GO 是授权，不能代替缺失接口或材料。合法 same-owner Qimei update／notification 输入若取得，可独立推进该分支，但当前已查材料尚无此输入。SDK／Token／Qimei／通知／protocolTokenHex／UIN-config／refresh／fail／cancel／close／SIGN 全部原验收分支与完整 Goal 保持 OPEN／ACTIVE／NOT_COMPLETE。 上述二择一不再是 fresh nonA2 的全局前置；新 Source 证明无 override class2 可跳过 peer lookup，按原生显式零 TEA key 正常处理，旧 type1／authenticated guard 继续保留。

正常 exchange 纯数据／失败 partial／解码前reply保全与实际 SIGN 输入 metadata/hash 已CODE完成、独审批准；a2 默认 appid 负例、Host ordinary 有界实测及纠正后一次 SDK1003 结果分别见文首。原 [下一方向](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/SDK1003-NEXT-OPUS-20261129.md) 的有限输入对照已取得上述差异，随后 [Host 差异决定及止损](../../../.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/HOST-APPID-DIFFERENCE-OPUS-20261129.md) 授权的一次配置纠正已实测仍1003。**当前停止逐项换输入的 SDK 探测；下一次 SDK 须先取得可靠1003业务语义，或等价的已知成功参考交易。** 本轮只核定了状态标签，未解释具体下游／触发条件；当前保留窗口无四SDK命令候选，读key／认证未运行，均不足以重开SDK额度。不因新猜测、单纯重算或输入轮试自动重开额度；当前额度已关闭，无自动重试。顾问意见不是行为证据，此次输入纠正未解决失败也不排除 appid 原因，不把“瓶颈不是算法”或完整 SIGN 正确写成事实。该止损只限定下一次 SDK，不是全局 externally blocked；离线分析与有界被动观察仍可按各自授权推进，feature4=1 M／W现已有部分候选，原线程 P1 已修复并获限定增量独审批准；真实 DeviceFactory／public initialize_provider 两次返回已排除“生产初始化是否可达”的旧未知，close-quiesce wake guard 修复已获限定独审批准并最终绑定，a3 真实初始化→直接关闭通过。device-drain a1／a2 失败保留；B 修复限定批准、新绑定及真实 after a3 的故障后关闭已完成，drain／原 Address UnknownMemory 仍失败。A R2 已实现并获限定独审批准；a4 缺失 observer的失败保留，真实 a5 的同物理 allocation／query／free 路径已越过旧 Address UnknownMemory，a5的 WLAN printf／locale失败保留；当前固定路径修复和a6已越过旧guard，Own新观测options24／locale0，两个原flags808 load均0／1114。a6实际停点为RegOpenKeyExA在Native前被拒，原一次drain超时仍失败；Source已证明正常collector入口先尝试删除installStatus，再读取／检查标识，当前不是普通只读接口缺失。QQProtect exact readFlag／deleteStatus／条件CreateSetFlag许可已由用户明确授予本Goal，四目标Native静态参数／guard和Own对应已核；a7／a8实际Open0／Delete2、a8 Source Close0，无成功Delete／Set／QueryCreateSet续段证据。a8 cache guard保留历史，用户已另外明确授权exact APPDATA Seconfig.dat创建／截断覆盖及必要目录；a9真实260B／16＋244／Close1读后无写调用记录、前后字节同，MD5／parse接受UNKNOWN。a10越过材料FILETIME bare%llX后遇WMI误claim，a11越过转换后遇snapshot upper-free及独立BEE430 lifetime错误并failed close／explicit terminate；修后a12两错误未再现、关闭17／17完成，自然exit1，a12的PID旧错误由R1／a13越过，a13到stage43的options旧门禁经completed metadata-reader候选／a14越过；a14 client域拒绝／early-debt历史失败保留；a15真实CAPI成功后在sdk-table-init准入失败、close临界区状态失败的历史保留[DEVICE-CAPI]。a16真实generic RAM callback1／原pending关联及failed close／父terminate历史保留[DEVICE-PROGRAM]。pending payload专属lifetime增量后a17已取得真实Source snapshot capture1、同owner creator checkpoint校验及正常close；a17证据范围见[PENDING-LIFETIME]。新Normal vertical a1／a2完整SIGN前失败保持；creator open-drain最小候选已完成、3项MODEL／19拒绝及有限STATIC独审通过，a3实际public drain跨旧CRT gate并首次返回本地完整SIGN／encoder.prepare。a3当时最早break为post-SIGN Normal.step_once:159 _idle，失败时两operands未知；其encode_signed／connect／exchange／reply／安装／消费未到，后续a4／a5另记。Source normal carrier已存在，无需据此重建Native profile；实际endpoint额度未消耗，不因本地SIGN或Source close成功认作服务器验证／材料B进展。该public drain交接后已实际运行a4及a5；a5核心链获独立PASS，后续failure-close a2已补一条真实Source owner受控pre-callback故障后的物理清理正例，Normal queue1及callback后／decrypt内部等剩余异常所有权仍未闭合，无新SDK探针[NORMAL-VERTICAL]。候选默认写flag／partial风险边界不变，大SleepLease TIMEOUT_NOT_COVERED不计pass；隔离环境未替代Goal。完整离线 fixture 仍未建立，完整回调／pending／completion与生命周期仍未验证。getToken 原mode2队列的device admission R1候选已实现并限定批准，真实Source capture正例已由a17补证；Normal a1的step尝试在完整SIGN前被拒的历史保持，a3首次本地完整SIGN返回后仍未exchange／verified completion及SDK安装、下一次新材料SIGN消费；不能把心跳或 channel raw168 更新当作 SIGN cache6751858 安装。成功仍须真实匹配回包经正常Source completion、认证／安装／publication及同owner后续正常SIGN消费；SSO0、SDK返回、MODEL、loopback或bare owner close均不能代替全链验收。

当前同owner本地SIGN结构返回＋正常close的局部里程碑已在a7达成 [L7]，范围NO_NETWORK。
**历史阶段汇总（不作为 fresh nonA2 当前工程停工结论）**：`c7226cf` 引入有限 reply complete/cancel 入口，后续 fresh binder 已完成一次真实同 owner request→prepare wirecounter→原正常 SIGN 一次→frame→一次发送并收到首个响应 [BR1]。独立读取保存数据确认 command/body、wire32／SDK64、SIGN三字段及sourcefresh配置 bytes 全部匹配，不是长度比较。**当前状态以文首结论为准**：历史SDK1003、Own184B离线／CURRENT profile实际SSO -10003、旧NativeEnvelope及最新natural nonA2的API1200／PMHQ -2分别保留，不混用命名或因果。该历史路线未闭合真实材料链；后续Normal a5一条核心链已获独立PASS，完整SIGN独立真值／其余seq alias范围仍unknown。后续 mapped code 已证 scratch body>4096／cmd>160 的共享-2入口，pb producer保留8187B；Root+120 queue→consumer Ctx+10实例接线仍未证。Proxy／DLL本地完整8187B容量已有证据，但proxy外部signer、parent公开选择／实例及Native cmd-sign-callback边界未闭；两HTTP入口同后端、Direct独立session、mode=pure已证为health硬编码标签，非配置／后端状态，见文首。历史调用的唯一失败原因／网络副作用仍UNKNOWN，无已证的完整载荷容量路径契约，实际额度CLOSED，不继续新探针；Qimei有限材料因果盘点及本轮type1／issuer来源图均是静态结果，下一实施合同未定，不自动进入a2组装、issuer adapter或任何新请求。根因未证，不归因于特定凭据、登录owner、KDF、cipher或参数。

a7实际请求AES-256-GCM已用独立cryptography AESGCM完成认证解密并匹配保存plain，wire加密字段与保存ciphertext一致 [AE7]。
该PASS只覆盖一个实际request AEAD边界，不验证key derivation、137 cipher、SIGN算法或server接受。
无适用同输入SIGN真值且a7缺完整运行观测；Opus在新事实下撤回全SIGN真值前置闸，停止扩fullSIGN捕获，
SIGN正确性保持unknown待真实参考/服务器结果。AEAD证据、未实现的 exchange 草案和已实现的有限 reply 入口分别说明如下；咨询意见不作行为证据。
旧 `A/own-full-device-records-a1/live-prep/PREPARED.json` 仍为prepared=false，不用于真实GO；后续实际运行仍须具体授权。
不得把独立component当作source native pending/SourceEpoch receipt资格，也不以输出长度替代算法正确性。
Token/Qimei异步消费者及空值、UIN/config、刷新失败、取消和完整关闭验收仍未完成；两图目标契约保持。

### signed exchange 草案与既有 authenticated 交接

历史尚未实现的概念签名（该草案名仍未作为 API 交付；当前独立 `FreshNonA2SdkSession` 已提供正常 Source full-frame 编排，见文首）：`exchange_signed(command, body, sdk_sequence, sign_result, transport_context, deadline)`
返回真实关联的response bytes、command、SDK sequence，或保留实际阶段/在途副作用的错误。
请求及SIGN必须来自同一有效owner；发送保存的同一command/body及签名，不重SIGN、不走旧receiver admission或drain，
不默认补材料、不自动重发或跨runtime拼接。wire sequence必须明确映射到SDK sequence并检查expected command；
超时/取消区分未发送、已发送未响应及已响应，唯一IO owner负责接收/路由、deadline和关闭，不能把unknown当成功。

历史曾将“固定52230 cold SDK是否必须先认证登录”记为 **UNKNOWN**；现已由真正fresh无override的class2／跳peer lookup／显式16零key Source契约解锁本方实现，不再以登录或A2为该分支的必需前置。该Source契约本身未证明服务器接受；后续Normal a5已证一条真实Establish材料链，仍不外推全部命令或普通业务接受，SDK层未见D2检查不等于服务器承诺。
receiver `1BE3060` 接收外部 context；`1BE2F90` 调用参数是 `(command_cstr, body_ptr, uint32len, uint64SDKseq)`，
没有可当作 send-success 的 BOOL。固定 callback producer 已有源链：`72B078/72B70A/72B7DA` 经
`B9E850→1BE3060` 注册 `72B142`，再到 messenger weakref／VT30；正确 factory `B7C6C0` 对应
`MSFMessengerImpl` 的 VT30=`1B4E19E`（旧 `72EAF0` 归因已失效），发送经 `B7CE8A` 的状态4/5拒绝分支，
其余到 work `B7F7B2→D32138`；回包 callback 到 `BA20A0→1CE9930`。
`B7F7B2/rawB7EBB2` 只构造 callable 代码／管理记录，不是 SSO writer。
后续选中路径已恢复到 fixed52230 的 fresh cold/type2 writer：实际 outer=12，两个 cold SDK 命令使用 type2／16字节零 key；这仍不是服务器接受 prelogin 或必须登录的证据。
源证据：`A/OWN-SDK-RECEIVER-CALLERS-AND-NONJOIN-20261124.md` 及
`A/sdk-receive-registration-maps-source-a1`、`A/sdk-session-messenger-factory-source-a1`、`A/sdk-messenger-send-source-a1`。
当前参考 SSO 实现允许 session=None；非 `A2.o3.ecdh_access` 分支使用 encrypt_type2 零 TEA、不携 D2。
该实现源自参考 LLOB；目前 fixed52230 的 packet grammar、reserve 字段及 signature DTO 顺序已有源契约，不能因此沿用参考 profile 的业务值。fresh ordinary 分支的 Node initConfig→72EC24 producer 现已恢复，下述 binder 可从同 owner 已安装身份及显式业务 env 选择推导字段，不再要求调用方提供9个 opaque 字段；
既不能据此强制 authenticated live/D2 前置，也不能反称服务器已接受 prelogin。

现有 `primary_source_cold12` 为 fresh cold/type2 的 required-input 编码实现，不发送网络；本轮修复其与 Own 请求之间的真实命令入口不匹配：
固定表精确支持 `trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey` 与 `trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess`。原 encoder 错误接受裸名、拒绝 Own 完整名，已用 MODEL required inputs 复现并修正；4项受影响 MODEL 方法通过，prepare／encode 保留原 command/body，不在 SIGN 后 strip 或 alias。裸名及 A2 命令不是此 type2 encoder 的适用分支，仍显式拒绝。
`prepare` 先分配 source old-DWORD counter，调用方随后对同一 command/body SIGN，再将当前 `PrimarySignatureResult` 显式交给 `encode_signed`。
counter 取一次成功4字节熵作 little-endian seed，复用源匹配 MT624/397、low24拒绝采样到1..10M，再原子取旧值并 DWORD 回绕；它不是原 SDK uint64 关联号，也不引入新的 SIGN 数学序号参数。
已证 fresh 常量限定在该路径：route数字0保留空 String，非零转无符号十进制；peer A0／request reserve overrides absent、R flag0、K 两个 String 空。
Inner head 使用 `zero10 || hostMarkerBYTE || zero1`，保留 required options／reserve 的 absent 与 present-empty；signature PB1/2/3 为 sign/extra/token，原 adapter 未改。
TEA 保留16轮／big-endian／双反馈链／长度与随机首字节高5位规则；本轮另补解密末7字节必须全零的源校验。旧实现对8组确定性 last-byte-XOR1 损坏密文全部误接受；修复后8个 valid control 与8个 malformed tail 的 MODEL 断言通过，非零尾报 `SSO_TEA_PADDING`，不改变原空值／pad规则。调用方必须提供真实熵与 host producer，不能拿 MODEL bytes、51728 profile 或全空配置当52230实际输入。
Windows 输入 producer 复用既有模块／熵后端：两次独立 version 查询，GAA family2／23、flags80、一次6F resize及仅 node+D0→entry+10 的选中地址。已证明的正常转换域可直接判 IPv4=True（含0.0.0.0）、IPv6=any(address16)，不误排除::1、不以文本库猜测；非法 backing／非正常域显式 Boundary。padding 独立成功4字节 seed，每个随机字节消耗一个 MT word，不池化 word bytes；owned 与 borrowed 资源分别关闭／保留，构造失败释放已拥有资源。实现阶段的完整 MODEL API doubles 之外，独立本地 producer 检查现已通过 [LC12]：两次 GetVersionExW 成功，GAA AF2／23 均状态0，host marker=1；真实一次成功4字节熵驱动的 source counter 初值范围／递增检查通过。owned backend close 正常返回，逐 handle 回收状态未测。此结果仅覆盖本地 host／counter 输入 producer，不证明真实 frame、padding 熵、SIGN、服务器、安装后消费或完整关闭；该次 actual 尚未覆盖后续新增 binder 或实际 frame，不能外推现行绑定／发送成功。
源证据为 `A/cold-sdk-writer-trace-a1/selected12/` 的 packet-byte/head/signature/request/crypto/host-marker/host-conversion 契约，候选检查见 `A/source-cold12-encoder-a1/`；这些不证明实际 profile 已绑定、packet 已发送或服务器接受。

fixed reply 的源 frame 规则已有静态恢复：实际 decoder 输入包含总长前缀，先按接收 version 选类，本方有限目标仅 version12；response command 是第二个 header String，不是第一个。fresh class 仅对 `GrayUinPro.Check` 且 head 后 remaining>=5 时跳过4字节，其他分支不跳；TEA 解密／尾校验已有源依据与修复。参考 parser 的去前缀输入、head形状及宽松切片不能冒充该 fixed 合同。压缩虽已识别 zlib 路径及10／20／40／80倍尝试，精确失败status映射的等价接入以及通用／其他非空extension结构的ReadTag／group／typed getter接受条件仍未完成，保持Boundary；实际20B对应的有限正向结构已支持，不能由此外推整个decoder。有限fixed reply纯decoder已实现并对保存143B完成16项逐值PASS；C正式owner receiver编排已实现MODEL10，本轮真实同owner接收／public completion已到SDK1003，认证安装未达[RF]，不把一例command匹配外推为服务器所有回复命名契约。
证据：`A/cold12-signed-exchange-a1/command/`、`response/{RESULT.md,frame,tea,extension}`；命令修复及 TEA 尾校验实际 MODEL 证据分别在 `command/fix/` 与 `response/tea/fix/`。

fresh options 已找到真实 producer，旧 config-source 终点③及 input-audit unknown 被 `A/cold12-signed-exchange-a1/fresh-options-producer/RESULT.md` 在该 fresh 分支上明确 supersede。Node `initConfig` 的 machineId 非空时直接 copy；空值走未实施的 Composite MachineGuid 分支，不生成替代 UUID。appid typed None／0 取源 fallback `0x20067C69`，uint32非零取自身；legacy typed override不实现 JS 字符串词法；上节独立Own配置仅支持已证canonical ASCII uint32域，完整词法仍未知。String8 空、field16 absent、field26 present101、fresh route0 均有源生产依据。两条实际注册 listener 的 VT8 都为28F0 RET，NativeOptions records absent，所以 field21=False／records=() 可在该 fresh itinerary 内部推导；不延伸到 warm／其他 manager。

本方 `bind_own_cold12(inputs, own_inputs=..., appid_override=..., env_setting=..., init_config=None)` 对machine identity仅接受成功 own-business setup 后捕获的 immutable metadata.field20；不重读 caller dict 或直接读取 profile。machine bytes 必须非空、无NUL且可严格 UTF8 roundtrip，不支持即显式拒绝，不.hex／容错 decode。env 必须显式 DisabledEnvironment 或 EnabledEnvironment(host,port,sso_env_id,canary)，port 是 typed uint32；自算 active=(host非空且port!=0)或canary非空。inactive／disabled 输出 field13=None、field32空；active id非空才使13 present，canary保留空值。没有 readsuccess/active receipt、config.env.json IO 或全默认 Own profile。

`encode_own_cold12(originalrequest)` 先用真实 pending 资格检查及绑定配置，再 prepare 消费 wire32，调用一次原正常 owner.sign_result（同 command/body），再 encode，返回 RAM-only frame／wire32／SDK64／原签名 DTO。SIGN 不处于嵌套 `_busy/_operation`；输入端口阶段 busy fence 防止重入，counter 不回滚、不重试，不更改 SDK pending／假称发送。binder 仅管理自己的 encoder 与显式 owned inputs；关闭早于后端卸载，失败保留真实 cleanup debt，borrowed signer／SDK component 不关闭。MODEL 证明支持域的投影、身份、次序和资源行为；随后一次 staged actual 已证明 binder frame 正常 SIGN 字节被实际消费并发送 [BR1]。这不证明服务器材料接受，亦不将本次已安装 identity 的匹配倒推为历史 a7 profile exact binding 相符。证据 `A/cold12-signed-exchange-a1/{listener-effects,fresh-binder-contract,binder-implementation}/`。

本次 staged probe [BR1] 使用既有 Own profile，不改配置／identity；frame完成后仅一次 DNS first-address、connect、sendall，收到首143B一chunk，无extra、超时或重试。socket close、local cancel、WindowsOwner close 正常return，子进程RC0/reaped、draincomplete、debtfalse；逐handle计数仍未知。实验 endpoint `msfwifi.3g.qq.com:8080` 来自既有 canonical51728 connector，仅为本次实验选择；收到SSO header status0不反推52230通道、算法或材料业务成功。
离线源布局读取：len/version12/type2/flag0、zero-key TEA＋7zero通过，wireseq／完整cmd匹配，SSO signedstatus0、msgempty、compression0。实际extension20B的通用诊断shape为9varint、21varint、22bytes6（nested1var/2var/3bytes0）、25var、27var；在正常分配／copy前提下，该固定20B的NativeReadTag／group／getter路径已有源正向接受证明；未执行Original parser，不外推通用protobuf等价 [E20]。后续正式有限puredecoder已对保存143B完成16项逐值PASS，包含该20B extension；C正式receiver已实现MODEL10，本轮真实同owner接收已到SDK1003，认证安装未达[RF]。payload仅3B，源派生envelope field2 uint32=1003、无field1材料密文，是非零服务错误路径，未执行材料认证／安装／发布／消费。1003的源消息为“下游服务失败”，根因未证；静态接受证明不是材料认证或服务器成功 [SA][E20]。

major.node cachedData 旧证据仍只覆盖 startup，不是本次字段生产的证据；不再将已恢复 fresh fields 挂在 opaque cache／外部声明缺失上。warm update、空 machineId MachineGuid fallback、其他 MSF selection 及真实端到端发送仍未闭合；不是整包没有 producer 或所有字段都在 V8。

现有 `SsoTransport` 的 protocol12/legacy receiver 接线会在 enqueue 重 SIGN 并 drain，
不能直接用于发送 Own 组件保存的 SIGN。下层 `SignatureBytes.from_primary_result`、
`build_service_packet/parse_service_packet/split_frames` 与 `SsoSocket` 可作后续接线候选，不等于已接通。
来源：`primary_sso_transport.py:50-82/90-128/209-244/283-303`、`primary_sso_codec.py`、`primary_sso_socket.py`。

L旧README不能代表最新状态：R7公开摘要声明注册ACCEPTED／SSO0／ONLINE后关闭，worker终态为非正常退出，本轮未读raw独立复验；R10仅pending SDK_SECURE_A2_ESTABLISH，sdk_complete=False／SDK_WORK_UNSUPPORTED。on_authenticated(sessionmaterial,profile)已有接点，但不交付SIGN owner／existing transport／fixed52230 readiness，finally关闭transport；SDK sender／setSession仍absent，STATUS通知不是材料notify。限定本轮检索未见新的qualified adapter或SDK正材料，不作全局不存在断言。若有更新carrier，仍需公开入口及版本资格证据；不据此推断必须D2、不兼容或1003原因 [LOGIN]。

已有 authenticated 载体交接代码，不能再描述为“没有任何 handoff”或必须移交活 socket：
`run_authenticated_sdk_session.py:432-439/501-520` 要求 ONLINE、恰好一次 RAM material 回调；
`:531-543` 正常关闭登录资源，`:561-579` 以 `network.connect_sdk` 新建 `AuthenticatedSdkSession`。
登录侧 `L/registration_overlay/resident_run.py:148-153` 仅在真实 ONLINE 且 bound 相符时调用 `on_authenticated`，
`:175-177` 明示原连接已关闭。这是一次性 RAM 凭据 → 新 SDK connection 的交接合同。
它仍属于 experimental51728，`AuthenticatedSession` 强制 51728；
`A/authenticated-sdk-integration-a1/RESULT.md` 只有代码证据，没有本项 actual QR/network/factory 运行证据，不能证明 52230 互通。

**采用该 authenticated 载体路线时**，外部一次性交接清单如下；它不是固定源 cold SDK 的唯一已证前置：

- 登录 owner 提供合法已有 RAM session/context/profile 材料及版本、有效期、UIN/config 一致性；原值仅私下交接，固定52230适用性另核。
- 明确新 SDK connection 的 connector、唯一 IO owner、wire sequence 到 SDK sequence 的关联，以及 deadline／局部取消／关闭和归还责任；不要求复用已关闭的登录 socket。
- 明确一次发送与 correlated reply 的使用契约，不接受伪造 session，不把51728代码或旧 ONLINE 当52230互操作证据。

本方已实现 `PrimarySigner.complete_own_device_request(request, responsebody, transport_status=...)` 与
`cancel_own_device_request(request)`，Windows 包装经 `_operation` 调用。组件维护真实原 request identity、
不可变 decode material、实际 pair+48 bound snapshot 和多个 pending；复制／跨 owner／已取消／已关闭请求被拒绝。
资格预检不改变其他 pending 或毒化 signer；局部取消不表示外部网络已中止。
公共入口内部执行关联、认证解码、token 解析及源序 cache/persist/root 调用，不接受“已认证 bool”或 parsed material 直接安装。
GCM 失败不使用 primitive 可能附带的 plaintext，status3 不安装；验签 key 来自本次 request.peer_key。
本方 current 状态与 legacy runtime current 独立；current 先更新 deadline/features 再重读当前 mode，archive 验签不要求未使用的 deadline。
失败保留按阶段已发生的状态／缓存变化，不声称全局原子回滚。当前实现及 MODEL 分支边界见下方。
已取得wireseq／cmd匹配的真实raw响应；有限puredecoder已实现并对保存143B完成16项逐值PASS，C正式owner receiver已实现MODEL10。SDK仍拒绝1003、无材料密文；真实sameowner接收／publiccomplete已执行但SDK1003在响应AEAD前拒绝，该RF交易认证安装未达[RF]；后续Normal a5已补一条安装发布／消费正例，不能重标RF为成功，也不能再统称“本方 public reply API 缺失”，
也不把尚未证明为首阻塞的 native binding 扩成 receiver/VM/CRT 工程。
下一次 one-shot 复现须另获Root新GO：先取得针对1003的证据假设并补适用receiver／decoder接线，再以同 owner 已安装身份和显式 env／appid 选择使用 fresh binder，并落实适用传输契约（如采用 authenticated 路线则使用上述交接）→同 owner request/SIGN→发送保存 command/body/SIGN→
核验wire→SDK sequence及expected command的真实reply→用本次request快照认证解码→成功解析/校验后本方安装发布→同owner后续SIGN实际消费新材料。
每步均须保留真实失败和所有权状态；已有有限 reply 入口不代表 exchange、完整安装发布或完整 Goal 已完成。

仅当全部适用验收成立，且以下连续证据绑定同一有效 runtime，才能把完整 Goal 标为 complete：

1. 固定源与实际候选可识别，本方输入、UIN/配置、会话及所有权合法。
2. 取得真实本方请求的关联响应，或来源合法通知材料；分别保留请求关联或通知来源证据及失败语义。
3. 该真实关联响应或合法通知材料直接经校验解析，安装并发布到该 runtime 实际材料 owner。
4. 后续正常返回的 SIGN 真实选中并读取新材料；证明因果关系而非长度比较。
5. 适用刷新、空值、失败、取消、关闭及异步所有权验收均成立，资源状态可核对。

### 本方 reply pipeline 当前有限实现

独立审查 r1 已修两处局部缺陷：原 request 资格在 public_call 前纯预检，重复取消／晚到／复制／跨 owner 拒绝不会毒化 signer 或其余 pending；archive mode0 不再要求未使用的 deadline，仍以 request.peer_key 实际验签，current 缺 deadline 仍显式停止。新增 MODEL 公共入口和无 deadline archive 回归通过；不改变下述 root-only 与 teardown FAIL 限制。

有限 reply 实现最初交付于 `c7226cf`，不是当前全部源码的 HEAD 标识；实现输入为 HEAD `2ebd507`／既有 source `680b`，新增路径仅执行纯 MODEL 验证。历史 [L7] a7 的真实137、codec、SIGN及返回级 close 绑定其原输入；未运行本轮 reply 代码，不能自动重标为新版 native 证据。

新增 `complete_own_device_request(originalrequest, responsebody, transport_status=...)` 经 Windows operation、PrimarySigner public_call 在组件内部解码；同组件保留多个原 request identity、不可变 decode material 与实际 pair+48 bound snapshot，支持局部取消／关闭拒绝晚到，不代表网络已中止。mode0 current 先更新 deadline/features，再读取本方独立 current.payload_mode；archive 总是验签，验签用 request.peer_key。GCM失败／status3不安装。空 token 保留旧 cache，非空按源锁、独占copy及可选持久化的源次序更新；失败不回滚已写缓存。

当前 MODEL 空／非空 null-provider 路径真实调用 wrapper 并完成 source2583 root，dispatch_result=0；实际分支未进入 token-setter／expire，不能据此声称下游消费者成功或完整 published。返回字段分别表达原 dispatch_result、root/setter/expire completion 及 cache_updated，没有响应认证凭据或新 proof registry。显式非空持久化callable的历史MODEL fixture在缓存已更新后命中当时诊断文本 `1BE5A54 provider vtable+28` Boundary，后续发布未达；fixed callsite已校正为1BE5A53。此历史条件失败不代表fresh NULL路径必经该Boundary，可选持久化不等于内存安装／发布 [PERSIST]。

fresh成功主干此前缺少真实认证非空token／cache更新及同owner后SIGN消费，现已由Normal a5限定补证；当前剩余是其他feature／expiry／bound与warm刷新／失败／空值条件，不是“安装后必撞provider”或“所有下游函数未实现”。非空token先在锁内写timestamp／token／bound，再执行可选持久化；空token保留旧cache。MATERIAL-B-EMPTY-REFRESH-MODEL/a1 在现有 empty 用例加入旧 timestamp／token／bound 哨兵、新 timestamp999 与不同 request bound，限定 MODEL 确认空 token 刷新后三个旧字段保留、failure0、pending 消费及 Source 0x2583 publication；focused unittest 1项、AST／diff 检查 PASS，证据 `A/overall-signing-service/empty-refresh-model-20261201/a1/RESULT.json`。后续 SIGN 未证：direct runtime 与现有 reference SIGN adapter fixture 不能证明同一有效 runtime；原 installed runtime scope 的 close 错误保留，不称正常关闭。真实空 token 回包仍 UNKNOWN，不构成空刷新闭环完成或整体业务新进展。root／setter／expire入口均已有，旧MODEL只返回root不证明全部分支。下一SIGN从同一cache clone；feature1!=1走fallback而不消费new token，valid且无refresh时token可作为_sign_body的d／digest输入；条件refresh中device VT+40非BEE3C0且无匹配binding才是具体Boundary，并非所有fresh必经 [PERSIST]。

有限边界：mode0 缺少源未初始化 stack 字段显式停止；真实 features 已写 map/provider/persist 后通知命中 `1C41B10` 时，feature4的所有非0／1值现按固定117B的RET分支返回真实getter EAX；缺／非法settings4按源归2，可正常销毁callable副本、解锁并回原验签。feature4=0现已实现Source whole truecold getter／ctor／M、Wslot8及精确日志后重读，feature4=1原1C41C20精确Boundary现已替换为第5节部分 M／W 候选，保留已写deadline／features／可选persist副作用；非冷D45A00仍未实现，feature4=1整链、另六execute及完整生命周期仍未完成。纯 PrimarySigner 模型在业务 root 返回后的 registrar.close 仍因缺少正式 direct close scope 而 cleanup_failed，组合 publication+close **未通过**；没有伪造 WindowsOwner／切 backend。MODEL语义断言通过不等于该 teardown 成功，部分虚拟资源债务仍保留。

证据 `A/own-reply-pipeline-a1/`。该历史MODEL报告未证明固定服务器mode0材料签名／实际消费，也未执行网络或native；后续Normal a5的真实mode0验签与同runtime消费独立PASS不回填该报告，真实通知及其他分支仍缺，本次后续实际raw响应证据另见 [BR1]。完整 Goal 保持 ACTIVE。

## 8. 安全证据索引

- [WARM-REFRESH] 本地私有证据（不随Git发布）：`A/overall-signing-service/normal-source-warm-refresh-20261201/a1/{EXECUTION-RESULT.md,EXECUTION-RESULT.json,chain-binding.private.json}`。同根`a2/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`、`a3/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`记录65s自然等待后的树回收失败／修复和drain超时；a3 after-drain与after-close分时错误不可倒填。a1自然backoff skip／同材料SIGN保留与warm更新NOT_PROVEN分开；三次13true／5coverage UNKNOWN、返回级close／已见资源及OS回收分别限定，不回填缺失observer；当前停止重复warm运行。

- [NORMAL-VERTICAL] 本地私有证据（不随Git发布）：`A/overall-signing-service/normal-source-vertical-20261130/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`及同目录`a2/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`、`a3/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`与`a4/{EXECUTION-RESULT.md,EXECUTION-RESULT.json}`，以及`a5/{EXECUTION-RESULT.md,EXECUTION-RESULT.json,chain-binding.private.json}`（raw与各摘要值只留私有G）。a5独立A5-CORE-VERTICAL-VERIFY/a1 PASS仅限Establish mode0原reply→SDK/getToken cache安装发布→同runtime第二SIGN消费；首drain FAIL／RC1、正常close17／18、资源0分别保留。a4首次外层关联回复与completion尺寸失败／Normal queue1及Source failed close／OS回收分别限定，见正文；frame候选证据同根`response-material-frame-20261201/{checks.json,focused-tests.log,baseline-regression.log}`仅MODEL，不代表内层SDK成功、安装消费或close修复。a3实际public drain／首次本地SIGN返回、post-SIGN _idle FAIL、Normal queue0／Source17／18及OS回收分别限定，失败瞬间operands和postclose completion receipt UNKNOWN。a1原draining admission失败与a2条件化public drain的CRT FLS失败分别绑定；真实snapshot／Source close、Normal queue债务、监督回收与未运行网络／安装／消费分别限定。a1／a2实测未改Source；后续creator open-drain两Source候选及当前绑定的3项MODEL／19拒绝、closing AST等价证据见同证据根下`creator-open-drain-20261130/{RESULT.md,recovered-checks.json,recovered-focused-tests.log,candidate-freeze.json}`，有限STATIC独审APPROVE仅限定该候选，不替代a3真实Owner／drain／SIGN记录或证明完整业务，旧heavy两项ERROR原因UNKNOWN保留。a1–a4未获得材料B成功的历史保持；a5已新增限定核心正例，仍非算法全部完成／全Goal验收。既有顾问停止进一步咨询的边界保留，不代表本批新决策批准。

- [PENDING-LIFETIME] 本地私有证据（不随Git发布）：`A/overall-signing-service/pending-payload-lifetime-20261130/{RESULT.md,STATIC-REVIEW.md,pins.json,manifest-binding-a1/RESULT.md}`；同证据根下 `own-device-drain-20261129/a17/{RESULT.md,RESULT.json}`及`a16/CORRECTION-SECONDARY-ROWS.md`。a17报告raw SHA256分别为 `332cb560be2976aed62dd0af4c62900b927527e4c4c6235663ab7c952757bae1`／`39f7c375d99cc0b938f5fc80b5f8773b8e7bfbb7f490941fb8f635e4a642c9f0`。三Source／test冻结绑定见pins；有限MODEL／raw542完整性与genuine snapshot／同owner校验／close分别限定；原drain失败保留，未运行genuine public completion／材料安装。完整Goal仍OPEN，既有顾问边界不代表本批新决策批准。

- [DEVICE-PROGRAM] 本地私有证据（不随Git发布）：`A/overall-signing-service/device-encode-program-20261130/implementation-a1/{RESULT.md,pins.json,STATIC-REVIEW.md}`；同证据根下 `own-device-drain-20261129/a16/{RESULT.md,RESULT.json}`。候选direct_scopes8132fac…52ec／entry_direct96fda…437f5／fingerprint1991eb…37e91／test844d…e912绑定见pins；a16最终报告raw SHA256分别为 `4c8b99c59ddeca6db86e45e1f7eb4b36fcf90fa9a133e665027e42aa9a9d53c5`／`bc9a937e677ccb5012c4d2c8d2cdb3993faab2e42231356c0280d4e88779eb4d`。STATIC／拒绝MODEL／reference vectors／raw542完整性与真实请求前缀分别限定；a16整体FAIL，实际请求／pending前缀PASS，不是Normal capture、材料或clean close验收。既有顾问边界不代表本批新决策批准。

- [DEVICE-CAPI] 本地私有证据（不随Git发布）：`A/overall-signing-service/device-request-capi-20261130/{CAUSE.md,STATIC-REVIEW.md,implementation-a1/RESULT.md,manifest-binding-a1/RESULT.md}`；同证据根下 `own-device-drain-20261129/a15/{RESULT.md,RESULT.json}`。a15最终报告raw SHA256分别为 `e0cdb20fa6f38e9552f98549d2db54289d9c72b16fab93902fe61950aa6dbdc7`／`02347a1555e80c6176e148dd7c5fff96769bb98287c302ffa9dd3aa0f7e890c0`。STATIC／MODEL／raw542完整性与真实API前缀分开；a15整体FAIL，无材料请求或clean close，未测发布后debt正例不计pass。完整Goal仍OPEN；既有顾问咨询边界不赋予本批新决策批准。

- [PID-OPTIONS] 本地私有证据（不随Git发布）：`A/overall-signing-service/record-cipher-caller-20261130/{CAUSE.md,implementation-a1/R1/RESULT.md,implementation-a1/R1/REVIEW.md,manifest-binding-r1/RESULT.md}`；同证据根下 `module-sync-runtime-20261130/{CAUSE.md,implementation-a1/RESULT.md,implementation-a1/REVIEW.md,manifest-binding-a1/RESULT.md}`、`own-device-drain-20261129/{a13/RESULT.md,a14/RESULT.md,a14/RESULT.json}`。R0/P1历史、R1有限MODEL／12项options MODEL、a13正常close与a14early-debt失败／terminate按原范围分开；raw542完整性非业务验收，a14 CAPI实际操作UNKNOWN；后续device候选与a15实测另见[DEVICE-CAPI]，不追认旧结果。

- [BUSINESS] 本地私有证据（不随Git发布）：`A/overall-signing-service/own-device-drain-20261129/{a9/RESULT.md,a10/RESULT.md,a11/RESULT.md,a12/RESULT.md,a12/RESULT.json}`；同证据根下 `device-material-log-20261130/{CAUSE.md,implementation-a1/RESULT.md,manifest-binding-a1/RESULT.md}`、`device-conversion-route-20261130/{CAUSE.md,implementation-a1/RESULT.md}`、`snapshot-free-20261130/{CAUSE.md,implementation-a1/RESULT.md}`、`record-tree-lifetime-20261130/{RESULT.md,REVIEW.md}`、`device-pending-admission-20261130/{RESULT.md,RESULT-R1.md,REVIEW-R1.md}`、`ownership-transport-integration-20261130/manifest-binding-r1/RESULT.md`。真实a9–a12／局部MODEL／限定review／raw integrity分别绑定；原pointer alias未知、a11 failed close与a12正常close分开，device transport正例／同runtime闭环仍未覆盖。

- [CWIO] 本地私有证据（不随Git发布）：`A/overall-signing-service/source-cache-wio-20261130/{RESULT.md,REVIEW.md,inputs-checks.json,manifest-binding-a1/RESULT.md,sleep-lease-status.json}`。冻结候选／limited review／19项focused MODEL、5项formatter MODEL及真实NOT_RUN分开；大SleepLease TIMEOUT_NOT_COVERED不计pass。默认False公开开关与exact源路径／counts／Close债务边界保留；此审查时genuine NOT_RUN，后续明确权限与a9真实只读调用按 [BUSINESS] 另记，不回填旧证据。

- [CACHE] 本地私有证据（不随Git发布）：`A/overall-signing-service/registry-call-scope-20261129/native-a1/PARENT-CALLER-FINAL.md`结合原OPTIN-REVIEW；同证据根下 `own-device-drain-20261129/{a7/RESULT.md,a8/RESULT.md,a8/RESULT.json,a8/recovery-checks.json}`、`logger-lstatus-long-20261129/{RESULT.md,manifest-binding-a1/RESULT.md}`、`cache-path-format-20261130/{CAUSE.md,implementation-a1/RESULT.md,implementation-a1/SOURCEHASH.json,local-state-a1/metadata.json,local-state-a1/RESULT.md,local-state-a1/backup-checks.json,local-state-a1/RESULT-supplement.md}`。a8恢复者／原执行者区分、旧准备NOT_RUN／实际执行区分，保留日志无emit及缺失sign字段等限制；5项cache MODEL非genuine；冻结WIO候选与19项focused MODEL、SleepLease未覆盖及独立显式写授权条件见 [CWIO]。

- [REG-AUTH] 本地私有证据（不随Git发布）：`A/overall-signing-service/registry-call-scope-20261129/{native-a1/RESULT.md,OPTIN-REVIEW.md,local-state-a1/RESULT.txt,local-state-a1/metadata.json}`。固定Source静态删除调用、既有adapter静态scope、只读当前状态／私有export分别限定，不把旧native命名的fixture或metadata当实际Source mutation；后续四目标正常路径写guard／具体参数已由 `native-a1/PARENT-CALLER-FINAL.md` 闭合，但非Native OS执行证明；exact本Goal授权后a7／a8实际结果见 [CACHE]，不据授权推断成功修改。

- [WLAN] 本地私有证据（不随Git发布）：`A/overall-signing-service/wlan-printf-source-20261129/RESULT.md`及其 `string-branch-a1/{CONTINUATION.md,PRIMITIVES-FINAL.md}`；同证据根下 `wlan-fixed-path-20261129/{RESULT.md,REVIEW-a1.md,manifest-binding-a1/RESULT.md}`、`data-cache-windows-domain-20261129/{RESULT.md,REVIEW.md}`、`own-device-drain-20261129/{a6/RESULT.md,a6/RESULT.json}`。固定Source／10与23项MODEL／a6真实观察分别绑定其输入，原扩展20项1FAIL＋3ERROR保留；a6只证本方局部依赖进展与故障后关闭，不证明Native QQ启动或材料业务，a6未发生Native registry调用；其后已证Source delete先于标识读取／检查，当前授权及剩余写条件边界见 [REG-AUTH]。

- [APHYS] 本地私有证据（不随 Git 发布）：`A/overall-signing-service/adapter-physical-buffer-20261129/{RESULT.md,R1-RESULT.md,R2-RESULT.md,REVIEW-a1.md,REVIEW-r1.md,REVIEW-r2.md,R2-SOURCEHASH.json}` 与其 `manifest-binding-r2/RESULT.md`；同证据根下 `own-device-drain-20261129/{a4/RESULT.md,a5/RESULT.md,a5/RESULT.json}`。旧20 MODEL／R0、R1 P1修复、R2 focused8与限定独审、a4失败及a5实际路径分别绑定各自输入，不重标旧证据；a5只证本方物理输入进展与故障后关闭，不证明完整材料或 QQ历史heap／startup Native。

- [DRAIN] 本地私有证据（不随 Git 发布）：`A/overall-signing-service/own-device-drain-20261129/{a1/RESULT.md,a2/RESULT.md,a3/RESULT.md,a3/RESULT.json,WAIT-CAUSE-AND-NEXT.md,OPUS-CONSULTATION-BOUNDARY.md}`、`A/overall-signing-service/adapter-raw-source-20261129/RESULT.md`，同证据根下 `adapter-cache-lifetime-20261129/{RESULT.md,REVIEW.md,SOURCEHASH.json}` 与 `manifest-checkout-scope-20261129/raw-byte-delivery-fix-a1/{RESULT.md,checks.json,raw-restage-14.json}`：真实 drain／close 失败、同 callback 后续进展与固定 Source 静态事实各按原范围；顾问旧意见与本轮拒绝分开，readonly QQProtect opt-in False 未关闭 QQ 服务／防护，顾问对该开关的混淆不作技术事实。B 已限定批准、真实 after a3 证明该故障后关闭完成；原 a1／a2／B a3 的 Address 业务失败保留为历史；当前 A R2及a4／a5证据见 [APHYS]，不构成 SDK／SIGN 材料正例；Git交付执行状态另见交付记录。

- [INIT] 本地私有证据（不随 Git 发布）：`A/overall-signing-service/capi-baseline-98261c9-20261129/RESULT.md` 与 `A/overall-signing-service/own-production-init-20261129/{a1/RESULT.json,a2/RESULT.json,a3/RESULT.json,ASYNC-CAUSE.md}`，以及同证据根下 `own-close-quiesce-fix-20261129/REVIEW.md`、`own-close-manifest-bind-20261129/{RESULT.md,PINS.json}`：baseline 两同因失败、a1／a2 关闭失败、修复限定批准和 a3 本方初始化→直接关闭通过分别绑定各自输入；不证明正常 pending／SIGN 材料消费。

- [MW] 本地私有证据（不随 Git 发布）：`A/overall-signing-service/mw-heartbeat-core-20261129/{RESULT.md,REVIEW-ADDENDUM.md,FINAL-BINDING-P1.md,PRODUCTION-PINS-P1.json}`、`A/overall-signing-service/mw-heartbeat-core-20261129/mechanical-eol-20261129/{RESULT.md,PRODUCTION-PINS-EOL.json}`；同证据根下 `mw-heartbeat-threads-20261129/{RESULT.md,checks.json,RESULT-p1.md,checks-p1.json}`、`mw-normal-transport-20261129/interim.md`、`mw-spine-review-20261129/RESULT.md`。原线程 P1 已修复／限定增量独审批准，上一交付 manifest 已绑定；本轮 close-quiesce 修复最终绑定及 a3 实证见 [INIT]；初版 pins 不资格化该修复，原失败与 `changes_requested` 保留。实际 pending／整链 NOT_RUN；fixture止损及下一步按正文边界保留。

- [M] `A/own-device-mix-producer-a1/independent-live-a1/RESULT.json`：本地17B实际与重算、资源0。
- [D] `A/own-device-value-producer-a1/rev2/independent-live-a2/RESULT.json` 及 `DATAFLOW.json`：
  本方 key25 实际恢复与后续独立重算；两个报告分工不同，不能只读初始 not_run 字段。
- [Q] `A/OWN-QIMEI-GETTER-CONTRACT-20261124.md` 与
  `A/own-qimei-cold-record-input-a1/{RESULT.json,checks.txt}`：源语义与3项受控检查。
- [S] `A/OWN-SDK-GENUINE-PAYLOAD-DEPENDENCIES-20261124.md`：载荷、SIGN依赖及缓存语义。
- [L5] `A/own-business-bootstrap-a1/independent-live-a5/{RESULT.json,OFFLINE-DATAFLOW.json}`：
  a5实际阶段、cleanup失败及其后offline结构检查；不验证记录值/独立body解密/server。
- [L6] `A/own-business-bootstrap-a1/independent-live-a6/{RESULT.json,OFFLINE-SIGN-STRUCTURE.json}`：
  a6同owner SIGN返回及source字段结构已核、response cache material String销毁失败、非法指令退出；算法/server及fatal原因unknown。
- [L7] `A/own-business-bootstrap-a1/independent-live-a7/RESULT.json`：
  同owner本地137/codec/SIGN结构返回、owner及4资源close正常返回、进程RC0/reap/CIM0；仅局部里程碑，算法/server未证。
- [BR1] `A/cold12-signed-exchange-a1/first-raw-reply-a1/RESULT.json`、`first-reply-offline-a1/RESULT.json` 与 `FIELD-SHAPE.json`：一次真实binder/SIGN/frame/发送/首raw响应及独立bytes匹配；SDK1003，无材料闭环；关闭仅return级。实际20B extension后续静态资格见[E20]，错误源消息见[SA]。
- [LC12] `A/source-cold12-encoder-a1/local-inputs-a1/RESULT.json`：真实本地 host／counter producer PASS；API状态及返回级 backend close 已核，逐 handle 未知，不是 frame／padding／网络或材料闭环证据。
- [AE7] `A/a7-request-aead-independent-a1/RESULT.json`：独立AESGCM认证解密及wire字段匹配PASS；
  仅a7实际请求AEAD，未验证SIGN/key derivation/137 cipher/server/材料安装后续SIGN。
- [W] `A/own-full-device-records-a1/{core,windows,wmi}`：正常域源码及受控集成已通过独立 review；
  检查仅按冻结输入及各报告覆盖复用，不代表 actualOS 已运行；不得读取或发布 raw 捕获补正文。

本次当前状态校准只修改本权威文档，不执行 tests/native；本方 reply 的 MODEL 证据不替代 a7 原输入的真实执行证据。既有受控 cache 析构证据：
`A/own-provider-cache-upper-delete-a1/RESULT.md`；a7实际局部结果见 [L7]，完整Goal未完成。

- [OS] `A/overall-signing-service/{service-surface,core-status,runtime-material-status,OPUS-CONTEXT}.md`：整体三层范围、限定入口检索及当前缺口；不是另一份业务状态机，顾问简报不作源码审查或行为验收。
- [SA] `A/cold12-signed-exchange-a1/sdk1003-request-audit/RESULT.md`：1003源消息、失败保旧／pending释放语义及请求链未证边界，不提供根因诊断。
- [E20] `A/cold12-signed-exchange-a1/actual20b-extension/RESULT.md`：固定实际20B的静态正向接受证明，依赖正常分配／copy；该报告本身不证明Original执行、通用protobuf等价或production接线；后续有限B／C实现及其证据范围见顶部。
- [P256] `A/cold12-signed-exchange-a1/independent-p256-a1/RESULT.json`：实际私钥／sharedX未捕获，独立数学检查未执行，结论unknown。

- [POST] `A/overall-signing-service/OPUS-AFTER-RECEIVER-{CONTEXT,ADVICE}.md`：交付后完整brief及顾问取舍，非source审查／行为证据。
- [TR] `A/overall-signing-service/transport-contract/{fixed52230,login-side}.md`、`transport-contract/readiness-source/RESULT.md`保留历史范围；新增`type1-issuer-readiness/RESULT.md`闭合选中TCP的U类型／send-completion及socket-owner门／匹配ping发布，`own-login-issuer-compatibility/RESULT.md`给出Own issuer结构候选。认证协议绑定／当前票据有效性仍OPEN，不证明1003原因，无新probe授权。

- [RI] `A/overall-signing-service/request-independent-points/` 下 `p256-{controlled-check,interoperability-diag,source-diagnosis}`、`OPUS-P256-OUTCOME-{CONTEXT,ADVICE}.md`、`sdk-command-selection.md`、`establish-input-reachability.md`、`record137-nonzero-sensitivity/RESULT.json`及`actual137-counterfactual/`：受控独立检查／源边界／HYBRID对照与实际输入缺口各按原范围，不作1003归因。

- [CUR] `A/overall-signing-service/request-independent-points/` 下 `actual-request-aead/RESULT.json`、`sdk1003-next-request.md`、`refresh-clock-mismatch/RESULT.md`、`device-mix-static-bridge/RESULT.md`、`state17-first-consumer/ADDENDUM.md`、`actual-input-capture-completeness/RESULT.md`及`OPUS-CLOCK-CORRECTION-{CONTEXT,ADVICE}.md`：本交易AEAD／源状态语义／静态假设／未接入采集候选分别限定范围，顾问更正不作source证据。

- [PERSIST] `A/overall-signing-service/request-independent-points/sdk-publication-provider-target/{RESULT.md,FRESH-PATH-ADDENDUM.md}`：可空generic persistence callable的固定callsite／fresh NULL及未知非空installer；非所有fresh成功的发布门槛。

- [LOGIN] `A/overall-signing-service/request-independent-points/login-sign-integration-new-evidence.md`：R7／R10公开摘要及有界入口核对，非raw独立复验或SDK正材料／52230资格证明。

本轮settings notify修复先以受控feature4=2在旧代码复现无条件Boundary；不是历史1003的已知case。当时修后12项pipeline MODEL通过，新增缺／非法4归2后继续真实零签名验签并拒绝auth3，0／1在该历史输入仍失败；feature4=1当前部分候选及旧test的新ERROR见第5节，不能把旧12项重标为本轮全绿；不证明有效材料安装／消费，也不改变真实1003根因。证据：`A/overall-signing-service/settings-notify-implementation/`。

feature4=0有限cold closure的源控制流及四锁operation适配现已实现，受控MODEL输入下真实public owner／lease／SRW两操作已获限定PASS；异常／dirty与完整EH／close域仍未全验收。这不是整scheduler已证必需或材料闭环。feature4=1七注册已进入第5节候选，Est之外六execute仍未完成；原此处未展开的历史状态不再作为当前硬断点。没有新增网络执行。

- [OFF] `A/overall-signing-service/offline-request-crypto-a1/execution-a1/{RESULT.md,verify.json,preflight.json,actual-provenance.json,process-terminal.json}`：单次新离线actual完整采集／28项独立比较／版本与生命周期事实，仅按该新样本范围复用。

当前feature4=0增量已实现四种SourceSRW backing的有限适配：global677CEF0、W+A0、M+10、W+10，限定原Windows public completion／owner／service／真实lease／allocator与Source帧。Windows operation中public_call退出后、原lease退出前仅整组清洁port／配对debt解绑，singleton／8B backing及native写保留；异常收尾保留原错，unknown／held／native／write／unpin失败不退债、不强解锁，旧BBB730域不放宽。下一操作需重新发行端口，旧实例因exact registry identity失效。

本轮13项pipeline MODEL＋2项旧BBB730 SRW＋1项clean-detach MODEL检查通过，按各自原范围复用；日志没有完整历史逐输入hash／时间，不能将这些OK泛称最终全部路径证明。新增wholecold的MODEL SRW边界检查证明字段／顺序／日志effects重读及真实auth3拒绝。随后Native a1首CREATE因feature46=1且缺state17_owner而FAIL，SRW观察0，原失败冻结；a2仅改分析child传显式deterministic MODEL17B，通过现有空records条件cipher路径，不改featureflag、不证明producer或cipher truth [COLD0]。

a2限定actual PASS：真实Own factory／public owner／lease／SRW，MODEL carrier／CAPI／clock／random／17B／空records／零签名response；两次公开CREATE→complete都返回failed/auth/3 DTO，owner保持open，singleton outer数值复用、观察port数增加、旧引用identity()调用抛出任意Exception（未保存类型，不作动态exact-registry归因）、registry清空、owner.close返回。14条原srw_import return观察对应4地址，计数排序2／4／4／4，acquire7／release7、failure计数和0；这不是逐API／native backing／M/W记录／knownmask的全量观测。parent／child均0并reaped，匹配alive0，无逐native handle全关闭证明。public cancel、实际异常／dirty路径未执行；旧Pure PrimarySigner MODEL close FAIL不被覆盖。非冷D45A00仍未实现；feature4=1已进入第5节部分候选、整链尚NOT_RUN，不回填本历史实测。真实材料安装／同owner下一SIGN消费均0，完整Goal各分支未完成。下一业务优先真实carrier／source，不据本次PASS启动新的内部proof或网络 [COLD0]。

R33旧域参考两次有限方向均STOP：四参直接投影未导出state17；aggregate现成reference初始化在缺allocator selector issuer处Boundary，cipher未达。这些是当前投影／契约缺口，不是Original expected失效或已证cipher差异；未为迎合expected修改生产实现。

- [COLD0] `A/overall-signing-service/feature4-zero-operation-implementation/{RESULT.md,native-execution-a1/RESULT.md,native-execution-a2/RESULT.md}`：实现／MODEL及a1失败／a2限定Native观察分别适用，不证明真实材料或完整异常生命周期。

- [RF] `A/overall-signing-service/real-fresh-reply-complete/execution-a1/{RESULT.md,verdict.json,capture-limits-safe.json,reply-inspection/DECODED-RESULT.md}`：一次新真实fresh交易的完整采集／同owner关联completion与SDK1003分阶段失败，非材料正例或server／算法正确性证明。
- [SENT] `A/overall-signing-service/real-sent-request-independent-verify/RESULT.md`、`real-sent-wire-body-binding/{RESULT.md,ROOT-ACCEPTANCE.md}`：本轮实际已发送输入28项独立比较及outbound原SDK body绑定，非完整SIGN／inner cipher／server或材料闭环证明。
- [SDKH] `A/overall-signing-service/pmhq-existing-sdk-history/a1-20261126T095201Z/{result.json,evidence.md}`、`official-sdk-history-qualification/RESULT.md`：固定官方SDK-only14组配对的显式0与cipher候选资格，不是Own安装消费。
- [A2] `A/overall-signing-service/a2-material-business-contract/{CONTRACT.md,SAFE-INPUTS.json,FINGERPRINT-REFERENCE-READINESS.md}`：既有SDK body／producer和type1输入未闭合边界；指纹实测另见[FP]。
- [FP] `A/overall-signing-service/official-request-fingerprint-compare/{RESULT.md,RESULT.json}`：修正前一个合格官方向量的一次纯函数比较不一致；历史结果保留。内置分支Source来源核对见`A/overall-signing-service/official-fingerprint-source-qualification/TRANSFORM-CONTRACT.md`及[FPKEY]，修正后同向量结果见[FPRECHECK]；非完整SIGN数学或1003因果证明。

- [FPKEY] `A/overall-signing-service/official-fingerprint-key-fix/{regenerate.py,STATIC-PROOF.json,CHECKS.txt}`：OFFICIAL-FINGERPRINT-KEY-FIX/a1有限静态RVA提取及当前资产绑定；复用固定52230源身份，不执行Original、不重哈希整个PE。历史P提取器与旧官方失败结果保留。
- [FPRECHECK] `A/overall-signing-service/official-fingerprint-fix-recheck/RESULT.json`：修正后同一不可变官方tuple独立复核FAIL；一次调用，full48=false、tail32=false、首差异offset16，expected与历史失败未改。实际provider／caller状态未证，SDK install／Own consume=0。

- [POSTKEY] `A/overall-signing-service/own-post-key-fix-regression/{OUTCOME.md,OUTCOME.json}`：cf012eb修key后唯一实际回归仍SDK1003；原pending已完成、清理返回及资源0，非业务闭环。
- [FPPROVIDER] `A/overall-signing-service/official-fingerprint-provider-snapshot/RESULT.md`、`official-fingerprint-source-qualification/{TRANSFORM-CONTRACT.md,PROVIDER-TARGETS.md}`：当前三进程注册值及静态分支语义；历史caller和实际predicate返回未证。
- [FPVM] `A/overall-signing-service/a2-material-business-contract/{VM-GAP.md,VM-NESTED-GAP.md}`、`official-fingerprint-source-qualification/VM-REUSE.md`：现有VM复用与具体未闭合语义／host／table边界；未执行VM或证明官方向量一致。
- [FPSTATE] `A/overall-signing-service/official-fingerprint-provider-state/{RESULT.md,RESULT.json}`：三个当前进程category key0缺失及vfunc targets的被动非原子观察；不回推历史请求分支，provider输入语义仍待Source核对。


### Source request fingerprint integration (PROVIDER-PRODUCTION-INTEGRATION/a1)

Own request creation and the runtime request encoder now explicitly supply the same runtime-bound Source fingerprint operation. It receives SHA256 of the entire encrypted f5 and the existing once-drawn nonce16, returns nonce16 plus32 bytes, and never falls back to the low-level builtin CF0 operation on failure. The retained Source parent796B receives provider output length32 (not outer modeword1 or provider String bytes); nested5428B uses the same runtime memory, VM and allocator. Creation now owns the existing public lifecycle. SDK sequence/pending publication occurs after final request completion.

The fixed VM CA0 key, nested8192B table and400KiB host tables are distinct assets mapped once at image birth. The SDK512B table remains mutable; registration preserves its pending-copy/clear initializer and subsequent current contents. Category-root677C210 and latch677E1B0 are initialized only from fixed PE .data virtual zero-fill at image birth, then read as current mutable state. Source key0 category lookup, logger feature query, conditional Boolean callback/latch and actual String callback allocations/destruction are retained. No historical QQ snapshot is required to construct this Own runtime; comparison against a historical official request still requires binding every consumed numerical state.

The numerical host profile supports actual auxzero at every relevant read and normal VM completion in ordinary memory. Nonzero, unknown and unsupported operations retain explicit failures. The exact572B comparison's normal-return data identity is excluded only inside the qualified mathematical host summary; no general unknown-host no-op was added. Physical Native ABI/read validity/stack/fault/unwind behavior is uncertified. Broader Original category-tree producer/query fidelity remains limited to implemented current Source paths.

Focused pure MODEL tests exercise actual Own-create through Source registration/parent/nested VM mathematics with a model allocator and model CAPI port. MODEL feature46 is explicitly configured disabled to select the already supported unciphered record-serialization path; it is not a fingerprint numeric input, official state claim or vector-fitting parameter. These tests do not establish successful direct business initialization, SDK/network success, Original execution or the independent official vector. Genuine production prepare_business already initializes the provider through its existing initialization-owner admission; no bootstrap guard was weakened for constructor-only fixtures. Own install/consume and business-success claims remain unchanged.


Independent official comparison (`A/overall-signing-service/official-provider-fingerprint-compare/RESULT.md`) called the frozen new Source facade exactly once: full48=false, tail32=false, first differing offset16; all25 candidate pins and the original snapshot/tuple were unchanged. This failure remains recorded. Source review approval remains valid within its reviewed scope and does not establish numerical correctness.

The historical f5/f7 tuple does not bind all consumed numerical state. Parent796B hostcell25 at words118/136 calls1D2CA42, which directly reads CURRENT618CB00/512B; `sdk-initial-table.bin` establishes its initial bytes only. The legitimate producer `primary_sdk_blob.py:219..232` combines external32B with decoded480B, publishes pending677DFB0 and invokes1D2C850 to update the current table. The historical request has no bound request-time512B table; auxiliary values and gates are also unbound. Therefore this tuple is not a same-state oracle. The mismatch neither proves the algorithm wrong nor establishes warm-state differences as its cause.

The historical mismatch and every failed result remain preserved. A state-bound official comparison has not succeeded. The latest actual Source-provider operation below supersedes the earlier MODEL-only execution limit; it does not qualify the experimental channel or explain SDK1003. Current execution GO is exhausted: no retry or additional SDK resend is authorized. Next work shifts from f7 mathematics to the channel/input contract; Root is seeking a separate expert judgment, with the decision pending. Goal remains ACTIVE, Own real install/consume remains0, and SDK1003 is unresolved.


Latest actual operation `OP-OWN-SDK-SOURCE-PROVIDER-01` (`A/overall-signing-service/own-source-provider-regression/OUTCOME.md` and `OUTCOME.json`) used candidate1012c0a8, the genuine Own Windows factory and137 actual records. The Source fingerprint operation was called once and returned one non-None48B value equal to the actual encoded f7; two current-table consumption events and zero diagnostic-read errors were recorded. This establishes an observed real Source-provider request path beyond MODEL execution; a profiler return event alone would not establish normal completion. The sent frame was8858B and reply143B. Original-pending public completion failed at sdk_status1003; cache remained0→0, publication wasNone and auth/install was not reached. No follow-up SIGN or new-material consumption occurred because their positive prerequisites failed. Pending went1→0 without cancellation. Owner/core and all four resources closed, failures=[], parent/child returned0 with child reaped, session50688 exited, resources0. These facts do not prove Original Native numerical equivalence, server acceptance or the cause of1003. The experimental type2 endpoint's fixed52230 qualification remains UNKNOWN.

The bounded passive operation `OP-PROVIDER-BOUNDARY-OBSERVE-01` armed two hooks for45s: normal matches0, history GET0, NO_CAPTURE. After the Own hooks were detached/flushed, code readback matched; that readback occurred explicitly before Session.detach. Script unload, session detach and CloseHandle completed, the same QQ remained alive, session13282 exited0 and resources0. The passive tools are sealed pending fresh input; no background hook or expanded observation remains active.

Historical login-interface query B remains limited to its original InfoSync/SDK_WORK_UNSUPPORTED observations; no run or capture is relabeled. The later static source comparison below establishes structural field/wire-role correspondences, superseding a blanket claim that no corresponding input exists. The existing authenticated adapter still forces51728, creates another owner and uses its own SIGN/completion path; it cannot settle the original Own pending. Existing13+5+4 checks retain their scoped meaning; no new behavioral pass or execution authority follows.

## External type1 consumer（实现与历史 MODEL 范围）

The fixed52230 selected12 consumer accepts explicit immutable `SourceType1StoredPeer` projections (inner18, outer48, explicit key16), request lookup bytes and received-routing current/optional previous snapshots. Nonempty routing applies the Source local transform once. These stored-form shapes do not establish lawful issuance or authentication. Explicit zero16 is representable; no key is defaulted.

`create_own_device_request(..., external_a2_selection=bool)` supplies the final external A2 selection before command creation, only without a configured request transport or Own session binding; None preserves the existing selection. Bound Own sessions reject every non-None override, including False. `encode_own_cold12(..., type1=SourceType1RequestInputs(...))` and `receive_own_cold12(..., type1=SourceType1ReplyInputs(...))` retain the original Own pending and single SIGN. Type1 reply retry is limited to primitive false and shares the published capacity/count. Snapshots are borrowed immutable values, with no login-session ownership.

The implementation itself consumed no SDK/network/Frida GO. A subsequent actual type1 run and the delivered optional-extension fix retain their historical scope; install/next-SIGN consumption remains unproved. Payload mode and material generation remain unchanged.

| type1／issuer来源新事实 | 当前资格与必要边界 |
| --- | --- |
| 52230 `MSFService.vE8=7375AE UpdateSignaureInfo`接收外部ranges，Source日志角色为a2／d2／d2_key；Session.v40→raw88私有copy→Source加工／history | 注册接口及Source算法／ABI已有静态锚点，实际上层issuer／account绑定、refresh／expiry／撤销及当前header／endpoint／selector仍未闭；注册器本身不发行材料 |
| OwnLogin实际119字段：143→D2，305→16B D2key，10A→TGT | reference wire的outer48／key78／inner18消费角色分别结构可对，支持**Own issuer输入候选**；不证明TGT语义就是52230 a2或51728票据获跨build接受。必须按Source **raw→stored** 加工，不能把原material直接装入`SourceType1StoredPeer` |
| 实际导出profile强制51728；代码按注册SSO0／同bound进入同步`on_authenticated(material,profile)`，回调后login socket关闭 | 这是一次RAM快照接点，不移交活socket；没有TTL／刷新／撤销／current-previous API，当前server validity **NOT_RUN**。正常入口选用`login119_overlay`，其TLV遇截断break、重复tag覆盖，不要求完整count／尾部，TEA去末7B未检查全零，不能沿README泛称严格完整解析，不外推独立密码学服务方认证 |

三轴分开：**Source算法／ABI已证到相应静态边界；认证协议与peer/header/account绑定仍未合格；当前server票据有效性NOT_RUN**。这是Own issuer候选，不是production ready，也未把旧REPLY_ONLY提升为outgoing pair或future资格；原pending／一次SIGN／exact reply关联要求保持。来源仅见本地`A/overall-signing-service/type1-issuer-readiness/RESULT.md`与`own-login-issuer-compatibility/RESULT.md`，不上传A/T原始资料或凭据。

## 已交付 optional selected12 reply extension 修复

Source 3E54707 skips absent mapped extension fields. The finite decoder now retains only supplied supported top-level fields and parses the existing supported nested shape only when field22 is present. Canonical tags, wire types, finite values/lengths, duplicate rejection and unsupported-field rejection remain enforced. Status uses the existing signed DWORD projection; negative and positive statuses both undergo full parsing and command/wire association. A matched nonzero SSO status cancels the original pending and reports an SSO failure, without SDK completion or publication. No credential-expiry meaning is assigned to SSO -10003 or equated with SDK1003.

The actual type1 operation historically failed extension parsing before SDK completion; that result is unchanged. Independent offline verification of the original complete 184B frame now passes: exactly one encryption2 zero-key decode yields the original matching wire32 and full A2 command, signed SSO status -10003 (DWORD 0xffffd8ed), supported extension {9:4,21:0,25:2}, and empty payload. This establishes a fully parsed Source SSO failure, distinct from the original runtime parser failure followed by pending cancellation and all resource closes; no runtime public completion is retroactively claimed. SSO -10003 is distinct from SDK1003 and its specific meaning is unknown. The encryption2 reply did not use the candidate type1 keys, so it does not establish their future validity or server acceptance of the request signature. The original REPLY_ONLY capture and same-getter Source input qualification remain as type1 input provenance, without a claimed outgoing pair. Header options remain an Own fresh projection rather than a proved native context; peer issuance remains unimplemented. Typed identity input and the explicitly empty Qimei field30 input domain are independent; changing the former does not justify removing the latter check. No real frame or private value was added to tests. Install/consume remains0; peer issuer, future key validity, options and endpoint qualification remain unknown. All execution GOs are used.

### Qimei normal composition current state (2026-12-01)

`open_windows_qimei_signer(..., receiver_setup=None, provenance_observer=None)` accepts only None or callable values for these borrowed hooks. The receiver setup runs once with the same Owner before Qimei setup; the normal binding remains the request transport. Both defaults preserve the existing behavior. Getter/configuration and paired cleanup overrides remain prohibited.

The optional provenance observer receives `(event: str, payload: dict)` synchronously on the actual worker IO thread. It is borrowed, is never closed by IO, and must not reenter business APIs. Payloads contain immediate bytes snapshots rather than live stores or prepared objects, correlated by existing runtime/appid/dispatch sequence/store/path values. Events distinguish cached-main IPC from cold material routing, carrier call/return/error, transport decoding, reply fields/commit store changes and original persistence reads/writes. No replay or additional previous-file read is introduced. Observer errors fail the operation; an existing primary exception is retained with secondary observation/cleanup diagnostics.

Raw request/response, decoded body, old ciphertext and record values are sensitive: Source does not print or persist them by default. Necessary complete material may only be sent to the authorized private sink on G:, never published in public evidence. With `provenance_observer=None`, trace payload construction and trace-only store reads are skipped.

A nonempty carrier body still produces the existing completion status 200 adapter marker for receive. It is not an observed HTTP status or proof of HTTP success: events report `http_status_observation='NOT_OBSERVED'`, the actual completion status, and `completion_status_origin='BODY_NONEMPTY_ADAPTER'` for that branch (otherwise `CARRIER_SOURCE_STATUS`). Carrier and codec interfaces remain unchanged.

These public receiver/provenance interfaces and the Normal per-wait parameter were delivered in `24155097b6ae0e9c1d69f56ac1faa233694a5f67` and passed independent review. The canonical Qimei first-copy/a2 evidence retains all 17 original checks; the independent Normal warm a5 evidence still establishes its actual same-value cache→SIGN observation. The independent Normal warm a5 and canonical Qimei a2 retain their original scopes; the subsequent vertical a5 below now independently qualifies one actual same-Owner cold Qimei→SDK→SIGN composition. The complete Goal remains ACTIVE.

`NormalSdkTransport.step_once(*, drain_timeout_ms=None)` forwards a non-None value as `owner.drain(timeout_ms=value)` at the original single post-sign drain. None preserves the no-argument call. This is a per-wait timeout, not an overall step deadline; no retry is added. Receiver setup and provenance hooks were subsequently exercised together through the actual Qimei portion in vertical a3/a4 below; the subsequent vertical a5 below qualifies one complete same-Owner cold Qimei/SDK/SIGN flow.

The initial private vertical attempts in `A/qimei-sdk-sign-vertical-20261201/` stopped after a1 and a2 before replanning. In a1, preparation preceded `core.activate()` and failed to import `qq_nt_replica` before signing Owner creation. In a2, imports were corrected and the real no-Owner bootstrap passed; `normal.prepare` had already completed successfully. The subsequent independent Qimei OwnFreshIdentity probes 167/169 supplied `WindowsFreshIdentityHardware(None)` and, with no fresh profile, failed at `strings.cpu_source.cpuid`. This is a missing real CPU dependency, not evidence of a Normal codec, fresh-login identity or signing-material algorithm failure. The three script SHA records remain frozen; the withdrawn script-version alteration inference is not retained as a finding. Neither failure is counted as failure-branch coverage PASS.

Both attempts created zero signing Owners and sent zero Qimei/SDK business requests. Each parent/child returned 1; children were reaped and handles closed without forced termination. The shared exact two values/cache remained consistent with the fresh backup. Original a1/a2 records remain unchanged; neither is counted as a whole-chain run. Subsequent a3/a4 were performed only after replanning, as recorded below.

The separate pre-Owner identity dependency check passed: `A/qimei-sdk-sign-vertical-20261201/identity-preflight/RESULT.md` and its private child/supervisor/input-evidence records bind the actual WindowsDeviceSource borrowed by Hardware. It produced a 16-byte GUID and a new Own profile; the second application used cache without recollection. Hardware, CPU and core closed normally; child exit0 was reaped with its handle closed. No signing Owner, network or shared-state write occurred, and Source remained clean at `24155097b6ae0e9c1d69f56ac1faa233694a5f67`. This resolves only the missing actual CPU dependency; per-API/Host equivalence and the full chain remain unproved.

The next actual vertical validation must use that verified CPU assembly or a legitimately bound Own profile, retaining the original same-Owner chain: real Qimei carrier→decoded/commit/persist→getter/config→authenticated SDK key28→real Normal step/receipt/cache→final business SIGN. Do not redirect this dependency fix into Normal codec or login-algorithm changes. Existing unknown SDK/Qimei Source/native binding qualifications retain their original scope; the complete Goal remains ACTIVE. All referenced material stays private; no actual GUID, flag, token or raw payload is published here.

The replanned a3 used the verified real CPU assembly and shared complete prefix, with actual pre-Owner PASS/close and a fake cleanup recheck. Its single-Owner run originally failed `COLD_CARRIER_DECODE_COMMIT_PERSIST_CHAIN_UNPROVEN`; that failure is preserved. Independent diagnosis found `records.py` observes `update` before assigning `record.value`, so `cold-update.record1` is the before-image, wrongly treated as the new main by the private vertical validator. Reassessment of the saved 25 actual events in `A/qimei-sdk-sign-vertical-20261201/a3/analysis/` passes the corrected temporal predicate: sequence1 events 6/7/8/9/12/13/14 link actual carrier raw/decoded result0/server0→reply main36→empty update before-image→persist call/return with matching post-record37B (main after removing NUL), integer status0→same-runtime/appid getter, metadata and actual configuration value. Five wrong-value/association/status counterexamples are rejected. This establishes persistence calls succeeding, not independently decoded on-disk cache contents; actual HTTP status remains NOT_OBSERVED and adapter200 is not actual HTTP evidence.

After that validator-only correction passed the saved actual record, five counterexamples and independent review, a4 ran once and its actual Qimei provenance chain passed for sequence1 under one runtime with the same event associations. The next private observation before Normal encoding reached a returned SDK-body AES-GCM decrypt, then failed `unique(field1, wire0)` with `NONUNIQUE_FIELD`. The actual field count (zero or multiple) and affected record are unknown: do not infer that this instance was key0. Source legitimately omits field1 for key0 and field2 for an empty value, so the old parser does not cover every legal record; this schema fact does not identify the a4 record. a4 saved no SDK body, candidate raw168 or authenticated plaintext, and its SDK directory has no material to recover them. Qimei plaintext or an older sequence cannot substitute. This pre-encode evidence error blocked Normal; SDK send/exchange0, key28 unextracted and final business SIGN not run. It is not a remote business failure or a demonstrated signing-material algorithm failure.

All four candidates retain their original records, including the two pre-Owner failures. In a3/a4 Source close returned with no recorded additional Normal-close error; each child exited naturally with1, parent reaped it and closed its handle without Terminate. Shared exact two values and Seconfig stayed SAME, so no restore was performed; Source was clean at `51daf43b4e9667a7024f2102bfa2f415fa4a4793`. Teardown pending state and independent unload remain unknown, rather than an all-cleanup PASS. The two replanned Owner runs have stopped; there is no implicit fifth Owner authorization.

Private vertical a5 progressed from capture-first preparation to one actual independently qualified positive run. Original a1–a4 failures, a3 temporal reassessment and a4 missing-material limits remain unchanged. Evidence is private: `A/qimei-sdk-sign-vertical-20261201/a5/execution/` (`real-result`, `child-result`, `vertical-qualification`, `parent-result` and raw captures) and `a5/verification/offline-verification.private.json` under the same evidence root.

The actual same Owner links the real Qimei carrier→decoded result0/server0→reply main36→post-record1 persistence with integer status0→getter/query/unique metadata/config String; all 17 original checks are true. Independent cryptography authenticated the actual 8036B SDK body using the same-request raw168 candidate GCM tag: plaintext/envelope match saved bytes exactly, mode0, and records contain a unique nonempty 36B key28 equal to Qimei main/getter/config. The real Normal step retains the original snapshot.validate, performs one SDK exchange, and reaches receipt SDK verification/material acceptance/authenticated decrypt/business parsing and actual three-field cache writes, empty→nonempty. A subsequent independent business SIGN (not the outbound packet SIGN) matches cache_selected, material-extra SHA, digest and runtime associations. Settled/qualification are true and proof_errors empty; these flags alone are not the acceptance basis.

Independent offline verification qualified PASS after checking 78 raw binary lengths/SHA, 75 fixed inputs plus probe hash, actual protobuf key28 and before/after dataflow; verifier exit0 created no Owner or network request. Source close returned with no recorded extra Normal-close error; parent and child naturally exited0, child reaped and original handle closed without termination. Shared exact two values/Seconfig remained SAME as the fresh backup, so no restore was performed; Source stayed clean at `030c2a623f3f069c06cbf2f341a96261c423265a`.

This qualifies one owned-protocol business loop on the actual Windows backend and fixed QQ source model. It is not an original Tencent DLL oracle, complete mathematical/bit equivalence of original SIGN or server acceptance of arbitrary business SIGN. Actual HTTP status remains NOT_OBSERVED (200 is the body adapter marker); independent disk-cache decoding and itemized unload were not captured. Full Goal remains ACTIVE. The startup-reader seam identified after this cold success was subsequently implemented and actually qualified for restored startup→SDK→SIGN in the restored-run evidence at this entry; the original cold a5 qualification remains unchanged. Legal external notifications/callbacks and six unsupported M/W execute paths, protocolTokenHex async/None/empty/invalid/native-owner binding, dynamic UIN/config and old-cache/pending-epoch identity, refresh-empty/failure retention and expiry, cancellation/late response/partial publication and remaining close ownership are still unqualified. The earlier actual warm same-value evidence remains valid without requiring server-forced value rotation. Controlled models remain models. No actual Qimei/GUID/key/flag/token/raw value is published.

Startup reader implementation candidate (QIMEI-RESTORE-IMPLEMENT/a1): a capable creator IO now supplies read_startup to the existing StartupState.start algorithm, retaining identity1/selector/mismatch/main ordering and once semantics; older injected IO without this capability keeps its default path. Windows startup reads the owned per-store QimeiMain.cache with a closed-before-decode rb handle, same-handle length/short-read check and current borrowed codec/context producer, through the original RecordObservations decode/parser/Store path. It creates no writer or cache file. Optional synchronous startup-read/decode/store-return observations distinguish ciphertext, real codec outcome and post-read records; Store update observations retain their original before-image timing. Default None omits trace payload construction; non-missing I/O and codec exceptions retain their failure semantics. The implementation initially had focused fake evidence only; the subsequent actual run summarized at this entry qualifies this restored startup path and its borrowed codec/context for that run, without claiming general cross-epoch context reproducibility. The earlier actual cold a5 success is unchanged. No force-ready or unsupported getter.restore is used.

LOCALE-HOLDER-INTEGRATE/run3 implementation candidate (MODEL only): the basic observed C holder and full shared-locale producer now share source-owned production state. Completion follows the original callback registration and guard footer; reuse verifies the original descriptor region/content, holder fields/guard, source epoch and current supported module TLS domain. Partial production failure remains terminal; arbitrary nonzero holders cannot be adopted. Creator identity now binds stable issuer origin while allowing the existing observation state to move from unobserved to captured raw input; original creator thread, image, allocator and lease guards remain enforced. The focused MODEL path covers basic production through all 30 facets and the notification digest stream result with reference cleanup, without rebuilding the handle. Actual Windows behavior has not been revalidated for this candidate.

The actual NOTIFYASSEMBLY/run3 remains FAILED (third accumulated actual failure): the provider data-only wrapper and post-configuration SIGN/cache extra-digest association were saved, but notification drain reached the shared C holder freshness failure; cleanup subsequently reported creator identity/epoch/thread changed, without captured predicates identifying which field differed. Three CRT domains/provider references/file pins were retained before supervisor forced termination, reaping and handle close. Processes are gone and shared exact values stayed SAME; itemized normal teardown remains unproved. Evidence remains private under A/uin-notification-assembly-20261202/run3/{actual-result.md,execution/child-result.private.json,execution/postconfig-sign.private.json}. The second exchange and final SIGN were not reached. Earlier a1/a2 failures remain unchanged; full Goal remains ACTIVE. No fourth actual attempt is implied. Candidate evidence: A/locale-holder-integration-20261202/run3/.

MODULE-SYNC-WORKER-IMPLEMENT/run4 candidate adds a bounded MODEL_ONLY notification identifier synchronization consumer. Birth/seal/backend and creator validation remain strict; bound service consumers require the same serialized current execution lease. Held actor/lease mismatches are refused. Execution handoff/suspension with outstanding synchronization debt poisons and retains the held state, lease and physical execution lock; an existing business exception remains primary with debt notes. Only the fixed wrapper zero return with no modeled waiters is supported. State-1 waits and native worker SRW execution remain unsupported. Labels remain MODEL_ONLY / MODEL_LOADER_BIRTH.

Actual NOTIFYASSEMBLY/run4 remains FAILED: SDK auth/cache baseline and target FULL_NOTIFY/configuration post-SIGN metadata-cache-extra-digest passed independently offline. The corrected locale holder source repeated consistently; creator cleanup reported 21 outcomes, CRT zero, provider-reference FreeLibrary, closed pins and zero environment entries, with natural exit code 1 and reap without force. Notification drain failed at module synchronization birth/runtime thread identity. Second exchange/final SIGN and normal notification queue/node free remain unknown. This candidate has not run on the actual Windows owner; successful notification-owner consumption is not established by the pure MODEL fixture checks. Original run3 forced termination and earlier a1/a2 history remain unchanged. Full Goal remains ACTIVE; state-1 wait is not covered. Candidate/check evidence: A/module-sync-worker-integration-20261202/run4/.

Actual NOTIFYASSEMBLY/run5 remains FAILED: baseline SDK authentication/cache and FULL_NOTIFY/configuration post-SIGN material association matched, but drain stopped at an unknown integrity_frame+0x30 second variadic log argument before second exchange/final SIGN. Source close returned 21 cleanup outcomes, CRT zero, provider reference release, closed file pins and environment zero; natural exit/reap without force and shared exact values unchanged were observed. Normal node details remain unknown. Earlier run4 failure and run3 forced termination remain unchanged.

INTEGRITY-LOG-UNKNOWN-FIX/run5 candidate (MODEL only) projects the source-uninitialized diagnostic slot explicitly as <unobserved> when feature3 is enabled; known values retain their integer formatting and disabled logging never reads the slot. The slot remains unknown, and required API output reads still fail when unobserved. Focused MODEL checks traverse module lookup and DOS/NT file parsing with normal handle/allocation cleanup. This candidate has not been revalidated on the actual Windows owner; the complete notification flow and full Goal remain ACTIVE. Evidence: A/integrity-log-unknown-20261202/run5/. No further actual attempt is authorized by this candidate.

Actual NOTIFYASSEMBLY/run6 remains FAILED: the old run5 MODEL replaced the logger sink and missed the real finite-options rejection of its changed %llx/%s template; bare lowercase %llx was also absent from the finite formatter domain. Baseline SDK and FULL_NOTIFY/post-SIGN stages matched, but second exchange/final SIGN were not reached. Source close completed with CRT zero, provider/pin reference release, environment zero and natural exit/reap; shared exact values stayed unchanged. Earlier failures remain unchanged.

REAL-LOGGER-INTEGRATE/run6 restores the original line0x209 double-%llx template. The logger supports bare lowercase uint64 hex and a typed diagnostic-only unobserved uint64 carrying slot source/reason, rendered solely at bare %llx. The MODEL fixture now traverses real logger construction, feature tree, formatter, location and LoggerOutput through inspect_module, with DOS/NT/section parsing and normal cleanup; its former patched-sink coverage gap is corrected. Unknown slots remain unknown and required unknown API outputs still reject. This is MODEL evidence, not actual Windows qualification. Actual notification completion and full Goal remain ACTIVE; no actual run7 is implied. Evidence: A/integrity-real-logger-20261202/run6/.
