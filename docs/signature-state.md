# 签名工程：唯一当前状态

更新：2026-12-06。**Goal ACTIVE，整体NOT_COMPLETE；新扫码GO1已终态，未到SDK，不自动重发。** 用户已重新授权联网并偏好新扫码；本次登录查询48(0x30)×5→49(0x31)/UNKNOWN_STATUS后AUTH_ONLINE_REQUIRED，无PHONE_CONFIRMED/accepted，不能称过期或签名失败。最近Source提交923abe4已推送；MODEL_NATIVE随机设备构造窄修已完成，2定向methods（含四冷/失败subcases与暖态）通过、独立R1 approve。有限数学证据已有分类7项、secure解析12项、71B装配2向量、PRNG前缀5向量、V16组件3向量、时钟27项，冷PRNG初值0已静态定位；policy3前24B私有分段3向量通过而非整体assemble执行。a2实际71→96及五组原x64 M16全等/正常Source关闭复用。真实71B producer整链、全输入/命令/通知/Token及完整服务仍未证。**此前复用票据重注册可能挤掉QQ；本次为新扫码，无旧登录票据导入，不重启或操控用户QQ/OneBot。** 所有旧GO已消费。

当前Goal：固定52230下，完成自有会话连续SIGN、合法材料更新及Source正常关闭，并补齐目标分支的输入/计算/Token契约。实跑继续direct语义实现＋VM运行时＋Windows宿主适配；先静态与已有采集，动态仅回答具体现场未知。a3材料闭环及有效检查复用，算法完整性不由日志或回包0替代。需要新扫码且用户不在时暂停Goal。

当前使用本文件作为唯一手工状态源（不用旧wf.py，不宣称自动门禁）。Root只维护协调状态；Source/测试由明确所有权叶子执行。

2026-12-06授权更新：用户明确允许继续联网，并希望重新扫码；本轮采用新扫码会话，不以旧登录票据自动注册。Root已说明可能影响现有QQ在线状态。先完成入口与实际71B producer采集准备，再登记一次有限联网执行；不重启或操控用户QQ/OneBot，旧GO仍不可复用。此前网络停止是当时状态，不撤销已保存的下线风险与历史失败。

新合同 `FRESH-QR-SIGN-INPUTS-20261206/a1`：GPT-6.1 Sol / workflow_implement，`/root/own_fresh_qr_prepare`执行准备；仅拥有 `A/fresh-qr-sign-inputs-20261206/a1/` 私有准备脚本及证据。不改Source、Doc、Git或既有证据；先只读核对现公共fresh QR入口、身份/profile、无旧登录票据导入和缺失producer观测点，准备新会话及一次有界SDK/SIGN/正常关闭，优先取得实际71B前端重算所缺输入。准备阶段不得开始登录/注册/SDK/Qimei网络，不启动QQ/OneBot；Source观测若需改动先回报精确范围。Root核对具体调用/输入/资源与采集闭包后，依本次用户授权另登记执行范围，不重复索要同项许可。

新合同 `RANDOM-DEVICE-CONSTRUCT-20261206/a1`：`/root/sign_command_branch_audit`已冻结/write_quiesced，仅改 `primary_sign.py` 的MODEL_NATIVE随机设备once构造，复用原CD18→7602D0固定token校验、不采熵正常路径；唯一测试文件 `tests/test_primary_module_sync.py` 及manifest该Source项/sidecar，私有证据 `A/random-device-construct-20261206/a1/`。保留失败前不发布、正常构造后发布及once冷暖/异常语义；原EH构造失败释放新1B，原source_once异常flag=1/no retry不改。不改Windows熵提供、不加随机/time兜底、不改Owner guard。首轮9个test methods报5 errors（包括4个subcase），此前“其余4pass”计数推导已撤回，均不能冒callback资格；唯一修正后第二轮120秒超时且partial stdout未保存，行为尚未验证。已停止换夹具/重跑，本任务Python无残留。该WIP不用于联网，新扫码另用冻结0c75。

独立审查 `RANDOM-DEVICE-DELTA-REVIEW-20261206/a1 R1`：`/root/main71_assembly_delta_review` approve限域。构造/临时String/发布/异常释放和Source once语义未发现实质偏差；指出无终点MagicMock fallback问题后，仅一行R1修正。新测试pin/命令输入/实际2methods成功日志匹配、Source/manifest未变；原静态结论复用、没有重跑。不能扩为真实OS/完整policy3/全签名服务资格。Changed none，资源0。

审查返工R1（非新算法方向）：已静态定位第二轮夹具 `WindowsDeviceFileObservations.return_value` 的无spec MagicMock会无限生成 `.fallback` 链；不能因缺partial stdout声称这就是实际120s停点。允许原实现者仅在唯一测试文件给该mock的fallback显式终点None，保持真实factory/service/allocator/grant/guard，Source/manifest不动。只补一次受影响检查，实时保存stdout及超时partial/栈；再有新前置问题则如实停下，不搭新框架。原两轮结果保留，测试pin变更使旧test审查待补，Source pin仍有效。

GO1已消费且终态：监督会话97471、child42104自然exit1、199.395秒，termination_requested=false、reaped/原Popen句柄关闭、PID42104/42280复查0。capture `T/20261206-131609-cabebrkr/` QR原图及735px副本已展示；已告知用户终态后不要再扫。原登录查询状态48×5→49/UNKNOWN_STATUS，AUTH_ONLINE_REQUIRED，无cause/context，无PHONE_CONFIRMED/registration.accepted。七次登录组件sign.input/result成对、无SIGN抛错事件，不等于52230 SDK资格。SDK profile未启用，无71producer现场。capture closed/available=true、86events/保存失败0，但23个unserialized项覆盖仍须限定；引用blob长度/hash已核。手机确认迟到也不追认accepted，不自动重发或复用GO1。

RANDOM-DEVICE-CONSTRUCT/a1 R1最终：唯一测试追加fallback=None，Source834c4b7f…ef745、manifestbd8882e0…fb917及sidecar619fc7bf…d612f未变，test改为f2a81ed8…2efa5。一次受影响检查2 methods/0.486秒/OK/exit0，含正常/allocate/construct/destroy四subcases及暖态不重构；child24584已退出/复查0。证据 `A/random-device-construct-20261206/a1/RESULT-R1.md`、check-r1.log、check-r1.inputs.json/check-r1.json。独立DELTA-REVIEW/a1 R1 approve，单行差异/pins/实际日志输入匹配、未重跑。此前两轮前置error/timeout原样保留，不据新成功倒推旧停点；只证明受控边界factory/once构造/发布/失败清理，不冒真实OS/完整policy3/上线。Source及test均write_quiesced，资源0。

Git维护 `GIT-RANDOM-DEVICE-20261206/a1`：GPT-6.1 Sol `/root/git_random_device_delivery`已提交并正常推送 **923abe469f77154d1f844e8070d97a6645b05946**，parent a82f9d6；ls-remote同SHA。精确五路径为src/qq_nt_replica/primary_sign.py、tests/test_primary_module_sync.py、source-manifest.json、source-manifest.sha256及本Doc。四pins、check-r1五输入/暂存及提交blob全匹配，manifest仅Source一项，CRLF-aware通过；行为证据/独立approve复用、未重跑。提交时worktree/index干净，无私有数据/main/force/部署/账号操作，write_quiesced、资源0。证据A/git-random-device-20261206/a1/RESULT.md。Root本次仅更新协调结果，后续Doc快照不改变Source提交。

GO1最终证据 `A/fresh-qr-sign-inputs-20261206/a1/GO1-RESULT.md` 已冻结/write_quiesced/资源0。23个unserialized为effective.parser中的_lru_cache_wrapper及type各1、AttemptToken21（sign.input7/result7/fetch.prepared1/poll.prepared6）；影响对象/身份重放，不抹去已核原始帧/DTO状态/异常，也不据closed/available宣称完整对象捕获。固定attempt.py只定义状态0/17/48/53/54，49含义unknown；未扩查或改登录状态机，不从手机可能的迟到反馈追认accepted。Root已另询用户本次实际扫码阶段，尚待答复，不自动新发码。

最终Doc快照：同一GIT交付者按已有授权仅提交/正常推送本文件当前协调结果，parent为923abe4；复用全部Source/检查/审查结果，不重测、不触Source或私有材料。Root此后保持Doc静止；该纯状态提交精确HEAD和远端结果以Git及私有交付记录为准，不再向Doc自报所在提交SHA。

扫码候选与窄修分离：默认fresh不选MODEL_NATIVE，允许准备者只读 `git archive 0c75b51818d22c1c19686c3b5b9c4bc23dcc6236` 在本合同私有目录生成精确稳定候选，核manifest与依赖绑定后复用原有效证据；不checkout/worktree/修改当前C、不混装新修复。二维码只在实际执行开始时生成，以现有无本地Tk窗口方式保存PNG并立即交Root显示，单次自然过期不自动循环发新码。

联网执行 `FRESH-QR-SIGN-INPUTS-20261206/a1/GO1`：用户明确授权联网/新扫码且已答“现在可以，等新码”；原执行者 `/root/own_fresh_qr_prepare` 预留启动一次已绑定 `A/fresh-qr-sign-inputs-20261206/a1/supervise.py --root-go`。输入为该目录launch.json的97files＋22bindings与archive 0c75b51；新FreshIdentity/新QR票据/新空store，不导入旧DTO或SDK cache、不走a2票据注册覆盖。目标为实际SDK新材料同Owner消费、71B前端同调用输入及已有96B/正常关闭观测，不强迫policy3/重试既尝试请求。端点沿原公共fresh登录/保留连接/Qimei/SDK，不碰用户QQ/OneBot；可能挤现QQ的影响已说明。entry600/SDK480/QR330最多8poll/postconfirm90/SIGN120，parent720＋最多15秒终止回收，原绝对预算不续期。只一个子进程，无Tk；QR_SAVED的PNG立即展示，失败/过期不自动发新码。查询只读本次execution/及原Popen身份；取消用本次cancel.request，终止与正常Sourceclose分开记录。原始材料仅T及本合同私有G，未授予注册表以外新共享写入；Seconfig/NetBIOS RESET禁令保持。预备检查5AST/只读probe/rawtap/profile恢复/manifest和CLI闭包exit0；实际hook命中/producer闭包仍待本次结果。GO仅一次，启动后不可再次沿用。

恢复已完成：此前三个6.1 Sol执行者的503沿原合同重试，未替换模型；后续实现、检查和a2结果已按下表收集。无待恢复的Native进程或未消费旧GO；当前继续离线算法增量及新扫码准备，具体联网执行另登记，旧中断本身不再作为待办。

| 当前合同／attempt | 执行者与状态 | 范围、所有权、结束条件 |
| --- | --- | --- |
| REFRESH-TRIGGER-20261205/a1 | GPT-6.1 Sol，`/root/sign_route_plan_readonly`，accepted/只读结束 | 已核固定Source，未证条件偏差；a5缺真实predicate/clock/claim现场，不能从33秒入队间隔定责。没有源码变更或后台资源 |
| CLOSE-DEBT-NOTES-20261205/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced | 两项离线MODEL通过，原guard/异常/顺序不变，notes可经原handler→ExceptionGroup→capture保存；manifest仅threads及sidecar更新。证据A/close-debt-notes-20261205/a1/RESULT.md；未运行Native/网络，资源0。只证明可诊断，不证明关闭已修复 |
| SIGN-COMPUTE-POINT-20261205/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，accepted/只读结束 | 已定位policy3尾4B的纯计算边界及a3 E66/Source模拟fixture输入；下一合同实际重算，不能扩大为全算法资格 |
| REFRESH-FOLLOWUP-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced | 四Source及两测试完成，18项不同离线检查（17＋3次执行）通过，六文件编译/限定manifest通过；原deadline、Source决策、校验和失败不重放保持。manifest=6dcc855bb8ec4f710e6c9e9b40d8eb34271b45b6d1d2da77496b8f7d8158b23a。证据A/refresh-followup-20261206/a1/RESULT.md；无Native/网络/资源 |
| SIGN-POLICY3-TAIL-CHECK-20261206/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，accepted/资源0 | 实际单次纯离线检查exit0：Own a3 E66和固定Source模拟fixture均尾4B匹配；direct publish与544B固定字节码VM输出/75写入/映射/控制/宿主调用全等，各110记录。原命令/输入绑定/结果已登记A/sign-policy3-tail-check-20261206/a1/；只限尾4B，不是前24B/SDK96B/NativeCPU或全算法资格 |
| OWN-CONTROL-NEXT-20261206/a1 | GPT-6.1 Sol，`/root/sign_route_plan_readonly`，accepted/只读结束 | 冻结a5调用phase.run，注册覆盖只注册一次后super一次；公共方法内部续批可直接复用，无阻止续批的私有猴补丁。registration摘要仅反映末批，完整统计读公共逐批事件。尚无新运行目录/网络/GO |
| SDK96-COMPUTE-20261206/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，accepted/资源0 | 已定位literal Main→Host129/ECRYPT→材料71B＋fold→75B→80＋16→累计XOR的实际96B路径；未发现正常域必要占位或原DLL代算。一次Source component向量75B/8B/3B→全部96B及五组Host2252输入输出通过，输出SHA f1a5d21a…7575277；这是高层codec组件而非实际literal Main全链，保留expected_only/full_signature=false与原R787整体FAIL。a3缺Main逐调用输入，不以最终96B反推资格 |
| SDK96-WHOLE-ENTRY-20261206/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，结束/全96B not_run | 两次有界离线实验均被现行public/Main owner guard或导入安全检查挡住，无96B输出。旧fixture直接execute_primary不具当前公共prepare窗口/claim/_active_main链，不能套空scope或绕guard记pass；shell exit0仅说明实验记录完成。无Source变更/后台资源。转向实际Main已有observer采同调用输入，不第三次换入口重跑 |
| MAIN-PROBE-FIELDS-20261206/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，accepted/资源0 | 已核Main block1645 pc65833/65839 PRE/POST及block1664 pc66545 FINAL；cells290/81/80/141/83为71B/75B/fold4/seed8/IV16，85实际offset、84块16、86 tail3，7/8为最终bytes/length。固定Main SHA28afc919…00b9/R1235合同绑定。扩现有observer与main_rest两处Source，未运行/未改数学 |
| OWN-FOLLOWUP-CLOSE-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/终态/资源0 | 预检97files＋52bindings通过，仅运行一次，session67171返回、子自然0xC0000005（约127秒）、reaped/handle closed/无terminate；监督器退出。一次注册accepted、SDK2安装另一12B并被同Owner后续SIGN选用，SDK3 mode1_no_update、pending0；无自然后批。row4关闭债务已定位，未解释AV。106事件capture closed/available、19相关blob核对通过；A/authenticated-registration-control-20261206/a1/RESULT.md，T/20261206-095946-_amvd2l_。旧GO不可再用 |
| GIT-FOLLOWUP-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced | 精确11文件已提交/推送80f5406，本地/远端相同，提交时worktree/index干净；CRLF-aware差异通过，16相关证据输入匹配，未重跑检查/未改main/无强推。资源0；后续Root Doc更新独立于该Source提交 |
| CLOSE-RESIDENT-EXIT-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced | 九Source＋四测试/manifest完成；原19项MODEL/13文件compile复用，P1第1轮补1项三分支MODEL＋2文件compile通过。host helper完整Source析构后传播精确task失败，checkpoint AST与80f一致。最终manifest20760c7dd8ee740440853585b6f394be5d769a957777983c54ff5c3ad7efc410，集中review approve。证据A/close-resident-exit-20261206/a1/RESULT.md，资源0；实际close/AV未证 |
| PRIVATE-TASK-CLOSE-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/private_task_close_review`，approve/第1轮P1解除/资源0 | 原窗口/ownership结论复用；最终host helper在完整destroy返回后查本task rows的_host_exception/launch.failure，按身份去重/保原cause、Source错优先，after_destroy failed/close cleanup_failed。generic析构complete真实保留，checkpoint不变。threads SHA7ffae009…79b9、test SHA6a9427b1…a67f、manifest20760c7…c410绑定；未重跑检查，不构成整体Native验收 |
| GIT-PRIVATE-EXIT-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 精确16路径已提交/推送462a87a，本地/ls-remote相同；manifest20760c7…c410、14最终证据输入/九Source增量匹配，CRLF-aware通过。提交时worktree/index干净；未重测/改main/强推，后续Doc不自动追加提交 |
| OWN-PRIVATE-EXIT-PROBE-20261206/a2 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced/资源0/GO消耗 | 原session92134终态，child30936/parent5624自然0/reaped、handle关闭、实际PID查询0，无terminate/AV；capture T/20261206-104443-nvqg2jwf有149events、closed/available、无保存失败。E142/143真实row4 before/after映射和join/handle/source_completed/launch_retired全true；E144/146/148为phase/activation/core关闭返回。一次SDKseq2 Main 15stage合格、实际mode4/policy2、最终96B三方相等；bound_changed→async及43/56/59秒backoff实际保存，仅单批无自然后批。证据A/authenticated-registration-control-20261206/a2/RESULT.md。用户反馈QQ被挤下线，禁止再注册/联网 |
| OWN-MAIN96-OFFLINE-20261206/a1 | GPT-6.1 Sol，`/root/sign_compute_point`，accepted/已登记/资源0 | 绑定462a87a及a2实际15stage同调用；71→75/fold、Host129_62638→seed、IV、五组M16/CBC、footer/完整96均匹配，重算=内部=发布=返回，输出SHA42d38562…1e53e。五组实际M16经固定Source359253D原x64指令模拟均等、fault0，固定表1196096B与C全同。只限这些边界，不证明71B前端/材料选择/宿主随机时钟产生。原命令/实际输入映射已由Root按叶子四段回传登记A/own-main96-offline-20261206/a1/RESULT.md，未重算 |
| MAIN71-INPUT-READINESS-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/资源0 | a2直接记录不足完整71B；E82独立生成9B、三段全等，19相关Source未变，未重跑71→96。首活跃缺口Main1385 singleton+6 encoded16前4B；装配还缺实际table字节/控制及材料字段。未保存≠不可导出，已给singleton-init/buffer-init及configure写入具体入口；被command_guard丢弃的field17不算阻塞。证据A/main71-input-readiness-20261206/a1/RESULT.md |
| MAIN71-PRODUCER-DEPENDENCY-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/资源0 | 完整链纠正：外层T[0]掩码抵消，但前置T[5]混合存留，首有效缺口V16由buffer-init真实R16与一个奇数字节T[5]生成，进入71 offset33..48；正确首load word1390→local106→local105。setter仅写fields9/12/16、不覆盖key16/salt/table，E75 UID不能补。K129..138先材料覆盖后xor随机伴随项，亦不能统称抵消；K35/36依赖Main PRNG。26输入与HEAD匹配，纯代数检查，不是完整71重算。证据A/main71-producer-dependency-20261206/a1/RESULT.md |
| OFFLINE-PUBLIC-SIGN-ENTRY-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | 找到已有open_supplied_signer：同namespace精确SigningEnvironment/新GuestExitRegistrar/CallerProfile，实际公共sign自行发行owner→prepare claim→Main generation，不需假cap或Windows桥。构造默认仅Python/model，副作用由显式输入回调决定，完整数学夹具尚未定稿。真实independent Windows入口仍会起SDK线程/本机采集，不据无票据称零宿主；本轮不运行它 |
| SUPPLIED-PUBLIC-MAIN-FIXTURE-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/2次诊断结束/write_quiesced/资源0 | 第1次地址子类被拒；第2次精确VirtualAddressSpace通过Ctor/bind，但notification statics首次长字符串分配在任何实际allocation/API/sign前报missing explicit allocator selector issuer。两次工厂正常close/进程reap；无71/96/Main实参。已定位install_model_allocator需runtime+显式FileSelectorMaterial；supplied工厂先statics后construction_setup、公共close又要求issuer.retire而模型有不同关闭协议，不能第三次随便填字段。证据A/supplied-public-main-fixture-20261206/a1/RESULT.md；停止该尝试，需有界架构取舍 |
| OFFLINE-WINDOWS-SIGN-BOUNDARY-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | 独立分支无注册/TCP/Qimei工厂，普通/增强SDK需显式sender，ClientConfiguration特殊sender当前抛unavailable；不能封闭Windows提供程序内部所有副作用。close开SDKgate会执行collector，QQProtect/Seconfig受禁分支可能失败，不能称正常退出已保证。storage_root下profile.dat2/checkpoint仍可写，三false不重定向OS路径。确认rawtap公共契约在新delegate丢失、最小单点转发可修；未执行任何Native/账号操作 |
| MODEL-PUBLIC-ENTRY-CHOICE-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | Core public sign确会发行真实direct owner，但单独registrar.close在singleton-destroy缺installed scope，close_call又正确要求WindowsSigner实际关闭栈，不能靠dispose代guest析构。推荐窄修supplied wrapper：显式typed synthetic FileSelectorMaterial在bind后/statics前装模型allocator；通用setup不前移；guest回调成功/inactive后按精确ModelIssuer走既有dispose，NativeIssuer原retire不变，失败继续留债。Main输入闭包仍未完成，不保证下一次全Main |
| WINDOWS-RAW-TAP-PASS-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced/资源0 | 共享setup仅一行向新delegate传owner现有_tap，Host129仍只借delegate。7项相关MODEL有效通过（旧factory fixture补construction_cleanup=None后只重跑受影响1项），真实Core.observe typed/business事件到callback、两observer独立seq1、借入/关闭顺序验证；2compile/限定diff通过。Source setup5f100c89…6048c，manifestd2fd787f…157fa，其余/Native未改。证据A/windows-raw-tap-pass-20261206/a1/RESULT.md；不代表完整tape/Main通过 |
| GIT-WINDOWS-RAW-TAP-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 精确五路径提交/推送4a7fc35，本地与ls-remote一致，最后工作区/index干净；6相关输入hash、单manifest setup项/sidecar/CRLF-aware通过，复用7 MODEL/2compile不重跑，无main/force/私有数据。后续Root状态更新不自动追加提交 |
| SUPPLIED-MODEL-ALLOCATOR-LIFECYCLE-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/9 MODEL通过 | 五候选路径：windows_signer、close_scope、新test_primary_supplied_model_allocator、manifest/sidecar。显式同namespace synthetic材料在bind后/statics前装现有模型allocator，成功guest回调/所有scope退出后精确ModelIssuer走dispose，原Native retire/通用setup不变。7项真实public supplied构造/Source分配及free/关闭/失败留债＋2 scope/Native stand-in回归、3compile/限定diff/manifest验证通过，Source028fe450…2c9af，manifest29049fe9…d488f。报告A/supplied-model-allocator-lifecycle-20261206/a1/RESULT.md；未sign/Main，无第三次blind run，OS资源0 |
| SUPPLIED-MODEL-ALLOCATOR-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/model_allocator_delta_review`，approve/资源0 | 独立核精确同namespace/synthetic验证在claim前、bind后/statics前安装、guest失败留债及scope退出后才dispose、其余Native retire不变，无阻断项。5候选/7协议/4日志hash与manifest29049fe9…d488f匹配，复用9 MODEL及compile/diff，不重跑/无Native，不扩大为Main验收 |
| GIT-SUPPLIED-MODEL-ALLOCATOR-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 精确六路径提交并推送0c75b51818d22c1c19686c3b5b9c4bc23dcc6236，父4a7fc35，本地/ls-remote相同、push0，最后当时worktree/index干净。五候选hash/size及单manifest项/sidecar匹配，复用9 MODEL/3compile/approve，CRLF-aware通过；未重测/main/force/PR/私有数据。后续Root Doc登记独立于该Source提交 |
| PUBLIC-MODEL-MAIN-READINESS-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | 合法公共入口具备，但无完整public Main成功fixture。已明确剩余三组：真实Main12/有限地址帧、singleton角色/occurrence/熵时序、caller/public-tail/sampling有限API及已知内存。现成qpc/frequency足够覆盖模型时钟，不需为typed MainClock再扩wrapper。复用现成allocator骨架、prepare_plan和Host129RawInputs；合成闭环不能冒a2实采，完整71前端仍未证 |
| PUBLIC-MODEL-MAIN-INPUTS-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/NOT_READY/资源0 | 私有A/public-model-main-inputs-20261206/a1保留短串synthetic方案12/12 Mainargs、25项producer候选、StrStrIA及有限FILETIME/QPC方案；SSO组件/效果类型预算/时钟耗尽/compile通过，未验证完整公共消费。identity来源证明结构缺口已查实，identity不构造、public构造及SIGN均0次、71/96 not_run，不假flags或继续blind试跑。Source/测试未改 |
| PUBLIC-MODEL-IDENTITY-PROOF-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | 现有construction_setup不能建立effective-entry身份来源：两声明在ctor已消费，setup时generation0/无Main frame或VM，实际native context/BP/RSP在类型无字段；双读已注入数据不能冒实际入口证明。禁止填True/写binding/改guard凑通过。Main12/producer静态进展保留，停止此fixture运行准备，按全目标价值重规划 |
| MAIN71-NEXT-EVIDENCE-CHOICE-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/选B/资源0 | 来源限制尚无生产缺陷证据，不为fixture通过新增生产API。直接用固定main.bin instruction-body独立差分现有71B装配：45055控制→45584 host-free-rest→62638前停止。明确67B材料、storage拓扑/seed及cells/PHI/live-in；不调用受Owner约束Main-rest/private body、不填未知零、不从a2 expected71反推输入 |
| MAIN71-ASSEMBLY-DIFF-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/组件差分通过/资源0 | 两非平凡synthetic向量经六现有组件与固定main.bin纯指令body独立比较，71B/六段外部knownness及写集/清零/11 live-out相等。VM7137/7040记录，停62638、host0；oracle无payload helper，双方仍共享memory/标量once语义。assembly_diff SHA dc387b73…ebae1a、vectors a41478a5…027a、evidence 5d0d0276…f25b5，A/main71-assembly-diff-20261206/a1/RESULT.md。一次组件命令含2向量，无Source/producer/a2完整71/96运行 |
| MAIN71-ASSEMBLY-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/main71_assembly_delta_review`，approve/只读结束/资源0 | 独立核13 Source与10私有pins、真实step无payload回调、SHAKE输入无expected依赖；从初始映像及原写日志重建最终外部knownness/写集374/378B与11liveout/71文件相等。45055→62633/PHI/aux及host0证据一致，无阻断项。共享VM基础语义及两synthetic覆盖限制保留，未重跑VM/组件/脚本 |
| MAIN71-PRNG-PRODUCER-DIFF-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/5前缀差分通过/资源0 | 真实未改refresh前缀在finish精确call前观察中断，5向量与固定Main VM循环的逐轮11cells/9B/K35-36/低u32/节点knownness及写集/出口相等；4×1056＋950记录、host0、trace恢复、未normal_return。5790是真出口，13743另一分支。真实a2 4B初态/Host产生、finish及完整Main未证；普通once global分支，标量基础语义共享。A/main71-prng-producer-diff-20261206/a1/RESULT.md及checks.private.json；harness6b58db9c…0a9a03、vectors0a5da334…e1183、evidence524b0c73…6a67d |
| MAIN71-PRNG-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/main71_assembly_delta_review`，approve/只读结束/资源0 | 独立核真实refresh/finish精确f_code/caller/VM、中断先于首行、双finally恢复与normal-return判失败；13 Source/7私有pins匹配。原写日志重建5×9轮core/状态/外部knownness及写集13/19B/9B/K35-36/出口一致，Source AST及recipe范围声明吻合。复用前次基础审查、无重跑；只限5输入普通globals前缀，不授予finish/Host初值/完整Main资格 |
| V16-PRODUCER-SOURCE-CHECK-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/3组件向量通过/资源0 | 三synthetic向量R16/table64/V16/复制/encoded16对固定两bin指令body一致，每向量1233/2596记录，host0。第三向量私有地址重叠于计算前失败，保留run1；仅移scratch并复用已过buffer结果续完，未重跑其它pass。Host效果/完整构造与25事件消费未证，转换数学另见CLOCK合同。A/v16-producer-source-check-20261206/a1/RESULT.md；harness c16ba854…32f52、input62665a53…14882、evidence66131f07…9c76 |
| PRNG-HOST-ORIGIN-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/write_quiesced/静态范围通过/资源0 | 固定PE的6D86010完全在.data真实loader零填尾部，当前runtime-image已映射0，普通Windows owner不另选种子；typed有效入口仅安装一次，Main原地持续推进。Main146268B与PE4346B30全同，14523静态records中的六DWORD写点均旧值加9E3779B9。精确RIP→hostbank→865链已核，但不排除宽写/其它间接别名，不把冷0冒a2稍后值。A/prng-host-origin-20261206/a1/RESULT.md；无guest/Native |
| V16-PRODUCER-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/main71_assembly_delta_review`，approve/只读结束/资源0 | 冻结3SHA/9 Source/8私有/2复用日志pins一致；重建三向量外部内存/knownness/写集32/96B及出口、1233/2596记录一致。原失败先于singleton计算，仅scratch变址不影响buffer，run1未覆盖/有效复用。Host间harness编排及未测Host限制声明准确，无阻断项，未重跑 |
| PRODUCER-CLOCK-MATH-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/write_quiesced/27组件对照通过/资源0 | 固定PE六函数body/ABI绑定，原x64与当前QPC16/FILETIME7/elapsed4相等。两独立频率模型cache初0、原QPF只首1次/QPC8次，OS callbacks仅给整数；elapsed当前仅执行真实invoke分支AST Return表达式，不冒完整Host资格。fault/悬挂/输入变化/product imports均0，三命令exit0。A/producer-clock-math-20261206/a1/RESULT.md，input608b4431…3d2c1、comparison b7293c39…b6169；真实OS/失败/CRT竞争未证 |
| POLICY3-PREFIX-BOUNDARY-20261206/a1 | GPT-6.1 Sol，`/root/offline_public_sign_entry`，accepted/只读结束/资源0 | 前24B由host97的时间/3材料解码/MT12B/Cocos/置换生成；已有manual-cocos-native-proof之word3072/core8 64/MTnext11200等证据与当前cocos哈希相同，MTmaterial98的旧Runtime绑定待限域复用。manual-policy3-native-proof含全输出/MTstate及2958已知cells0diff，但full_memory_equivalence=false，不能冒全状态。先派给定生产切面的装配差分；MODEL_NATIVE fresh random-device明确unavailable，须区分模型限制与生产可达缺陷 |
| POLICY3-ASSEMBLY-DIFF-20261206/a1 | GPT-6.1 Sol，`/root/main71_input_readiness`，accepted/write_quiesced/3有限分段向量通过/资源0 | 私有编排既有helpers＋实际init/crypt前缀，对固定bin每向量host97 143/init43/crypt381记录，24B/knownness/累计写集/出口852一致，Host0。整体assemble/crypt未动态返回；tail4/len仍unknown，Host45/材料/MT生产及a3实际24B未证。两类夹具错误及日志保留，仅修总结/有Source依据的cell_ctor上DWORD。A/policy3-assembly-diff-20261206/a1/RESULT.md，harness91044…1bb9/input12814…5b2c/evidenceac932…e7d2，trace恢复 |
| POLICY3-FRESH-REACHABILITY-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/静态结束/资源0 | 当前普通owner与旧a3不入MODEL_NATIVE；a2准确launcher未知。显式outer permit的新MODEL_NATIVE once构造确有unavailable缺口；原CD18仅构造12B固定token再经7602D0校验/销毁，已有construct_device可复用，不采熵。TLS初次分配/seed已实现但未动态资格。A/policy3-fresh-reachability-20261206/a1/RESULT.md，17pins/7原函数段，无guest/账号操作 |
| POLICY3-PROOF-REUSE-20261206/a1 | GPT-6.1 Sol，`/root/main71_assembly_delta_review`，approve限域复用/只读结束/资源0 | 当前cocos及旧driver/emulator/DLL绑定相同，word3072/core8 64/MTnext11200等有限纯算法复用。MTmaterial98+98保留历史pass，旧Runtime e774…无匹配源码，当前dispatch适用unknown。旧policy3全28B/MTstate相等，但host97仅2958已知cell0diff，arena8字节差异/full_memory_equivalence=false，不冒当前全状态通过。一次摘要误打印旧raw值，未写文档/Git，已要求显式白名单摘要、不再输出raw |
| SIGN-COMMAND-BRANCH-AUDIT-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/write_quiesced/资源0 | SDK四命令与secure四命令是同一集合，连InfoSync共五目标；未发现具体差异。固定PE及parser/secure dispatch/outer反汇编17460条bytes匹配，两历史非空secure向量field3/6、context与MD5组件全等；d生产/完整SIGN未证。268命令SIMD表未独立重建，当前target分类值只属实现输出，不冒Source分类oracle。私有audit.py/RESULT/checks在A/sign-command-branch-audit-20261206/a1；无Source/Main/Native/网络变更 |
| SOURCE-CLASSIFIER-ORACLE-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/write_quiesced/7组件对照通过/资源0 | 原PE CRT指针4909EF0→1D11880实际x64建表；原分类1BF6790结果[2,2,2,2,1,2,2]与当前pure helper相等，含四SDK/secure、InfoSync及大小写/后缀边界。唯一原getter返回1，注册析构返回、fault0、79原输入不变，未注入当前表。唯一guest及独立compare均exit0；两个准备错误在guest前保留。feature0/absent/other not_run，不代表全268/全部配置或Main。A/source-classifier-oracle-20261206/a1/RESULT.md及comparison.private.json，原结果SHA557c29dd…9f122 |
| SECURE-PAYLOAD-EDGE-AUDIT-20261206/a1 | GPT-6.1 Sol，`/root/sign_command_branch_audit`，accepted/write_quiesced/12边界对照通过/资源0 | 唯一原x64 1CE0B00 CPU执行14调用；12非空输入的空/缺字段、重复、截断与wrong-wire行为与当前payload_token全等，fault0/无悬挂/输入不变。另空payload冷/暖共享32B，producer1/0次；当前空helper仅静态接线未动态资格。原RAX为sret地址不是成功bool，不能对空解析结果擅加随机兜底。A/secure-payload-edge-audit-20261206/a1/RESULT.md，原结果SHA955c403d…38b89，comparison a317a781…e7bf4；Source未改/无Main/账号网络 |
| GIT-CURRENT-STATE-CONSOLIDATION-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 唯一Doc路径提交并推送c49796473c4cc907ff767d62d2996bae34e16a0d，本地/ls-remote同值。旧GO与逐次历史移出当前正文，原字节归档保留。首push空响应后先查remote未变，再正常重试成功；最后当时worktree/index干净，无Source变化/重测/Native/main/force/私有数据。后续Root状态登记独立于此提交 |
| GIT-ALGORITHM-EVIDENCE-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 仅Doc提交并推送a82f9d636dc0528388cfb33f3a744c7a6f44a14c，父c497964；本地/ls-remote同值、push0，最后当时worktree/index干净。仅Git/Doc差异及CRLF-aware通过，算法证据复用已接受回报、无重测；不纳私有数据/Source/main/force/PR/Native/账号操作。后续Root结果登记独立于该提交 |
| SIGN-TOKEN-CONTRACT-20261206/a1 | GPT-6.1 Sol，`/root/sign_token_contract_offline`，accepted/只读结束/资源0 | 未发现当前消费链丢字段或误代Token：sign_result三字段与field24实际顺序一致，caller_context为恰好三bytes tuple、空省略，四secure命令内部token与外部protocolTokenHex不同。候选已精确定位到本机sign-proxy.win-x64.node的两组args解析/调用，不是已确认的52230入口；已有wrapper的UTF8→hex不能当固定Source契约。不新增参数/兜底，无Native或账号网络 |
| PROTOCOL-HEX-ADDON-BOUNDARY-20261206/a1 | GPT-6.1 Sol，`/root/sign_token_contract_offline`，accepted/BOUND_UNKNOWN/资源0 | addon SHA e42cba16…8cc03已核；C5180解析字段→结构+60/+68/+70，A15E0调用者在A1957传指针/长给4E540，后续按64拆分并经1680A0/本地缓冲消费；不是只有字段名。另一97E80调用者搬运到异步状态。本层未证明代理或核心SIGN身份，更无52230映射；最小止点为4E540/1680A0/C6220，不新增核心参数或误称纯代理字段。纯静态、未加载addon |
| PRIVATE-EXIT-CANCEL-CONTRACT-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/只读结束/资源0 | 确认空task队列是宿主prepare与新helper额外前提，固定BD5FA0在stop/join后清vector/function队列；真实wait/局部批为空仍有状态依据。已有transport/completion失败继续留引用，不得无条件退休。预先worker failure与正在callback不在安全取消正例内，不能一起删guard；原实现缺口已由631c8bf及后续MODEL/审查补齐，实际Windows取消未证 |
| PRIVATE-WAIT-CANCEL-IMPLEMENT-20261206/a1 | GPT-6.1 Sol，`/root/close_debt_notes_resume`，accepted/write_quiesced/待delta判断 | 仅windows_threads、tests/test_primary_close_caller_resident.py、tests/test_primary_private_online_exit.py及manifest/sidecar。真实wait本Owner私有task队列可由Source取消析构，不混同SDK pending或记消费成功；guard/异常保留。6定向MODEL（3新+3受影响旧）/3compile/限定diff通过，checkpoint与队列结构验证/P1尾部AST未变。threads ec6389ee…b5572d，manifest46989d82…6a45。证据A/private-wait-cancel-implement-20261206/a1/RESULT.md；仅离线、无Native/网络/GO/资源 |
| PRIVATE-WAIT-CANCEL-REVIEW-20261206/a1 | GPT-6.1 Sol，`/root/private_wait_cancel_review`，approve/资源0 | 独立核实际delta/完整归属及wait、队列结构、Source析构及stop/wake/join/retire/异常路径，无阻断项；输入hash/manifest/sidecar与实际6 MODEL/3compile/限定diff日志匹配，未重跑。确认只限私有任务，不改public drain/SDK pending/FLS/已有失败留债；仅MODEL，不证明Windows取消epilogue |
| GIT-PRIVATE-WAIT-CANCEL-20261206/a1 | GPT-6.1 Sol，`/root/git_refresh_followup`，accepted/write_quiesced/资源0 | 精确六路径提交/推送631c8bf，本地及ls-remote一致，提交后当时worktree/index干净。8相关证据输入hash、单manifest项/sidecar及CRLF-aware检查匹配，复用6 MODEL/3compile/approve、未重测；main不改/无force/不纳入私有证据。后续Root Doc状态更新独立于Source提交 |
| RESPONSE-EVENT-VIEW-20261206/a1 | GPT-6.1 Sol，`/root/sign_route_plan_readonly`，accepted/资源0 | runtime为真实PrimaryRuntime，无包装/来源偏差；lifecycle成功清events＋Fresh旧len游标导致丢失。接受显式同runtime待消费deque、原7类producer入队、Fresh原capture锁内成功落盘才移除/只解绑自有queue；无capture不启用，无Source回调/额外clock，不改lifecycle |
| OWNER-MODE1-LIFETIME-20261206/a1 | GPT-6.1 Sol，`/root/sign_route_plan_readonly`，accepted/资源0 | 接受宿主私有Owner终态义务：原guest回调后、registrar解绑前，在原closing_context/close_call/lease内，实时验证本runtime独占manager→mode1 task→consumer反向关系及service row，调用已有destroy_task/stop_checkpoint实际stop/wake/join/retire。不是伪造原包atexit，不弱化guard或把OS回收记关闭 |

当前代码定位：SDK四命令分类为policy2，InfoSync可为policy3；不可合称全部policy3。sign来自Main结果，extra来自signing_value选材，token来自caller_context，a为MD5(d+context+payload)。a2已保存一次实际mode4/policy2 Main的71B、75B、seed、IV、五组M16及最终96B；离线合同核对这些同调用输入，不再把缺中间值当阻塞。

PRNG组件诊断补充边界：允许在独立Python测试进程用标准sys.settrace，于原finish_primary_nonce_material的精确call事件、其函数体执行前观察并中断真实refresh前缀。不能改callee/跳guard/回填成功；必须恢复原trace并明确记为stopped_before_finish，比较仅前缀9B/状态。对应固定指令切面为5774/120→13225..13741→5790/123；13743属另一分支。完整refresh/Host129与Main仍未因此通过。

离线工具链边界澄清：OWN-MAIN96允许的受控x64模拟包含普通Python ctypes初始化及本地Unicorn引擎的必要运行库；它们不等于加载原QQ DLL、运行Source桥或操作账号。执行者自加的DLL白名单若误拦该依赖，应核实来源后按最小实际依赖修正自身检查；真实平台拒绝不得绕过。此前被kernel32导入挡住的尝试仅NOT_RUN，不能当算法不匹配，也不能当外部授权缺失。

REFRESH-TRIGGER/a1增量：已找到绑定63112a…固定Source的BCFDA0/BD01A0、BA22B0与worker loop/consumer/response证据。busy在任务收集/提交完成即释放，早于网络响应；默认60秒间隔的时间戳并非SDK入队时写。sdkseq2→4相隔约33秒不能单独证明重复触发。现有a5缺predicate/claim/lasttime现场，具体触发尚unknown；不据此改Source条件或添加盲目循环。

后批实施决定：原Source生产链与防重复条件保留，正常新项应由上层接续；允许在本轮原绝对deadline内处理新增未尝试批次，每批固定FIFO、发送前同Owner/runtime/epoch与snapshot校验。失败不重试已尝试项，预算耗尽仍有工作如实未完成；不设刷新条件兜底或外层去重来遮盖未知。真实分支值随下一次必要运行一并采集，不另跑登录前缀只为日志。

外部操作 OWN-FOLLOWUP-CLOSE-20261206-a1：用户恢复Goal及既有自有进程验证授权；目标为固定profile/Source产生的Qimei、SDK及一次InfoSync注册端点，使用公共a3 E3 profile/device＋E75 accepted material/provenance＋E77关联，整组身份不变，新Owner/TCP/原不存在store，不安装旧SDK缓存。global600/SDK480/parent720的原绝对预算及注册SIGN120/交换≤10秒保留，不迭代续期、不重试已尝试请求。共享注册表只限既有QQProtect两值授权；Seconfig写/NetBIOS RESET仍关闭，不碰用户QQ/OneBot/代理/TLS/hosts。已对80f5406＋manifest6dcc855…完成预检并仅启动一次，当前terminal，GO已消费，子自然AV退出，完整业务/close与资源结果待提取。执行者沿原session67171/Popen handle468核最终状态，不重启；unknown先查同句柄。若真实需要新扫码且用户不在，暂停Goal。

a1失败现场已用于修复：当时row4 secondary/caller_mode1_waiting仍有thread/launch/CRT债务，刷新predicate亦被事件清理漏存。462a87a新增宿主私有任务的实际Source析构及可靠事件交接，a2已真实走完row4 stop/join/retire与各层close，并保存bound_changed→async、43/56/59秒backoff、安装后bound_equal→none。该限定关闭正例及本轮触发条件已取得，不再重复补相同诊断；旧AV因果、其它失败/取消/并发路径与自然第二批仍未全证。

生命周期决定 OWNER-MODE1-LIFETIME/a1：Source所查lazy new208/ctor/publish没有atexit，间接引用未全覆盖；不据此虚构或穷追一个必需manager atexit。本工程每Owner拥有独立PrimaryMemory/thread service/registrar/runtime，负责在释放自己的runtime/桥前终止未外借的动态任务。复用已支持mode1的Source destroy_task→stop_checkpoint，而非新造退出算法。当前writer新增primary_host_services.py写权，在GuestExitRegistrar原回调后/清_runtime前添加窄宿主终态接缝，调用前验证global677DC88→manager+C0 task→B8 consumer→consumer+16反向manager、分配归属与service row/control/port/launch，并在原有效关闭lease内执行。保持原guest顺序、静止队列/局部批、实际join/退休与失败债务。manager堆回收与task退出分开遵守现有allocator终态；未知不得假释放或改guard。下次必要实跑同时记录映射与Source退出前后，不另跑一次只确认映射。

外部操作 OWN-PRIVATE-EXIT-PROBE-20261206-a2：已仅执行一次并自然0终态，GO消耗。该入口虽无扫码，实际复用Own a3票据向服务器重新注册会话；用户随后报告QQ下线，因果尚需以本轮注册事件/时间与用户端信息区分，但不能继续假定对共享账号无影响。停止一切后续自动登录/注册/SDK网络试验，执行者仅离线核事件/资源，不替用户恢复QQ/OneBot。已存Main与关闭快照仍可离线分析。后续本任务若再需共享账号操作，先明确具体注册/踢号影响并取得新授权；不得沿旧GO或“继续签名”默许重注册。

已核本轮真实注册1次：a2 E57 begin→E58 InfoSync request→E65 SIGN/E66 frame→E68 send_attempt→E71同wire_seq5192709 SsoInfoSync status0→E72 accepted。发送/回包monotonic116180.7465862/116181.1997308；按父进程10:44:43Z/116067.4753801的秒精度墙钟锚，约2026-12-06 10:46:36.271Z/36.724Z。这是新TCP上复用票据重注册，不是纯离线SIGN；“无扫码”不表示无登录/挤号影响。Root已向用户承认此前未说明该影响，后续账号操作授权须单独对应。

已证业务：公共a3真实accepted→bootstrap→公开UID→刷新发布另一12B→同Owner后续SIGN/下一实际SDK包消费→原两项及最终drain remaining0→run.return，独立pass。后续a2在462a87a上又完成材料安装/消费、原批remaining0及Source/activation/core正常close；单次Main15stage已保存供离线核算。历史a5的sdkseq4仍不能倒推具体触发，本轮实际bound_changed/退避已存，公共后批已实现但自然后批实跑未到。全SIGN数学/服务端强制验SIGN/NativeSessionInit资格及其它协议分支仍未证，不将限定Own成功记全服务完成。

固定 Source 为 QQ **9.9.33-52230**。本工程负责签名、SDK材料及合法会话交接，不接管登录算法；历史登录 experimental51728/protocol12 与 Source52230 是不同实验轴，互操作资格不能混写。Own 指本方协议与复刻 runtime；Native 指原生 QQ 的参考观察。实际 Own 成功不等于 Tencent 原 DLL oracle、完整 SIGN 数学/逐位等价或任意业务服务器接受。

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
- 公共a1/a2/a3均已消费并终态，不得复用launch或旧GO。a3独立显示helper曾实际显示本次新QR且用户扫码，随后正常关闭回收；其历史Source关闭失败单独保留，462a87a的正常关闭由2026-12-06独立a2实证补充。当前仅离线，禁止继续准备或启动自动登录/注册，不预先生成二维码，不借旧SDK cache冒新安装。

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
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime；[诊断接线](../registration_control_diagnostic.py) | implemented、MODEL、Own-real；a4 strict policy3/两次不同12B消费及公共a3同Owner不同材料消费证据保留。最新a2实际mode4/policy2、15stage，71→96B后半重算=内部=发布=返回，五组原x64 M16模拟全等；0c75b51模型公共构造/关闭已补齐 | 不扩大所有命令资格。SDK独立SIGNmetadata、71B前端/完整数学、服务端强制验SIGN/任意业务仍未证；历史失败不抹除。a2关闭成功另见close行，不能仍把正常close一概记未修复 |
| 71B材料装配 | 现有六payload组件；固定Main word45055..62638前指令body | 两synthetic向量完整71B、六段外部knownness/写集/清零/出口全等，独立只读审查approve，初始unknown保留 | 未证明所有输入/真实67B producer/a2完整71；基础memory、标量与once语义共享。原令与pins见A/main71-assembly-diff-20261206/a1，装配通过不等于完整服务 |
| PRNG→key35..43 | `refresh_primary_nonce_material`真实前缀；固定Main循环 | 5显式初态/节点向量逐轮状态、9B发布及侧效应相等，精确finish前调试中断/恢复获独立approve；固定PE loader尾部冷DWORD0及六增量写点已核 | 不是正常finish/其他globals路径/a2稍后真实初态资格；不排除未知间接写。A/main71-prng-producer-diff-20261206/a1及A/prng-host-origin-20261206/a1 |
| V16/T5及时间数学 | 实际buffer/singleton小helper；固定两bin/六个原x64时钟函数 | 三synthetic向量R16/table/V16/encoded16与通用VM全等，独立approve；QPC/FILETIME/elapsed共27有限整数转换相等 | Host间编排仍为私有harness，未跑完整构造或真实OS失败路径；实际同调用producer输入尚需新会话采集，不从expected71拟合。证据分别A/v16-producer-source-check-20261206/a1与A/producer-clock-math-20261206/a1 |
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
| 最新Own公共a3登录/刷新 | `T/20261205-182917-qiv64of7/`；`A/public-session-uid-20261205/a3/execution/` | 真实accepted/同身份交接、bootstrap与刷新不同12B、公开UID/真实请求关联/后续消费及最终remaining0独立pass；a3 E3/E75/E77整组在2026-12-06 a2重新注册及限定业务成功 | a3原Sourceclose失败/childAV、全部进程已回收；a2虽自然close亦非仍在线。该复用会重注册并可能挤掉现有QQ，已停止后续账号操作；不拼设备、不安装旧cache、不以曾接受证明未来票据有效 |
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

最近Source提交为 **`923abe469f77154d1f844e8070d97a6645b05946`**，primary_sign SHA **`834c4b7f49977071f2ee0af21f4dda56d8d9bedfb1cf080cab49c3f462aef745`**、manifest **`bd8882e0b34fe077daa0472fb0dca740b185d0869ed68fdb3bca547d28ffb917`**，唯一测试/sidecar pins见R1证据。新扫码GO1精确冻结前Source **`0c75b51818d22c1c19686c3b5b9c4bc23dcc6236`** 及其manifest29049fe9…d488f，未用新窄修；两项资格不混用。当前分支精确HEAD以Git实际记录为准，不用Doc自报其所在提交SHA；后续纯状态Doc不触发Source行为重测，所有权和已消费运行只按当前合同及终态。

| Source版本 | 增量及证据边界 |
| --- | --- |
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

下一算法步骤：policy3前24B有限分段检查及MODEL_NATIVE首次构造窄修已收敛，后者2定向methods/独立approve；不再列为待写。新扫码GO1止于登录查询UNKNOWN_STATUS 0x31，未产生SDK同调用producer记录，先保留原回包与准确失败层，不盲发二维码。V16/T5/时间数学与冷seed静态结论不代替真实同调用输入/完整调度；自然后批、UIN/通知、Token/protocolTokenHex及失败取消等原Goal范围继续保留。

## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 用户本轮明确允许继续联网并偏好新扫码；已说明可能挤掉现有QQ。当前准备fresh QR而非导入旧登录票据，具体联网执行先登记输入、目标、有限预算和清理方式，旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 历史材料

此前逐次运行的完整过程、旧GO及旧停止快照已移出当前状态正文，原字节保存在 [HISTORICAL归档](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/HISTORICAL-signature-state-before-20261206-current-consolidation.md)，Git中亦有原提交。归档只供追溯，不授予执行权；旧pending/运行许可/故障断点不得恢复为当前任务。
