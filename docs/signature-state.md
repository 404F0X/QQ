# 签名工程：唯一当前状态

更新：2026-12-06。**Goal ACTIVE，整体NOT_COMPLETE。** 本轮关闭生命周期R1已完成并独立approve，基线Source923abe4的真实SDK/数学证据保持原绑定。当前推进71B上游输入闭包及无账号本地计算准备；代码交付的实际commit以Git历史为准。没有存活的账号实验或可复用GO，不需要新扫码。

固定目标：QQ 9.9.33-52230、自有会话连续SIGN、合法材料更新及正常Source关闭；补齐目标命令、UIN/config/通知、Token/protocolTokenHex和失败/取消契约。实跑为direct语义＋VM运行时＋Windows宿主，不由日志、局部数学、手机确认或SSO0推完整等价。先静态与已有材料，动态只回答具体现场；需要新扫码且用户不在时暂停Goal。唯一状态源是本文件，不用旧wf.py或另一份状态机。

## 当前事实与下一增量

- 最新二维码GO2已真实接受登录。旧L登录Owner关闭wait258后AV，未进入SDK，但本轮E3/E85/E87必要7 DTO/33 bytes字段完整；原DTO/require_session/canonical packet_inputs纯准入通过。旧网络和Owner能力没有恢复。
- 随后一次SDK-RESUME/GO1使用本轮身份、Source923abe4、新Owner/空SDK与Qimei store。E157 bootstrap认证解密/材料/业务完成，E162安装新12B，E208同Owner/runtime/receipt后续SIGN96B实际选中同12B，E209 proof真；独立核验SDK子范围pass。仍保留experimental51728/production_qualified=false，不能冒充Native52230资格。
- 完整账号链仍fail：实际顺序是bootstrap→proof SIGN→postproof drain→显式注册准备。E224 drain结束已506.702秒，超过SDK480预算；E233在注册签名provider的_live抛FRESH_NORMAL_DEADLINE，未发注册请求/未收到注册回包。accepted=false不是服务器拒绝，不重复扫码来掩盖本地耗时。
- 关闭E242唯一叶PrimaryMemoryLimit：release_guest→finish_private_online_task→destroy_task→stop_checkpoint→caller_mode1_srw_acquire→_caller_mode1_identity读取control+8未映射。E237原链validated；让出execution等待SRW后，线程可正常返回释放control，恢复后二次校验仍读该control。源码窗口已确认，但没有动态free采样，不宣称崩溃根因全闭合。acquire后复核异常还漏过调用方release的finally，锁义务未履行。
- 两个实际Main均mode4/policy2，没有自然policy3。新离线检查：熵48B与真实clock→R16/salt/table/V16/encoded16匹配8个快照；45584 post-control装配边界两条完整71B匹配。此前45055起点误用的失败保留；该匹配不证明更早control生产。nonce入口→循环前另有_pointers随机推进，正按实际Source控制流核对，不按期望字节搜索步数。
- 下一步先完成上述真实输入分层复算和关闭原代码窄修/相关MODEL/独立审查。无账号Windows公共InfoSync计划READY但HOLD；其28B/policy3与SDK71→96分开，不能拿MODEL或不相关路径补真实私有mode1关闭资格。

## 活跃合同与所有权

| 合同 | 执行者 | 范围与验收边界 |
| --- | --- | --- |
| MAIN71-PREFIX-SOURCE-MAP-20261206/a1 | GPT-6.1 Sol /root/current_mt_diff预留，只读 | 冻结923abe4：pre45055 control、cell118/116/119/113五字段真实Source生产/alias/实际调用参数与现有观测映射。只读具体符号及必要调用方，不跑Owner/Native/网络、不写证据/Source；返回可复核函数/word链、已有输入/最小缺项，不用输出拟合 |
| MAIN71-MATERIAL-SOURCE-MAP-20261206/a1 | GPT-6.1 Sol /root/own_fresh_qr_prepare预留，只读 | 冻结923abe4：cell122 25B与K129..138的G10/M8/publish/writeback→实际profile/选材/clock等输入映射；复用刚完成R16证据，不重复prefix五字段。只读、无Owner/Native/网络或写入，返回下一最小纯数据复算入口及缺项 |
| SDK-CLOSE-PORT-LIFETIME-FIX-20261206/a1 | GPT-6.1 Sol /root/close_port_lifetime_fix，冻结/write_quiesced/资源0 | 六授权文件已冻结，私有A/sdk-close-port-lifetime-fix-20261206/a1/{RESULT.md,candidate-pins.json,candidate.patch,candidate/}。旧两交错真实方法链均复现control+8失败；49 MODEL/4 isolation/manifest加载与diff通过。creator双lease/epoch行为NOT_RUN：现有纯stub fixture在目标前MagicMock fallback不终止，已停止；实际Native/close/崩溃同因未证。不改Doc/数学/登录、不提交推送 |
| SDK-CLOSE-PORT-LIFETIME-REVIEW-20261206/a1 R1 | GPT-6.1 Sol /root/close_port_lifetime_review，approve/只读资源0 | R0 P2已修，六候选/工作树、9未变相关依赖、8证据hash及7项受影响输入绑定相符；复用R1八项MODEL与R0有效证据，未重跑。首异常对象/次异常与一次性release无新阻断。creator行为NOT_RUN、Native/物理close及崩溃因果限制保持 |

Root只协调和写本文件，保留其他修改。本轮开始HEAD5a14131为Doc-only，Source基线923abe469f77154d1f844e8070d97a6645b05946；不能因Source写入进行中而把旧证据改绑新候选。新候选冻结后才做独立增量审查、按相关输入复用检查，交付Git前集中核一次。

OWN-MAIN71-PRODUCER-OFFLINE/a1已完成/write_quiesced/资源0：A/own-main71-producer-offline-20261206/a1/{RESULT.md,STATIC-NEXT.md,final-summary.json}保存实际构造链与post45584装配pass及完整上游unknown。K35/36缺节点，K37..43未采，可比PRNG发布值0；本次九轮入口/发布/消费关系尚未证。None比较错误为适配错误，不是Source算术FAIL；条件96推进不默认实际每调用均冷走。下一步两项Source映射沿该STATIC-NEXT准确入口，不新扫码或重复网络前缀。

关闭架构SDK-CLOSE-PORT-LIFETIME-DESIGN/a1已完成（/root/close_port_lifetime_design，只读资源0）：在完整validated observation后、destroy清flag前绑定本次关闭私有记录；分别验证内层current lease与外层creator close lease。只有本次stop边界免读可结束的control/start，普通业务活体检查保留，task/consumer/manager/region/row/launch/port与Owner/epoch仍验证。acquire成功后的锁义务覆盖恢复/复核/record失败，与原resume_failure_cleanup共用一次性释放；释放未知保债，不重试/伪成功，join/退休顺序保留。原Source直接修复，不用私有monkeypatch或新增公共能力框架。

R0历史候选pins：threads d6368a1f8e5b97446bcad9a5c2511ab3b1da30304a2d9095b9a18a79d1854990；lifecycle d2317c85637ba955dab006a109e3f13f8c22de7c57fd7b23f334fbdbafbda937；manifest 70c09a0d368d33dacd447beb60c4752d0d871094d401524731416049545e2fa0。其他三pin在candidate-pins.json；所有原始日志仅G。Source仍未提交，不借旧a2正常close给新候选物理资格。

返工SDK-CLOSE-PORT-LIFETIME-FIX/a1 R1由原实施者原所有权处理上述一项P2；旧候选冻结证据不覆盖，新增R1证据/候选。只补组合失败路径及相关检查、manifest，不扩大测试环境/物理运行/公共接口。首异常对象保持主异常，suspend恢复错误保留为次异常；成功acquire后仍恰一次补偿，未知状态仍保债。最多两轮返工规则不重置。

R1已冻结/write_quiesced/资源0且独立approve：suspend体内先存首异常，恢复后发错误保为次异常；四组合先在R0实际复现覆盖，R1对象身份/释放次数通过。只补8受影响MODEL、manifest隔离绑定与diff通过，R0其余证据有效复用；creator行为/真实Native限制不变。新threads SHA851f2f5fd620c0e9ea132a0bf93ae62f2e7c757c7bd9e9fc3f420b4e8b96499a，其余pins在A/sdk-close-port-lifetime-fix-20261206/a1/R1/candidate-pins.json；未提交推送。

R1已获独立approve，接下来只做授权Git交付。源码/测试/manifest停止写入；既有实跑与数学证据仍绑定原923abe4，关闭新候选只有上述MODEL/静态资格，不能倒绑本轮真实SDK进程或宣称AV已消失。

MAIN71两项Source映射已完成/只读资源0：control=B38；cell118/113/116/119分别消费B37/B41/B42/B43，cell122消费B39，末tag还混B35；缺node真实读0，checksum异常保留integrity marker。本probe未记录这些key完整存在性，10个129..138的28B node header无全局总数，不足证明其余不存在。singleton+22及+1224等可从已知构造派生，仍需实例/后续写绑定。第二次Main a16可从E208.extra(12B)/token(107B)/E163.payload同call恢复（a=MD5(d+caller_context+payload)），并非全部现存材料缺a；第一次本次指定路径仍unknown。M/G链、独立material context的256表/两组key/control/调用序列及storage初态连续性仍未闭合；E96/E163的command_guard实际纯分类均false，使第一组七round-key走零臂，避免追未执行环境。详细符号/参数链保留两叶子本轮只读回报与STATIC-NEXT；这些不是新完整数学pass。

新只读合同 `WINDOWS-SDK-MAIN-NOLOGIN-READINESS-20261206/a1`，GPT-6.1 Sol /root/private_cancel_windows_plan预留：复用已READY的真实Windows公共工厂/InfoSync计划，精确核增加一次SDK命令本地SIGN计算（不发送）能否自然走mode4/policy2并补B35..43/K101..110、a/d、完整singleton选区及material-state来源；不能用None transport替代真实网络闭包证明。不启动Owner/Native/网络，不改Source/证据；只回可执行边界/必要capture与剩余阻塞，执行仍须Root另记一次具体GO。QQProtect仍仅已授权两值，Seconfig/NetBIOS RESET/QQOneBot/代理等禁项保持，InfoSync与SDK分开判定。

## 本轮证据与已消费运行

H=A/fresh-ticket-sdk-resume-20261206/a1：PREPARE的RESULT.md与GO1-RESULT.md、execution/保存冻结输入/异常索引/同Owner比较/producer inventory。Source923abe4，manifest bd8882e0b34fe077daa0472fb0dca740b185d0869ed68fdb3bca547d28ffb917，97files/68bindings。纯admit通过但不等于服务端接受。

GO1 capture T/20261206-141719-43mrf_30：244events、648 blobs长度/SHA、103同事件refs完整，closed/available、capture/probe failure0、profile已恢复；2个unsupported来自业务异常locals，不称全对象重放。probe closure_verified固定false，不以零failure冒71完整闭包。两个public-call阶段链和E162→208→209关系已独立核验；总体verdict fail。

GO1监督16591，parent30920/child28896、creation134410402385692749，自然异常exit3221225501/0xC000001D、518.353秒、未terminate、reaped/原handle关闭，精确PID和后代复查0。phase/activation/core正常关闭未证明；进程退出不等于Sourceclose。Application/WER只查本次时间窗无匹配，faultmodule/offset及非法指令同因unknown。异常serializer未选wait_failure/sdk_threads，不能从保存树未见断言运行时不存在。

前序QR GO1止于48×5→49/UNKNOWN_STATUS，无accepted；原含义unknown，不推扫码过期。QR GO2在T/20261206-135515-hj1269kq真CONFIRMED/ONLINE/SSO0，但旧L Owner _quiesce wait258后0xC0000005；94events与必要DTO完整，父子已回收。证据A/fresh-qr-sign-inputs-20261206/{a1/GO1-RESULT.md,a2/GO2-RESULT.md}。两个临时放大QR已删，原PNG留私有capture。旧GO均消费，不自动重注册/发QR。

## 可复用结论与执行边界

- CURRENT-MT-DIFF/a1：13目标case＋198自然推进共211调用，当前正常PrimaryRuntime.invoke对固定原2DE4EB1的12B/2504B状态/pointer/flag全等，冷分配/seed/发布/atexit及621→3回绕；当前.py无候选pyc，独立approve。显式OS/heap/CRT模型，不是活跃policy3/真实OS/registrar资格；A/current-mt-diff-20261206/a1/RESULT.md。
- POLICY3-SEED-DIFF/a1：普通合法MODEL_ONLY出生，6真实Source handler/原完整2DE4E0D的u32 seed/steady有限对照全等；原759C00初始化，无手填chrono槽。2项Source异常只证传播/once-slot，steady_written_before_failure沿旧输出，报告已纠正，不能当本次写入证明。独立approve；device0/原OS RNG失败未证；A/policy3-seed-diff-20261206/a1/RESULT.md。
- Source923abe4随机设备正常construct窄修2 methods/4 subcases及暖态、独立R1 approve；Source0c75模型公共构造/关闭9项、631私有取消6项、4a rawtap转发7项资格保持。a3新材料刷新/消费与a2真实正常Source关闭/71→96后半原证明保持；具体边界见下表，不因新失败抹除或反向扩大。
- HOST97 whole-helper合法reference入口已定位但未运行，不能替代生产direct Main scope。纯模型完整Main夹具因真实权限来源未闭合保持NOT_READY，不手填标志/删guard。
- Graph已知C@291d6b6过时，无index ownership，不刷新；必要Source查询用有界rg/实际代码。原始TLV/密钥/帧及private脚本日志仅G，实际.py私有pycache，不用候选旧pyc冒当前输入。
- 本轮核验一次通用list展开把派生异常索引内GUID/业务payload字节带入工具输出；无Git/Doc原值写入，Root已说明。停止通用JSON/异常args展开，所有工具输出固定字段白名单；不重述字节，不推断全部无票据。有效业务/数学证据不因此重跑。

授权交付合同 SDK-CLOSE-PORT-LIFETIME-DELIVERY-20261206/a1：GPT-6.1 Sol /root/close_port_lifetime_delivery预留，仅Git操作及A/sdk-close-port-lifetime-fix-20261206/a1/delivery私有脱敏收据。将独立approve的R1六文件与Root本Doc共七文件提交/推送到origin=https://github.com/404F0X/QQ、refs/heads/codex/signature-material-b-20261120；精确add白名单，不含原始材料/私有报告，不改实现或文档、不跑新测试/Native/网络业务、不force/rebase/切分支/改无关内容。先核候选及远端快进条件，推送后核remote commit与工作树；有并发未知先查询回Root，不盲重试。既有用户仓库维护授权适用，无新用户许可门。Root在本次交付窗口停止Doc写入；Git历史为具体commit权威，后续不为反写Doc自己的SHA再造提交。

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

独立只读合同 `FRESH-TICKET-SDK-RESUME-VERIFY-20261206/a1`：GPT-6.1 Sol `/root/current_mt_diff`，核当前PREPARE结果及GO1终态证据，结论绑定923abe4/本轮GO2身份/新TCP。只读该执行包、必要canonical源码和其完成后的capture，不联网/Owner/Native、不改产品/私有证据或状态、不重跑有效数学检查；核实际注册、SDK认证安装/选材/sameOwner SIGN、自然分支及71producer输入完整性、Source关闭与进程回收。可先读已有方案以明确所需字段，实际运行完成前不得把NOT_RUN写pass；原始材料不回聊天，仅脱敏摘要/指针。

`FRESH-BOOTSTRAP-DRAIN-TRIAGE-20261206/a1`已收敛完成/只读资源0：旧60秒栈只显示当时_drain_secondary等待，不能证明持续约210秒或锁环；本轮随后已越过bootstrap，真实send/receive各1、Main entry1/stage3。Source _drain的60000ms分别用于相关等待，不是整个drain统一上限；新全程profile的耗时影响未量化。无修改或额外实验，保留原有限预算；Root已向用户纠正持续卡住的表述。

只读合同 `SDK-RESUME-CLOSE-FAILURE-20261206/a1`：GPT-6.1 Sol `/root/private_cancel_windows_plan`，只查本次child28896/creation134410402385692749/Source923abe4的最终close异常、已有栈及Windows Application/WER本次崩溃元数据，定位首个失败等待/回调及0xC000001D可证故障模块/offset。仅窄时间窗/本进程匹配，不扫其他应用记录；原事件/文件不修改、不生成dump、不启动Owner/网络或额外Native。必要源码限新包冻结cohort；不把退出码当根因，不因旧L wait258推同因，不凭旧成功否认新失败。写权限none，回传白名单符号/行号/事件recordID及缺口，原始信息不贴聊天。

该故障定位已完成/资源0：E237 before_destroy validated；SRW acquire前首检通过，suspend lease/让出execution后，恢复时二次_context在control+8读取失败。原tuple_entry在线程正常返回后释放control，E238/E239 worker cleanup QPC与窗口相符，但未采实际free调用，动态根因不扩大。destroy_task先改flag/释放startup SRW，consumer析构在stop之后；不是已证consumer先毁。另acquire已held而复核异常位于stop_checkpoint release的try/finally之前，锁义务未履行。Application/WER窄窗无本次匹配，faultmodule/退出同因unknown，未扩扫描。

窄架构合同 `SDK-CLOSE-PORT-LIFETIME-DESIGN-20261206/a1`，GPT-6.1 Sol `/root/close_port_lifetime_design`预留：只读冻结923abe4及上述真实异常，设计同一私有mode1关闭路径的control生命周期验证及acquire后失败锁释放契约；不删除身份guard、不加时/默认成功、不用旧port复活新对象。指出实施文件、必要不变量、最小定向检查和物理无账号验证前提；不改Source/证据、不启动Native/Owner/网络，方案是实施依据而非验证通过。

该架构合同已完成/只读资源0：关闭私有记录在完整validated observation之后、destroy清flag之前建立，分别绑定内层current lease与外层creator close lease；只在本次stop边界免读可合法结束的control/start，其余task/consumer/manager/region/row/launch/port及Owner/epoch仍验证。普通活体身份路径保留。native acquire正常返回后的锁义务覆盖恢复、复核和record失败，与既有resume_failure_cleanup共用一次性释放，释放未知则保债不重试；join/退休原顺序保留。计划窄改threads/lifecycle及两现有测试；MODEL/物理运行尚未进行。

实施合同 `SDK-CLOSE-PORT-LIFETIME-FIX-20261206/a1`，GPT-6.1 Sol `/root/close_port_lifetime_fix`预留：独占C原primary_windows_threads.py、primary_sign_lifecycle.py及现有test_primary_private_online_exit.py/test_primary_caller_mode1_resident.py；只同步既有生成Source manifest/sidecar，新增私有证据限A/sdk-close-port-lifetime-fix-20261206/a1。输入923abe4及架构契约，直接修原代码，复用已有验证/lease/port，不另造通用能力框架。覆盖两种合法control释放交错、正常业务仍拒坏control、关闭记录错配/复用拒绝、acquire后恢复/复核/record失败恰一次释放及释放异常保债、旧resume cleanup无双release。只运行必要MODEL/回归与必需绑定检查，不运行WindowsOwner/账号/网络或原QQ，不改Doc/数学/登录/旧证据，不提交推送；Root当前Doc修改须保留。候选完成后独立增量审查，实际Windows修复资格仍待必要现场，不能由MODEL或旧a2正常close补写。

本轮独立核验发生一次通用list展开错误，派生exception-index中GUID及请求payload的bytes_hex误入工具输出；无Git/Doc原始字节写入，Root已向用户说明。已停通用对象输出，后续固定字段白名单；不重述原值，不以未见独立票据字段推断全部无票据。此问题不触发重跑有效业务证据。

SDK-RESUME-VERIFY/a1最终verdict fail：SDK子范围pass，E162→E208→E209同Owner/runtime/receipt及12B选材/96B返回关联独立成立；注册未发不等于服务器拒绝。两个Main均mode4/policy2，未观察自然policy3。E123/E181的55B六段及12节点、PRNG DWORD、singleton salt/table/encoded16、构造48B熵/R16已具备纯数据离线入口，完整字段映射/producer重算仍unknown；不由观察齐全冒充数学pass。Source close失败、异常属性采集限制和退出码根因unknown保持，核验资源0。

实施合同 `OWN-MAIN71-PRODUCER-OFFLINE-20261206/a1`，GPT-6.1 Sol `/root/own_fresh_qr_prepare`预留：只拥有A/own-main71-producer-offline-20261206/a1私有脚本/输入绑定/证据。使用刚完成GO1两次真实mode4/policy2的同调用输入，纯数据离线复算盐/table/R16/encoded16、PRNG9B、55B字段和12节点到71B，E128/E186原71B只能作expected；复用既有实际Source小helper及固定PE有限证明，不复制一套算法或用expected切片填缺项。冻结923abe4，不构造WindowsOwner/线程/注册/SDK，不联网/账号；若需普通MODEL_ONLY出生或既有通用x64模拟，仅合法常规接口，不改guard/权限或造Main能力。缺输入即明确指出，不扩大动态或重新扫码；raw/log/pycache/TEMP仅私有G，工具只输出固定白名单结论。完整算法等价及所有命令不因两条实际向量通过而完成。

## 已有能力与边界

| 能力 | 已有实现／现成入口 | 已证范围 | 未完成边界与证据 |
| --- | --- | --- | --- |
| Core SIGN | [WindowsSigner.sign_result](../src/qq_nt_replica/primary_windows_signer.py)，原复刻 runtime；[诊断接线](../registration_control_diagnostic.py) | implemented、MODEL、Own-real；a4 strict policy3/两次不同12B消费及公共a3同Owner不同材料消费证据保留。最新a2实际mode4/policy2、15stage，71→96B后半重算=内部=发布=返回，五组原x64 M16模拟全等；0c75b51模型公共构造/关闭已补齐 | 不扩大所有命令资格。SDK独立SIGNmetadata、71B前端/完整数学、服务端强制验SIGN/任意业务仍未证；历史失败不抹除。a2关闭成功另见close行，不能仍把正常close一概记未修复 |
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

最近实跑/数学证据固定的Source提交为 **`923abe469f77154d1f844e8070d97a6645b05946`**，primary_sign SHA **`834c4b7f49977071f2ee0af21f4dda56d8d9bedfb1cf080cab49c3f462aef745`**、manifest **`bd8882e0b34fe077daa0472fb0dca740b185d0869ed68fdb3bca547d28ffb917`**，唯一测试/sidecar pins见R1证据。新扫码GO1精确冻结前Source **`0c75b51818d22c1c19686c3b5b9c4bc23dcc6236`** 及其manifest29049fe9…d488f，未用新窄修；两项资格不混用。当前分支精确HEAD以Git实际记录为准，不用Doc自报其所在提交SHA；后续纯状态Doc不触发Source行为重测，所有权和已消费运行只按当前合同及终态。

| Source版本 | 增量及证据边界 |
| --- | --- |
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

下一算法步骤：关闭R1修复及独立审查已完成，物理资格保持未证；本轮真实71构造链/45584装配pass而五字段B37/38/41/42/43、材料B39及material-state/storage前态仍须闭合。先核无账号Windows公共InfoSync与SDK本地计算的无网络边界，再准备完整输入观察，不重复二维码/登录前缀。自然后批、UIN/通知、Token/protocolTokenHex、完整policy3及实际失败取消仍属原Goal。

## 固定运行边界

- 已有用户授权：可信本机采集及原始TLV／密钥／回包保存到任务私有G盘，不入聊天／Git；不因重新恢复任务而重复索要已给授权。
- 共享注册表仅 `HKCU\SOFTWARE\Tencent\QQProtect`：installFlag读／创建覆盖、installStatus删除；既有私有备份保留。Seconfig写入和NetBIOS RESET仍禁；用户QQ／OneBot不因本任务重启，代理／TLS／hosts不擅改。
- 用户本轮明确允许继续联网并偏好新扫码；已说明可能挤掉现有QQ。刚确认GO2的新会话材料已用于本次单次SDK接续并终态，当前无新账号执行，具体输入、目标、有限预算和清理方式已记录，旧运行GO不复用。若真正需要新扫码且用户不在，按用户指令暂停Goal。运行证据和私有输入不是第二份当前状态文档。
## 历史材料

此前逐次运行的完整过程、旧GO及旧停止快照已移出当前状态正文，原字节保存在 [HISTORICAL归档](G:/Hackergame/.codex-workflow/reports/pmhq-analysis-20261010/signature-audit-20261119/overall-signing-service/archive/HISTORICAL-signature-state-before-20261206-current-consolidation.md)，Git中亦有原提交。归档只供追溯，不授予执行权；旧pending/运行许可/故障断点不得恢复为当前任务。
