# Window-rewind 独立编码会话

仅限本仓库独立编写的通用数学练习和有权商业授权、非涉密的真实用户任务及意见。禁止发送第三方项目、强 copyleft 材料、私人数据、凭据、真实项目源码或逐行衍生物。文本扫描只能挡住部分明显错误，每轮仍须外层核实来源和授权。

## 离线验收

从专用 x86-64 Linux 工作树运行。需要 rootless Docker、系统 Python 3.13、GCC 静态 libc、OpenSSL 以及官方静态 CLI 0.172.0-alpha.2。固定 SHA-256 为 `b8c20a7af7f4608bd02dea61981fa42de10e49101ae19bfa9bff1ed6bc400ec0`。切勿在宿主直接执行容器内程序。

```sh
/usr/bin/python3 -B -m unittest -q test_review
/usr/bin/python3 -I -B native/test_native.py
./pirten-review.sh --native-offline-check
./pirten-review.sh --native-offline-interrupt-check
env -i /usr/bin/python3 -I -B native/run.py --busy-check
```

最后三条清空继承的环境，使用临时合成标记、一次性测试 CA、本地 TLS 服务与 socketpair。真实域名通过原有 CONNECT 和 SNI 校验，拨号替换为本机内存连接。测试只驱动官方 CLI 的真实工具和会话读写，没有联系服务、产生用户轮次或验证服务端认可。离线和正式入口使用同一工作进程、配置、命令、输入解析、输出检查和清理程序。测试专用的 verify.py 和协议桩不作为实际任务材料。

## 经独立复核后才能使用的联网选项

外层须确认本次实例的 Cloud HTTP Secret 已 ready，唯一绑定 api.pirten.com，程序只收到平台占位符，且 HTTPS_PROXY 与公开 CODEX_PROXY_CERT 指向平台原有配置。禁止普通明文变量。启动选项是外层对上述事实的确认，程序无法从非空环境变量自行识别绑定。启动前复核专用工作树、CLI 摘要和离线验收。不要把钥匙写入命令、文件、镜像或日志。

```sh
./pirten-review.sh --native-window-rewind --verified-cloud-http-secret --approved-isolated-project
```

保持标准输入打开。每行提交一条经审核的 JSON 字符串，内容为一次真实任务或同一任务的新意见。换行写作 `\n`。第一轮应要求阅读 spec.md、实现练习、编写和运行测试。请勿使用此前明确要求不运行工具的静态任务文本。外层在每轮完成后阅读结果，等到确有用户反馈再发送下一行。禁止复制历史对话、伪造后续意见、自动重试或刷轮次。EOF 结束当前会话，保留经检查的源码快照。可在命令末尾用 `--turn-seconds=N` 把单轮时限从默认 1800 秒下调至最低 30 秒。

- 每次启动限同一个获批项目，可依次处理相关独立任务。总计最多 60 分钟、32 条真实用户消息，输入空闲 15 分钟后关闭。每次 CLI 进程使用同一私有 /scratch/state 和同一 /work。首轮只提取规范的 thread.started.thread_id，后续执行官方 exec resume 加精确 ID，核对返回 ID。不接受 --last、--ephemeral 或外部 ID。跨容器只恢复经审查的源码。CLI 工作目录固定为不可写的 /project，避免加载工作区生成的项目配置。
- 终端在每条命令开始与完成时即时刷新 JSON，只含固定事件名、开始与完成数、耗时毫秒及实际完成时的退出码。每轮至多 512 条 CLI 事件，每条至多 128 KiB。命令进度不证明测试通过。正常完成后另输出一行 JSON，包含 untrusted_reply、command_exits、warning 和 untrusted_sources。仅导出根目录 solution.py 与 test_solution.py 中存在的文件，每个至多 32 KiB。先确认 CLI 已退出，移除同一命令 UID 下的进程，检查无残留写者，再按目录描述符读取普通单链接文件。禁止符号链接和管道。禁止执行回传内容，需外层独立评审。工具退出非零允许同轮修复，返回每次退出码。首轮至少一个工具成功，后续可只讨论。正常结束不代表通过算法验收。
- 检查原始输出、错误流、解码后的回复与代码及最终报告中无占位符原文，等待至多 2 秒让活动隧道关闭，超时或失败即停止。不导出原始事件流、工具日志、会话 ID 或 CLI 状态。服务可能保存提交的材料和工具输出。遇到不可恢复的失败、输出违规、超限或正常结束时清理容器、镜像和临时目录。PID 1 另设 61 分钟退出保护。强制终止宿主编排程序或 Docker 失效时无法保证宿主资源立即清理。

## 中断时如何处理

- 单轮最多 1800 秒，会话最多 3600 秒。按剩余预算下调，预留 15 秒用于收尾。容器内在 exec 前设置 alarm，无需额外 CLI 线程。宿主另等至多 3 秒收尾。外层超时只能终止 Docker 客户端，不能据此认定 CLI 停止。收集器先终止工作 UID 及其子进程，至多等待 2 秒核实两个 UID 均无存活进程，再检查文件。不能确认进程停止、门控失败、资源越界、检测到占位符或工具越权时禁止导出。
- 单轮超时、CLI 异常退出或报告失败时，只在上述检查通过后输出 partial_unverified，列出原因、已知退出码、尚无终态的命令数 pending、收到失败终态但缺少有效退出码的数量 unconfirmed（非零时）、resume_available 和同一白名单的未核验源码。文件可能只有一部分或来自上一轮。没有助手回复或成功声明。无有效退出码的失败不充作成功。
- 普通编程错误可在一轮内修复。只有先前所有命令都已结束、身份与检查通过、时限充足时，单轮超时或收到正常完成事件的部分错误才可等待新意见。等待输出 resume_available 为 true 后再提交。不会自动重放、切换模型或新建线程补救。真实工作可分阶段推进，先完成并验收一个模块，再同会话进入下一个相关模块。没有自动压缩或为了轮次补发任务的逻辑。
- 本地中断测试在第六次请求时不返回最终回复，验证超时后两文件可收集、续接后首轮和新意见各出现一次，且再次运行工具。busy-check 在第三条命令运行期间中断，验证保留两个文件并禁止续接。快速响应桩曾遇到进程资源暂不可用，验收桩在每轮首次回答前等待 11 秒。真实运行没有人为延迟或重试，仍可能遇到该限制。

## 工作区保存与恢复

正式入口显示 source_checkpoint 和一个随机目录名。任务运行期间，命令代理在回收每条命令及其子进程后检查两个白名单文件，空闲时每 10 秒再检查一次。只有变化量会走预先连接的工作进程标准输出。代理禁止命令通过 procfs 打开它的文件描述符。没有给命令新网络接口、宿主目录或 Docker 权限。单轮增量传输上限 900 KiB，用尽后显示 checkpoint_budget，最终收集仍独立执行。

外层按所有者、文件类型、链接数、长度、读取前后元数据与目录项核对源码，沿用原内容与凭据检查。每个文件各保留最近合规版本，版本之间可能不一致。通过临时文件、fsync 和原子替换写入 /workspace 下专有目录中的 latest.json，标为 partial_unverified。文件只包含规格摘要、状态和源码，不包含命令、原始会话、日志或凭据。安全失败隔离快照并阻止用本入口恢复。快照没有外部备份，SIGKILL、平台回收或磁盘丢失可能导致最近的修改乃至全部快照不可用。

可随时 Ctrl-C 停止，或在等待输入时发送 EOF。外层观察工具的一次等待结束不会重新发送任务。停止后在同一可信环境审核快照并核对最近一次 checkpoint 摘要。确需另开任务时，在同一已授权入口末尾添加 `--restore-sources=native-state-<16位小写十六进制>`。只接受当前工作区内的专有目录和相同规格摘要，重新过滤后从标准输入写入新容器。需要新指令才启动 CLI。恢复源码不恢复已销毁的会话身份。

输入等待按收到新数据重新计时，受 60 分钟总时限约束。执行命令和接收分段响应期间不计算用户输入空闲。传输空闲从最近一次数据起算，单隧道、单轮及总上限仍生效。当前配置不保证半条响应一定能在硬截止前到达。

transport 中 cli_status 仅按可见退出状态和错误类别标记 ok、unobserved、allocation_error、thread_error、resource_unavailable 或 nonzero。分类不能证明具体资源耗尽的根因。command_starts 和 command_exits 是本地命令事件数，pending 和 unconfirmed 为缺少终态和缺少可信退出码的数量，assistant_messages 只计 CLI 助手消息。turn_completed 只表示观察到 CLI 轮末事件。真实链路的工具回传一律标记为未验证，不能用本地退出码推断服务端收到了结果。

当已观察的命令与助手消息合计达到 78、连接达到 78 或已报告输入累计达到 180000 时，轮末显示 handoff_due。外层应使用已确认成果安排交接，不自动追加任务。连接数达到 100 或已报告输入达到 250000 时不再开始下一轮。TLS 连接可能复用，CLI 用量可能缺失或口径不同，计数不能精确等同于服务端调用次数及计费输入，无法强制单轮内的服务端上限。

## 故障分类和离线复核

在清空环境的专用工作树运行以下命令。除了下列场景，还需运行上面的正常两轮、命令中断和原会话续接验收。

```sh
env -i /usr/bin/python3 -I -B native/test_recovery.py
```

- pause 在最终收集前中断外层，restart 验证新容器恢复源码并实际执行测试。ordinary 验证普通命令失败后按原会话 ID 接受新意见并修复。delayed 分段发送多次延迟的响应。
- overlap 使用真实 CLI 连续发起两个尚未完成的异步 exec_command，再分别使用 write_stdin 取结果。工作 UID 串行执行。按启动顺序记录的退出码为 0、7、124、0。非零退出码可在本轮内修复。缺少有效退出码时只发 command_unconfirmed，不推断命令仍在运行。
- disconnect 在工具成功写文件后由本地 TLS 桩断开响应。unknown、incomplete 在真实 CLI 的 JSONL 读取边界注入未知通知或移除完成事件，用来检验异常处理。file 让一个文件触发文本过滤。collector 删除测试目录内的调度套接字，验证 dispatch_integrity 拒绝导出。所有场景均使用一次性容器和本地 socketpair。
- 顶层事件无法识别、缺行、顺序错误分别可产生 event_unknown、event_incomplete、event_invalid。继续有界读取，防止只杀掉宿主 Docker 客户端而让 CLI 继续写。缺少命令终态为 command_incomplete。CLI 异常退出为 cli_exit 或 cli_resource。助手文本被拒绝为 reply_rejected，单个文件不合规为 source_rejected。仅返回经原有过滤的独立文件和白名单内被拒文件的名称，不返回原始错误。异常结果均为 partial_unverified，仅在前述可恢复条件下等待新意见。
- 一旦出现未知工具、file_change、会话标识不符、输出超限或占位符泄漏，直接结束并销毁容器。收集器要求通过进程扫描、调度套接字及文件安全检查。writers_alive、process_scan、dispatch_integrity、collector_timeout、collector_exit、collector_io、collector_protocol 都禁止导出。门控失败禁止发布当轮结果。仅下文指定的中断允许保留此前的快照。资源超限仍隔离。停止提示只打印固定诊断码，未分类异常为 internal_error。
- 测试覆盖本地可复现的失败路径。无法从以前的启动与完成计数确定导致某次失败的原始事件，也无法恢复先前已销毁容器的文件。

## 源码拒绝原因

`checkpoint_rejected` 与最终报告的 `source_reasons` 只列白名单文件名和固定类别。文件检查区分 symlink、not_regular、link_count、owner、size、changed、utf8、file_io。文本检查区分 empty、format、control_character、restricted_material、reserved_name、suspected_secret、credential_assignment、opaque_sequence、url 等。精确平台占位符命中仍直接触发 credential_output，禁止发布并隔离快照。未通过检查的内容不会写入快照。一个文件未通过常规检查时，仍可保留另一份合规源码或以前合规的版本，请按 partial_unverified 复核。

普通 UTF-8、GEMINI_API_KEY 和 OPENAI_API_KEY 等变量名可以作为数据，实际凭据值不得出现在源码里。PIRTEN_API_KEY 为保留名称。源码中仅对单引号或双引号精确包围的公开选项 `--ask-for-approval` 和两个保留的离线样例字面量 `https://gemini.example.invalid/v1beta`、`https://codex.example.invalid/v1` 作特例。其他 URL、真实服务地址、带参数的路径、摘要等长连续字符仍可能被拒。检查属于文本启发式，不能证明任意程序无秘密。没有修改代理目标或增加网络权限。

```sh
env -i /usr/bin/python3 -I -B native/test_sources.py
env -i /usr/bin/python3 -I -B native/test_recovery.py scope file
```

scope 用官方 CLI 和本地 TLS 桩编写并运行独立的启动配置样例，核对通过检查的文件和快照与样例一致。file 验证含非允许 URL 的文件被单独拒绝。以上样例不包含以往的被拒内容。

## 单个测试文件的修订

一次只提交一条经审核的输入，收到报告后再决定下一步。仅当 `source_rejected` 且 `resume_available` 为 true，才可以在同一终端提交一次真实的重写要求。输入必须是以下 JSON 字符串，将占位词 REASON 换成报告中 test_solution.py 的固定类别 empty 或 opaque_sequence。没有新要求就不要输入。

```json
"The test file was not exported due to REASON. Rewrite test_solution.py from scratch with short descriptive names and runtime-generated synthetic boundary data, no secrets. Run the tests again."
```

这项例外只适用于空文件或全部长串均符合独立长度断言的文件。断言须使用 48 至 256 个小写 x 且长度相符。仍然拒绝导出文件。普通长标识符、其他不透明字符串、疑似凭据、文件检查失败、异常历史、未知告警、缺少退出码、门控或隔离失败都不适用。固定 CLI 在执行命令前给出的已知模型元数据回退提示按原文精确匹配，保留告警标志。

需正常 turn.completed、CLI 正常退出、无待定命令、至少一次命令成功、准确的会话 ID、可信快照复读只有同一份合规 solution.py、剩余超过 420 秒并且未到交接硬上限。收集器停止所有写者后，固定工作 UID 仅检查并移除本次临时工作区的被拒测试文件，后续必须从头编写。入口不提供恢复旧会话或读取拒绝内容的途径。两次均需遵守全局时限、相同容器与相同 ID。仅检查 CLI 公开事件，无法证明其私有状态的全部内容。这些规则只用于独立合成项目。

```sh
env -i /usr/bin/python3 -I -B native/test_revision.py
env -i /usr/bin/python3 -I -B native/test_revision.py --integration
```

## 内置工具的实际路径

使用官方 Codex CLI 的 Responses HTTP。没有 MCP 服务或模型 API 转发。保留 shell_tool 与 unified_exec，关闭 hooks、插件、图片、目标管理等，启动时核验实际 feature 列表。固定版本向本地桩公布 exec_command、write_stdin 和 request_user_input。实测前两个完成普通命令和异步结果回收，非交互模式拒绝第三个。命令工具带显式 Python shell 参数的试验也经独立工作 UID 执行。

容器本身是外部隔离层。只有容器内固定的 CLI 以 danger-full-access 和 never 运行，任何宿主进程都不能照抄这些选项。平台权限不作修改。试验中内部只读沙箱未能把普通命令送到工作进程。固定 shell 入口检查无认证标记与代理变量，关闭非标准 FD，清空环境，经 Unix socket 仅向工作 UID 传递有界命令。代理仅接受 CLI UID，在 /work 运行 dash、python3 和少量常用命令。可编辑、编写测试、运行、调试，向 CLI 返回真实退出码、stdout 和 stderr。使用相对路径或 /work，子目录操作请在同一命令内 cd。write_stdin 可回收异步结果，不提供交互终端。

**已知边界。** 即使未单独公布 apply_patch，固定 CLI 仍可能拦截 exec_command 内的补丁语法，以控制 UID 直接读写隔离状态。离线复核在 /scratch 创建了无害的诊断文件，所有者是 CLI UID。检测到 file_change 即中止任务，不发布本轮结果或续接。控制 UID 无权写入 /work，正常编辑请通过 Python 或 shell 重定向。每次 CLI 启动或续接通过固定的公开参数指定配置，忽略用户配置和规则文件，CLI 工作目录也不可写。不能保证控制进程自己的临时状态不会被内置文件操作查看、污染或删除。异常时结束该任务，不应在此实例中放入真实密钥、账户或其他项目。专用占位符仍对固定域名有授权能力。这里没有声称全部内置文件操作都经过工作 UID。

## 边界与验收证据

- 容器 network none、IPC none、私有 PID、非 root、cap-drop ALL、no-new-privileges、只读根、禁用 Docker 日志。仅挂载含一个 Unix socket 的只读目录。无宿主仓库、HOME、账户、Docker socket 或真实密钥。只复制摘要固定的 approved/spec.md、必要公开运行时及自有启动器。平台占位符只按变量名交给 CLI 的 docker exec。带凭据的进程在前台运行，期间不启动其他 docker exec。
- UID 65532 仅能控制 CLI 状态，无权读执行 dash、Python 或写 /work。UID 65533 运行命令代理与子进程。UID 65534 只负责回环桥接。子进程继承 seccomp，拒绝网络、Unix socket、身份变更、新命名空间、进程内存访问、共享内存和 memfd 等。实测拒绝访问 CLI 与 PID 1 的 environ、fd 列表、root 链接、状态目录、挂载、外网及工作区外指定路径。部分公共 procfs 信息可见。
- 仅允许通过原平台代理精确 CONNECT api.pirten.com:443 和同名 TLS SNI。外层以 SO_PEERCRED 钉住 PID 1，拒绝其他对端。门控上限为 4 条并发、128 条总连接，单条 900 秒、8 MiB，桥接总量 64 MiB。保留既有 gate.py 的固定错误分类。没有模型 API 中转、协议伪装或新增外部地址。
- CLI 26 × 530 MiB、工作 UID 4 × 48 MiB、PID 1 为 1 × 64 MiB。保守并发虚拟地址空间估算 14036 MiB，约 13.71 GiB。线程可能共享地址空间。没有容器级物理内存或累计 CPU 配额。宿主、Docker、缓存、内核、代理、tmpfs 另计。要求外层 memory.max 至少 16 GiB，起始 memory.current 低于 2 GiB。每 100 毫秒采样，达到 4 GiB 或读取失败则停止。采样会漏峰。调试阶段曾出现 EAGAIN 和 SQLite 分配失败，最终固定 CLI 至一个获准 CPU，保留真实 UID 上限测试。
- 两个 noexec tmpfs 分别为 32 MiB / 2048 inode 和 8 MiB / 512 inode。每进程 CPU 20 秒，单文件 4 MiB，NOFILE 128，CORE 0。每条命令 12 秒、输入 32 KiB、输出和错误各限 64 KiB，超时返回 124，超量返回 125。CLI stdout 和 stderr 限 1 MiB 和 64 KiB。大输出还会受 CLI 自身的截断策略影响。
- 本地两轮验收中，首轮刻意设置失败命令并返回 7，协议桩收到错误文本后指示修复及运行独立测试，后两次为 0。第二轮通过精确 ID 续接，验证前轮输入和工具回传、修改原文件并重新执行，返回 0。共 19 项原有单测和 38 项原生模式单测通过。没有联系 Pirten，实际域名绑定替换、服务端模型、工具认可和真实任务结果尚未验证。

## 原生连接超时诊断

转发空闲上限 360 秒，CLI 流空闲配置 420 秒，单隧道总时限 900 秒，单轮默认 1800 秒。工作进程等待命令的上限为 1810 秒，仍由外层 60 分钟会话时限及每轮清理收口。静态入口的转发空闲限时仍为 120 秒。命令时限和 CPU 限额均未调整。

每轮 transport 只显示固定类别、耗时毫秒和计数。connect_accepted 表示本地 CONNECT 匹配，sni_validated 表示 ClientHello 的 SNI 校验通过，proxy_accepted 表示上游 CONNECT 返回 200。tls_sent 和 tls_received 是成功转发的 TLS 流字节数，包括握手，无法判断模型是否开始工作。relay_idle_timeout 指双向无数据，tunnel_deadline 指隧道总时限耗尽，turn_deadline 指外层单轮预算耗尽。旧版本将前两种失败记为同一类别，无法从旧错误反推原因。

运行 `/usr/bin/python3 -I -B native/test_delay.py` 做短延迟对照，追加 `--long` 并行测试新旧配置面对同一次 125 秒静默的表现。只使用本地 socketpair 和临时 TLS 证书。

### 中断与快照判定

仅对未来的原生运行生效。旧的 relay_io 缺少具体阶段，不能解封旧快照。不要在启动器仍运行、未确认清理或已隔离时导出文件。

* 门控只确认本地对端 PID、精确 CONNECT、ClientHello SNI、平台代理接受 CONNECT 并成功转发首条 TLS 记录。服务端证书由 CLI 核实，门控看不到最终应用结果。
* client_eof / proxy_eof 统计读到 EOF 的方向。写入遇到 BrokenPipeError，只有该连接已双向转发且同一个写入目标已可读并立即返回 EOF 时才记作 client_pipe_eof / proxy_pipe_eof。仍须核对 CLI、命令和 turn.completed。
* 上述门控检查之后的 relay_client_reset / relay_proxy_reset、relay_client_pipe / relay_proxy_pipe 或 relay_idle_timeout 仍停止运行。只有故障隧道在首条记录之后已实际双向转发，且在清理容器、结束工作进程和所有隧道后，确认只有这类故障且无其他隔离原因，才保留故障前通过检查的最近原子快照，并显示 checkpoint_retained partial_unverified。不会补采故障后的文件，不自动续接或重放。
* 等待套接字异常 relay_select、按方向分类的 relay_client_read / relay_proxy_read / relay_client_write / relay_proxy_write、relay_byte_limit、身份或策略错误及其他不明故障仍隔离。首个错误只用于诊断，后来的安全错误仍使快照失效。
* opaque_sequence 仍检查连续 48 个字母、数字、下划线、加号、斜杠、等号或连字符的组合，包括函数名和紧邻运算符的表达式。源码仅额外允许 Python 词法分析确认的独立分隔注释，井号后只含同一种等号或横线及两侧空白。长标识符、字符串内仿注释、混合符号和凭据规则均无例外。测试可用简短的语义化名称，长度边界在测试运行时生成。

以下为合成数据的离线回归。reset 仅在本机回环地址建立临时 TCP 连接以触发内核 RST。其他上游均使用本地 socketpair。test_stages.py 在每阶段核对上阶段的实际结果、同一 ID 和快照。它不能验证第三方服务或判卷结果。

```sh
env -i /usr/bin/python3 -I -B native/test_retention.py
env -i /usr/bin/python3 -I -B native/test_recovery.py ordinary reset disconnect delayed scope collector file pause cancel truncated overlap
env -i /usr/bin/python3 -I -B native/test_stages.py
```

本地桩逐次核对已发出的函数调用与下一次请求中的 call_id 和非空结果。历史记录可以跨请求保留，同一请求不接受重复结果。额外核对成功、失败、超时、异步会话及取消时实际返回的内容。busy-check 在命令未返回时停止，明确保留未配对计数。truncated 输入只有 SSE 前缀，不包含 response.completed。桩只统计自己发送的结束事件，另由正式 CLI 报告验证正常结束。实际服务链路仍端到端转发加密数据，不导出明文日志。时间上限、平台中断和资源上限可能阻止结果回传。严禁补造输出。

### 故障后到达的原生连接

故障标志只会置位，不会复通。门控停止已登记的上游套接字。已经获准、尚在拨号的连接即使稍后才返回，也必须在发送 CONNECT 前再次检查故障标志。故障后到达的连接仍受原来的连接数、并发数和字节数限制。仅允许已核对 PID 的桥接端在最多 2 秒内完成本地 CONNECT 和 ClientHello 检查。通过后关闭，计入 closed_validated，不向上游拨号，不代表完成 TLS 或已交付工具结果。

peer_mismatch、connection_limit、concurrency_limit、connect_target（包括多余的头）、connect_port 和 tls_wrong_sni 等均触发隔离。未能完成检查也隔离。清理完成后 gate_final 分别记录首个门控错误、通过本地校验后拒绝的连接数、首个要求隔离的门控错误。进程、凭据等其他隔离原因另计。保留条件仍要求故障前已合规、原子发布的源码，且确认为双向传输后的指定中断，无其他风险。不能据此重新判定旧快照。

本机回归使用临时证书和合成工作区。最后一条命令在隔离的官方 CLI 上注入本机 TCP 重置，验证命令成功退出时仍可能有结果未送达。

```sh
env -i /usr/bin/python3 -I -B native/test_closed.py
env -i /usr/bin/python3 -I -B native/test_closed.py --integration
```

### 原生 CLI 失败诊断

运行 `./pirten-review.sh --native-offline-errors-check` 做十项本地故障注入。该入口清空环境并使用合成标记、临时证书及本机 socketpair。每项检查固定 CLI 的一次请求、无工具启动、不重试、不可续接和输出字段。正常工具和续接回归仍使用 `./pirten-review.sh --native-offline-check`。

运行时保留原有 transport、门控故障及快照判定。CLI 报错或非零退出时，transport 中的 exit_detail 仅允许以下诊断。

* http_status 来自固定 CLI 的 error 或 turn.failed 错误前缀，仅接受白名单数字。没有相符证据时为 null。不会从响应大小、时间、正文数字或工具输出推测。该值是客户端报告，不能独立证明 HTTP 响应。
* category 可区分 authentication、access_denied、rate_or_quota、server_http、connection_error、stream_incomplete、stream_failure 等。容量提示 capacity_hint 无法还原具体状态码。无效 CLI 事件、互相矛盾或缺失的证据分别标为 event_protocol、conflicting、unknown。错误 SSE 与流截断可能产生相同诊断。
* pause_hint 仅表明出现受限词组。false 不证明账号尚可用，true 也需要服务方确认。phase 按本地时间线显示 before_turn、before_tool、tool_pending、after_tool、after_message 或 after_turn。它不能证明工具结果送达。
* action 固定为 stop_no_replay。诊断不能放行新的请求或解除隔离。以原有 resume_available、门控和快照状态判断能否保留同一会话。不得因某个错误看似临时而自动重试、换凭据或更换出口。

不保存原始错误、标准错误、报头或请求体。旧版 cli_exit 只保留了汇总字段，不能事后还原 HTTP 状态。
