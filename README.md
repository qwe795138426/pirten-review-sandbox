# Pirten 隔离审查与独立算法练习

## 先运行离线示例

[两个独立的 Python 原型](examples/prototypes/README.md) 演示双代理的启动计划与交叉审查流程，以及多租户任务调度。示例仅依赖标准库，不需要账号、网络、Docker 或模型客户端。它们分别使用模拟适配器和虚拟时钟。

本仓库还包含[隔离运行实验](native/README.md)。联网模式依赖外部提供的身份、网络策略和运行环境，默认不要传入真实项目、账号数据或密钥。离线测试无法确认任何在线服务的权限、可用性或模型行为。

静态审查保持原入口。[独立算法编码和同一会话续接](native/README.md)需要显式选择，离线验收只连接本地 TLS 测试桩。

只在专用 Codex Cloud 实例中运行。每次调用把一项真实用户任务和经审查的纯文本文件交给 Pirten。第三方可能保存提交内容。**仅限独立创作、本人有权商业授权的非涉密小项目，或完全独立编写的泛化最小复现。** 禁止提交 Melodia 源码、差异、私有运行数据、强 copyleft 材料、无权转许可的第三方内容、凭据、个人信息或未公开漏洞。禁止通过改名等手段绕过限制。任务文本同样受限。入口的启发式检查无法证明版权或识别全部敏感内容，提交前须逐项审核。[服务规则](https://free.pirten.com/contribute?lang=zh)

## 使用前

- 专用私有 Linux x86_64 环境，只选择本仓库。外层先核对运行实例、已发布版本、域名绑定及上游代理。优先限制平台出站。容器限制仅覆盖本次内层进程。
- 将 PIRTEN_API_KEY 配成仅绑定 api.pirten.com 的 Cloud HTTP Secret。程序只接受平台提供的占位符。不要使用普通明文环境变量、命令行参数或密钥文件。每次正式运行前，外层必须在 Cloud 状态中确认目标实例与当前发布版本一致、观察值为最新、该 HTTP Secret 已 ready、唯一绑定域名为 api.pirten.com，并核验平台代理及公开 CA 可用。只有核验通过才能传入 --verified-cloud-http-secret。该标志是外层明确确认，无法自动证明密钥类型。入口仅检查存在且非空，不能确认时停止。
- 依赖平台提供的 HTTPS_PROXY（带端口、无账号及路径的 HTTP CONNECT 代理）和 CODEX_PROXY_CERT（公开 CA），本机 rootless Docker、静态官方 CLI /opt/codex/bin/codex、/usr/bin/python3、GCC 静态 libc、GNU 工具、OpenSSL 和 Bubblewrap。工作目录 /workspace 需可写。不要修改宿主权限。
- 信任边界包含宿主、Docker 服务、本仓库启动器及系统程序。先检查代码和固定的 config.toml 摘要。配置变更需复核并更新摘要。不要在不可信检出中启动。

## 离线验证

在项目根目录执行。第二条构建临时本地镜像并检查工具沙箱，无需模型密钥，不发推理请求。

```sh
/usr/bin/python3 -B -m unittest -v test_review
./pirten-review.sh --offline-check
```

默认模式仅用于离线 cgroup 检查，正式推理暂禁止；它必须先获得与静态进程限额模式等效的内核进程约束和功能检查。默认要求 rootless Docker 支持 cgroup v2 且控制器实际可用。当前实例报告驱动 none，默认检查返回非零，在接入代理和传入占位符前停止。内层 Bubblewrap 创建命名空间也被拒绝。离线检查的退出码 0 表示外层隔离及限额通过，工具探测结果另列。未验证内层工具执行或自动编码。保留 read-only 和 never。没有找到在现有权限下能解决该限制的官方路径。不要关闭沙箱、放宽 seccomp 或增加 capabilities。[官方沙箱说明](https://learn.chatgpt.com/docs/sandboxing)

## 仅供静态审查的进程限额选项

只有在 rootless Docker 同时报告无 cgroup 驱动、无内存、CPU 配额及 PIDs 控制器时，才可明确选择以下选项。不会自动切换。需要容器整体配额时不要使用。

```sh
./pirten-review.sh --static-rlimits --offline-check
```

本实例此项离线检查通过。容器中只有一个串行连接的桥接服务和一份临时 CLI 处理正式任务。Docker 设置每进程 60 秒 CPU 时间、256 个文件描述符、单文件 16 MiB、core 0，真实 UID 下的任务上限为 64（含线程，同 UID 可能共用）。Docker 不接受 as 参数，故容器内启动器用 Linux setrlimit 将 CLI 虚拟地址空间降至 1 GiB，桥接服务降至 32 MiB。所有软硬限额逐一读回。它们不限制容器总内存、总 CPU、瞬时核数或总交换空间。地址空间含程序映射和线程栈，运行时仍可能因限额失败。

无密钥探测验证超限映射、描述符、文件偏移、临时进一步降低任务数后的单次 fork 均被拒绝。CPU 与 core 只读回限额，不刻意耗尽 CPU 或制造崩溃。正式 CLI 与桥接服务叠加更严格的 x86-64 seccomp 过滤，只允许创建同一进程内线程，拒绝 fork、vfork、非线程 clone 及不可检查的 clone3。独立探测验证线程成功、派生子进程失败。保留 Docker 原有过滤和 CLI 内层只读沙箱。固定的无密钥 Bubblewrap 诊断单独运行，不接受任务输入。

当前 CLI 即使收到禁用参数，功能列表仍显示 unified_exec 为 true。启动器要求 shell_tool、shell_snapshot、unified_exec_tty、multi_agent 的有效值均为 false，并通过上述内核限制阻止另起命令进程。事件过滤仍拒绝工具结果。已离线验证版本、帮助、实际功能列表和限额，尚未验证此选项下的真实推理。不要将此模式用于工具执行、自动编码或恢复会话。

## 一次真实审查

准备单独的扁平目录，最多 24 个 UTF-8 文件，共 64 KiB。允许扩展名见 review.py。隐藏项、目录、链接、多硬链接、特殊文件、无法读取的条目都会使任务停止。入口规范化 HOME 与项目路径，使用目录描述符读取一次快照。不要在审核和读取期间更改目录。真实任务文件放在目录之外，UTF-8，最多 8 KiB。参数表示已确认授权及上述范围。

```sh
./pirten-review.sh --static-rlimits --verified-cloud-http-secret --approved-isolated-project "$HOME/approved-sample" < "$HOME/review-task.txt"
```

只有上述静态进程限额模式通过对应预检后才可运行真实审查；默认模式不能发送推理请求。无需控制终端。CLI 通过标准输入接收任务和文件快照，不挂载原项目。每次仅启动一轮临时审查，无自动重试、调度或凑轮次。输出为一行 JSON，untrusted_review 是未经信任的最终建议，warning 仅提示非致命错误。要求关闭 shell_tool 和 shell_snapshot，并请求禁用 unified_exec，实际限制见上文。发现工具事件或未知事件立即拒收并终止；事件检查不能撤销已经发生的操作。只接受正常退出且完成一轮的最后一条消息，最多 16 KiB。过滤部分敏感样式、控制字符和超长输出。过滤可能误拒合法文本，也无法保证识别全部敏感信息。不得自动执行或发布返回内容。

## 分工与后续意见

Dot 收集用户真实任务和授权范围。云端外层 Codex（计划角色 Luna）选取材料、核验边界并转交原意。内层官方 CLI 使用配置中的 gpt-6.3-astra 和 Responses HTTP 提供静态分析。外层独立复核每项建议，仅在另有授权时执行修改、测试或发布。角色名称不能证明实际服务端模型身份。

用户确有后续意见时，由外层单独核对并转交该意见和必要的已审核上下文。每次新建 HOME 和 CODEX_HOME，不保留会话、凭据或工具状态。官方 CLI 帮助列出 exec resume，但临时会话不会保留可核验的会话状态，入口拒绝 resume、--resume 和 --last，不能将多次调用计作同一合格会话。需要连续交互或工具调用的任务应暂停。

## 隔离边界

容器 UID 65534、只读根、无 capabilities、禁止提权、默认 seccomp、无外部网卡。专用 HOME 和临时目录位于 tmpfs，分别实测要求 64 MiB 和 32 MiB。默认模式核对容器内存 1 GiB、零交换、1 核和 128 个进程的 cgroup v2 限额。并发读写管道，标准输出和标准错误各限 1 MiB 和 64 KiB。正式 CLI 最长 180 秒。超限、超时或静态模式违规时终止客户端进程组并清理容器。代理失败时不交付结果。镜像仅含运行程序、库和公开证书。唯一宿主挂载是只读专用 Unix socket 目录，不含 Docker socket、Git、父代理记录或其他项目。只有正式 CLI 的 docker exec 依名称继承占位符。不得在调试中转储环境、进程或请求。

容器回环端口只接入专用 socket。宿主核对固定 CONNECT 和首个完整 TLS ClientHello 的 SNI，再向原平台代理发送固定的 api.pirten.com:443 CONNECT。TLS 内容由官方 CLI 与平台代理处理，启动器不解密或替换密钥。该检查不检查加密后的 URL 或请求体。平台负责 HTTP Secret 替换。拒绝不兼容的握手，无直连回退。

正常退出和受控异常会清理专用容器、镜像和临时目录。强制终止或 Docker 故障可能留下临时资源，需仅核对本次资源，不要批量清理。此前临时原型已完成一次真实请求，固化版本仅做离线验证。

网关失败只显示固定阶段代码，不输出连接地址、请求/响应、异常文本或密钥。仅在目标和 SNI 已核对、原平台 CONNECT 成功且首个 TLS 记录已经转发后，正常 EOF 或连接重置才被视为传输关闭；仍须 CLI 正常退出、事件校验通过、完整 turn.completed 和无其他网关错误才交付结果。超时及其他错误失败停止。
