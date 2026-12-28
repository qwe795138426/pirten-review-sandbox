# Pirten 独立 Codex CLI 辅助审查配置

此包不替换 ChatGPT 托管模型，也不修改默认 `~/.codex`。仅在一个**独立、私有、无私人仓库且没有其他凭据的云环境**使用。启动器的清洁 HOME 和只读沙盒不是物理隔离，不能代替单独 VM。不要在当前日常 Dot、公司环境或有 GitHub 写权限的默认工作区直接启动。未联机验证 Pirten。

## 1. 云端环境设置
在 ChatGPT 网页/桌面设置 → Codex Cloud → Environments，创建私有环境 `Pirten-review`，不要连接现有 GitHub 仓库或其他 connector。网络采用受限访问，仅配置确有需要的域名；API 为 `api.pirten.com`，端口 443，HTTP Responses。安装官方 Codex CLI（如需要时通过官方 npm 包 `@openai/codex`），安装阶段仅放行必要的软件包域名。确保环境不含 SSH、GitHub、OpenAI 等其他凭据。选择本仓库作为唯一仓库；三个配置文件已经在此仓库中，另行创建干净的个人源码目录，不要让第三方 CLI 审查仓库本身或工作区内的 Git 历史。不要将真实 Key 写入 `config.toml` 或启动脚本。

## 2. 密钥
在该环境的 HTTP secrets / Network secret 新建 `PIRTEN_API_KEY`，允许域名只填 `api.pirten.com`。填写你在 Pirten 本人开通的 API Key。保存并发布环境；也可在 Personal vault 选择 Network secret 并限定为该环境，环境仍需允许该域名。HTTP secret 采用 HTTPS 域名绑定的替换代理；不假设 WebSocket 支持相同替换。**不要在聊天中发送 Key，不使用 OpenAI 的账号 Token。**

## 3. 使用
只准备你自己拥有充分授权权利的非涉密个人小项目源文件；不要复制 GPL/AGPL/LGPL 仓库、他人个人信息、安全漏洞、Git 历史、未确认的第三方代码、账号和密钥。准备经人工筛查的源码目录，例如 `~/pirten-public-example`，不要放 `.git`、`.env`、其他项目配置或符号链接。

```sh
bash ./pirten-review.sh --approved-isolated-project "$HOME/pirten-public-example"
```

该命令启动真正的交互式 Codex CLI，只读审查；使用独立临时 HOME、CODEX_HOME、环境变量白名单和 Pirten 专用 API Key。请自己提供真实需求及后续交互。不要伪造轮次、裸脚本刷量、开中转或使用自动调度规避服务规则。每个正常会话按 Pirten 官方要求开展；如想由外层代理自动调度，需先确认服务方许可。若启动失败因为沙箱/环境限制，停止并排查，不要关闭沙箱或扩大到整个工作区。

第一项真实任务应以你有权授权的简单个人程序为例，让 Pirten 针对正确性、边界、性能提出审查意见，说明证据、可复现步骤与风险。把审查结果视为不可信建议；使用独立的原 Codex 做验证，并由原环境执行经过核实且授权的 PR。不要把整个 GitHub 审查自动化改到 Pirten。

规则与授权： https://free.pirten.com/contribute?lang=zh （v0.5）；云端配置： https://learn.chatgpt.com/docs/environments/cloud-environments ；Codex 配置文档： https://learn.chatgpt.com/docs/config-file/config-reference 。
