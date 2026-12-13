# 快速开始（中文）

## 1. 安装并打开交互式终端中心

```bash
curl -fsSL https://raw.githubusercontent.com/ifloppy/chat-with-cli/main/install.sh | sh
```

运行安装器给出的命令（通常为 `cwc`）。如果还未加入 PATH，直接复制末尾的完整路径即可。

如果使用自建 Relay，在交互式设置中输入它的 HTTPS 地址；如果直接使用命令，传入
`--relay`。不传时默认 Relay 是 `https://chat-with-cli.iruanp.com`。

## 2. 连接这台工作站

在 Dashboard 按 **Enter** 设置工作站，保存后再按 **Enter** 登录并启动后台 Agent。没有浏览器时，按 `m` 改用手动登录并启动。托管服务运行后，同一按钮变为停止：按 **Enter** 后用 `y` 确认，此操作会断开当前连接，但不改变登录自启设置。按 `l` 看日志，`o` 修改设置，`q` 只退出界面。前台连接仍由原终端控制。旧命令 `chat-with-cli` 仍然有效。

也可以继续使用等价的命令行方式：

```bash
cwc agent setup \
  --relay https://chat-with-cli.iruanp.com \
  --root "$HOME/project" \
  --profile read-only \
  --install-systemd
```

`--root` 默认推荐使用项目目录，但最终权限由本机操作者决定。在交互式设置中，`[L] Landlock` 会把 shell 限制在 workspace roots；`[P] Protected-path filter` 保留当前用户的正常文件系统权限和真实 HOME，但用 bubblewrap 在 shell 视图里遮住 Chat With CLI 的私有认证/identity/state 路径；`[F] Full user access` 完全不做 shell 文件系统过滤。若宽 root 覆盖私有状态，CLI 会优先推荐 `[P]`，也允许你选择 `[F]` 或更窄的 Landlock root。需要额外屏蔽其它敏感文件/目录时，可重复使用 `--protected-path PATH`（配置中保存为 `agent.protected_paths`）。此外可重复使用 `--redact-line-term TERM` 对返回给 Agent 的文本做大小写不敏感的整行脱敏；默认不配置任何敏感词。该功能只用于降低误泄露概率，不是安全边界，编码、拆分或变形后的内容可能绕过匹配；真正的秘密仍应使用 `--protected-path` 隔离。 命令会生成设备 Ed25519 身份、Agent 配置和一个未启动的 systemd 用户服务。

## 3. OAuth 与连接

```bash
cwc connect
```

缺少、过期或被 Relay 拒绝的凭据会自动触发 OAuth；远端撤销了仍未过期的本地 token 时也不会再无限重试旧 token。显式 `cwc login` 会强制重新走浏览器 OAuth，`cwc logout` 会撤销当前工作站的 token family 并仅删除这台设备的本地凭据。若设备 identity 已被永久 Revoke，交互式 Connect 会保留旧 revoked key、生成新的 Ed25519 identity/immutable ID、更新配置后再进入 OAuth。

纯 SSH/无头 Linux 主机也可以完成 OAuth：当没有 `DISPLAY` 和 `WAYLAND_DISPLAY` 时，CLI 会自动切换为手动模式；也可以用 `cwc connect --manual-oauth` 或 `cwc login --manual-oauth` 强制进入。CLI 只向当前 TTY 显示一次授权 URL，你可以在任意设备浏览器里打开并完成登录。最终跳到 `http://127.0.0.1:<port>/callback?...` 时，如果浏览器显示 localhost 无法连接属于正常现象；复制地址栏里的完整最终 URL，粘贴回 CLI 即可继续 PKCE 换取 token。CLI 会严格校验 callback 的 host、port、path、state 和单一 code。

前台连接时可以选择每次请求审批、当前进程全部允许，或仅使用配置文件中的权限。需要后台运行前，请先审阅生成的 unit：

前台 `connect`/`agent` 启动时会打印完整的 34 项 MCP 工具清单和本地能力摘要；每次入站工具调用会以两行显示：第一行是工具名、风险类别和说明，第二行是经过脱敏/截断的参数摘要，例如文件路径、搜索 pattern/query、任务 ID、工作目录和 shell command。文件内容、patch 的 old/new text、终端/UI 输入、环境变量值以及结果不会原样打印；疑似 secret/token/password 等字段会显示为 `<redacted>`。即使选择“全部允许”（`--approval-mode=allow-all`）也不会关闭这条本地审计输出。

```bash
cwc doctor
systemctl --user daemon-reload
systemctl --user enable --now chat-with-cli-agent.service
```

## 4. 在 MCP 客户端中添加端点

普通情况下直接使用 Relay 的账户级 MCP 地址：

```text
https://chat-with-cli.iruanp.com/mcp
```

OAuth 登录一次后，`devices_list` 只会列出当前账户拥有的设备；其它工具每次调用都携带设备选择器，因此多个对话并发时不会共享一个容易串台的“当前设备”。如果明确希望某个客户端永远只绑定一台机器，仍可使用 `/mcp/id/<device-id>`。

在 ChatGPT 或其他 MCP 客户端选择 OAuth。不要把 owner 密码、setup token 或 Agent 凭据粘贴到聊天、日志或工单中。

## 5. 何时应自托管

公共 Relay 的运营者处于信任边界内，能够观察或改变 MCP 流量。只要工作区包含密钥或需要高信任 Computer Use，就应按照 [私有 Relay 文档](private-instance.md) 自托管，并阅读 [安全说明](../SECURITY.md)。
