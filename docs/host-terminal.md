# 主机终端 · Host Terminal

**默认关闭。** 这是单个已登记所有者在受信任的公共 HTTPS Relay 上使用自己 Linux 账号的功能。它不是公开可用的 Shell，不会因选择 All、接收共享、工作台邀请或已有 OAuth 授权而自动开启。隔离终端仍然使用临时 `/work`，私有项目终端仍受 Landlock 限制。

## 开启条件

- Relay：须已明确配置 public 模式、HTTPS、OAuth 单写者状态，并关闭旧版无签名 Agent 兼容。运营者仅允许**一个**所有者与不可变设备 ID 的组合。不使用昵称、设备别名、共享者 ID 或凭据代替。
- 设备：现有已登记的 Linux amd64/arm64 签名 Agent，已由所有者单独选择 `profile=all`、`approval-mode=configured`、`exec_sandbox=none`。必须已有完整执行与写入等权限、可用的本地停止文件设置，无单独禁用能力、附加保护路径或文本脱敏规则。受限设备继续用隔离终端，不建议为此关闭原有保护。
- Linux 登录用户必须是非 root、拥有本人的主目录、使用受支持的交互 Shell（Bash、Fish、Zsh 等），需要 systemd 用户管理器、cgroup v2、setpriv、Python 3 和 PySide6，以及可展示确认窗口的本机 Wayland 会话。没有可用确认窗口时不能打开终端。无需另起一台 Agent。
- 本功能不支持 Windows、Android、macOS 或无人值守批准。受管服务启动时读取配置，更新服务前请确认有其他本机恢复方式。

Relay 额外参数（占位符不是令牌）：

```sh
--host-terminal --host-terminal-owner="<account-id>" --host-terminal-device="id/<device-id>"
```

对应 Relay 配置键为 `relay.host_terminal`、`relay.host_terminal_owner` 和 `relay.host_terminal_device`。已有设备的 TOML 在原有 `[agent]` 节中增加：

```toml
host_terminal = true
host_terminal_owner = "<account-id>"
```

同名命令行选项使用 `--host-terminal` 和 `--host-terminal-owner`，显式 `--host-terminal=false` 优先。重新运行 setup 会重写配置，须重新核对独立授权。反代须保留 Host、Origin 和 WebSocket，允许本机确认等待约 75 秒；禁止记录请求体、会话数据和认证头。

## 使用与停止

1. 登录该 CWC 账号，在“我的设备”的对应设备管理区或“远程工作台”中选 **主机终端**，路径为 `/account/host-terminal`。“隔离终端”不会打开主机。
2. 确认账号和设备后点击“申请主机终端”。已有有效登录时无需再输入密码或确认码；登录失效时先回到账户页正常登录。在申请页生成后 75 秒内，核对本机 CWC 窗口的站点、账号和设备，点击“仅本次允许”。若不是本人刚发起的请求，点“拒绝”。确认前不会打开 Shell，网页可取消申请。获批后保持本机窗口可见。
3. 初始目录为该 OS 账户的真实主目录。使用账号 Shell 和常规用户工具路径，不复制其他终端会话，不直接继承 Agent 的敏感环境变量。输入、Tab、方向键、Ctrl+C、窗口大小和全屏文本应用使用交互 PTY。
4. 网页点 **Stop terminal**、本机点“立即停止”、关闭确认窗口、触发紧急停止、注销或撤销访问均会结束控制。失联时最迟在约 4 秒没有心跳后开始回收，单次从授权页面生成起最多 5 分钟。新会话必须重新确认。受管 Shell 及同一临时 scope 内的作业会被清理；无法确认清理时，设备仅打印不含用户内容的错误。停止不会撤销文件修改、网络请求，或保证结束另行启动的独立服务。

## 信任与验证

这是主机用户级权限。可访问用户文件、工具、网络及本机可用服务。子进程采用同一非 root UID 并开启 no_new_privs，不由 CWC 提权；这不是文件系统或网络沙盒。同一用户下的其他高权限进程也必须受信任。不要向不可信人员共享设备控制。

**不是端到端加密。** TLS 保护传输，但站点脚本、反代和 Relay 管理者仍在信任边界内，可见输入与输出。该路径不经过 MCP 任务日志，不把终端内容写入 CWC 状态；交互 Shell、用户启动文件和其他程序仍可能正常记录历史，不要在终端输入敏感数据。

隔离验收命令：

```sh
CWC_HOST_PTY_TEST=1 CWC_WORKBENCH_BROWSER_TEST=1 go test -count=1 -race -timeout=210s -run '^TestHostPTYBrowser$' ./internal/oauthserver
```

此验收只使用临时 HOME、合成 OAuth 登记、回环 TLS、真实 Chromium、离屏 Qt、真实 PTY 和隔离文件夹。检查拒绝与授权、主目录、PATH、UID、NoNewPrivs、Vim 落盘、窗口尺寸、拒绝共享者、撤销、断网、本机和浏览器停止、子进程回收。未测试真实用户桌面、私有文件或生产站点。
