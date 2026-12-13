# 本站的「当前桌面」：仅设备所有者、每次在本机选屏

这是远程协助，不是无人值守访问。浏览器看到的就是这台 Linux 设备上本人在系统选屏器选择的当前显示器。键盘作用于系统当前焦点，不是隔离应用。**仅在自己信任、管理的 HTTPS 站点启用。** 站点、管理员及其 TLS 终结点能看到共享内容和输入，没有端到端加密。先收起敏感窗口和通知，不要远程输入密码。

## 先决条件

- 现有显式 public 模式、HTTPS OAuth、单写者持久状态、未允许 legacy 未绑定设备；已通过 Ed25519 注册且仍有效的本人设备。不是对全站用户开放的开关。
- 非 root、已登录的单屏 Linux Wayland 图形会话；Agent 需在本人的桌面会话环境中运行。使用系统的 PySide6/Qt Wayland、XDG Desktop Portal（RemoteDesktop、ScreenCast）、PipeWire、GStreamer 和 bubblewrap。Portal 必须支持单屏授权和稳定的 `pipewire-serial`。不猜测其他会话，不降级到宿主截图或其他注入方式。
- 设备原本已允许看屏和键鼠控制、配置紧急停止文件、使用 `--approval-mode=configured` 及 `desktop-computer-use` 或 `all` 配置。**不要为此提升权限**。未加入桌面能力的设备、临时 ask / allow-all、静态 token、共享或隔离工作台邀请都不能代替本人授权。

## 明确开启

两端默认关闭。真实域名、端口和账号 ID 必须在两端完全一致。不使用设备昵称或列表序号；服务端只填注册公钥对应的不可变设备路由。下列仅是需要并入现有配置的键，不是完整启动配置：

```toml
# 在服务器的 [relay] 段
host_desktop = true
host_desktop_origin = "https://cwc.example.test"
host_desktop_owner = "<account-id>"
host_desktop_device = "id/<device-id>"
```

```toml
# 在本机的 [agent] 段
host_desktop = true
host_desktop_origin = "https://cwc.example.test"
host_desktop_owner = "<account-id>"
```

命令行对应 `--host-desktop`、`--host-desktop-origin`、`--host-desktop-owner`，仅服务端另有 `--host-desktop-device`。站点必须与现有 `--public-url` 精确匹配，origin 不带路径或尾斜杠。安排维护时在原 Relay 和托管 Agent 上分别应用配置，不再启动另一份服务。关闭时先停止控制，再在两端禁用对应选项并重启。私有模式的独占连接、本站终端和隔离桌面各有独立授权，不能相互代替。

### 可选：跳过 CWC 的本机确认

默认每次询问。设备所有者可以在**本机**运行以下命令之一。这里用 `chat-with-cli` 指当前安装的可执行文件。

| 操作 | 本机命令 |
| --- | --- |
| 查看当前策略 | `chat-with-cli agent approval` |
| 仅对当前桌面自动批准，仍需系统选屏 | `chat-with-cli agent approval desktop auto` |
| 恢复每次询问，结束正在自动批准的会话 | `chat-with-cli agent approval desktop ask` |

使用非默认配置时，在 `approval` 后加 `--config FILE`。已启用当前桌面的 Agent 无需重启。策略绑定此站点、账号和设备，不会自动同意已在等待手动确认的申请。网页不能更改此设置。

这不启用桌面权限、不改变主机终端策略，也不能跳过 KDE 等桌面系统的选屏。开启后，持有你的有效登录会话的人可以发起选屏请求；不是本人刚发起的请求请取消。CWC 仍显示本机停止窗口。

## 每次使用

1. 在本站以本人身份登录，打开「我的设备」或「远程工作台」中的「当前桌面」（`/account/host-desktop`）。仅对已启用、在线且声明此能力的本人设备展示。核对站点和设备后点击「申请控制当前桌面」。使用当前登录，过期后回到统一账号页登录。
2. 申请页 75 秒内有效。默认在本机 CWC 窗口核对请求，点击「仅本次允许并选屏」；若已为桌面开启自动批准，省去这一步。**每次都要在本机系统弹窗选择一个显示器。** 未选屏、取消或窗口不可用都不能开始控制，不保存系统授权。
3. 可左/右键点击、左键短拖动（950 毫秒内松开）、纵向滚轮和单键输入。点画面获得焦点后，可用 Ctrl+A/C/V/X/Z/Y/S/F、Ctrl+Shift+C/V/Z、Ctrl+左右方向键、Shift+方向键及 Ctrl 或 Shift 加 Home/End。组合键是整组发送并倒序释放的，浏览器或系统可能保留部分按键。复制粘贴使用远端设备自己的剪贴板。不支持任意系统快捷键、跨端剪贴板同步、输入法组合、长按、多屏。画面上限 1280×800，低帧率，网络延迟会影响连续操作。系统中其他程序和实体键鼠仍会影响焦点。
4. 本机点「立即停止控制」或关掉本机停止窗口；网页点「结束控制」、按 Esc、切换标签或离开页面也会结束。会话最多 5 分钟，断线、撤销、登出、选屏或画面失效后需重新申请。

有正在处理的普通请求、活动任务、已占用的 MCP 桌面授权或本站终端时，桌面请求会被拒绝，不会替你结束这些任务。审批和控制期间，普通 Agent 请求会提示忙；已连接的托管 Agent 不必下线。停止并清理后原连接恢复受理请求。

## 验证边界

`bash scripts/test-current-desktop.sh --private` 在隔离命名空间中测试私有独占模式及本站托管模式。使用临时 TLS 站点、预置的测试账号/设备、真实签名握手、无头 Chromium、离屏 Qt、模拟 Portal 与合成 PipeWire 屏幕，覆盖默认点击、设备自动批准、拒绝选屏和停止。不会打开个人桌面，也不覆盖 OAuth 首次注册流程。真实 KDE 的系统权限弹窗、Portal 版本、静态画面、缩放和输入焦点仍须设备所有者在场用无敏感内容的屏幕验收。
