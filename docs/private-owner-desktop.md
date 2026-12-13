# 本人当前桌面（私有 Relay，实验功能）

它连接的是设备**此刻打开的会话**，不是公开工作台的隔离应用。只供同一个人在自己管理、信任的私有 HTTPS Relay 和设备上临时使用。默认关闭，工作台邀请、普通设备共享、All 配置和终端授权都不能代替本功能的授权。**不是端到端加密**：Relay 管理者能看到桌面和输入，不要在不可信服务上运行，也不要展示敏感信息。

## 启动前

1. 在私有实例完成 OAuth 注册和 Ed25519 设备登记。使用管理员所有者的内部账号 ID 和该设备的 32 位十六进制 ID，不能用显示名或别名。不要复制令牌、密钥或状态文件。私有实例需显式指定 private 模式、独占状态写锁、可信 HTTPS 域名；不接受静态令牌或旧版免设备证明模式。
2. 设备端目前只支持 Linux amd64/arm64、非 root、登录中的单屏 Wayland 桌面。需要系统 Qt 6 Wayland 和 Python 3/PySide6、可用的 RemoteDesktop 和 ScreenCast Portal、D-Bus、PipeWire、GStreamer（pipewiresrc、videorate、videoscale、videoconvert、jpegenc、multipartmux）、支持用户命名空间的 bubblewrap。Portal 必须返回一块显示器、可验证的 pipewire-serial、尺寸和同一会话的键盘与鼠标权限。缺少任一能力会拒绝，不会改用已有 MCP 截屏、虚拟桌面、X11、KWin 或输入注入后备路径。
3. **这是独占、单次的前台连接。** 请自己确认当前没有任务在操作设备，并在需要时手动停止普通 Agent。不要通过唯一的远程控制链路停止它。独占仅覆盖该私有 Relay 上同一个已登记 ID，不仲裁其他进程、其他设备身份或人的本地操作。两个方向的连接冲突均拒绝新连接，不踢掉旧连接，不自动切换服务。

## 使用

在已有私有 Relay 的启动参数中额外显式设置以下参数（下例为占位变量，不是账号凭据）：

```sh
--instance-mode=private --public-url="$TRUSTED_ORIGIN" \
--private-desktop --private-desktop-owner="$OWNER_ID" --private-desktop-device="id/$DEVICE_ID"
```

反代需保留 Host、Origin、WebSocket 升级与响应头，允许审批请求等待约 152 秒；不要缓存页面、帧或记录请求体。在**原设备的本地图形会话**前台启动一次，沿用已登记的本机身份配置：

```sh
cwc agent --relay="$TRUSTED_ORIGIN" \
  --profile=desktop-computer-use --approval-mode=configured --allow-computer-use --allow-screen \
  --workbench-terminal=false --workbench-desktop=false \
  --kill-switch-file="$XDG_RUNTIME_DIR/cwc-desktop.stop" \
  --private-desktop --private-desktop-owner="$OWNER_ID"
```

1. 用最近 15 分钟内正常验证的本人管理员账号访问私有站点的 `/account/private-desktop`（不是 `/account/workbench`）。核对目标，点击“申请控制当前桌面”。
2. 在 75 秒内对照浏览器与本机窗口显示的服务、所有者、设备、浏览器和请求 ID。若有出入请拒绝。仅本次同意后，仍须在系统选择器手动选择屏幕，不保留恢复令牌。
3. 支持画面内单次左键点击和单键输入，最多 1280×800、约 4 fps；不是高帧率远程游戏或完整输入法。键盘作用于系统当前焦点，不是选定窗口的沙盒。没有剪贴板、组合快捷键、文件或通用 RPC 通道。
4. 网页点“结束控制”、按 Esc、离开/隐藏页面，或本机点“立即停止控制”、关闭提示窗口、撤销系统授权、创建上面的停止文件，即可结束。窗口存活、登录、设备授权、连接代际、帧回执和有效期持续受检查。网页停止取帧约 4 秒后释放；从申请页面生成起最长 5 分钟。新会话必须重新启动独占进程并重新授权；普通 Agent 不会自动重启。

## 仅使用合成环境验收

```sh
bash scripts/test-current-desktop.sh --private
bash scripts/test-current-desktop.sh --consent
```

前者用临时 Go overlay 在禁用外网、未挂载宿主显示/会话总线的命名空间中运行 race 构建。真实 Chromium 登录、TLS、私有 OAuth 令牌校验、Ed25519 挑战、设备连接、Qt 控件和 PipeWire 红蓝测试源；测试预置 OAuth 客户端和令牌，模拟 Portal 及屏幕选择，只操作离屏 Qt，未覆盖首次 OAuth 注册。后者独立验证本机停止、显示变更和超时。需要额外的 Chromium、Node、Python Playwright 驱动和本机测试依赖。不会将测试注入点编入产品。

这些结果不能证明某台机器的 Portal 会提供所需字段，也不证明其真实选屏器、窗口置顶、锁屏、热插拔或静止画面行为；这些项目需要机主在场，先清空敏感内容再按本机策略验收。公共实例和 Windows/macOS/Android 不支持此路径。
