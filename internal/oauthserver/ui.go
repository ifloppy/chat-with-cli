package oauthserver

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

// materialWebJS is the audited, tree-shaken Material Web runtime generated
// from web/src/material-web.js. It is embedded so the Relay remains a single
// binary and never reaches a CDN for UI code.
//
//go:embed assets/material-web.js
var materialWebJS []byte

// appCSS is embedded with the binary, while its source stays in one stylesheet
// with responsive overrides after the shared component definitions.
//
//go:embed assets/app.css
var appCSS string

const appJS = `
(() => {
  "use strict";
  const root = document.documentElement;
  const styleNonce = document.querySelector('meta[name="cwc-style-nonce"]')?.getAttribute("content");
  if (styleNonce) window.litNonce = styleNonce;
  const themeKey = "cwc-theme";
  const localeKey = "cwc-locale";
  const translations = {
    "zh-CN": {
      "Use this stable URL in ChatGPT. OAuth grants access to this account, and each tool call selects an owned or explicitly shared device.": "在 ChatGPT 中使用这个固定地址。通过 OAuth 授权账户后，每次工具调用可选择你拥有或获准共享的设备。",
      "Remote workbench": "远程管理 / PTY",
      "Device name": "设备名称", "Device settings": "设备设置",
      "Device tools": "设备工具",
      "Disable or revoke": "停用或永久撤销", "Enable or revoke": "启用或永久撤销", "Remove access": "移除访问权限",
      "Device details": "设备详情",
      "Device ID": "设备 ID",
      "Manage device": "管理设备", "Apply": "应用",
      "Your AI, connected.": "让 AI 连接你的设备",
      "AI client": "AI 客户端",
      "Your device": "你的设备",
      "File tools": "文件",
      "Task tools": "任务",
      "Screen tools": "电脑控制",
      "Install the Agent on the device you want to control, then connect your AI client.": "先在需要被控制的设备上安装 Agent，再连接 AI 客户端。",
      "Copy manually": "请手动复制",
      "Operating systems": "被控设备的操作系统",
      "Agent online? Connect your AI client": "设备已在线？直接连接 AI 客户端",
      "Run the command printed by the installer. On first launch, press Enter to set up the device.": "运行安装器最后显示的启动命令。首次打开时按 Enter 设置设备。",
      "Use this Relay URL:": "Relay 地址填入：",
      "Choose a workspace and keep the read-only profile. On the dashboard, press Enter to start the background Agent or m to sign in manually and start.": "选择工作目录，保留只读权限。回到主界面后按 Enter 启动后台 Agent，或按小写 m 手动登录并启动。",
      "Alternative: set up a read-only workspace with commands": "备选：用命令创建只读工作区",
      "Choose to write the systemd user unit during setup. Review your settings and stop any running Agent before enabling the service.": "设置时须先选择写入 systemd 用户服务。检查配置并停止正在运行的 Agent 后再启用。",
      "Press M at the installer prompt for manual sign-in. If setup or sign-in fails, press R to retry.": "在安装器提示时按 M 可手动登录。设置或登录失败时按 R 原地重试。",
      "Alternative: install from a ZIP file": "备选：用 ZIP 安装包安装",
      "Extract the ZIP, open PowerShell in that folder, and run:": "解压 ZIP，在该目录打开 PowerShell 并运行：",
      "Step 1": "第一步",
      "Step 2": "第二步",
      "Install and connect your device": "安装并连接设备",
      "Choose the operating system of the controlled device, not the computer running your AI client.": "选择被控设备的操作系统，而非运行 AI 客户端的电脑。",
      "Install the verified binary as your normal user, then create a read-only configuration.": "以普通用户身份安装经校验的二进制文件，再创建只读配置。",
      "Sign in in your browser and choose the local approval mode. Use the configured profile for read-only access. Replace the workspace path as needed.": "在浏览器登录并选择本地授权模式。若需只读访问，请使用已配置权限模式。按需修改工作目录。",
      "Optional: start at login with systemd": "可选：使用 systemd 登录自启动",
      "Open PowerShell as the normal signed-in Windows user. This one-line command downloads the Windows package, verifies the bundled executable in the installer, and starts an interactive OAuth connection.": "以当前普通 Windows 用户打开 PowerShell。这条命令下载 Windows 安装包，由安装器校验二进制文件，并启动交互式 OAuth 连接。",
      "Download Windows package": "下载 Windows 安装包",
      "This Relay does not host a Windows package. Download the Windows x64 ZIP from a release that includes it, extract it, and run the command below.": "此 Relay 未托管 Windows 安装包。请从提供 Windows x64 ZIP 的发行版下载、解压，再运行下方命令。",
      "The installer creates a read-write profile without an extra shell sandbox and asks for confirmation. Foreground mode uses local interactive approvals. No administrator access is required. Native Windows ARM64 and full Windows GUI control are not currently supported.": "安装器创建不含额外 Shell 沙盒的读写配置，并要求确认。前台模式使用本地交互式授权，无需管理员权限。暂不支持原生 Windows ARM64 和完整的 Windows 图形界面控制。",
      "Optional: unattended startup or existing installation": "可选：无人值守启动或已有安装",
      "For background installation, omit -Foreground. This starts a per-user scheduled task at Windows sign-in. For an existing installation, rerun the same installer to resume or edit settings; stop any running Agent before starting another.": "后台安装时省略 -Foreground，即会创建当前用户登录自启动的计划任务。已有安装可重复运行同一安装器以继续配置或编辑设置；启动另一 Agent 前先停止正在运行的实例。",
      "The Windows backend supports command-line tasks and downstream MCPs; it is not a native Windows desktop-control backend.": "Windows 后端支持命令行任务及下游 MCP，并非原生 Windows 桌面控制后端。",
      "Windows installation guide": "Windows 安装指南",
      "In Termux, install the prerequisites and the native Android build. Do not use the Linux arm64 binary.": "在 Termux 中安装依赖和原生 Android 版本，不要使用 Linux arm64 二进制。",
      "Open the printed authorization URL in a browser and paste the final localhost callback URL into Termux. Keep the Agent running. Android does not use systemd; background survival depends on device power management.": "在浏览器打开输出的授权链接，将最终 localhost 回调链接粘贴回 Termux。保持 Agent 运行。Android 不使用 systemd，后台存活取决于设备电源管理。",
      "Android Computer Use guide": "Android 设备操作指南",
      "Not natively supported": "暂无原生支持",
      "There is no native macOS Agent release yet. You can run a Linux VM and follow the Linux guide, or use your Mac as an MCP client for another supported device. A VM cannot control the macOS host desktop.": "目前尚无 macOS 原生 Agent 发行版。可以运行 Linux 虚拟机并按 Linux 指南操作，也可在 Mac 上使用 MCP 客户端控制其他受支持设备。虚拟机无法直接控制 macOS 宿主桌面。",
      "Connect your AI client": "连接 AI 客户端",
      "Chat with CLI is a standard remote MCP server, not a ChatGPT-only service.": "Chat with CLI 是标准远程 MCP 服务，并非 ChatGPT 专用。",
      "Account MCP server URL": "账户级 MCP 服务地址",
      "Transport": "传输方式",
      "Authentication": "身份验证",
      "Use your CWC account to authorize the connection. The account endpoint lists owned and explicitly shared devices. Do not append credentials to the URL.": "使用 CWC 账号授权连接。账户级端点可以列出自有及明确共享给你的设备。不要在 URL 中附加凭据。",
      "ChatGPT: add a custom App or Plugin": "ChatGPT：添加自定义应用或插件",
      "Use ChatGPT on the web and check that your account or workspace permits custom MCP servers. The UI can vary by plan and rollout.": "使用 ChatGPT 网页版，确认账号或工作空间允许添加自定义 MCP 服务。界面因套餐及功能推送进度而异。",
      "Legacy Apps interface": "旧版 Apps 应用界面",
      "Open Settings, choose Apps, open Advanced settings, and enable Developer mode if available.": "打开设置 → 应用（Apps）→ 高级设置 → 开发者模式，若此功能可用则开启。",
      "Return to Apps and choose Create (or Add app). Set the name to Chat with CLI and paste the MCP server URL above.": "返回应用页面，选择创建（Create）或添加应用，名称填 Chat with CLI，粘贴上方 MCP 服务地址。",
      "Choose OAuth, acknowledge the risk warning, scan tools if offered, and sign in to your CWC account. Create the app.": "选择 OAuth 身份验证，确认风险提示；若有扫描工具按钮，点击扫描，然后登录 CWC 账号完成授权并创建应用。",
      "In a new conversation, select Chat with CLI from the available apps. If required, enable Developer mode in the conversation.": "新建对话，从可用应用中选择 Chat with CLI。若界面要求，在对话内启用开发者模式。",
      "New Plugins interface": "新版 Plugins 插件界面",
      "Open Plugins, choose the plus button, then Add custom MCP server. This flow may not require Developer mode.": "打开插件（Plugins），点击加号，再选择添加自定义 MCP 服务。此流程可能不需要提前开启开发者模式。",
      "Enter the name and URL above, select OAuth, review the warning, and create the plugin. Complete CWC authorization and review discovered tools.": "填写上方名称和 URL，选择 OAuth，确认警告并创建插件。完成 CWC 授权，检查发现的工具。",
      "Add or enable the plugin in a conversation. Workspace admins may need to approve access or publish it first.": "在对话中添加或启用插件。工作空间可能需要管理员先批准访问或发布。",
      "If the creation option is missing, check your subscription, workspace permissions and available interface. Refresh or rescan tools after changing the server.": "若找不到创建入口，请检查套餐、工作空间权限及当前界面。服务更新后可刷新或重新扫描工具。",
      "Open ChatGPT": "打开 ChatGPT",
      "Official ChatGPT setup guide": "ChatGPT 官方接入教程",
      "Claude and other MCP clients": "Claude 及其他 MCP 客户端",
      "For Claude, open the Connectors settings and add a custom remote connector, if your account permits it. Use the same HTTPS MCP URL and complete OAuth.": "Claude 用户可在连接器设置中添加自定义远程连接器（需账号支持）。使用相同 HTTPS MCP 地址并完成 OAuth 授权。",
      "Official Claude setup guide": "Claude 官方接入教程",
      "For any other AI service or client, add a remote Streamable HTTP MCP server with OAuth support. The client must support the Relay's OAuth discovery, dynamic client registration and PKCE. Stdio-only clients need a compatible bridge.": "其他 AI 服务或客户端可添加支持 OAuth 的远程 Streamable HTTP MCP 服务。客户端需兼容 Relay 的 OAuth 发现、动态客户端注册及 PKCE。仅支持 stdio 的客户端需要兼容桥接工具。",
      "Complete OAuth when prompted, then check the MCP server and its tools in your client. Support for individual tools and images depends on the client.": "按提示完成 OAuth 授权，再在客户端检查 MCP 服务及工具。具体工具和图像的支持情况取决于客户端。",
      "Verify the connection": "验证连接",
      "In your AI client, ask it to list your devices using devices_list and inspect the chosen device with system_info. Check the Agent is online before trying write or execution tools.": "在 AI 客户端中，请它通过 devices_list 列出设备，再用 system_info 检查所选设备。确认 Agent 在线后再尝试写入或执行操作。",
      "MCP troubleshooting": "MCP 故障排查",
      "Prefer self-hosting for sensitive access": "敏感访问建议自托管",
      "Keep the private Relay's owner password and setup token out of public Relay traffic.": "不要让私有 Relay 的管理员密码和初始化令牌经过公共 Relay。",

      "When traffic metering is enabled, the device owner pays for shared device calls.": "启用流量计费时，共享设备调用的流量由设备所有者承担。",
      "Permission profile": "权限预设", "Read only": "只读", "Browser control": "浏览器操作", "Developer collaboration": "开发协作", "Full control": "完全控制", "Custom permissions": "自定义权限", "Custom permission options": "自定义权限选项", "These options apply only when Custom permissions is selected.": "仅选择自定义权限预设时使用以下选项。", "File read": "文件读取", "File write": "文件写入", "Shell execution": "Shell 执行", "Screen and UI read": "屏幕与界面读取", "GUI control": "GUI 操作", "Downstream MCP calls": "下游 MCP 调用", "Downstream MCP management": "下游 MCP 管理", "Tool permissions are not a system sandbox. Shell, GUI, file writes and downstream MCPs may bypass other tool restrictions.": "工具权限不是系统沙盒。Shell、GUI、文件写入和下游 MCP 可能间接绕过其他工具限制。", "Permissions": "权限", "Exclusive control": "独占控制", "Concurrent control": "并发控制", "Controller": "当前控制者", "Call in flight": "调用执行中", "No controller": "暂无控制者", "Release control": "释放控制权", "Take control": "接管控制权", "Control mode": "控制模式", "Exclusive control releases after five idle minutes. Running background tasks are not stopped.": "独占控制空闲五分钟后释放；不会停止后台任务。",

      "OAuth grants access to this account, and each tool call selects an owned or explicitly shared device.": "OAuth 授权当前账号，每次工具调用选择自有或已明确共享的设备。",
      "Device owner": "设备所有者", "Authorized user": "已授权用户", "Shared with": "共享给", "Pending invitations": "待接受邀请", "Owner and shared users": "所有者及共享用户",
      "Device sharing": "设备共享", "Share device": "共享设备", "Recipient username": "受邀用户账号", "Recipient": "受邀用户", "Access duration (hours, 0 = never expires)": "授权时长（小时，0 为永久）", "The recipient receives all device capabilities permitted by its Agent. Only share with people you trust.": "受邀用户将获得该 Agent 已开放的所有设备操作权限。仅向可信用户共享。", "Send invitation": "发送邀请", "Device invitations and shared access": "设备邀请与共享权限", "Invitations expire after seven days if not accepted. The access duration starts when the recipient accepts.": "邀请七天内未接受即失效；授权时长从对方接受邀请时开始计算。", "Access duration": "授权时长", "Awaiting acceptance": "等待接受", "Accepted": "已接受", "Unavailable": "暂不可用", "Never expires": "永不过期", "hours": "小时", "Accept invitation": "接受邀请", "Decline": "拒绝", "Leave shared device": "退出共享", "Revoke sharing": "撤销共享", "No device invitations or shares.": "暂无设备邀请或共享。",

      "Overview": "总览", "Registration policy": "注册策略", "Choose how new accounts may be created.": "选择新账户的创建方式。", "Closed (admin only)": "完全关闭（仅管理员建号）", "Invite only": "仅邀请码", "Apply registration policy": "应用注册策略", "Closed blocks self-registration including existing invites. Administrators can still create users.": "完全关闭后，已有邀请码也不能用于自助注册；管理员仍可创建账户。", "Open registration is disabled by configuration.": "配置文件禁止开放注册。", "Manage users": "管理用户", "closed": "已关闭", "invite": "邀请制", "open": "开放注册", "Search": "搜索", "Search...": "搜索...", "Status": "状态", "All": "全部", "Sort by": "排序", "Newest first": "最新注册优先", "Last login": "最后登录", "Rows per page": "每页条数", "Apply filters": "应用筛选", "Clear": "清除", "Showing": "显示", "Previous": "上一页", "Next": "下一页", "Page": "页", "View all devices": "查看全部设备", "No matching users.": "没有符合条件的用户。", "Tokens": "令牌", "Security events": "安全事件",

      "Home": "首页", "Docs": "文档", "Documentation": "文档", "GitHub": "GitHub",
      "Connect": "连接", "Connect a computer": "连接电脑", "Connect a workstation": "连接工作站", "Connect my computer": "连接我的电脑",
      "Manage my account": "管理我的账户", "My account": "我的账户", "Operator admin": "管理员控制台", "Admin console": "管理员控制台", "Account entry": "账户入口",
      "Open admin console": "打开管理控制台", "Finish first-run setup": "完成首次设置",
      "Back to home": "返回首页", "Sign in": "登录", "Sign out": "退出登录", "Re-authenticate": "重新认证",
      "Authorize": "授权", "Deny": "拒绝", "Create account": "创建账户", "Register and authorize": "注册并授权",
      "First-run setup": "首次设置", "Create owner and finish setup": "创建所有者并完成设置",
      "Chat with CLI documentation": "Chat with CLI 文档", "Chat with CLI admin": "Chat with CLI 管理员",
      "My Chat with CLI": "我的 Chat with CLI", "Invite created": "邀请已创建",
      "Install": "安装", "Security": "安全", "Ready": "就绪", "Configured": "已配置",
      "Language": "语言", "Theme": "主题", "Automatic": "自动", "English": "English", "中文": "中文",
      "Confirm action": "确认操作", "Cancel": "取消", "Confirm": "确认", "Connect a workstation": "连接工作站",
      "Rename device": "重命名设备", "Choose a display name for this workstation.": "为此工作站设置显示名称。", "New display name": "新的显示名称", "Rename": "重命名",
      "Enable device": "启用设备", "Enter your current account password to re-enable this workstation.": "请输入当前账户密码以重新启用此工作站。", "Current password": "当前密码", "Enable": "启用",
      "Revoke device": "撤销设备", "Type REVOKE to permanently revoke this device.": "请输入 REVOKE 以永久撤销此设备。", "Revoke permanently": "永久撤销",
      "Change password": "修改密码", "Create user": "创建用户", "Create a tenant account with a temporary password.": "使用临时密码创建租户账户。", "Temporary password": "临时密码",
      "Rotate password": "轮换密码", "Set a new password for this user. Existing credentials will be revoked.": "为此用户设置新密码。现有凭据将被撤销。", "New password": "新密码",
      "Delete user": "删除用户", "Type DELETE to permanently delete this user.": "请输入 DELETE 以永久删除此用户。", "Confirmation": "确认文本",
      "Release kill switch": "释放停止开关", "Type RELEASE to release the emergency stop.": "请输入 RELEASE 以释放紧急停止。",
      "Revoke client": "撤销客户端", "Revoke token": "撤销令牌", "Type REVOKE to confirm this revocation.": "请输入 REVOKE 以确认撤销。",
      "Activation code": "激活码", "Add the quota attached to a one-time support code.": "加入一次性支持码附带的额度。", "Quota to add in bytes": "要增加的额度（字节）", "Add Relay traffic quota to this account.": "为此账户增加 Relay 流量额度。", "Quota in bytes": "额度（字节）", "Create a single-use code for the selected quota.": "为选定额度创建一次性代码。",
      "Light": "浅色", "Dark": "深色", "Copied": "已复制", "Copy": "复制",
      "Read-only by default": "默认只读", "Private by design": "隐私优先", "Open source": "开放源代码",
      "Install once. Connect everywhere.": "安装一次，随处连接。",
      "A calm, secure bridge between your AI tools and the workstation where work gets done.": "在 AI 工具与真正执行工作的工作站之间，建立清晰、安全的连接桥梁。",
      "Connect an MCP client to a workstation through a private, outbound Agent connection.": "通过工作站主动建立的 Agent 连接，把 MCP 客户端安全地连接到工作站。",
      "Capabilities stay disabled until the workstation explicitly enables them.": "所有能力默认关闭，只有工作站明确启用后才会生效。",
      "Features": "功能", "Everything you need to work with confidence.": "让你放心工作的完整能力。",
      "A small surface area, thoughtful defaults, and clear control over every capability.": "简洁的界面、谨慎的默认设置，以及对每项能力的清晰控制。",
      "MCP-native workflow": "MCP 原生工作流", "Outbound by default": "默认主动外连", "Guardrails you can see": "清晰可见的护栏",
      "Connect ChatGPT and other MCP clients to bounded filesystem, task, and optional Computer Use tools.": "把 ChatGPT 和其他 MCP 客户端连接到受限的文件系统、任务以及可选的 Computer Use 工具。",
      "The workstation Agent connects outward and reconnects automatically. The Relay never initiates a workstation connection.": "工作站 Agent 主动连接并自动重连；Relay 永远不会主动连接工作站。",
      "Read-only profiles, device-bound OAuth, local approvals, audit metadata, and an emergency kill switch keep authority legible.": "只读 profile、设备绑定 OAuth、本地审批、审计元数据和紧急停止开关，让权限边界清晰可见。",
      "Relay": "Relay", "Security model": "安全模型", "Add a workstation": "添加工作站", "public": "公共", "private": "私有", "public relay": "公共 Relay", "private relay": "私有 Relay",
      "Setup required": "需要设置", "Relay configured": "Relay 已配置", "authorization frozen": "授权已冻结",
      "ready": "就绪", "Version": "版本", "Instance": "实例", "Status": "状态",
      "Public Relay trust boundary": "公共 Relay 信任边界", "Public Relay warning": "公共 Relay 警告",
      "Do not trust a public Relay with sensitive access": "不要将敏感权限交给公共 Relay",
      "A public Relay isolates normal users from each other, but the operator controls the server code and can observe or alter MCP traffic.": "公共 Relay 可以隔离普通用户，但运营者控制服务器代码，可能观察或修改 MCP 流量。",
      "A public Relay isolates normal users from each other, but the operator controls the server code and can observe or alter MCP traffic. This includes instances run by the software author. Self-host a private Relay when confidentiality or high-trust computer access matters.": "公共 Relay 可以隔离普通用户，但运营者控制服务器代码，可能观察或修改 MCP 流量。这也包括软件作者运营的实例。需要保密或高信任电脑访问时，请自建私有 Relay。",
      "Health endpoint": "健康检查端点", "Quick start": "快速开始", "Private Relay": "私有 Relay", "Public Relay": "公共 Relay",
      "Agent configuration": "Agent 配置", "Computer Use": "Computer Use", "Threat model": "威胁模型",
      "Reverse proxy": "反向代理", "Cloudflare": "Cloudflare", "User account": "用户账户", "Administration": "管理", "Account": "账户", "Password": "密码", "Chat with CLI account": "Chat with CLI 账户", "Sign in to manage your connected workstations and authorizations.": "登录以管理已连接的工作站和授权。", "Authorizations": "授权", "Sessions": "会话",
      "Troubleshooting": "故障排查", "Backup and restore": "备份与恢复", "Upgrade and rollback": "升级与回滚",
      "Self-host a private Relay with ChatGPT": "使用 ChatGPT 自建私有 Relay",
      "A connection you can understand.": "一条可以理解的连接。", "Advertisement": "广告", "Primary navigation": "主导航", "MCP client connected through an outbound Relay to an Agent": "MCP 客户端通过主动外连 Relay 连接到 Agent", "Chat with CLI · Connect with confidence": "Chat with CLI · 自信连接", "Documentation · Chat with CLI": "文档 · Chat with CLI", "Set up Chat with CLI": "设置 Chat with CLI",
      "outbound · scoped · observable": "主动外连 · 有范围 · 可观测",
      "Tools labeled by capability": "工具按能力标注", "public ports required on your device": "个需要在设备上开放的公网端口", "small binary to install": "个小型二进制文件",
      "No device inventory or host information is exposed on this public page.": "此公共页面不会暴露设备清单或主机信息。",
      "Keep the public Relay available": "一起保持公共 Relay 可用",
      "A companion app can verify a rewarded AdMob view and issue a short-lived, signed usage entitlement.": "伴侣应用可以验证激励式 AdMob 广告，并签发短期签名使用 entitlement。",
      "Open reward app": "打开奖励应用", "Open releases": "打开发行页", "Install documentation": "安装文档",
      "Ads are required for the web app": "网页应用需要允许广告", "Ad or tracking protection is blocking the advertising service.": "广告或跟踪保护正在阻止广告服务加载。", "Allow ads for this site, then reload the page. In Firefox, disable Enhanced Tracking Protection for this site.": "请为本站允许广告，然后重新加载页面。在 Firefox 中，请为本站关闭增强型跟踪保护（Enhanced Tracking Protection）。", "Reload after allowing ads": "允许广告后重新加载",
      "Self-hosting guide": "自托管指南", "Need a quick path?": "想快速开始？",
      "Start here when you are deploying a Relay, pairing a workstation, or connecting an MCP client.": "部署 Relay、配对工作站或连接 MCP 客户端时，可以从这里开始。",
      "Connect a computer · Chat with CLI": "连接电脑 · Chat with CLI", "The installer verifies the release binary against SHA256SUMS and installs to": "安装程序会使用 SHA256SUMS 校验发行版二进制，并安装到",
      "It does not start the Agent or use sudo. Review the script first if you prefer not to pipe network content to a shell.": "它不会启动 Agent，也不会使用 sudo。如果不想将网络内容通过管道传给 shell，请先审阅脚本。",
      "Replace the root with the smallest workspace you want ChatGPT to read. The generated systemd unit is not started automatically.": "将 root 替换为你希望 ChatGPT 读取的最小工作区。生成的 systemd unit 不会自动启动。",
      "OAuth opens automatically if needed.": "需要时会自动打开 OAuth。", "On an invite-only public instance, the OAuth page asks for the single-use invite during account creation. The Agent's immutable device ID is derived from its local Ed25519 key.": "在仅限邀请的公共实例上，OAuth 页面会在创建账户时要求单次邀请。Agent 的不可变设备 ID 源自本地 Ed25519 密钥。",
      "The binary ships with this navigation page. The complete, versioned operator documentation is maintained in the open-source project.": "二进制内置此导航页；完整且带版本的运营文档维护在开源项目中。",
      "Start and connect": "开始与连接", "Operate a Relay": "运营 Relay", "Safety and maintenance": "安全与维护",
      "ChatGPT / MCP": "ChatGPT / MCP", "Self-host with ChatGPT": "使用 ChatGPT 自托管", "Deployment": "部署",
      "English guide": "英文指南",
      "Use the interactive terminal hub after installation:": "安装后使用交互式终端中心：",
      "Pair a workstation with a small, explicit, read-only first step.": "先用一个明确、精简的只读步骤配对工作站。",
      "This Relay operator controls the server software and can observe or alter brokered MCP traffic. Do not connect sensitive workspaces or secrets to any public instance, including one operated by the project author. For high-trust use, connect only long enough to bootstrap your own private Relay.": "此 Relay 运营者控制服务器软件，可能观察或修改转发的 MCP 流量。不要把敏感工作区或密钥连接到任何公共实例，包括项目作者运营的实例。需要高信任时，只用公共 Relay 完成自建私有 Relay 的引导。",
      "1 · Install the verified binary": "1 · 安装已验证的二进制文件", "2 · Create a safe Agent profile": "2 · 创建安全的 Agent profile",
      "3 · Connect and authorize this device": "3 · 连接并授权此设备", "4 · Review and start the Agent": "4 · 审阅并启动 Agent",
      "5 · Add it to ChatGPT": "5 · 将它添加到 ChatGPT", "6 · Prefer self-hosting after bootstrap": "6 · 引导完成后优先自托管",
      "Use the stable account MCP endpoint; OAuth limits device discovery and routing to the signed-in account.": "使用稳定的账户级 MCP 端点；OAuth 会把设备发现和路由严格限制在当前登录账户内。",
      "Account MCP endpoint": "账户级 MCP 端点",
      "Use this stable URL in ChatGPT. OAuth grants access only to this account, and each tool call selects one currently owned device.": "在 ChatGPT 中使用这个稳定地址。OAuth 只授权当前账户，每次工具调用都会明确选择一台当前属于该账户的设备。",
      "Do not run the Agent as root. Review the roots and capabilities before enabling the unit.": "不要以 root 运行 Agent。启用 unit 前请审阅根目录和能力权限。",
      "Use the immutable device ID printed by setup/status.": "使用 setup/status 输出的不可变设备 ID。",
      "Once ChatGPT can work through this computer, it can help deploy a verified private Relay on your VPS. Keep the new Relay's owner password and setup token out of the public Relay path.": "ChatGPT 可以通过这台电脑工作后，还能协助在 VPS 上部署已验证的私有 Relay。不要让新 Relay 的所有者密码和 setup token 经过公共 Relay。",
      "First run": "首次运行", "Create the first administrator and choose how this Relay accepts users. This page permanently disappears after successful setup.": "创建第一个管理员，并选择此 Relay 如何接受用户。设置成功后，此页面会永久消失。",
      "1 · Local token": "1 · 本地 token", "2 · Owner account": "2 · 所有者账户", "3 · Add devices": "3 · 添加设备",
      "Read the protected setup-token file on the Relay host.": "读取 Relay 主机上受保护的 setup-token 文件。", "Create a strong administrator password.": "创建强管理员密码。",
      "Sign in, then pair workstations with immutable IDs.": "登录后，使用不可变 ID 配对工作站。",
      "One-time setup token": "一次性 setup token", "Owner username": "所有者用户名", "Owner password": "所有者密码", "Instance mode": "实例模式", "Review the Relay state and change high-impact controls from one auditable surface.": "在一个可审计的界面中查看 Relay 状态并修改高影响控制项。", "instance": "实例", "Uptime": "运行时间", "Current mode": "当前模式", "Set mode": "设置模式", "Apply mode": "应用模式", "Public": "公共", "Private": "私有", "Open registration": "开放注册", "Allow new users to create accounts without an invite.": "允许新用户无需邀请即可创建账户。", "Open": "开放", "Closed": "关闭", "Close registration": "关闭注册", "Available in public mode": "仅公共模式可用", "Open registration is available only in public mode.": "只有公共模式支持开放注册。", "DCR": "DCR", "Dynamic client registration for Agents.": "Agent 的动态客户端注册。", "MCP access": "MCP 访问", "Allow clients to invoke the workstation MCP surface.": "允许客户端调用工作站 MCP 接口。", "Agent access": "Agent 访问", "Allow workstations to maintain outbound sessions.": "允许工作站保持主动外连会话。", "Emergency stop": "紧急停止", "Block all MCP and Agent authorization immediately.": "立即阻断所有 MCP 和 Agent 授权。", "Enabled": "已启用", "Disabled": "已停用", "Off": "关闭", "Invite-only access": "仅限邀请访问", "Registered devices": "已注册设备", "User accounts": "用户账户", "Review the Relay state": "查看 Relay 状态", "in flight": "处理中", "to bypass recovery.": "以绕过恢复。", "clients": "客户端", "token records": "令牌记录", "Recent security events": "最近的安全事件", "Admin changes are recorded as security events.": "管理员变更会记录为安全事件。", "Keep registration and runtime capabilities closed unless this Relay is intentionally operating them.": "除非明确要运行这些功能，否则请保持注册和运行时能力关闭。", "Create and manage tenant accounts. Password rotation revokes existing credentials for that user.": "创建并管理租户账户。轮换密码会撤销该用户现有的凭据。", "Password for": "账户密码：",
      "Private — recommended": "私有 — 推荐", "Public — multi-user": "公共 — 多用户", "After setup, sign in to": "设置完成后，请登录", "to review security controls before connecting a workstation.": "，审阅安全控制后再连接工作站。",
      "Keep the setup token local.": "将 setup token 保留在本地。", "Do not paste it into chat, logs, tickets, or command arguments. It is single-use and removed after successful initialization.": "不要把它粘贴到聊天、日志、工单或命令参数中。它只能使用一次，初始化成功后会被删除。",
      "Enable public self-registration immediately. Leave this off unless you intentionally operate a public multi-user Relay.": "立即启用公共自助注册。除非你明确运营公共多用户 Relay，否则请保持关闭。",
      "Minimum 12 characters. The Relay stores an Argon2id hash, not this password.": "至少 12 个字符。Relay 只保存 Argon2id 哈希，不保存此密码。",
      "After setup, sign in to /admin to review security controls before connecting a workstation.": "设置完成后，请登录 /admin，审阅安全控制后再连接工作站。",
      "Docs are maintained alongside each version of the source.": "文档与每个源码版本一起维护。",
      "See the instance mode, software version, and authorization health before you connect anything.": "连接任何内容前，先查看实例模式、软件版本和授权状态。",
      "The Relay has not created its owner account yet. Use the one-time token stored locally on the Relay host.": "Relay 还没有创建所有者账户，请使用 Relay 主机本地保存的一次性 token。",
      "Owner setup is complete. Devices and credentials are visible only after administrator sign-in.": "所有者设置已完成；设备和凭据只有管理员登录后才能查看。",
      "OAuth credentials are bound to one user, exact device resource, and scope. New public devices use cryptographic immutable IDs.": "OAuth 凭据绑定到单一用户、精确设备资源和 scope；新的公共设备使用加密生成的不可变 ID。",
      "Install once, then run": "安装一次，然后运行", "chat-with-cli ui": "chat-with-cli ui", "Older installations can still use the chat-with-cli command.": "旧版仍可使用 chat-with-cli 命令。",
      "Open the interactive terminal hub to set up a workstation, connect it, or run diagnostics.": "打开交互式终端中心，设置工作站、连接工作站或运行诊断。",
      "Chat with CLI account": "Chat with CLI 账户", "Sign in to manage your connected workstations and authorizations.": "登录以管理已连接的工作站和授权。",
      "Do not trust a public Relay with sensitive access.": "不要将敏感权限交给公共 Relay。", "The operator controls the server code and can observe or alter MCP traffic. This service isolates users from each other, not from its operator. Self-host a private Relay for high-trust use.": "运营者控制服务器代码，可能观察或修改 MCP 流量。此服务只隔离用户之间的访问，不能隔离用户与运营者。需要高信任时，请自建私有 Relay。",
      "Public Relay operator is trusted by design.": "公共 Relay 运营者属于信任边界。", "This page can prove that other normal users are isolated from your devices. It cannot prove that the operator is harmless: the operator can run modified Relay code and observe or alter MCP traffic. Do not grant sensitive computer access to any public instance, including one operated by the software author; self-host when trust matters.": "此页面可以证明其他普通用户与你的设备相互隔离，但不能证明运营者没有恶意：运营者可以运行修改后的 Relay 代码，观察或修改 MCP 流量。不要把敏感电脑权限交给任何公共实例，包括软件作者运营的实例；信任重要时请自建 Relay。",
      "Devices": "设备", "Authorizations": "授权", "Sessions": "会话", "MCP URL": "MCP URL", "Actions": "操作", "Device": "设备", "Status": "状态", "Capabilities": "能力", "Client": "客户端", "Resource": "资源", "Expires": "到期时间", "Action": "操作", "Session": "会话", "Created": "创建时间", "Last seen": "最后活动", "current": "当前",
      "PoP bound": "已绑定 PoP", "legacy unbound": "旧版未绑定", "online": "在线", "offline": "离线", "disabled": "已停用", "last seen": "最后活动", "not reported": "未报告", "filesystem read": "文件系统读取", "filesystem write": "文件系统写入", "exec": "执行", "screen read": "屏幕读取", "accessibility read": "辅助功能读取", "computer input": "电脑输入",
      "Only devices owned by your account are shown. Disabling immediately revokes current device tokens; permanent revocation retires the cryptographic identity.": "这里只显示属于你账户的设备。停用会立即撤销当前设备令牌；永久撤销会废弃该加密身份。", "No devices are owned by this account yet. Pair an Agent first.": "此账户还没有设备，请先配对 Agent。", "These are your token families, not globally shared OAuth client registrations. Revoking one cannot revoke another user's access.": "这些是你的令牌族，不是全局共享的 OAuth 客户端注册。撤销一个令牌族不会影响其他用户的访问。", "No active OAuth token families.": "没有活跃的 OAuth 令牌族。", "Changing your password revokes all OAuth credentials and browser sessions for this account. Reconnect devices and apps afterward.": "修改密码会撤销此账户的所有 OAuth 凭据和浏览器会话；之后请重新连接设备和应用。",
      "online agents": "在线 Agent", "registered devices": "已注册设备", "retired identities": "已废弃身份", "users": "用户", "OAuth clients": "OAuth 客户端", "sessions": "会话", "Administration": "管理", "Review the Relay state and change high-impact controls from one auditable surface.": "在一个可审计的界面中查看 Relay 状态并修改高影响控制项。", "Signed in as": "当前登录：", "Version": "版本", "instance": "实例", "Uptime": "运行时间",
      "Authorization is frozen": "授权已冻结", "The Relay detected an incomplete authorization-state transaction. MCP and Agent access remain fail-closed across restarts. Repair storage, repeat the intended revoke/disable action, and persist it successfully; recovery writes force the emergency kill switch on. Restart, verify the security state, then explicitly release the kill switch. Do not delete": "Relay 检测到未完成的授权状态事务。MCP 和 Agent 访问在重启后仍保持故障关闭。请修复存储，重新执行原本要做的撤销/停用操作并成功保存；恢复写入会强制开启紧急停止开关。重启并确认安全状态后，再明确释放停止开关。不要删除", "to bypass recovery.": "以绕过恢复。",
      "Emergency kill switch is active": "紧急停止开关已开启", "MCP and Agent authorization is globally blocked. Releasing it requires recent administrator authentication.": "MCP 和 Agent 授权已被全局阻断；释放它需要近期的管理员认证。", "Legacy bearer-only Agent migration mode is ENABLED": "旧版仅 bearer Agent 迁移模式已启用", "Unbound alpha Agents can connect using only an Agent bearer token. This weakens device impersonation resistance and must be used only long enough to migrate old devices to new Ed25519 identities, then disabled in the Relay configuration.": "未绑定的 alpha Agent 只凭 Agent bearer token 即可连接。这会降低设备冒充防护，只应使用到旧设备迁移到新的 Ed25519 身份为止，然后在 Relay 配置中关闭。",
      "Public": "公共", "Private": "私有", "Open": "开放", "Closed": "关闭", "Enabled": "已启用", "Disabled": "已停用", "Off": "关闭", "Close registration": "关闭注册", "Available in public mode": "仅公共模式可用", "Open registration is available only in public mode.": "只有公共模式支持开放注册。",
      "Keep registration and runtime capabilities closed unless this Relay is intentionally operating them.": "除非明确要运行这些功能，否则请保持注册和运行时能力关闭。", "Allow new users to create accounts without an invite.": "允许新用户无需邀请即可创建账户。", "Dynamic client registration for Agents.": "Agent 的动态客户端注册。", "MCP access": "MCP 访问", "Allow clients to invoke the workstation MCP surface.": "允许客户端调用工作站 MCP 接口。", "Agent access": "Agent 访问", "Allow workstations to maintain outbound sessions.": "允许工作站保持主动外连会话。", "Emergency stop": "紧急停止", "Block all MCP and Agent authorization immediately.": "立即阻断所有 MCP 和 Agent 授权。",
      "Invites": "邀请", "Invite-only access": "仅限邀请访问", "Registered devices": "已注册设备", "User accounts": "用户账户", "Create and manage tenant accounts. Password rotation revokes existing credentials for that user.": "创建并管理租户账户。轮换密码会撤销该用户现有的凭据。", "No active invites.": "没有活跃邀请。", "in flight": "处理中", "No devices have been claimed.": "还没有设备被认领。", "No approved clients.": "没有已批准的客户端。", "No active tokens.": "没有活跃令牌。", "Recent security events": "最近的安全事件", "Admin changes are recorded as security events.": "管理员变更会记录为安全事件。", "clients": "客户端", "token records": "令牌记录",
      "User": "用户", "Username": "用户名", "Role / state": "角色 / 状态", "Created / last login": "创建时间 / 最后登录", "admin": "管理员", "active": "活跃", "never": "从未", "device(s)": "台设备", "Logout all": "全部退出", "Revoke": "撤销", "Revoke client": "撤销客户端", "No events recorded.": "没有记录的事件。", "Password for": "账户密码：",
      "Review the Relay state": "查看 Relay 状态", "Security controls": "安全控制", "Disable DCR": "停用 DCR", "Enable DCR": "启用 DCR", "Disable MCP": "停用 MCP", "Enable MCP": "启用 MCP", "Disable Agent": "停用 Agent", "Enable Agent": "启用 Agent", "Emergency disable now": "立即紧急停用",
      "Connect your first workstation": "连接你的第一台工作站", "No device is registered yet. Start with the read-only profile; nothing is started automatically.": "还没有注册设备。请从只读 profile 开始；任何服务都不会自动启动。", "1. On the workstation": "1. 在工作站上", "2. Connect the immutable device ID": "2. 连接不可变设备 ID", "3. Review unattended mode separately": "3. 单独审阅无人值守模式", "Run chat-with-cli connect. Browser OAuth opens automatically when needed and foreground sessions can require local capability approval.": "运行 chat-with-cli connect。需要时会自动打开浏览器 OAuth，前台会话可能需要本地能力批准。", "The generated systemd service still uses the configured profile only; enable it explicitly only when those persistent capabilities are acceptable.": "生成的 systemd 服务仍只使用已配置的 profile；只有确认长期能力可接受时才明确启用它。",
      "Disable is reversible. Revoke permanently retires the device identity so the same private key can never claim this ID again; reconnecting requires a newly generated device identity.": "停用可以恢复。永久撤销会废弃设备身份，使同一私钥永远无法再次认领此 ID；重新连接需要生成新的设备身份。", "Display name": "显示名称", "Immutable ID / route": "不可变 ID / 路由", "Owner": "所有者", "Connection": "连接", "Capabilities": "能力", "No devices have been claimed.": "还没有设备被认领。",
      "Users": "用户", "Create user": "创建用户", "Username": "用户名", "Role / state": "角色 / 状态", "Created / last login": "创建时间 / 最后登录", "admin": "管理员", "active": "活跃", "never": "从未", "device(s)": "台设备", "Logout all": "全部退出", "Rotate password": "轮换密码", "Delete": "删除", "Browser sessions": "浏览器会话", "Session handles are one-way identifiers; browser cookie values are never displayed.": "会话句柄是单向标识符；浏览器 Cookie 值永远不会显示。", "Log out": "退出登录", "OAuth clients and token metadata": "OAuth 客户端和令牌元数据", "Name / redirects": "名称 / 重定向地址", "No approved clients.": "没有已批准的客户端。", "active token records (metadata only; bearer values are never displayed).": "条活跃令牌记录（只有元数据，绝不显示 bearer 值）。", "Kind": "类型", "No active tokens.": "没有活跃令牌。", "Revoke client": "撤销客户端", "Recent security events": "最近的安全事件", "Time": "时间", "Event": "事件", "User / device": "用户 / 设备", "Result": "结果", "success": "成功", "failure": "失败", "No events recorded.": "没有记录的事件。",
      "new username": "新用户名", "temporary password": "临时密码", "new password": "新密码", "DELETE": "输入 DELETE", "REVOKE": "输入 REVOKE", "type RELEASE": "输入 RELEASE", "Return to admin": "返回管理", "Operator admin": "管理员控制台",
      "Support": "支持", "Relay usage": "Relay 用量", "Support the maintainer": "支持维护者", "MCP and Agent request/response payload bytes are counted at the Relay. Add quota with an activation code.": "Relay 会统计 MCP 和 Agent 请求/响应载荷流量。可通过激活码增加额度。", "Remaining traffic": "剩余流量", "Used": "已使用", "Granted": "已授予", "Watch an ad for quota": "看广告增加额度", "Redeem activation code": "兑换激活码", "activation code": "激活码", "Rewarded ads are awaiting server-side verifier configuration.": "激励广告正在等待服务端验证器配置。",
      "Relay usage and support": "Relay 用量与支持", "This optional system accounts request and response payload bytes through the Relay. It is disabled by default and never grants authority by itself.": "此可选系统统计通过 Relay 的请求和响应载荷字节数。默认关闭，且不会单独授予任何权限。", "Traffic quota": "流量额度", "Default for new accounts": "新账户默认额度", "Disabled by default": "默认关闭", "Only authenticated, user-owned MCP and Agent traffic is counted. Existing accounts keep their granted quota when this default changes.": "只统计已认证且属于用户自己的 MCP 和 Agent 流量。更改默认值不会改变现有账户已授予的额度。", "Disable traffic quotas": "关闭流量额度", "Enable traffic quotas": "启用流量额度", "default quota in bytes": "默认额度（字节）", "Default quota in bytes": "默认额度（字节）", "Edit advertising settings": "编辑广告设置", "Save AdSense settings": "保存 AdSense 设置", "Configure the optional AdSense display ads shown by the web application.": "配置网页应用中显示的可选 AdSense 展示广告。", "Rewarded ads": "激励广告", "AdMob companion verification": "AdMob 伴侣应用验证", "Needs verifier": "需要验证器", "AdMob must be verified server-side. Store the verifier secret in CHAT_WITH_CLI_ADMOB_VERIFIER_SECRET; it is never shown or persisted in Relay state.": "AdMob 必须由服务端验证。请将验证器密钥放入 CHAT_WITH_CLI_ADMOB_VERIFIER_SECRET；它不会显示或写入 Relay 状态。", "Advertising is optional. AdMob rewards require a server-side verifier secret.": "广告为可选项。AdMob 奖励需要服务端验证器密钥。", "Disable rewarded ads": "关闭激励广告", "Enable rewarded ads": "启用激励广告", "AdSense client ID": "AdSense 客户端 ID", "AdSense slot ID": "AdSense 广告位 ID", "AdMob app ID": "AdMob 应用 ID", "AdMob rewarded unit ID": "AdMob 激励广告单元 ID", "reward endpoint (HTTPS)": "奖励端点（HTTPS）", "Reward endpoint (HTTPS)": "奖励端点（HTTPS）", "Activation codes": "激活码", "Support codes": "支持码", "Create a single-use code that adds traffic quota to one account. The plaintext is shown once and only its hash is persisted.": "创建一个为账户增加流量额度的单次使用代码。明文只显示一次，持久化的只有哈希。", "quota in bytes": "额度（字节）", "Create activation code": "创建激活码", "Code hash": "代码哈希", "Quota": "额度", "No active activation codes.": "没有活跃激活码。", "Account quotas": "账户额度", "Grant quota to users": "为用户增加额度", "Add quota manually for a user. Grants are additive and are recorded as administrator security events.": "为用户手动增加额度。额度按累加计算，并记录为管理员安全事件。", "Remaining": "剩余", "quota to add in bytes": "要增加的额度（字节）", "Add quota": "增加额度", "No user quotas yet.": "还没有用户额度记录。", "Activation code created": "激活码已创建", "This code is shown once. Share it with the intended user and keep it private until then.": "此代码只显示一次。请分享给目标用户，并在此之前妥善保密。", "Claim rewarded usage": "领取广告奖励额度", "The companion app returned a server-verified reward. Confirm below to add it to this account.": "伴侣应用返回了经服务端验证的奖励。请在下方确认，将额度加入此账户。", "Add rewarded quota": "加入广告奖励额度"
    }
  };

  function stored(key, fallback) {
    try { return localStorage.getItem(key) || fallback; } catch (_) { return fallback; }
  }
  function persist(key, value) { try { localStorage.setItem(key, value); } catch (_) {} }
  function locale() {
    const pageLocale = root.dataset.locale || "auto";
    if (pageLocale === "zh-CN" || pageLocale === "en-US") {
      persist(localeKey, pageLocale);
      return pageLocale;
    }
    const selected = stored(localeKey, pageLocale);
    if (selected === "zh-CN" || selected === "en-US") return selected;
    return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh-CN" : "en-US";
  }
  const legacyOriginals = new WeakMap();
  const legacyAttributeOriginals = new WeakMap();
  let legacyPageTitle = null;
  function translate() {
    const language = locale();
    if (legacyPageTitle === null) legacyPageTitle = document.title;
    root.lang = language;
    // The workbench keeps native, script-free invitation forms.
    document.querySelectorAll("[data-account-workbench]").forEach((link) => {
      link.setAttribute("href", "/account/workbench?lang=" + language);
    });
    const dictionary = translations[language] || {};
    document.querySelectorAll("[data-i18n]").forEach((element) => {
      const key = element.dataset.i18n;
      if (!element.dataset.i18nDefault) element.dataset.i18nDefault = element.textContent;
      element.textContent = dictionary[key] || element.dataset.i18nDefault;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
      const key = element.dataset.i18nPlaceholder;
      if (!element.dataset.i18nDefaultPlaceholder) element.dataset.i18nDefaultPlaceholder = element.placeholder;
      element.placeholder = dictionary[key] || element.dataset.i18nDefaultPlaceholder;
    });
    document.querySelectorAll("[data-i18n-title]").forEach((element) => {
      const key = element.dataset.i18nTitle;
      if (!element.dataset.i18nDefaultTitle) element.dataset.i18nDefaultTitle = element.title;
      element.title = dictionary[key] || element.dataset.i18nDefaultTitle;
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
      const key = element.dataset.i18nAriaLabel;
      if (!element.dataset.i18nDefaultAriaLabel) element.dataset.i18nDefaultAriaLabel = element.getAttribute("aria-label") || "";
      element.setAttribute("aria-label", dictionary[key] || element.dataset.i18nDefaultAriaLabel);
    });
    document.querySelectorAll("[data-i18n-label]").forEach((element) => {
      const key = element.dataset.i18nLabel;
      if (!element.dataset.i18nDefaultLabel) element.dataset.i18nDefaultLabel = element.getAttribute("label") || "";
      element.setAttribute("label", dictionary[key] || element.dataset.i18nDefaultLabel);
    });
    // Older account/admin/OAuth templates do not carry data attributes yet.
    // Translate only complete, non-code text nodes so commands, URLs, user
    // names, and security values can never be accidentally rewritten.
    const legacy = {
      "Account · Chat with CLI": "账户 · Chat with CLI", "Admin sign in · Chat with CLI": "管理员登录 · Chat with CLI",
      "Admin · Chat with CLI": "管理员 · Chat with CLI", "Invite created · Chat with CLI": "邀请已创建 · Chat with CLI",
      "Authorize chat-with-cli": "授权 chat-with-cli", "Chat with CLI account": "Chat with CLI 账户", "Chat with CLI admin": "Chat with CLI 管理员",
      "Sign in to manage devices, users, sessions, and emergency capability switches.": "登录以管理设备、用户、会话和紧急能力开关。", "Sign in": "登录",
      "Confirm it’s you": "请确认是你本人", "High-risk administration actions require a password check within the last 15 minutes. This refreshes only the current browser session.": "高风险管理操作需要在最近 15 分钟内完成密码验证；这只会刷新当前浏览器会话。",
      "Password for": "账户密码：",
      "My Chat with CLI": "我的 Chat with CLI", "Signed in as": "当前登录：", "Home": "首页", "Docs": "文档",
      "Sign out": "退出登录", "My devices": "我的设备", "Connected authorizations": "已连接的授权",
      "Browser sessions": "浏览器会话", "Change password": "修改密码", "Rename": "重命名", "Enable": "启用", "Disable": "停用",
      "Revoke permanently": "永久撤销", "Revoke my authorization": "撤销我的授权", "Sign out all other sessions": "退出其他所有会话",
      "Change password and revoke credentials": "修改密码并撤销凭据",
      "Sign in and authorize": "登录并授权", "Invite created": "邀请已创建", "Return to admin": "返回管理控制台",
      "Back to home": "返回首页", "Re-authenticate": "重新认证", "Cancel and return to admin": "取消并返回管理控制台",
      "Do not trust a public Relay with sensitive access.": "不要将敏感权限交给公共 Relay。",
      "The operator controls the server code and can observe or alter MCP traffic. This service isolates users from each other, not from its operator. Self-host a private Relay for high-trust use.": "运营者控制服务器代码，可能观察或修改 MCP 流量。此服务只隔离用户之间的访问，不能隔离用户与运营者。需要高信任时，请自建私有 Relay。",
      "Public Relay operator is trusted by design.": "公共 Relay 运营者属于信任边界。",
      "This page can prove that other normal users are isolated from your devices. It cannot prove that the operator is harmless: the operator can run modified Relay code and observe or alter MCP traffic. Do not grant sensitive computer access to any public instance, including one operated by the software author; self-host when trust matters.": "此页面可以证明其他普通用户与你的设备相互隔离，但不能证明运营者没有恶意：运营者可以运行修改后的 Relay 代码，观察或修改 MCP 流量。不要把敏感电脑权限交给任何公共实例，包括软件作者运营的实例；信任重要时请自建 Relay。",
      "Only devices owned by your account are shown. Disabling immediately revokes current device tokens; permanent revocation retires the cryptographic identity.": "这里只显示属于你账户的设备。停用会立即撤销当前设备令牌；永久撤销会废弃该加密身份。",
      "No devices are owned by this account yet. Pair an Agent first.": "此账户还没有设备，请先配对 Agent。",
      "These are your token families, not globally shared OAuth client registrations. Revoking one cannot revoke another user's access.": "这些是你的令牌族，不是全局共享的 OAuth 客户端注册。撤销一个令牌族不会影响其他用户的访问。",
      "No active OAuth token families.": "没有活跃的 OAuth 令牌族。",
      "Changing your password revokes all OAuth credentials and browser sessions for this account. Reconnect devices and apps afterward.": "修改密码会撤销此账户的所有 OAuth 凭据和浏览器会话；之后请重新连接设备和应用。",
      "Device": "设备", "Status": "状态", "Capabilities": "能力", "MCP URL": "MCP URL", "Actions": "操作",
      "Client": "客户端", "Resource": "资源", "Expires": "到期时间", "Action": "操作", "Session": "会话", "Created": "创建时间", "Last seen": "最后活动", "current": "当前",
      "PoP bound": "已绑定 PoP", "legacy unbound": "旧版未绑定", "online": "在线", "offline": "离线", "disabled": "已停用", "last seen": "最后活动", "not reported": "未报告",
      "filesystem read": "文件系统读取", "filesystem write": "文件系统写入", "exec": "执行", "screen read": "屏幕读取", "accessibility read": "辅助功能读取", "computer input": "电脑输入",
      "MCP selector": "MCP 选择器", "Save alias": "保存别名", "MCP alias": "MCP 别名", "new name": "新名称", "password to enable": "启用所需密码", "new password": "新密码", "current password": "当前密码", "REVOKE": "输入 REVOKE",
      "Authorization is frozen": "授权已冻结", "The Relay detected an incomplete authorization-state transaction. MCP and Agent access remain fail-closed across restarts. Repair storage, repeat the intended revoke/disable action, and persist it successfully; recovery writes force the emergency kill switch on. Restart, verify the security state, then explicitly release the kill switch. Do not delete": "Relay 检测到未完成的授权状态事务。MCP 和 Agent 访问在重启后仍保持故障关闭。请修复存储，重新执行原本要做的撤销/停用操作并成功保存；恢复写入会强制开启紧急停止开关。重启并确认安全状态后，再明确释放停止开关。不要删除",
      "Emergency kill switch is active": "紧急停止开关已开启", "MCP and Agent authorization is globally blocked. Releasing it requires recent administrator authentication.": "MCP 和 Agent 授权已被全局阻断；释放它需要近期的管理员认证。",
      "Legacy bearer-only Agent migration mode is ENABLED": "旧版仅 bearer Agent 迁移模式已启用", "Unbound alpha Agents can connect using only an Agent bearer token. This weakens device impersonation resistance and must be used only long enough to migrate old devices to new Ed25519 identities, then disabled in the Relay configuration.": "未绑定的 alpha Agent 只凭 Agent bearer token 即可连接。这会降低设备冒充防护，只应使用到旧设备迁移到新的 Ed25519 身份为止，然后在 Relay 配置中关闭。",
      "Public Relay trust boundary": "公共 Relay 信任边界", "This instance isolates users from each other, not users from the operator. An operator controls the server software and can modify it to observe or alter MCP traffic. Do not promise end-to-end privacy; sensitive users should self-host a private Relay.": "此实例只隔离用户之间的访问，不能隔离用户与运营者。运营者控制服务器软件，可以修改它来观察或修改 MCP 流量。不要承诺端到端隐私；敏感用户应自建私有 Relay。",
      "This mode is fixed by the Relay configuration. Change the configured instance mode and restart to alter it.": "此模式由 Relay 配置固定。要更改它，请修改实例模式配置并重启。",
      "Registration is fixed closed by the Relay configuration. Remove the configuration override and restart to change it.": "注册由 Relay 配置固定为关闭。移除配置覆盖并重启后才能更改。", "Fixed by configuration": "由配置固定",
      "online agents": "在线 Agent", "registered devices": "已注册设备", "retired identities": "已废弃身份", "users": "用户", "OAuth clients": "OAuth 客户端", "sessions": "会话",
      "Security controls": "安全控制", "Registration:": "注册：", "DCR:": "DCR：", "MCP:": "MCP：", "Agent:": "Agent：", "Kill switch:": "停止开关：", "enabled": "已启用", "disabled": "已停用", "ACTIVE": "已开启",
      "registration": "注册", "Release kill switch": "释放停止开关", "Emergency disable now": "立即紧急停用", "Invites": "邀请", "Single-use invites allow registration while open self-registration is disabled. Invite plaintext is shown once; only a one-way hash is persisted.": "关闭公开自助注册时，单次邀请仍可允许注册。邀请明文只显示一次，持久化的只有单向哈希。",
      "Create 24-hour invite": "创建 24 小时邀请", "Handle": "句柄", "Uses": "剩余次数", "Created by": "创建者", "No active invites.": "没有活跃邀请。",
      "Connect your first workstation": "连接你的第一台工作站", "No device is registered yet. Start with the read-only profile; nothing is started automatically.": "还没有注册设备。请从只读 profile 开始；任何服务都不会自动启动。",
      "On the workstation": "在工作站上", "Connect the immutable device ID": "连接不可变设备 ID", "Review unattended mode separately": "单独审阅无人值守模式",
      "Run": "运行", "Devices": "设备", "Display name": "显示名称", "Immutable ID / route": "不可变 ID / 路由", "Owner": "所有者", "Connection": "连接", "No devices have been claimed.": "还没有设备被认领。",
      "Users": "用户", "Create user": "创建用户", "Username": "用户名", "Role / state": "角色 / 状态", "Created / last login": "创建时间 / 最后登录", "admin": "管理员", "active": "活跃", "never": "从未", "device(s)": "台设备", "Logout all": "全部退出", "Rotate password": "轮换密码", "Delete": "删除",
      "Browser sessions ·": "浏览器会话 ·", "Session handles are one-way identifiers; browser cookie values are never displayed.": "会话句柄是单向标识符；浏览器 Cookie 值永远不会显示。", "Log out": "退出", "No active browser sessions.": "没有活跃的浏览器会话。",
      "OAuth clients and token metadata ·": "OAuth 客户端和令牌元数据 ·", "Name / redirects": "名称 / 重定向地址", "No approved clients.": "没有已批准的客户端。", "active token records (metadata only; bearer values are never displayed).": "条活跃令牌记录（只有元数据，绝不显示 bearer 值）。", "Kind": "类型", "No active tokens.": "没有活跃令牌。", "Revoke client": "撤销客户端",
      "Recent security events ·": "最近的安全事件 ·", "Time": "时间", "Event": "事件", "User / device": "用户 / 设备", "Result": "结果", "success": "成功", "failure": "失败", "No events recorded.": "没有记录的事件。",
      "Client name:": "客户端名称：", "Client ID:": "客户端 ID：", "Callback:": "回调地址：", "Scope:": "Scope：", "Public Relay operator is inside the trust boundary": "公共 Relay 运营者位于信任边界内",
      "This Relay can observe or modify MCP requests and results, and its operator can run modified server code. User-to-user isolation does not protect you from the operator. Do not use any public instance for secrets or high-trust computer access; self-host a private Relay instead.": "此 Relay 可以观察或修改 MCP 请求和结果，运营者也可以运行修改后的服务器代码。用户之间的隔离不能保护你免受运营者影响。不要将任何公共实例用于密钥或高信任电脑访问；请改为自建私有 Relay。",
      "Unverified dynamic OAuth client": "未验证的动态 OAuth 客户端", "The client name above is self-asserted. Only authorize if the callback origin matches the application you intended to connect.": "上面的客户端名称由客户端自行声明。只有在回调来源与目标应用一致时才授权。", "Verified device identity": "已验证的设备身份", "This Agent proved possession of the Ed25519 private key for device": "此 Agent 已证明持有设备的 Ed25519 私钥",
      "The Relay requires a request-bound signed proof for authorization and a fresh signed proof on every Agent connection.": "Relay 要求授权时提供绑定请求的签名证明，并要求 Agent 每次连接都提供新的签名证明。", "Legacy unbound Agent": "旧版未绑定 Agent", "This device has no verified cryptographic identity. OAuth still enforces account/resource ownership, but a stolen Agent bearer could impersonate this legacy device until it is migrated.": "此设备没有经过验证的加密身份。OAuth 仍会强制执行账户/资源所有权，但被盗的 Agent bearer 可能冒充此旧版设备，直到完成迁移。",
      "Open registration is disabled. A single-use invite from this instance operator is required.": "公开注册已关闭，需要此实例运营者提供的单次邀请。", "Invite code": "邀请代码", "Password (12+ characters)": "密码（至少 12 个字符）", "Register and authorize": "注册并授权",
      "This invite can be used once and expires at": "此邀请只能使用一次，过期时间为", "Shown once.": "只显示一次。", "The Relay stores only a one-way hash of this code. Copy it now.": "Relay 只保存此代码的单向哈希，请现在复制。",
      "Account": "账户", "Password": "密码", "Title": "标题", "Set up Chat with CLI": "设置 Chat with CLI"
    };
    // A few pages still share older server-rendered copy. Reuse the same
    // audited dictionary for data attributes on those pages as well.
    document.querySelectorAll("[data-i18n]").forEach((element) => {
      const key = element.dataset.i18n;
      if (!dictionary[key] && legacy[key]) element.textContent = language === "zh-CN" ? legacy[key] : (element.dataset.i18nDefault || element.textContent);
    });
    const legacyAttributes = {
      "Username": "用户名", "Password": "密码", "current password": "当前密码", "new password": "新密码",
      "new name": "新名称", "new display name": "新的显示名称", "password to enable": "启用所需密码",
      "temporary password": "临时密码", "REVOKE": "输入 REVOKE", "DELETE": "输入 DELETE", "type RELEASE": "输入 RELEASE",
      "Invite code": "邀请代码", "Password (12+ characters)": "密码（至少 12 个字符）"
    };
    if (legacy[legacyPageTitle]) document.title = language === "zh-CN" ? legacy[legacyPageTitle] : legacyPageTitle;
    if (language === "zh-CN" || language === "en-US") {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const nodes = [];
      while (walker.nextNode()) nodes.push(walker.currentNode);
      nodes.forEach((node) => {
        const parent = node.parentElement;
        if (!parent || ["CODE", "PRE", "SCRIPT", "STYLE", "TEXTAREA"].includes(parent.tagName) || parent.closest("[data-i18n]")) return;
        if (!legacyOriginals.has(node)) legacyOriginals.set(node, node.nodeValue);
        const original = legacyOriginals.get(node);
        const trimmed = original.trim();
        if (!legacy[trimmed]) return;
        const replacement = language === "zh-CN" ? legacy[trimmed] : trimmed;
        const start = original.indexOf(trimmed);
        node.nodeValue = original.slice(0, start) + replacement + original.slice(start + trimmed.length);
      });
      document.querySelectorAll("input[placeholder], textarea[placeholder], select[title], input[title], textarea[title]").forEach((element) => {
        if (element.hasAttribute("data-i18n-placeholder") || element.hasAttribute("data-i18n-title")) return;
        if (!legacyAttributeOriginals.has(element)) legacyAttributeOriginals.set(element, {placeholder: element.getAttribute("placeholder"), title: element.getAttribute("title")});
        const original = legacyAttributeOriginals.get(element);
        if (original.placeholder !== null) element.setAttribute("placeholder", language === "zh-CN" && legacyAttributes[original.placeholder] ? legacyAttributes[original.placeholder] : original.placeholder);
        if (original.title !== null) element.setAttribute("title", language === "zh-CN" && legacyAttributes[original.title] ? legacyAttributes[original.title] : original.title);
      });
    }
    const pageLocale = root.dataset.locale || "auto";
    const selectedLocale = pageLocale === "zh-CN" || pageLocale === "en-US" ? pageLocale : stored(localeKey, pageLocale);
    document.querySelectorAll("[data-language-menu-toggle]").forEach((button) => {
      button.setAttribute("aria-label", language === "zh-CN" ? "语言" : "Language");
      button.title = language === "zh-CN" ? "语言" : "Language";
    });
    document.querySelectorAll("[data-language-option]").forEach((option) => {
      const selected = option.dataset.languageOption === selectedLocale;
      option.setAttribute("aria-checked", selected ? "true" : "false");
      option.setAttribute("aria-selected", selected ? "true" : "false");
    });
    document.querySelectorAll("[data-theme-toggle] .sr-only").forEach((label) => { label.textContent = language === "zh-CN" ? "主题" : "Theme"; });
    document.querySelectorAll("[data-account-entry]").forEach((entry) => {
      const admin = entry.dataset.accountEntry === "admin";
      const label = admin ? (language === "zh-CN" ? "管理员控制台" : "Admin console") : (language === "zh-CN" ? "我的账户" : "My account");
      entry.setAttribute("aria-label", label);
      entry.title = label;
    });
  }
  const themeIcons = {
    auto: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"></rect><path d="M8 21h8M12 17v4"></path></svg>',
    light: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path></svg>',
    dark: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 15.5A8 8 0 1 1 8.5 4 6.5 6.5 0 0 0 20 15.5z"></path></svg>'
  };
  function applyTheme(value) {
    if (value === "light" || value === "dark") root.dataset.theme = value;
    else delete root.dataset.theme;
    document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
      const current = stored(themeKey, "auto");
      const next = current === "auto" ? "dark" : current === "dark" ? "light" : "auto";
      button.dataset.nextTheme = next;
      const language = locale();
      const themeNames = language === "zh-CN" ? { auto: "自动", light: "浅色", dark: "深色" } : { auto: "automatic", light: "light", dark: "dark" };
      button.setAttribute("aria-label", (language === "zh-CN" ? "主题：" : "Theme: ") + themeNames[current] + (language === "zh-CN" ? "。切换到" : ". Switch to ") + themeNames[next] + (language === "zh-CN" ? "。" : "."));
      const icon = button.querySelector(".theme-icon");
      if (icon) icon.innerHTML = themeIcons[current] || themeIcons.auto;
    });
  }
  function makeControls(host) {
    host.innerHTML = '<div class="language-picker"><button class="icon-button language-button" type="button" data-language-menu-toggle aria-expanded="false" aria-haspopup="menu" aria-label="Language"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><path d="M3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9S9.5 5.5 12 3z"></path></svg><span class="sr-only" data-i18n="Language">Language</span></button><div class="language-menu" data-language-menu hidden role="menu"><button type="button" data-language-option="auto" role="menuitemradio" data-i18n="Automatic">Auto</button><button type="button" data-language-option="en-US" role="menuitemradio" data-i18n="English">English</button><button type="button" data-language-option="zh-CN" role="menuitemradio" data-i18n="中文">中文</button></div></div><button class="icon-button" type="button" data-theme-toggle><span class="theme-icon" aria-hidden="true"></span><span class="sr-only">Theme</span></button>';
  }
  function bindControls() {
    document.querySelectorAll("[data-language-menu-toggle]").forEach((button) => {
      if (button.dataset.cwcLanguageBound) return;
      button.dataset.cwcLanguageBound = "true";
      button.addEventListener("click", (event) => {
        event.stopPropagation();
        const menu = event.currentTarget.parentElement?.querySelector("[data-language-menu]");
        if (!menu) return;
        const open = menu.hidden;
        closeLanguageMenus();
        menu.hidden = !open;
        event.currentTarget.setAttribute("aria-expanded", open ? "true" : "false");
        if (open) menu.querySelector('[aria-checked="true"]')?.focus();
      });
    });
    document.querySelectorAll("[data-language-option]").forEach((option) => {
      if (option.dataset.cwcLanguageBound) return;
      option.dataset.cwcLanguageBound = "true";
      option.addEventListener("click", (event) => {
        const value = event.currentTarget.dataset.languageOption || "auto";
        root.dataset.locale = value;
        persist(localeKey, value);
        closeLanguageMenus();
        event.currentTarget.closest(".language-picker")?.querySelector("[data-language-menu-toggle]")?.focus();
        translate();
        applyTheme(stored(themeKey, "auto"));
      });
    });
    document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
      if (button.dataset.cwcBound) return;
      button.dataset.cwcBound = "true";
      button.addEventListener("click", (event) => { const next = event.currentTarget.dataset.nextTheme || "dark"; persist(themeKey, next); applyTheme(next); });
    });
    if (!root.dataset.cwcLanguageDocumentBound) {
      root.dataset.cwcLanguageDocumentBound = "true";
      const closeOutside = (event) => { if (!event.target.closest(".language-picker")) closeLanguageMenus(); };
      document.addEventListener("click", closeOutside);
      document.addEventListener("focusin", closeOutside);
      document.addEventListener("keydown", (event) => {
        const picker = event.target.closest(".language-picker");
        const menu = picker?.querySelector("[data-language-menu]");
        if (!menu || menu.hidden) return;
        if (event.key === "Escape") {
          event.preventDefault();
          closeLanguageMenus();
          picker.querySelector("[data-language-menu-toggle]")?.focus();
          return;
        }
        const options = Array.from(menu.querySelectorAll("[data-language-option]"));
        const index = options.indexOf(event.target.closest("[data-language-option]"));
        const next = {ArrowUp: (index + options.length - 1) % options.length,
          ArrowDown: (index + 1) % options.length, Home: 0, End: options.length - 1}[event.key];
        if (next === undefined) return;
        event.preventDefault();
        options[next].focus();
      });
    }
  }
  function closeLanguageMenus() {
    document.querySelectorAll("[data-language-menu]").forEach((menu) => {
      menu.hidden = true;
      menu.parentElement?.querySelector("[data-language-menu-toggle]")?.setAttribute("aria-expanded", "false");
    });
  }

  function makeAccountEntry(admin) {
    const entry = document.createElement("a");
    entry.className = admin ? "admin-avatar" : "account-avatar";
    entry.href = admin ? "/admin" : "/account";
    entry.dataset.accountEntry = admin ? "admin" : "account";
    entry.setAttribute("aria-label", admin ? "Admin console" : "My account");
    entry.innerHTML = admin
      ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 3 8 4v5c0 4.8-3.3 7.8-8 9-4.7-1.2-8-4.2-8-9V7l8-4z"></path><path d="m9 12 2 2 4-4"></path></svg><span class="sr-only" data-i18n="Admin console">Admin console</span>'
      : '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="3.2"></circle><path d="M5 20c.8-3.4 3.1-5.2 7-5.2s6.2 1.8 7 5.2"></path></svg><span class="sr-only" data-i18n="My account">My account</span>';
    return entry;
  }
  function ensureAccountNavigation() {
    if (document.querySelector(".admin-page")) root.dataset.admin = "true";
    if (document.querySelector('form[action="/account/action"]')) {
      document.querySelector(".page")?.classList.add("account-page");
    }
    const hasAccountEntry = document.querySelector('.account-page, form[action="/account/login"], .hero [href="/account"]');
    const navs = Array.from(document.querySelectorAll(".nav"));
    document.querySelectorAll(".topbar").forEach((topbar) => {
      if (topbar.querySelector(".nav")) return;
      const nav = document.createElement("nav");
      nav.className = "nav";
      const controls = topbar.querySelector(":scope > .ui-controls");
      if (controls) nav.appendChild(controls);
      topbar.appendChild(nav);
      navs.push(nav);
    });
    navs.forEach((nav) => {
      let account = nav.querySelector('[data-account-entry="account"]');
      if (!hasAccountEntry && !account) {
        const existing = nav.querySelector('a[href="/account"]');
        account = makeAccountEntry(false);
        if (existing) existing.replaceWith(account);
        else nav.appendChild(account);
      }
      if (root.dataset.admin === "true" && !nav.closest(".admin-page") && !nav.querySelector('[data-account-entry="admin"]')) {
        nav.appendChild(makeAccountEntry(true));
      }
      // Keep utility icons together when the navigation wraps on a narrow screen.
      let utilities = nav.querySelector(":scope > .nav-utilities");
      if (!utilities) {
        utilities = document.createElement("div");
        utilities.className = "nav-utilities";
        nav.appendChild(utilities);
      }
      nav.querySelectorAll(".ui-controls, [data-account-entry]").forEach((entry) => utilities.appendChild(entry));
    });
  }
  function dialogSpec(action, form) {
    if (action === "rename-device") return {title: "Rename device", help: "Choose a display name for this workstation."};
    if (action === "disable-device" && form.querySelector('input[name="password"]')) return {title: "Enable device", help: "Enter your current account password to re-enable this workstation."};
    if (action === "revoke-device") return {title: "Revoke device", help: "Type REVOKE to permanently revoke this device."};
    if (action === "change-password") return {title: "Change password", help: "Changing your password revokes all OAuth credentials and browser sessions for this account. Reconnect devices and apps afterward."};
    if (action === "create-user") return {title: "Create user", help: "Create a tenant account with a temporary password."};
    if (action === "rotate-password") return {title: "Rotate password", help: "Set a new password for this user. Existing credentials will be revoked."};
    if (action === "delete-user") return {title: "Delete user", help: "Type DELETE to permanently delete this user."};
    if (action === "set-kill-switch" && form.querySelector('input[name="confirm"]')) return {title: "Release kill switch", help: "Type RELEASE to release the emergency stop."};
    if (action === "revoke-client") return {title: "Revoke client", help: "Type REVOKE to confirm this revocation."};
    if (action === "revoke-token") return {title: "Revoke token", help: "Type REVOKE to confirm this revocation."};
    if (action === "redeem-activation-code") return {title: "Redeem activation code", help: "Add the quota attached to a one-time support code."};
    if (action === "grant-quota") return {title: "Add quota", help: "Add Relay traffic quota to this account."};
    if (action === "create-activation-code") return {title: "Create activation code", help: "Create a single-use code for the selected quota."};
    if (action === "set-monetization") return {title: "Save AdSense settings", help: "Configure the optional AdSense display ads shown by the web application."};
    return null;
  }
  function dialogFieldLabel(action, input) {
    if (input.name === "target" && action === "create-user") return "Username";
    if (input.name === "value" && action === "rename-device") return "New display name";
    if (input.name === "value" && action === "disable-device") return "Current password";
    if (input.name === "value" && action === "create-user") return "Temporary password";
    if (input.name === "value" && action === "rotate-password") return "New password";
    if (input.name === "value" && action === "change-password") return "New password";
    if (input.name === "value" && action === "redeem-activation-code") return "Activation code";
    if (input.name === "value" && action === "grant-quota") return "Quota to add in bytes";
    if (input.name === "value" && action === "create-activation-code") return "Quota in bytes";
    if (input.name === "default_quota_bytes") return "Default quota in bytes";
    if (input.name === "adsense_client_id") return "AdSense client ID";
    if (input.name === "adsense_slot") return "AdSense slot ID";
    if (input.name === "password") return "Current password";
    if (input.name === "confirm") return "Confirmation";
    return input.name;
  }
  function dialogElement(tag, className, text, key) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (key) element.dataset.i18n = key;
    element.textContent = text || key || "";
    return element;
  }
  function normalizeActionForms() {
    let sequence = 0;
    document.querySelectorAll('form[action="/account/action"], form[action="/admin/action"], form[action="/admin/activation-code"], form[action="/admin/monetization"]').forEach((form) => {
      if (form.dataset.cwcDialogized) return;
      const action = form.querySelector('input[name="action"]')?.value || "";
      const spec = dialogSpec(action, form);
      const visibleInputs = Array.from(form.querySelectorAll("input")).filter((input) => input.type !== "hidden" && !input.disabled);
      const submit = form.querySelector('button[type="submit"], button:not([type])');
      if (!spec || visibleInputs.length === 0 || !submit) return;
      form.dataset.cwcDialogized = "true";
      const dialog = document.createElement("dialog");
      const dialogID = "cwc-action-dialog-" + (++sequence);
      const titleID = dialogID + "-title";
      const helpID = dialogID + "-help";
      dialog.id = dialogID;
      dialog.className = "action-dialog";
      if (action === "set-monetization") dialog.dataset.preserveValues = "true";
      dialog.setAttribute("aria-labelledby", titleID);
      dialog.setAttribute("aria-describedby", helpID);
      const heading = document.createElement("div");
      heading.className = "dialog-heading";
      heading.appendChild(dialogElement("span", "eyebrow", "Confirm action", "Confirm action"));
      const title = dialogElement("h2", "", spec.title, spec.title);
      title.id = titleID;
      const help = dialogElement("p", "", spec.help, spec.help);
      help.id = helpID;
      heading.append(title, help);
      const fields = document.createElement("div");
      fields.className = "dialog-fields";
      visibleInputs.forEach((input) => {
        const label = document.createElement("label");
        label.className = "dialog-field";
        label.appendChild(dialogElement("span", "", dialogFieldLabel(action, input), dialogFieldLabel(action, input)));
        input.remove();
        label.appendChild(input);
        fields.appendChild(label);
      });
      submit.remove();
      submit.classList.add("primary");
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "text";
      cancel.dataset.dialogCancel = "true";
      cancel.dataset.i18n = "Cancel";
      cancel.textContent = "Cancel";
      const actions = document.createElement("div");
      actions.className = "dialog-actions";
      actions.append(cancel, submit);
      form.className = "dialog-form";
      form.prepend(heading, fields);
      form.appendChild(actions);
      const trigger = document.createElement("button");
      trigger.type = "button";
      const triggerClasses = Array.from(submit.classList).filter((name) => name !== "primary");
      if (!triggerClasses.some((name) => ["danger", "tonal", "outlined", "text"].includes(name))) triggerClasses.push("primary");
      triggerClasses.push("dialog-trigger");
      trigger.className = triggerClasses.join(" ");
      trigger.dataset.dialogTrigger = "true";
      trigger.dataset.dialogTarget = dialogID;
      trigger.innerHTML = submit.innerHTML;
      if (submit.dataset.i18n && !submit.querySelector("[data-i18n]")) trigger.dataset.i18n = submit.dataset.i18n;
      form.replaceWith(trigger);
      dialog.appendChild(form);
      document.body.appendChild(dialog);
    });
  }
  function bindDialogs() {
    document.querySelectorAll("[data-dialog-trigger]").forEach((trigger) => {
      if (trigger.dataset.cwcDialogBound) return;
      trigger.dataset.cwcDialogBound = "true";
      trigger.addEventListener("click", () => {
        const dialog = document.getElementById(trigger.dataset.dialogTarget || "");
        if (!dialog) return;
        if (typeof dialog.showModal === "function") dialog.showModal();
        else dialog.setAttribute("open", "");
        const first = dialog.querySelector('input:not([type="hidden"]):not([disabled])');
        (first || dialog.querySelector("button[type=submit], button:not([type])"))?.focus({preventScroll: true});
      });
    });
    document.querySelectorAll("[data-dialog-cancel]").forEach((button) => {
      if (button.dataset.cwcDialogBound) return;
      button.dataset.cwcDialogBound = "true";
      button.addEventListener("click", () => button.closest("dialog")?.close());
    });
    document.querySelectorAll("dialog.action-dialog").forEach((dialog) => {
      if (dialog.dataset.cwcDialogBound) return;
      dialog.dataset.cwcDialogBound = "true";
      dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
      dialog.addEventListener("close", () => { if (dialog.dataset.preserveValues !== "true") dialog.querySelectorAll('input:not([type="hidden"])').forEach((input) => { input.value = ""; }); });
    });
  }

  function copyElementAttributes(source, target) {
    Array.from(source.attributes).forEach((attribute) => {
      if (!["data-cwc-bound", "data-cwc-dialog-bound", "data-cwc-language-bound"].includes(attribute.name)) target.setAttribute(attribute.name, attribute.value);
    });
  }
  function materialButtonTag(source) {
    if (source.classList.contains("icon-button")) return "md-icon-button";
    if (source.classList.contains("primary") || source.classList.contains("danger")) return "md-filled-button";
    if (source.classList.contains("tonal")) return "md-filled-tonal-button";
    if (source.classList.contains("outlined")) return "md-outlined-button";
    return "md-text-button";
  }
  function upgradeMaterialButtons() {
    document.querySelectorAll("a.button, button").forEach((source) => {
      if (source.closest("md-filled-button, md-filled-tonal-button, md-outlined-button, md-text-button, md-icon-button")) return;
      // Native form controls own submission semantics. Replacing submitters with
      // form-associated custom elements can change which name/value pair is sent.
      if (source.closest("form")) return;
      if (source.tagName === "A" && !(source.getAttribute("href") || "").startsWith("/")) return;
      const target = document.createElement(materialButtonTag(source));
      copyElementAttributes(source, target);
      target.innerHTML = source.innerHTML;
      source.replaceWith(target);
    });
  }
  function upgradeMaterialSelects() {
    document.querySelectorAll("select").forEach((source) => {
      if (source.closest("md-outlined-select")) return;
      // Keep all form controls native. CSS provides the visual treatment while
      // the browser remains the sole owner of successful-control semantics.
      if (source.closest("form")) return;
      const target = document.createElement("md-outlined-select");
      copyElementAttributes(source, target);
      const label = source.getAttribute("aria-label") || source.previousElementSibling?.textContent.trim() || "";
      if (label) target.setAttribute("label", label);
      const selectedValue = source.value;
      Array.from(source.options).forEach((option) => {
        const item = document.createElement("md-select-option");
        if (option.value) item.setAttribute("value", option.value);
        if (option.disabled) item.setAttribute("disabled", "");
        if (option.value === selectedValue || option.selected) item.setAttribute("selected", "");
        const headline = document.createElement("span");
        headline.slot = "headline";
        headline.textContent = option.textContent;
        if (option.dataset.i18n) headline.dataset.i18n = option.dataset.i18n;
        item.appendChild(headline);
        target.appendChild(item);
      });
      source.replaceWith(target);
    });
  }
  function upgradeMaterialComponents() {
    if (!customElements.get("md-filled-button")) return;
    upgradeMaterialSelects();
    upgradeMaterialButtons();
    ensureAccountNavigation();
    bindControls();
    bindDialogs();
    bindCopyButtons();
    translate();
    applyTheme(stored(themeKey, "auto"));
  }
  function loadMaterialWeb() {
    if (customElements.get("md-filled-button")) { upgradeMaterialComponents(); return; }
    const script = document.createElement("script");
    script.src = "/assets/material-web.js?v=content";
    script.onload = upgradeMaterialComponents;
    document.head.appendChild(script);
  }
  // The unenhanced links still take readers to each full platform guide.
  function bindConnectPlatforms() {
    const list = document.querySelector(".connect-platforms");
    if (!list) return;
    const tabs = Array.from(list.querySelectorAll('a[href^="#"]'));
    const panels = tabs.map((tab) => document.getElementById(tab.hash.slice(1)));
    if (!tabs.length || panels.some((panel) => !panel)) return;
    function select(index) {
      tabs.forEach((tab, i) => {
        tab.setAttribute("aria-selected", String(i === index));
        tab.tabIndex = i === index ? 0 : -1;
        panels[i].hidden = i !== index;
      });
    }
    function syncHash() {
      const target = document.getElementById(location.hash.slice(1));
      const index = panels.indexOf(target?.closest(".connect-platform"));
      // A link to step two should not reset the device chosen in step one.
      if (index >= 0) {
        select(index);
        const details = target.closest("details");
        if (details) details.open = true;
      } else if (!location.hash || !list.querySelector('[aria-selected="true"]')) select(0);
    }
    list.setAttribute("role", "tablist");
    tabs.forEach((tab, i) => {
      tab.id = "tab-" + panels[i].id;
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-controls", panels[i].id);
      panels[i].setAttribute("role", "tabpanel");
      panels[i].setAttribute("aria-labelledby", tab.id);
      panels[i].tabIndex = 0;
      tab.addEventListener("click", (event) => {
        if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        select(i);
        if (location.hash !== tab.hash) history.pushState(null, "", tab.hash);
      });
      tab.addEventListener("keydown", (event) => {
        const next = {ArrowLeft: (i + tabs.length - 1) % tabs.length, ArrowRight: (i + 1) % tabs.length,
          Home: 0, End: tabs.length - 1, " ": i}[event.key];
        if (next === undefined) return;
        event.preventDefault();
        tabs[next].focus();
        tabs[next].click();
      });
    });
    syncHash();
    window.addEventListener("hashchange", syncHash);
  }
  const copyAttempts = new WeakMap();
  async function copyText(button) {
    const target = document.getElementById(button.dataset.copyTarget);
    if (!target) return;
    const value = target.textContent.trim();
    const attempt = {};
    copyAttempts.set(button, attempt);
    let copied = false;
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch (_) {
      if (copyAttempts.get(button) !== attempt || !button.isConnected) return;
      const area = document.createElement("textarea");
      area.className = "copy-fallback";
      area.value = value;
      document.body.appendChild(area);
      area.select();
      try { copied = document.execCommand("copy"); } catch (_) {}
      area.remove();
      button.focus({preventScroll: true});
      if (!copied) window.getSelection()?.selectAllChildren(target);
    }
    if (copyAttempts.get(button) !== attempt) return;
    const label = copied ? "Copied" : "Copy manually";
    button.textContent = translations[locale()]?.[label] || label;
    setTimeout(() => {
      if (copyAttempts.get(button) !== attempt) return;
      button.textContent = translations[locale()]?.Copy || "Copy";
      copyAttempts.delete(button);
    }, copied ? 1400 : 3500);
  }
  function adGateRequired() {
    const path = window.location.pathname || "/";
    // Never lock operators out of recovery/security pages. The gate is for the
    // user-facing web application only; MCP/Agent/API traffic is unaffected.
    return !path.startsWith("/admin") && path !== "/setup" && !path.startsWith("/oauth/");
  }
  function showAdBlockGate() {
    if (!adGateRequired() || document.getElementById("cwc-adblock-gate")) return;
    document.body.dataset.adGateBlocked = "true";
    Array.from(document.body.children).forEach((child) => {
      if (child.id !== "cwc-adblock-gate") child.inert = true;
    });
    const gate = document.createElement("div");
    gate.id = "cwc-adblock-gate";
    gate.className = "adblock-gate";
    gate.setAttribute("role", "dialog");
    gate.setAttribute("aria-modal", "true");
    gate.innerHTML = '<div class="adblock-gate-card"><span class="eyebrow">Chat with CLI</span><h2 data-i18n="Ads are required for the web app">Ads are required for the web app</h2><p data-i18n="Ad or tracking protection is blocking the advertising service.">Ad or tracking protection is blocking the advertising service.</p><p data-i18n="Allow ads for this site, then reload the page. In Firefox, disable Enhanced Tracking Protection for this site.">Allow ads for this site, then reload the page. In Firefox, disable Enhanced Tracking Protection for this site.</p><div class="actions"><button class="primary" type="button" data-ad-gate-reload data-i18n="Reload after allowing ads">Reload after allowing ads</button></div></div>';
    document.body.appendChild(gate);
    translate();
    const reload = gate.querySelector("[data-ad-gate-reload]");
    if (reload) reload.addEventListener("click", () => window.location.reload());
    if (reload) reload.focus();
  }
  function observeAdSenseUnits() {
    document.querySelectorAll(".adsense-unit").forEach((unit) => {
      if (unit.dataset.cwcStatusObserved) return;
      unit.dataset.cwcStatusObserved = "true";
      const sync = () => {
        const container = unit.closest(".ad-slot");
        if (!container) return;
        if (unit.dataset.adStatus === "unfilled") container.dataset.adEmpty = "true";
        else if (unit.dataset.adStatus === "filled") delete container.dataset.adEmpty;
      };
      new MutationObserver(sync).observe(unit, {attributes: true, attributeFilter: ["data-ad-status"]});
      sync();
    });
  }
  function fillAdSenseSlots() {
    observeAdSenseUnits();
    document.querySelectorAll(".adsense-unit:not([data-cwc-adsense-filled])").forEach((unit) => {
      unit.dataset.cwcAdsenseFilled = "true";
      try { (window.adsbygoogle = window.adsbygoogle || []).push({}); } catch (_) {}
    });
  }
  function loadAdSenseClient(clientID) {
    return new Promise((resolve, reject) => {
      if (!clientID) { resolve(); return; }
      if (window.adsbygoogle) { fillAdSenseSlots(); resolve(); return; }
      let script = document.querySelector("script[data-cwc-adsense]");
      let settled = false;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        window.clearTimeout(timer);
        if (ok && window.adsbygoogle) { fillAdSenseSlots(); resolve(); }
        else reject(new Error("AdSense script unavailable"));
      };
      const timer = window.setTimeout(() => finish(false), 8000);
      if (!script) {
        script = document.createElement("script");
        script.async = true; script.crossOrigin = "anonymous"; script.dataset.cwcAdsense = "true";
        script.src = "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=" + encodeURIComponent(clientID);
        document.head.appendChild(script);
      }
      script.addEventListener("load", () => finish(true), {once: true});
      script.addEventListener("error", () => finish(false), {once: true});
      // A cached script can already be available before listeners are attached.
      window.setTimeout(() => { if (window.adsbygoogle) finish(true); }, 0);
    });
  }
  async function loadAdSense() {
    const slot = document.querySelector("[data-adsense-client]");
    let clientID = slot && slot.dataset.adsenseClient ? slot.dataset.adsenseClient : "";
    if (!clientID && adGateRequired()) {
      try {
        const response = await fetch("/api/monetization/config", {credentials: "same-origin", cache: "no-store", headers: {Accept: "application/json"}});
        if (response.ok) {
          const config = await response.json();
          if (config && config.adsense && config.adsense.enabled) clientID = config.adsense.client_id || "";
        }
      } catch (_) {
        // A first-party config failure is not evidence of ad blocking.
        return;
      }
    }
    if (!clientID) return;
    try { await loadAdSenseClient(clientID); }
    catch (_) { showAdBlockGate(); }
  }
  function createRipple(element, event) {
    if (element.disabled || element.getAttribute("aria-disabled") === "true") return;
    const rect = element.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height) * 1.2;
    const ripple = document.createElement("span");
    ripple.className = "ripple";
    ripple.style.width = size + "px";
    ripple.style.height = size + "px";
    ripple.style.left = ((event.clientX || rect.left + rect.width / 2) - rect.left - size / 2) + "px";
    ripple.style.top = ((event.clientY || rect.top + rect.height / 2) - rect.top - size / 2) + "px";
    element.appendChild(ripple);
    ripple.addEventListener("animationend", () => ripple.remove(), {once: true});
  }
  document.querySelectorAll("[data-ui-controls]").forEach(makeControls);
  ensureAccountNavigation();
  normalizeActionForms();
  bindControls();
  applyTheme(stored(themeKey, "auto"));
  translate();
  bindDialogs();
  bindConnectPlatforms();
  function bindCopyButtons() {
    document.querySelectorAll("[data-copy-target]").forEach((button) => {
      if (button.dataset.cwcBound) return;
      button.dataset.cwcBound = "true";
      button.setAttribute("aria-live", "polite");
      button.addEventListener("click", () => copyText(button));
    });
  }
  bindCopyButtons();
  document.querySelectorAll(".button, button, .nav a").forEach((element) => element.addEventListener("pointerdown", (event) => createRipple(element, event)));
  const submitting = new Map();
  function unlockForm(form) {
    const submit = submitting.get(form);
    submit?.removeAttribute("aria-busy");
    submit?.removeAttribute("aria-disabled");
    delete form.dataset.cwcSubmitting;
    submitting.delete(form);
  }
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) submitting.forEach((_, form) => unlockForm(form));
  });
  document.querySelectorAll("form").forEach((form) => form.addEventListener("submit", (event) => {
    if (event.defaultPrevented || form.dataset.allowDoubleSubmit) return;
    if (form.dataset.cwcSubmitting === "true") {
      event.preventDefault();
      return;
    }
    form.dataset.cwcSubmitting = "true";
    // Never disable the submitter here: disabled successful controls are
    // omitted from form submission, including their security-sensitive name/value.
    const submit = event.submitter;
    submitting.set(form, submit);
    // A later listener (including the local preview) can cancel navigation.
    setTimeout(() => { if (event.defaultPrevented) unlockForm(form); }, 0);
    if (submit) {
      submit.setAttribute("aria-busy", "true");
      submit.setAttribute("aria-disabled", "true");
    }
  }));
  void loadAdSense();
  loadMaterialWeb();
})();
`

var (
	materialWebAssetVersion = uiAssetFingerprint(string(materialWebJS))
	expandedAppJS           = strings.ReplaceAll(appJS, "/assets/material-web.js?v=content", "/assets/material-web.js?v="+materialWebAssetVersion)
	appCSSAssetVersion      = uiAssetFingerprint(appCSS)
	appJSAssetVersion       = uiAssetFingerprint(expandedAppJS)
)

func uiAssetFingerprint(content string) string {
	sum := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%x", sum[:8])
}

func versionUIAssetURLs(html string) string {
	html = strings.ReplaceAll(html, "/assets/app.css?v=content", "/assets/app.css?v="+appCSSAssetVersion)
	html = strings.ReplaceAll(html, "/assets/app.js?v=content", "/assets/app.js?v="+appJSAssetVersion)
	return html
}

func uiLocale(r *http.Request) string {
	if r == nil {
		return "auto"
	}
	selected := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
	switch selected {
	case "zh", "zh-cn", "zh-hans", "zh-tw", "中文":
		return "zh-CN"
	case "en", "en-us", "英语":
		return "en-US"
	default:
		return "auto"
	}
}

func (s *Server) handleMonetizationConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	adsenseClientID := strings.TrimSpace(s.cfg.AdSenseClientID)
	adsenseSlot := strings.TrimSpace(s.cfg.AdSenseSlot)
	usageMeteringEnabled := s.usageMeteringEnabled
	usageDefaultQuotaBytes := s.usageDefaultQuotaBytes
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"adsense":      map[string]any{"enabled": adsenseClientID != "" && adsenseSlot != "", "client_id": adsenseClientID, "slot": adsenseSlot},
		"admob":        map[string]any{"enabled": false, "app_id": "", "reward_unit_id": "", "reward_ready": false},
		"usage":        map[string]any{"enabled": usageMeteringEnabled, "default_quota_bytes": usageDefaultQuotaBytes, "accounting": "authenticated MCP and Agent request/response payload bytes"},
		"usage_unlock": map[string]any{"enabled": false, "endpoint": "", "redeem_endpoint": "", "verification": "parked", "verifier_configured": false},
	})
}

func (s *Server) handleUIAsset(w http.ResponseWriter, r *http.Request) {
	var content, contentType string
	switch r.URL.Path {
	case "/assets/app.css":
		content, contentType = appCSS, "text/css; charset=utf-8"
	case "/assets/app.js":
		content, contentType = expandedAppJS, "application/javascript; charset=utf-8"
	case "/assets/material-web.js":
		content, contentType = string(materialWebJS), "application/javascript; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256([]byte(content))
	etag := fmt.Sprintf("\"%x\"", sum)
	w.Header().Set("Content-Type", contentType)
	// Always revalidate UI assets. The ETag keeps unchanged reloads cheap while
	// preventing a previous deployment's CSS/JS from surviving a Relay update.
	w.Header().Set("Cache-Control", "public, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(content))
}

func uiCSPNonce(r *http.Request) string {
	if r == nil {
		return ""
	}
	nonce, _ := r.Context().Value(uiCSPNonceContextKey{}).(string)
	return nonce
}

func injectUINonce(html string, r *http.Request) string {
	nonce := uiCSPNonce(r)
	if nonce == "" || strings.Contains(html, `name="cwc-style-nonce"`) {
		return html
	}
	meta := `<meta name="cwc-style-nonce" content="` + template.HTMLEscapeString(nonce) + `">`
	return strings.Replace(html, "<head>", "<head>"+meta, 1)
}

func executeTemplateWithUINonce(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) error {
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, data); err != nil {
		return err
	}
	html := versionUIAssetURLs(injectUINonce(rendered.String(), r))
	_, err := w.Write([]byte(html))
	return err
}

// executeSecurityTemplate keeps authentication and authorization pages native.
// It may share CSS, but deliberately injects no JavaScript: browser-native form
// submission semantics are part of the security protocol on these pages.
func executeSecurityTemplate(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) error {
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, data); err != nil {
		return err
	}
	html := rendered.String()
	locale := uiLocale(r)
	if strings.Contains(html, "<html lang=") {
		html = strings.Replace(html, "<html", `<html data-locale="`+locale+`"`, 1)
	} else {
		html = strings.Replace(html, "<html", `<html lang="en" data-locale="`+locale+`"`, 1)
	}
	html = strings.Replace(html, "<head>", `<head><link rel="stylesheet" href="/assets/app.css?v=content">`, 1)
	html = versionUIAssetURLs(injectUINonce(html, r))
	_, err := w.Write([]byte(html))
	return err
}

// executeUITemplate upgrades the older, page-local templates during the
// rolling UI migration. It adds the same local stylesheet, controls, locale
// hint, and progressive-enhancement script. Security-sensitive forms must use
// executeSecurityTemplate instead.
func executeUITemplate(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) error {
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, data); err != nil {
		return err
	}
	locale := uiLocale(r)
	html := rendered.String()
	for {
		start := strings.Index(html, "<style>")
		if start < 0 {
			break
		}
		end := strings.Index(html[start:], "</style>")
		if end < 0 {
			html = html[:start]
			break
		}
		html = html[:start] + html[start+end+len("</style>"):]
	}
	if strings.Contains(html, "<html lang=") {
		html = strings.Replace(html, "<html", `<html data-locale="`+locale+`"`, 1)
	} else {
		html = strings.Replace(html, "<html", `<html lang="en" data-locale="`+locale+`"`, 1)
	}
	html = strings.Replace(html, "<head>", `<head><link rel="stylesheet" href="/assets/app.css?v=content">`, 1)
	if !strings.Contains(html, `data-ui-controls`) {
		html = strings.Replace(html, "<body>", `<body><div class="ui-controls-floating" data-ui-controls></div>`, 1)
	}
	html = strings.Replace(html, "</body>", `<script src="/assets/app.js?v=content" defer></script></body>`, 1)
	html = versionUIAssetURLs(injectUINonce(html, r))
	_, err := w.Write([]byte(html))
	return err
}
