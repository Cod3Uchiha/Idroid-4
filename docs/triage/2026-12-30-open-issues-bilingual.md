# iDroid open-issue digest — 2026-12-30 / iDroid 未关闭 issue 汇总（2026-12-30）

## Scope / 统计口径

**EN.** All issues with `state = open` in `tiann/iDroid`, read on 2026-12-30 (UTC) through the GitHub API, newest first, three pages. **206 open issues** came back, matching GitHub's `totalCount`. Issue numbers are written without a leading `#` so that reporters are not pinged. Figures are a snapshot and change as issues are filed and closed.

**中文.** 数据取自 `tiann/iDroid`，条件 `state = open`，读取时间 2026-12-30（UTC），按创建时间从新到旧分三页拉取，共 **206 条未关闭 issue**，与 GitHub 返回的 `totalCount` 一致。文中编号一律写纯数字、不加井号，避免给报告者额外发通知。数字是快照，会随新增和关闭变化。

## Labels / 标签分布

The tracker has one primary label (`bug`, `enhancement`) plus a `triage:*` state label. Labels overlap, so the column does not sum to 206.
本仓只有一层主标签（`bug`、`enhancement`）加一层 `triage:*` 状态标签；标签可重叠，故合计不等于 206。

| Label / 标签 | Count / 条数 |
|---|---|
| `bug` (primary / 主标签) | 152 |
| `triage:needs-info` | 22 |
| no `triage:*` label / 完全没有状态标签 | 15 |
| `triage:bug` only / 只有 `triage:bug` | 10 |
| `enhancement` | 6 |
| no label at all / 完全无标签 | 1 |

**EN.** One open issue already carries `triage:fixed` (5197, "File reading error issue") and is still open — worth closing if the fix shipped.

**中文.** 另有一条 open issue 已挂 `triage:fixed`（5197「File reading error issue」）但仍未关闭，若修复已发布可以直接关掉。

## Themes / 主题归类

Mutually exclusive; together they equal 206. 互斥归类，合计 206。

| # | Theme / 主题 | Count / 条数 | Representative issues / 代表编号 |
|---|---|---|---|
| 1 | GPU rendering, flicker, corrupted UI / GPU 渲染、花屏与界面错乱 | 45 | 5873, 5859, 5821, 5709, 5662, 5541, 5302, 4620, 4157, 4170 |
| 2 | Performance, frame drops, heat / 性能、掉帧与发热 | 32 | 5800, 5796, 5487, 4803, 4802, 4637, 3862, 2451, 4641, 2679 |
| 3 | macOS subsystem / macOS 子系统 | 30 | 5877, 5688, 5641, 5394, 5391, 5390, 5553, 5075, 4721, 4340 |
| 4 | Single-app crash / 单个 App 崩溃、打不开 | 25 | 5849, 5734, 5486, 5567, 5561, 5272, 4389, 4369, 4551, 3573 |
| 5 | Insufficient information / 信息不足 | 16 | 5847, 5651, 5675, 5573, 5407, 3203, 2379, 2408, 4565, 5197 |
| 6 | Boot failure / 启动失败（iOS 起不来） | 12 | 5861, 5760, 5120, 5261, 2986, 4394, 4352, 3819, 1670, 622 |
| 7 | Feature and device support / 功能与设备支持请求 | 11 | 5858, 5729, 5705, 5697, 5239, 61, 28, 514, 1453, 400 |
| 8 | System freeze, respring, memory / 系统卡死、重启与内存压力 | 9 | 5581, 5505, 5448, 5452, 4569, 4621, 3870, 3715, 472 |
| 9 | Apple account, App Store, install / Apple 账号、App Store 与安装 | 8 | 5823, 5722, 5670, 5284, 2377, 2454, 4164, 859 |
| 10 | Audio and camera / 音频与相机 | 8 | 5526, 5479, 5435, 5267, 4801, 4497, 4426, 1006 |
| 11 | Input, gestures, layout / 输入、手势与布局 | 4 | 5727, 5454, 5300, 87 |
| 12 | Network connectivity / 网络连接 | 3 | 5538, 4408, 210 |
| 13 | iPadOS | 3 | 5241, 4769, 4420 |

## Theme by theme / 逐主题

### 1. GPU rendering (45) / GPU 渲染（45 条）

**EN.** The largest bucket, and unusually well diagnosed: most reports name the SoC and driver (Adreno 750/830/840, Mali-G57/G615/G710/G720/G925, Xclipse 540/940, PowerVR, Turnip vs stock) and converge on the same failure surface — pipeline creation refused (`DualSourceBlending`, `StageStoresAndAtomics`, `MTLAIR BadMagic`), `100% rt-imports-refused`, `gpu-probe` showing 0 pipelines, or `libgpuhost.so` failing to link. Symptoms: black rectangles, flicker, rainbow/red glitches, white or tinted home-screen icons, broken Liquid Glass, black status bar and bottom letterboxing (5873, 5859, 5821, 5709, 5662, 5541, 5302, 4620, 4157, 5044).

**中文.** 数量最多，而且诊断质量偏高：多数直接给出 SoC 与驱动（Adreno 750/830/840、Mali-G57/G615/G710/G720/G925、Xclipse 540/940、PowerVR、Turnip 与官方驱动对比），并指向同一个故障面——管线创建被拒（`DualSourceBlending`、`StageStoresAndAtomics`、`MTLAIR BadMagic`）、`rt-imports 100% refused`、`gpu-probe` 显示 0 个管线、`libgpuhost.so` 链接失败。表现为黑方块、闪屏、红/彩虹条纹、主屏图标发白或褪色、液态玻璃异常、状态栏与底部黑边（5873、5859、5821、5709、5662、5541、5302、4620、4157、5044）。

### 2. Performance, frame drops and heat (32) / 性能、掉帧与发热（32 条）

**EN.** Half the reports are quantified frame-time analysis (4803, 4630, 3672), half are plain "cpu usage abnormal, severe heat" (5800) or "too laggy" (4959). Common shape: a wide gap between the UI thread budget and rasterisation cost, plus heat while a macOS guest runs (5869, 4989, 5468). Several compare against an earlier build (4637, 5487, 3862).

**中文.** 一半是带量化的帧时间分析（4803、4630、3672），一半是「cpu 占用异常 发热严重」（5800）「太卡了」（4959）。共性是 UI 线程预算与光栅化开销的落差，以及跑 macOS 时手机发烫、画面持续掉帧（5869、4989、5468）。多条明确表示同一台机器在旧版本上是流畅的（4637、5487、3862）。

### 3. macOS subsystem (30) / macOS 子系统（30 条）

**EN.** Big enough to stand alone, in three groups: rendering inside macOS guests (5688 Safari tab bar, 5453 black rectangles on Galaxy Tab S11 Ultra, 4340, 4721, 5271); missing kernel-facing features (5641 `chroot(2)` returns `ENOSYS` so `sshd` cannot start, 5390 fixed mapping at `0x7ffe0000` fails during Wine init); and misbehaving system services (5391 Office `.pkg` fails with `PKInstallErrorDomain 112`, 5394 WindowServer crashes when the IOSurface table fills, 5075/5074/5070 `cfprefsd`/`securityd`/Spotlight log spam).

**中文.** 足够独立成一个方向，可分三组：macOS 客机内的渲染问题（5688 Safari 标签栏、5453 Galaxy Tab S11 Ultra 窗口边缘黑块、4340、4721、5271）；内核能力缺失（5641 `chroot(2)` 返回 `ENOSYS` 导致 `sshd` 起不来，5390 Wine 初始化时 `0x7ffe0000` 固定映射失败）；系统服务异常（5391 Office `.pkg` 报 `PKInstallErrorDomain 112`，5394 IOSurface 表满导致 WindowServer 反复崩溃，5075/5074/5070 的 `cfprefsd`/`securityd`/Spotlight 日志刷屏）。

### 4. Single-app crash (25) / 单个 App 崩溃（25 条）

**EN.** Games and messengers dominate: GTA: San Andreas (5561), Sky (5567), Dragon Nest (5302), Brawl Stars private servers (4389), Subway Surfers (4369), 部落冲突 (5486), Duolingo (5734), Instagram/TikTok/WhatsApp (5272), 微信 (3573). Several come with a clean abort reason, which makes them the cheapest to fix.

**中文.** 集中在游戏与即时通讯：GTA: San Andreas（5561）、光·遇（5567）、Dragon Nest（5302）、Brawl Stars 私服（4389）、Subway Surfers（4369）、部落冲突（5486）、多邻国（5734）、Instagram/TikTok/WhatsApp（5272）、微信（3573）。不少附了明确的 abort 原因，是最容易先修的一批。

### 5. Insufficient information (16) / 信息不足（16 条）

**EN.** Titles like "Not working" (5847), "Home vieuw" (5651), "Honor 400 lite" (5675), "Gading not working" (5573), "All" (2379), "Its log is files/ikernel.log" (2408) carry no symptom, no version and no log; heavily overlapping with the 22 `triage:needs-info` issues.

**中文.** 标题里既没有症状也没有版本：「Not working」（5847）、「Home vieuw」（5651）、「Honor 400 lite」（5675）、「Gading not working」（5573）、「All」（2379）、「Its log is files/ikernel.log」（2408），与 22 条 `triage:needs-info` 高度重叠。

### 6. Boot failure (12) / 启动失败（12 条）

**EN.** "iOS did not start" in several spellings (3819, 4352, 4394, 1670, 2630), stuck at the Apple logo on PowerVR (2986), firmware preparation failing (5861), startup cancelled by the GPU watchdog with `libpenguin.so` missing (5760), 3137 s waiting for the desktop-ready signal (5120), and "一启动就卡住了" (5261).

**中文.** 多种拼写的「iOS did not start」（3819、4352、4394、1670、2630）、PowerVR 上卡在苹果 logo（2986）、准备固件阶段失败（5861）、GPU 看门狗中断启动且 `libpenguin.so` 缺失（5760）、等了 3137 秒还没收到桌面就绪信号（5120）、以及「一启动就卡住了」（5261）。

### 7. Feature and device-support requests (11) / 功能与设备支持请求（11 条）

**EN.** CarPlay and Bluetooth (5858, 5729), location services (5705, 5697), torch from the lock screen (5239), Wi-Fi/Bluetooth availability (1453, 400), and new silicon: 7gen4 (61), Mali GPU (28), Adreno 810/730 driver notes (514, 258).

**中文.** CarPlay 与蓝牙（5858、5729）、定位服务（5705、5697）、锁屏手电筒（5239）、Wi‑Fi/蓝牙可用性（1453、400），以及新硬件支持：7gen4（61）、Mali GPU（28）、Adreno 810/730 驱动现状（514、258）。

### 8. System freeze, respring and memory (9) / 系统卡死、重启与内存（9 条）

**EN.** Host-wide, not app-level: 22 minutes of a dead phone (4569), frequent freezes on Snapdragon 8 Elite Gen 5 (5505), app open/close freezes on Adreno 825 (5448), a respring after auto-restart leaves rendering broken (4621), a suspected System-driver leak (5581), and `thread_get_state` spam at 92 % of `ikernel.log` with aggressive jetsam on Xiaomi 15 Ultra (3870).

**中文.** 均为整机级而非单 App 级：整台手机死机 22 分钟（4569）、骁龙 8 系新平台频繁卡死（5505）、Adreno 825 上开关 App 冻结（5448）、自动重启后渲染错乱（4621）、疑似 System 驱动内存泄漏（5581）、`thread_get_state` 日志占 `ikernel.log` 92% 且 jetsam 激进（3870）。

### 9. Apple account, App Store and installation (8) / Apple 账号、App Store 与安装（8 条）

**EN.** `ICLOUD_UNSUPPORTED_DEVICE` after 2FA (5670), "Verification Failed – An unknown error occurred" (2377), App Store failing to update but succeeding after reinstall (5823), the store home page looping reloads (5722), a freeze right after install completes (5284), an installed app that refuses to launch (2454), SideStore not opening (4164), and "Fix appstore please" (859).

**中文.** 2FA 后报 `ICLOUD_UNSUPPORTED_DEVICE`（5670）、登录提示「Verification Failed – An unknown error occurred」（2377）、App Store 无法更新但删除重装可以（5823）、商店首页反复重载（5722）、安装完成后画面冻结（5284）、装好后 App 打不开（2454）、SideStore 无法打开（4164）、以及「Fix appstore please」（859）。

### 10. Audio and camera (8) / 音频与相机（8 条）

**EN.** Bluetooth headphone playback (5526), crackle during video playback (5267), VoiceOver crackling from AudioTrack start/stop churn (4497), Safari/YouTube looping reloads (5479), Siri language pack failing so Maps has no voice (4801), an unelaborated camera bug (4426), and online streams failing to load (1006).

**中文.** 蓝牙耳机播放异常（5526）、视频播放轻微破音（5267）、VoiceOver 因 AudioTrack 反复启停而爆音（4497）、Safari 播 YouTube 时页面自我重载（5479）、Siri 语言包下载失败导致地图无语音（4801）、无细节的相机 bug（4426）、在线音视频流加载失败（1006）。

### 11. Input, gestures and layout (4) / 输入、手势与布局（4 条）

**EN.** Mouse input not reaching the iOS window (5727), keyboard layout mutating mid-session (5454), status bar conflicting with the security zone (5300), and edge-swipe gestures never arriving (87, which also reports a 60 s stall per frame in Settings → About).

**中文.** 鼠标在 iOS 窗口内无响应（5727）、键盘布局中途突变（5454）、状态栏与安全区冲突（5300）、边缘滑动手势传不到 iOS 且「关于本机」每帧卡 60 秒（87）。

### 12. Network connectivity (3) / 网络连接（3 条）

**EN.** 5G data working everywhere except online apps (5538), only Safari having connectivity (4408), and `getaddrinfo` failing inside the guest while `NSURLSession` still works (210).

**中文.** 5G 流量下只有联网类 App 不通（5538）、除 Safari 外全部无网络（4408）、客机内 `getaddrinfo` 失败而 `NSURLSession` 正常（210）。

### 13. iPadOS (3)

**EN.** Icon GPU flatten failing on Mali-G2-Ultra-NX with Liquid Glass snapshot/rounding artefacts (5241), auto-rotation broken with a full black screen in portrait (4769), and iPadOS not starting at all (4420).

**中文.** Mali-G2-Ultra-NX 上图标 GPU flatten 失败、液态玻璃快照与圆角异常（5241）；自动旋转失效、竖屏启动全黑（4769）；iPadOS 完全起不来（4420）。

## Observations / 观察到什么

1. **EN.** More than one in five open issues is a GPU problem, and they describe the same failure surface — pipeline refusals and wholesale import rejection, not a vague "looks wrong" (45 of 206, 22 %).
   **中文.** 五条里就有一条以上是 GPU 问题，而且描述的是同一个故障面——管线被拒、导入被整体拒绝，而不是笼统的「画面不对」（45/206，22%）。

2. **EN.** macOS guests are the second front: 30 issues (15 %), and not all graphics — `chroot` missing, address mapping failing under Wine, `.pkg` postinstall failing, WindowServer dying when IOSurface fills.
   **中文.** macOS 是第二条主线：30 条（15%），并且不全是画面问题——`chroot` 缺失、Wine 固定映射失败、`.pkg` 后置脚本失败、IOSurface 表满把 WindowServer 拖崩。

3. **EN.** 0.13.0 reads as a regression release: 5780, 5721, 5653, 5492, 5499 and 5505 all say an earlier build was fine on the same device.
   **中文.** 0.13.0 被用户当成回归版本：5780、5721、5653、5492、5499、5505 都以「同一台设备旧版没问题」为前提。

4. **EN.** Information quality is the main triage cost: 22 `triage:needs-info` plus 16 issues whose title carries no symptom, some with a one-word body.
   **中文.** 分诊成本主要来自信息质量：22 条 `triage:needs-info` 加上 16 条标题完全无症状的，个别正文只有一个词。

5. **EN.** Driver coverage is what users actually ask for — the `enhancement` issues are almost all "support this GPU/SoC" (61, 28, 514, 258, 16), not feature ideas.
   **中文.** 用户真正在要的是驱动覆盖——`enhancement` 类几乎全是「请支持这个 GPU/SoC」（61、28、514、258、16），而不是功能点子。

## Suggestions / 建议（按成本从低到高）

1. **EN.** Ship an issue template requiring device model, SoC, GPU driver, iDroid version (`git describe`) and whether `ikernel.log` is attached. / **中文.** 上 issue 模板，把机型、SoC、GPU 驱动、iDroid 版本（`git describe`）、是否附 `ikernel.log` 设为必填。
2. **EN.** Add one canned reply for `triage:needs-info` listing exactly those five items. / **中文.** 为 `triage:needs-info` 准备一条固定回复，把这五项列清楚。
3. **EN.** Open one GPU tracking issue grouped by SoC/driver family with a checklist and fold 5873/5821/5709/5541/5044/4146 into it. / **中文.** 建一个 GPU 总跟踪 issue，按 SoC/驱动族分组做 checklist，先把 5873、5821、5709、5541、5044、4146 收进去。
4. **EN.** Open a macOS tracking issue split by component (WindowServer, FileProvider, prefs/Spotlight, chroot/Wine, installers) linking 5394, 5075, 5641, 5390, 5391. / **中文.** 建一个 macOS 子系统跟踪 issue，按组件分（WindowServer、FileProvider、prefs/Spotlight、chroot/Wine、安装器），挂上 5394、5075、5641、5390、5391。
5. **EN.** Treat 0.12.0 → 0.13.0 as a bisect target, starting from 5780, 5499 and 5505. / **中文.** 把 0.12.0 → 0.13.0 的差异当成 bisect 目标，从 5780、5499、5505 这三条最常见的「打开就卡死」开始。

---

*Data read from the public API; every number above is a real issue in `tiann/iDroid`. If the figures are stale, re-read with `state=open`. / 数据由公开 API 读取，文中每个编号都是 `tiann/iDroid` 里真实存在的 issue；若数字已过时，用 `state=open` 重读即可。*
