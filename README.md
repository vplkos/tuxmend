# tuxmend — Linux 安全管家

Windows 有电脑安全管家，Linux 没有——那就自己做一个。

**帮扎啤实现大神般操作：买了 VPS 不知道下一步干啥，tuxmend 一条龙带你走完。**
从机器拿到手开始：**初始化 → 更新补丁 → 网络诊断 → DNS → 磁盘 → 清理 → 端口/安全组 → 一键体检 → 多机巡检 → 优化 → （可选）systemd 常驻 → 完整卸载**，一个 Python 脚本搞定，不用背命令、不用到处抄教程。

> 原名 tuxguard，现改名 **tuxmend**。仓库：<https://github.com/vplkos/tuxmend>，安装后命令为 `tuxmend`，脚本文件仍为 `linux_guardian.py`。当前版本 **v0.8.0**（`tuxmend --version` 可查）。

## 长啥样

**Web 安全操作面板**（`tuxmend web --readonly` 只读查看；体检与概览、系统维护、性能与基础、安全防护、运维扩展五个标签页，每条问题带可复制的修复命令）：

![tuxmend Web 安全操作面板](docs/web-panel.svg)

**终端一键体检**（`tuxmend doctor`，综合健康分 + 安全审计分 + 红黄绿明细 + 修复命令，只读不乱改）：

![tuxmend doctor 一键体检](docs/doctor.svg)

> 上面两张图是 v0.8.0 在一台真实机器上跑出的结果（主机名和 DNS 地址已打码）：内存吃满被标红、165 个安全更新没打、SSH 还开着密码登录——tuxmend 就是把这些平时看不见的问题摆到你面前，并告诉你下一步敲什么。

---

## ⚠️ 重要声明（先看完再用）

- **不是杀毒软件**：tuxmend 是初始化、巡检和加固辅助工具，不查杀病毒木马，不能替代杀毒/EDR、备份和正规运维。
- **不保证绝对安全**：巡检通过、评分好看，只代表已检查项没发现明显问题，不代表机器不会被入侵。安全没有银弹。
- **默认 dry-run**：`init` / `clean` 等会改系统的命令，不加 `--apply` 只出计划、不动系统。先看懂计划，再决定要不要执行。
- **改前备份**：涉及配置修改时先自动备份（带时间戳），但你自己仍应另行备份重要数据和配置；执行前确认有控制台/VNC 等兜底入口，防把自己锁在门外。
- **扫描仅限自有机器**：`ports` 端口扫描只能扫你自己拥有或已获明确授权的机器，禁止扫描他人系统。乱扫的法律后果自己承担。
- **云安全组责任在用户**：`sg` 只给阿里云/腾讯云/华为云/AWS/Oracle 的安全组配置引导，不替你登录云控制台、不替你改规则。放行哪些端口、放给谁，最终由你确认，后果由你承担——尤其别把 SSH/MySQL/Redis 等端口对 `0.0.0.0/0` 全网放行。
- **数据只在本机、不上传**：巡检结果、面板数据、`fleet` 配置都只存在本机，不上传到任何服务器。`fleet` 仅通过你自己的 SSH 密钥连接你自己的机器。
- **开源 MIT、无担保**：本项目以 MIT 协议开源，按「现状」提供，不提供任何明示或默示担保。因使用本工具造成的锁死、数据丢失、服务中断等损失，作者不承担责任。

---

## 功能

| 命令 | 干什么 |
|---|---|
| `init` | 新机初始化计划：更新系统、装基础工具（curl/vim/htop/git/防火墙/fail2ban）、时区、NTP、防火墙放行 SSH、SSH 加固提示 |
| `clean` | 清理：包管理器缓存、7 天前 systemd 日志、无用依赖，先算能回收多少 |
| `monitor` | 监控快照：负载、内存、磁盘、监听端口、失败服务、SSH 登录失败次数、待更新包 |
| `audit` | 安全巡检评分：SSH root/密码登录、防火墙、fail2ban、自动更新、磁盘水位 |
| `check` | monitor + audit 一把梭 |
| `update` | 更新补丁：待更新/安全更新/需重启/锁/磁盘检查；`--apply` 只装安全更新，安全门不过就拒绝，永不自动重启 |
| `net` | 只读网络诊断，核对路由、网关、系统解析、公网连接、本机监听及域名证书 |
| `dns` | DNS 体检：nameserver 实测、100.64/10 内网 DNS 被 Tailscale 吞的坑识别；`--apply` 备份+实测+失败自动回滚 |
| `disk` | 磁盘体检：容量/inode/journal/apt/docker 占用/大目录/SMART，只报不删 |
| `doctor` | 一键体检：红黄绿结论 + 每条可复制修复命令，扎啤也能看懂 |
| `web` | 前台面板支持操作，加 `--readonly` 只读。systemd 常驻面板固定只读 |
| `fleet` | 多机管理：用 SSH 密钥批量巡检你自己的多台机器，一处看全部状态 |
| `ports` | 端口巡检 + 扫描：看本机监听端口、扫自己机器的开放端口，揪出不该暴露的服务 |
| `sg` | 云安全组引导：阿里云/腾讯云/华为云/AWS/Oracle 该放行什么、不该放行什么，一步步带你配 |
| `optimize` | 系统优化：swappiness/somaxconn/BBR/fstrim，只动可逆项，改前记原值，卸载时还原 |
| `service` | systemd 服务（可选）：面板常驻本机 + 每日自动体检；不装也能手动跑 |
| `uninstall` | 完整卸载：停服务、还原优化、删二进制/配置/状态/日志，并明说哪些不动 |

## 新功能说明

### `net` — 网络与域名诊断

```bash
tuxmend net check
tuxmend net check --ports 22,80,443,8000-8010 --timeout 8 --json
tuxmend net domain example.com https://example.org http://example.net
tuxmend net domain example.com --warn-days 45 --json
# 下面两个示例仅用于自己拥有或获明确授权的服务
tuxmend net domain https://example.com:8443 --i-own-it
tuxmend net domain 'http://[::1]:8080' --i-own-it
```

- `net` 等同于 `net check`。无需 root，也不修改配置。它会对默认网关发起 ping，使用系统解析器，直连阿里和腾讯公共 DNS、Cloudflare 等固定地址的 TCP 443 或 53，并检查百度和 Cloudflare 的 HTTPS。测试会产生网络流量，目标可看到来源地址。代理变量只显示名称。
- `--ports` 指定要核对的**本机 TCP 监听**，最多 2048 个。省略时只核对从 sshd、当前 SSH 会话或活跃 systemd socket 识别出的端口。普通用户可能看不到进程名。缺少 ss 时回退到 /proc 的 TCP 表，表不可读时会提示检查不完整。
- `net domain` 一次接受 1 至 10 个域名、IP 或 HTTP(S) URL。默认只连接公网标准端口。HTTP 默认 80，HTTPS 默认 443。裸目标默认 HTTPS，显式指定 80 或 8080 的裸目标按 HTTP 处理。`--port` 对整批生效，不能与内嵌端口冲突。所有端口范围均为 1 至 65535。IPv6 带端口须写成 `[地址]:端口`。
- 非公网地址（包括回环、内网、链路本地和特殊用途地址）或协议的非标准端口需 `--i-own-it`。该授权适用于整批目标。每个解析地址均单独检查，包括 IPv4 映射的 IPv6。混合结果中跳过未授权地址，每个地址族最多连接 3 个合规地址。固定 HTTPS 站点也执行公网限制。
- 连接使用检查过的 IP，TLS 用原主机名校验。只请求 `HEAD /`，忽略 URL 路径和查询，不跟随重定向。证书剩余不足 7 天标红，不足 30 天标黄，黄灯阈值可通过 `--warn-days` 调整，最小为 7。校验失败后的第二次握手只补充未验证的有效期，不能证明证书可信。
- `--timeout` 为整批共享的探测预算，默认 3 秒，可设为 0.5 至 15 秒。超时会保留已完成的结果。检测结果仅代表本次直连观察，HTTP 4xx 也能说明服务有响应。
- `--json` 始终输出含 `action`、`results`、`error` 和 `exit_code` 的对象。`results` 始终是数组，综合诊断和单目标各占一项。退出码 0 表示没有红灯（可能有警告），1 表示至少一项红灯，2 表示输入或授权参数错误，此时数组为空。解析后才发现全部地址受限时，该目标标红。

### `web` — 网页面板

```bash
tuxmend web --readonly       # 只查看体检、监控和巡检结果
sudo tuxmend web --port 8766 # 临时开启可操作的前台面板，避开常驻端口
```

- 默认监听 `127.0.0.1:8765`。远程访问建议走 SSH 隧道，例如在本地运行 `ssh -N -L 8765:127.0.0.1:8765 user@server`。前台模式默认允许写操作，用完按 Ctrl-C 停止。
- 访问需要 token。非交互启动时日志中只显示无凭据地址。需要查看自动保存的凭据时，用相同身份在可信终端运行 `tuxmend web --show-token`。避免用 `--token` 把凭据暴露在进程参数中。
- 非回环监听必须显式加 `--allow-remote`，例如 `tuxmend web --readonly --host 192.168.1.10 --allow-remote`。面板使用明文 HTTP，请限制到可信网络。通配监听也只接受 IP 地址或 `localhost` 作为 Host，IPv6 地址须加方括号。HTTPS 反代需校验外部域名并将上游 Host 设为后端地址。保留外部域名会收到 403，写请求还要求 Origin 与 Host 同源，建议写操作走 SSH 隧道。

### `fleet` — 多机管理

```bash
tuxmend fleet
```

- 通过 **SSH 密钥**连接你的多台机器，批量跑巡检、汇总结果，机器多了不用一台台登。
- 配置文件：`~/.config/tuxmend/fleet.json`，机器清单和连接信息只存在本机，不上传。
- 只管你自己的机器；密钥请妥善保管，配置文件别外传。

### `ports` — 端口巡检 + 扫描

```bash
tuxmend ports
```

- 巡检本机监听端口：哪个进程在听、听在哪个地址，是不是不小心绑了 `0.0.0.0` 对外暴露。
- 可扫描**自己机器**的开放端口，核对实际暴露面和预期是否一致。
- **只扫自己拥有或已获授权的机器**，见上方声明。

### `sg` — 云安全组引导

```bash
tuxmend sg
```

- 覆盖阿里云、腾讯云、华为云、AWS、Oracle：买完 VPS 安全组该怎么配、SSH/Web 端口怎么放行、数据库等敏感端口为什么不能全网放行。
- 只做引导和检查清单，不登录你的云账号、不代改规则；最终配置由你在云控制台确认。

### `optimize` — 系统优化（只动可逆项）

```bash
tuxmend optimize              # 先看建议（dry-run）
sudo tuxmend optimize --apply # 真执行
```

- 可优化项包括 `vm.swappiness`、`net.core.somaxconn`、BBR+fq、`fstrim.timer` 和小内存机器的 swap。
- 改前把原值记进 `/var/lib/tuxmend/state.json`，sysctl 持久化写入 `/etc/sysctl.d/99-tuxmend.conf`。卸载时自动还原原值、删除持久化文件。
- `swap create` 和 `optimize` 支持 256M 至 64G，要求目标文件系统创建后至少剩余 1G。新文件权限为 0600，启用后写入带标记的 fstab 行。若 swapoff 失败，请先检查可用内存和活动 swap，解决问题后再重试。

### `service` — systemd 常驻（可选）

```bash
tuxmend service                        # 看状态（默认）
sudo tuxmend service install --apply   # 装：面板常驻 + 每日体检
sudo tuxmend service uninstall --apply # 只卸服务，工具本体保留
```

- 常驻面板固定使用 `--readonly`，仅监听 `127.0.0.1:8765`。所有 POST 请求均被拒绝。旧版面板中的更新、清理等操作请改在终端执行，或临时启动前台操作面板。每日体检由 `tuxmend-doctor.timer` 触发，结果可用 `journalctl -u tuxmend-doctor` 查看。
- **从旧版升级**时，替换已安装的程序后，重新运行 `sudo tuxmend service install --apply`。此命令会更新托管单元并重启已有面板，连接会短暂中断。用 `systemctl status tuxmend-web.service` 确认服务处于 active 状态且运行命令包含 `--readonly`。只替换程序文件不会切换已有进程。
- 单元带硬化（`NoNewPrivileges`/`ProtectSystem=full`/`ProtectHome=read-only` 等）；已存在同名但非 tuxmend 管理的单元文件拒绝覆盖/删除。

### `uninstall` — 完整卸载

```bash
tuxmend uninstall               # 先看删什么、不动什么（dry-run）
sudo tuxmend uninstall --apply  # 真卸载（保留 fleet 配置加 --keep-config）
```

- `service uninstall` 保留自动更新。完整卸载会停用并清理托管的 `tuxmend-update.timer` 和 `tuxmend-update.service`，保留系统配置 `/etc/apt/apt.conf.d/20auto-upgrades`。若更新任务仍在运行，等待任务结束后重试。
- 删：systemd 单元（先停用）、optimize 的 sysctl 文件并**还原运行时原值**、停用 optimize 开的 fstrim、`/usr/local/bin/tuxmend`、`~/.config/tuxmend`（含 sudo 原用户那份）、`/var/lib/tuxmend`、日志。
- **不动**：`.bak-*` 备份、init 装的软件包、防火墙/DNS/时区等已生效改动、git clone 的源码目录、其他用户的配置——报告里逐条列明。
- 二进制文件里没有 tuxmend 标记、或单元不是 tuxmend 管理的，拒绝删，防误删别人的东西。权限不够的项会明确报出来，补 `sudo` 再跑一次即可。

## 安全原则

- **默认 dry-run**：`init` / `clean` 不加 `--apply` 只出计划，不动系统。
- **改配置先备份**：动 `sshd_config` 前自动生成带时间戳备份。
- **防锁死**：SSH 加固只给提示不自动改——先确认密钥能登录，再手动关密码登录。
- **面板访问**默认要求 token，绑定 `127.0.0.1:8765`，常驻服务固定只读。
- **运行环境**：只读巡检使用 Python 3 标准库。Debian 和 Ubuntu 安装安全更新另需系统的 `python3-apt`。

## 安装

```bash
git clone https://github.com/vplkos/tuxmend.git
cd tuxmend
sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend
```

或直接跑：`python3 linux_guardian.py check`

## 用法

```bash
tuxmend doctor              # 一键体检，先跑这个
tuxmend check               # 监控 + 安全巡检
tuxmend monitor --json      # JSON 输出，接自己的监控/告警
tuxmend audit               # 只看安全评分
tuxmend clean               # 看能清多少（dry-run）
sudo tuxmend clean --apply  # 真清理
tuxmend init                # 新机初始化计划（dry-run）
sudo tuxmend init --apply   # 初始化，防火墙默认只新增确认过的 SSH 放行规则
sudo tuxmend init --allow-port 443/tcp --allow-port 53/udp --apply  # 显式增加业务规则
tuxmend update              # 看有多少安全更新（只读）
sudo tuxmend update --apply # 只装安全更新（安全门：root/磁盘/锁）
tuxmend net check           # 只读网络诊断
tuxmend net domain example.com  # 解析、连接、证书和 HTTP 状态
tuxmend dns                 # DNS 体检（只读）
sudo tuxmend dns --apply    # 修 DNS（备份+实测+自动回滚）
tuxmend disk                # 磁盘体检（只读，不删文件）
tuxmend web --readonly      # 网页面板（只读，127.0.0.1:8765，token 访问）
tuxmend fleet               # 多机巡检（SSH 密钥，配置 ~/.config/tuxmend/fleet.json）
tuxmend ports               # 端口巡检/扫描（只扫自己机器）
tuxmend sg                  # 云安全组引导（阿里云/腾讯云/华为云/AWS/Oracle）
tuxmend optimize            # 系统优化建议（dry-run，只动可逆项）
sudo tuxmend optimize --apply
tuxmend service             # systemd 服务状态（可选常驻）
sudo tuxmend service install --apply
tuxmend uninstall           # 完整卸载计划（dry-run）
sudo tuxmend uninstall --apply
```

### 初始化和更新注意事项

- 初始化前请核对 `sudo tuxmend init` 列出的监听候选和实际放行规则。只有确认过的 SSH 端口会自动新增放行规则。其他监听仅列为候选，启用防火墙后现有业务可能被阻断。请为每条业务规则重复指定 `--allow-port 端口/tcp` 或 `--allow-port 端口/udp`，并核对云安全组。无法确认 SSH 端口或 firewalld 区域时会停止。
- APT 默认只安装安全更新。仅安全模式要求已安装系统软件包 `python3-apt`，且 `apt-config dump` 中有可识别的当前发行版安全源。刷新索引后会核验候选版本、来源和依赖，同一版本来自多个不同性质的归档时也会拒绝安装。配置无法读取或刷新失败时会停止。全量更新需要明确指定 `sudo tuxmend update --all --apply`。
- `sudo tuxmend update --auto on --apply` 关闭 APT 独立无人值守安装，改由 systemd 的 `tuxmend-update.timer` 每天执行同样的 `update --apply`。
- `mirror test` 和 `mirror set` 支持 Debian、Ubuntu、Rocky Linux 和 AlmaLinux。YUM 换源会在对应段内注释保存原始配置，切回 `mirror set official --apply` 时用它恢复，请保留这些注释。

买了新 VPS 的一条龙顺序：`sg` 配安全组 → `init` 初始化 → `update` 打补丁 → `dns` / `disk` / `ports` 逐项体检 → `doctor` 看结论 → 机器多了上 `fleet` + `web` 统一看。

定时巡检示例（每天 9 点把报告追加到日志）：

```cron
0 9 * * * /usr/local/bin/tuxmend check >> /var/log/tuxmend.log 2>&1
```

## 支持

Debian/Ubuntu（apt）、RHEL/CentOS/Rocky（dnf/yum）、Arch（pacman）；
防火墙识别 ufw / firewalld / nftables / iptables。

## 路线图

- [ ] 告警推送（Webhook / Telegram / 企业微信）
- [ ] 登录地异常检测、异地登录提醒
- [x] 更新补丁 / DNS / 磁盘 / doctor 一键体检
- [x] optimize 系统优化（可逆）/ service systemd 可选常驻 / uninstall 完整卸载
- [ ] 开机自启服务清单与禁用建议
- [x] Web 面板（只读）
- [x] fleet 多机管理 / ports 端口巡检与扫描 / sg 云安全组引导

## License

MIT。按「现状」提供，无任何担保，详见上方重要声明。
