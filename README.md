# tuxmend — Linux 安全管家

Windows 有电脑安全管家，Linux 没有——那就自己做一个。

**帮扎啤实现大神般操作：买了 VPS 不知道下一步干啥，tuxmend 一条龙带你走完。**
从机器拿到手开始：**初始化 → 更新补丁 → DNS → 磁盘 → 清理 → 端口/安全组 → 一键体检 → 多机巡检 → 优化 → （可选）systemd 常驻 → 完整卸载**，一个零依赖 Python 脚本搞定，不用背命令、不用到处抄教程。

> 原名 tuxguard，现改名 **tuxmend**。仓库：<https://github.com/vplkos/tuxmend>，安装后命令为 `tuxmend`，脚本文件仍为 `linux_guardian.py`。

## 长啥样

**Web 只读面板**（`tuxmend web`，浏览器里看体检结论、内存/磁盘、体检明细，每条问题带可复制的修复命令）：

![tuxmend Web 只读面板](docs/web-panel.svg)

**终端一键体检**（`tuxmend doctor`，红黄绿 + 总分 + 修复命令，只读不乱改）：

![tuxmend doctor 一键体检](docs/doctor.svg)

> 上面两张图是在一台真实机器上跑出的结果：内存吃满被标红、163 个安全更新没打、SSH 还开着密码登录——tuxmend 就是把这些平时看不见的问题摆到你面前，并告诉你下一步敲什么。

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
| `dns` | DNS 体检：nameserver 实测、100.64/10 内网 DNS 被 Tailscale 吞的坑识别；`--apply` 备份+实测+失败自动回滚 |
| `disk` | 磁盘体检：容量/inode/journal/apt/docker 占用/大目录/SMART，只报不删 |
| `doctor` | 一键体检：红黄绿结论 + 每条可复制修复命令，扎啤也能看懂 |
| `web` | Web 网页面板：浏览器里看体检/监控/巡检结果，只读，不在网页上改系统 |
| `fleet` | 多机管理：用 SSH 密钥批量巡检你自己的多台机器，一处看全部状态 |
| `ports` | 端口巡检 + 扫描：看本机监听端口、扫自己机器的开放端口，揪出不该暴露的服务 |
| `sg` | 云安全组引导：阿里云/腾讯云/华为云/AWS/Oracle 该放行什么、不该放行什么，一步步带你配 |
| `optimize` | 系统优化：swappiness/somaxconn/BBR/fstrim，只动可逆项，改前记原值，卸载时还原 |
| `service` | systemd 服务（可选）：面板常驻本机 + 每日自动体检；不装也能手动跑 |
| `uninstall` | 完整卸载：停服务、还原优化、删二进制/配置/状态/日志，并明说哪些不动 |

## 新功能说明

### `web` — 网页面板（只读）

```bash
tuxmend web
```

- 默认只监听 `127.0.0.1:8765`，即只有本机能访问，不直接暴露到公网；远程看请走 SSH 隧道或 Tailscale 等内网通道。
- 访问需 token，防止同机其他进程/用户随手打开面板。
- **只读**：只展示体检、监控、巡检结果，不提供网页上执行清理、改配置等操作。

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

- 只动四项：`vm.swappiness` 调到 10、`net.core.somaxconn` 调到 1024、内核支持时开 BBR+fq、开启 `fstrim.timer`（SSD 定期 TRIM）。
- 改前把原值记进 `/var/lib/tuxmend/state.json`，持久化写 `/etc/sysctl.d/99-tuxmend.conf`；`uninstall` 时自动还原原值、删掉持久化文件。
- CPU 调速、透明大页、fstab、内核参数大调这类因机而异、改错代价大的，**不自动动**，只在报告里说明。

### `service` — systemd 常驻（可选）

```bash
tuxmend service                        # 看状态（默认）
sudo tuxmend service install --apply   # 装：面板常驻 + 每日体检
sudo tuxmend service uninstall --apply # 只卸服务，工具本体保留
```

- **不装完全没问题**：手动跑 `doctor`/`web` 是一样的。装了就是两个单元：`tuxmend-web.service`（只读面板，只绑 `127.0.0.1:8765`，不暴露公网）+ `tuxmend-doctor.timer`（每天自动体检一次，结果 `journalctl -u tuxmend-doctor` 看）。
- 单元带硬化（`NoNewPrivileges`/`ProtectSystem=full`/`ProtectHome=read-only` 等）；已存在同名但非 tuxmend 管理的单元文件拒绝覆盖/删除。

### `uninstall` — 完整卸载

```bash
tuxmend uninstall               # 先看删什么、不动什么（dry-run）
sudo tuxmend uninstall --apply  # 真卸载（保留 fleet 配置加 --keep-config）
```

- 删：systemd 单元（先停用）、optimize 的 sysctl 文件并**还原运行时原值**、停用 optimize 开的 fstrim、`/usr/local/bin/tuxmend`、`~/.config/tuxmend`（含 sudo 原用户那份）、`/var/lib/tuxmend`、日志。
- **不动**：`.bak-*` 备份、init 装的软件包、防火墙/DNS/时区等已生效改动、git clone 的源码目录、其他用户的配置——报告里逐条列明。
- 二进制文件里没有 tuxmend 标记、或单元不是 tuxmend 管理的，拒绝删，防误删别人的东西。权限不够的项会明确报出来，补 `sudo` 再跑一次即可。

## 安全原则

- **默认 dry-run**：`init` / `clean` 不加 `--apply` 只出计划，不动系统。
- **改配置先备份**：动 `sshd_config` 前自动生成带时间戳备份。
- **防锁死**：SSH 加固只给提示不自动改——先确认密钥能登录，再手动关密码登录。
- **面板不裸奔**：`web` 默认绑 `127.0.0.1:8765` + token，只读。
- **零依赖**：只用 Python 3 标准库，拷过去就能跑。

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
sudo tuxmend init --apply   # 真执行初始化
tuxmend update              # 看有多少安全更新（只读）
sudo tuxmend update --apply # 只装安全更新（安全门：root/磁盘/锁）
tuxmend dns                 # DNS 体检（只读）
sudo tuxmend dns --apply    # 修 DNS（备份+实测+自动回滚）
tuxmend disk                # 磁盘体检（只读，不删文件）
tuxmend web                 # 网页面板（只读，127.0.0.1:8765，token 访问）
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
