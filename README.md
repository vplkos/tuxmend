# tuxmend — Linux 安全管家

简体中文 | [English](README_EN.md)

[![Python 3](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-2ea44f)](#安全原则)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Distros](https://img.shields.io/badge/distros-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Arch-orange)](#支持)

Windows 有电脑安全管家，Linux 没有——那就自己做一个。

**买了 VPS 却不知道下一步干什么？`tuxmend doctor` 先把机器上平时看不见的问题摊开，并告诉你下一步敲什么。**
一个零依赖 Python 脚本，从新机初始化、打补丁、DNS/磁盘/端口体检，到只读网页面板和多机巡检，不用背命令、不用到处抄教程。

> 原名 tuxguard，现改名 **tuxmend**。仓库：<https://github.com/vplkos/tuxmend>。安装后命令是 `tuxmend`，脚本文件仍是 `linux_guardian.py`。当前版本 **0.4.1**。

## 快速上手

新机器上 1 分钟就能跑起来。先体检，再决定要不要改系统：

```bash
git clone https://github.com/vplkos/tuxmend.git
cd tuxmend
python3 linux_guardian.py doctor
```

想装成系统命令：

```bash
sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend
tuxmend doctor
```

`doctor` 只读，不改任何配置。看懂结论后，再按提示决定要不要 `sudo tuxmend init --apply` 这类写操作。

## 长啥样

**Web 只读面板**（`tuxmend web`，浏览器里看体检结论、内存/磁盘、体检明细，每条问题带可复制的修复命令）：

![tuxmend Web 只读面板](docs/web-panel.svg)

**终端一键体检**（`tuxmend doctor`，红黄绿 + 总分 + 修复命令，只读不乱改）：

![tuxmend doctor 一键体检](docs/doctor.svg)

> 上面两张图是在一台真实机器上跑出的结果：内存吃满被标红、163 个安全更新没打、SSH 还开着密码登录——tuxmend 就是把这些平时看不见的问题摆到你面前，并告诉你下一步敲什么。

---

## 重要声明（先看完再用）

- **不是杀毒软件**：tuxmend 是初始化、巡检和加固辅助工具，不查杀病毒木马，不能替代杀毒/EDR、备份和正规运维。
- **不保证绝对安全**：巡检通过、评分好看，只代表已检查项没发现明显问题，不代表机器不会被入侵。安全没有银弹。
- **默认 dry-run**：`init` / `clean` / `update` / `dns` / `optimize` / `service` / `uninstall` 等会改系统的命令，不加 `--apply` 只出计划、不动系统。先看懂计划，再决定要不要执行。
- **改前备份**：涉及配置修改时先自动备份（带时间戳），但你自己仍应另行备份重要数据和配置；执行前确认有控制台/VNC 等兜底入口，防把自己锁在门外。
- **扫描仅限自有机器**：`ports --scan` 只能扫你自己拥有或已获明确授权的机器，禁止扫描他人系统。乱扫的法律后果自己承担。
- **云安全组责任在用户**：`sg` 只给阿里云/腾讯云/华为云/AWS/Oracle 的安全组配置引导，不替你登录云控制台、不替你改规则。放行哪些端口、放给谁，最终由你确认，后果由你承担——尤其别把 SSH/MySQL/Redis 等端口对 `0.0.0.0/0` 全网放行。
- **数据只在本机、不上传**：巡检结果、面板数据、`fleet` 配置都只存在本机，不上传到任何服务器。`fleet` 仅通过你自己的 SSH 密钥连接你自己的机器。
- **开源 MIT、无担保**：本项目以 MIT 协议开源，按「现状」提供，不提供任何明示或默示担保。因使用本工具造成的锁死、数据丢失、服务中断等损失，作者不承担责任。

---

## 命令总览

所有子命令都接受 `--json`（`web` 除外：它启动网页面板，不走 JSON 打印）。会改系统的命令默认 dry-run，必须显式加 `--apply`。

| 命令 | 干什么 | 常用参数 |
|---|---|---|
| `init` | 新机初始化计划：更新软件源、走 `update` 安全门、装基础工具、时区、NTP、防火墙放行 SSH、SSH 加固提示 | `--apply` `--json` |
| `clean` | 清理包管理器缓存，并把 systemd 日志 vacuum 到 7 天；先估算可回收空间 | `--apply` `--json` |
| `monitor` | 监控快照：负载、内存、磁盘、监听端口、失败服务、SSH 登录失败次数、待更新包 | `--json` |
| `audit` | 安全巡检评分：SSH root/密码登录、防火墙、fail2ban、自动更新、磁盘水位 | `--json` |
| `check` | `monitor` + `audit` | `--json` |
| `update` | 看待更新/安全更新/是否需重启/锁/磁盘；`--apply` 只装安全更新，安全门不过就拒绝，**永不自动重启** | `--apply` `--json` |
| `dns` | DNS 体检：nameserver 实测、识别 100.64/10 内网 DNS 被 Tailscale 吞掉的坑 | `--apply` `--servers` `--json` |
| `disk` | 磁盘体检：容量/inode/journal/apt/docker 占用/大目录/SMART，只报不删 | `--json` |
| `doctor` | 一键体检：红黄绿结论 + 每条可复制修复命令 | `--json` |
| `web` | 只读网页面板，默认 `127.0.0.1:8765`，必须带 token | `--host` `--port` `--token` |
| `fleet` | 用 SSH 密钥批量巡检你自己的多台机器 | `list`/`add`/`remove`/`check`，`--name` `--host` `--user` `--port` `--identity` `--config` `--json` |
| `ports` | 本机监听端口巡检；可选扫描自己机器的开放端口 | `--scan` `--ports` `--i-own-it` `--json` |
| `sg` | 云安全组引导；不带 `--port` 时只打印通用原则 | `--provider` `--port` `--proto` `--source` `--json` |
| `optimize` | 系统优化：swappiness / somaxconn / BBR / fstrim，只动可逆项 | `--apply` `--json` |
| `service` | 可选 systemd 常驻：本机只读面板 + 每日体检 | `install`/`status`/`uninstall`，`--apply` `--json` |
| `uninstall` | 完整卸载：停服务、还原优化、删本工具自己的文件，并写明哪些不动 | `--apply` `--keep-config` `--json` |

## 新机一条龙

买了新 VPS，建议按这个顺序走，每一步先看计划再动手：

1. `tuxmend sg` 先看安全组原则；要开具体端口再用 `tuxmend sg --provider tencent --port 22 --source <你的公网IP>`
2. `tuxmend init` 看初始化计划，确认后 `sudo tuxmend init --apply`
3. `tuxmend update` 看补丁；确认后 `sudo tuxmend update --apply`（只装安全更新，不会自动重启）
4. `tuxmend dns` / `tuxmend disk` / `tuxmend ports` 逐项体检
5. `tuxmend doctor` 看总评和下一步命令
6. 机器多了再用 `tuxmend fleet` + `tuxmend web`

## 命令说明

### `init` — 新机初始化

```bash
tuxmend init
sudo tuxmend init --apply
```

- Debian/Ubuntu：`apt-get update`，再走 `tuxmend update --apply` 安全门，然后安装 `curl wget vim htop git ufw fail2ban unattended-upgrades`。
- RHEL/CentOS/Rocky：走 `update` 安全门，安装 `curl wget vim htop git firewalld fail2ban`。
- Arch：不自动 `pacman -Syu`（防半升级），只提示你手动升级和装包。
- 时区设为 `Asia/Shanghai`，并打开 NTP。
- 防火墙：apt 系会在装完 `ufw` 后再放行实际 SSH 端口并启用；dnf/yum 系对 `firewalld` 做同样的事先放行。确认不了 SSH 端口就拒绝启用，防锁死。
- SSH 加固只备份 `sshd_config`，**不自动关密码登录**。先确认密钥能登录，再自己改。

### `clean` — 清理缓存和旧日志

```bash
tuxmend clean
sudo tuxmend clean --apply
```

- 会做的：`apt-get clean` 或 `dnf/yum clean all`，以及 `journalctl --vacuum-time=7d`。
- **不会**自动 `autoremove`（防误卸），想卸先自己跑 `apt-get -s autoremove` 看清单。
- **不会**清理 `~/.cache`（里面常有应用数据）。
- `--apply` 需要 root。

### `update` — 安全更新

```bash
tuxmend update
sudo tuxmend update --apply
```

- 默认只读：待更新数、安全更新数、是否需重启、包管理锁、根分区和 `/boot` 剩余空间。
- `--apply` 安全门：必须 root、磁盘够用、没有包管理器在跑。
- apt：先 `apt-get update`，再跑 `unattended-upgrade`。没装 `unattended-upgrades`、配置了自动重启、或 Allowed-Origins 含非安全源，都会拒绝。
- dnf/yum：`upgrade --security -y`。
- Arch/pacman：**永不自动升级**，只提示你手动 `pacman -Syu`。
- **永不自动重启**。装完如果需要重启，由你挑业务低峰自己重启。

### `dns` — DNS 体检和修复

```bash
tuxmend dns
sudo tuxmend dns --apply
sudo tuxmend dns --apply --servers 223.5.5.5,119.29.29.29
```

- 只接受公网 DNS；内网、回环、`100.64.0.0/10` 一律拒绝，避免改回 Tailscale 会吞掉的坑。
- `--apply` 前会直测候选服务器，没响应就拒绝写入。
- `systemd-resolved` 在跑时走 `resolvectl`；`resolv.conf` 是 NetworkManager 或其他软链时拒绝直改。
- 改前备份，改后实测解析，失败自动回滚。

### `web` — 只读面板

```bash
tuxmend web
tuxmend web --host 127.0.0.1 --port 8765 --token '自己设的口令'
```

- 默认只监听 `127.0.0.1:8765`，不直接暴露到公网；远程看请走 SSH 隧道或 Tailscale 等内网通道。
- **始终需要 token**。不传 `--token` 时自动生成，并打印一次带 `?token=` 的地址。请求头用 `X-Tuxmend-Token`，或把 token 放在查询串里。
- 只读：页面只展示体检、监控、巡检结果，写方法一律拒绝。
- 若用 `service install` 装了常驻面板，启动时同样会生成 token，到 `journalctl -u tuxmend-web` 里看那一次打印的地址。

### `fleet` — 多机巡检

```bash
tuxmend fleet add --name bj-01 --host 1.2.3.4 --user root --identity ~/.ssh/id_ed25519
tuxmend fleet list
tuxmend fleet
tuxmend fleet remove --name bj-01
```

- 默认动作是 `check`：逐台 SSH 巡检。远程有 `tuxmend` 就跑 `doctor --json`，否则退回基础信息。
- 配置文件默认 `~/.config/tuxmend/fleet.json`，可用 `--config` 改路径。只存主机和密钥路径，**不存密码**。
- `host`/`user`/`identity` 会做校验，拒绝把 SSH 选项塞进配置。IPv6 地址会按 `[addr]` 形式连接。

### `ports` — 端口巡检

```bash
tuxmend ports
tuxmend ports --scan 1.2.3.4 --ports 22,80,443 --i-own-it
```

- 本机部分看 `ss` 监听地址，标出绑在 `0.0.0.0` / 公网 IP 上的服务。缺少 `ss` 时会明确说查不到，而不是假装没有监听。
- `--scan` 必须同时加 `--i-own-it`。单次最多 2048 个端口。
- **只扫自己拥有或已获授权的机器。**

### `sg` — 云安全组引导

```bash
tuxmend sg
tuxmend sg --provider tencent --port 22 --source 1.2.3.4
```

- `--provider` 支持 `aliyun` / `tencent` / `huawei` / `aws` / `oracle`，不填或认不出就走通用步骤。
- 不带 `--port` 只打印通用原则；带了端口才给出该厂商控制台的逐步操作。
- `--proto` 默认 `tcp`。SSH 不填 `--source` 时用来源占位 `<你的公网IP>/32`，并提醒不要对全网放行。
- 只做引导，不登录云账号、不代改规则。

### `optimize` — 可逆优化

```bash
tuxmend optimize
sudo tuxmend optimize --apply
```

- 只动四项：`vm.swappiness=10`、`net.core.somaxconn=1024`、内核已支持时开 BBR+fq、启用 `fstrim.timer`。
- 改前把原值记进 `/var/lib/tuxmend/state.json`，持久化写 `/etc/sysctl.d/99-tuxmend.conf`。
- 目标文件若已存在但不是 tuxmend 管理的，或它是符号链接，拒绝覆盖。
- CPU 调速、透明大页、fstab、内核参数大调这类因机而异的项不自动动。

### `service` — 可选 systemd 常驻

```bash
tuxmend service
sudo tuxmend service install --apply
sudo tuxmend service uninstall --apply
```

- 不装完全没问题，手动跑 `doctor` / `web` 即可。
- 装上后是 `tuxmend-web.service`（只绑 `127.0.0.1:8765`）和 `tuxmend-doctor.timer`（每天体检一次，结果看 `journalctl -u tuxmend-doctor`）。
- 单元带 `NoNewPrivileges` / `ProtectSystem=full` / `ProtectHome=read-only` 等硬化。
- 已存在同名但非 tuxmend 管理的单元，或目标是符号链接，拒绝覆盖/删除。
- 服务以 root 运行，只接受 root 拥有且路径安全的 `/usr/local/bin/tuxmend` 或 `/usr/bin/tuxmend`。

### `uninstall` — 完整卸载

```bash
tuxmend uninstall
sudo tuxmend uninstall --apply
sudo tuxmend uninstall --apply --keep-config
```

- 删：systemd 单元（先停用）、optimize 的 sysctl 文件并还原运行时原值、停用 optimize 打开的 fstrim、`/usr/local/bin/tuxmend`、`~/.config/tuxmend`（含 sudo 原用户那份）、`/var/lib/tuxmend`、日志。
- **不动**：`.bak-*` 备份、init 装的软件包、防火墙/DNS/时区等已生效改动、git clone 的源码目录、其他用户的配置。
- 二进制里没有 tuxmend 标记、或单元/文件不是 tuxmend 管理的，拒绝删。
- `--keep-config` 保留 `~/.config/tuxmend`。

### 其他只读命令

```bash
tuxmend check
tuxmend monitor --json
tuxmend audit
tuxmend disk
tuxmend doctor --json
```

`audit` 会读取 `sshd_config` 及其 `Include` 文件；非 root 读不到防火墙状态时标为“未知/需 sudo”，不会把 unknown 当成已经开启。

## 安全原则

- **默认 dry-run**：会改系统的命令不加 `--apply` 只出计划，不动系统。
- **改配置先备份**：动 `sshd_config`、`resolv.conf`、optimize 持久化文件前自动生成带时间戳备份。
- **防锁死**：SSH 加固只给提示不自动改——先确认密钥能登录，再手动关密码登录。启用防火墙前必须先放行实际 SSH 端口。
- **面板不裸奔**：`web` 默认绑 `127.0.0.1:8765`，始终要 token，并且只读。
- **更新不擅自重启**：`update --apply` 只装安全更新，永不自动重启。
- **零依赖**：只用 Python 3 标准库，拷过去就能跑。

## 定时巡检

每天 9 点把报告追加到日志：

```cron
0 9 * * * /usr/local/bin/tuxmend check >> /var/log/tuxmend.log 2>&1
```

也可以装可选的 systemd timer：`sudo tuxmend service install --apply`。

## 常见问题

**一定要 root 吗？**  
体检、监控、巡检、面板可以普通用户跑。`init` / `clean` / `update` / `dns` / `optimize` 的 `--apply`，以及装卸 systemd 服务、卸载系统路径，需要 `sudo`。

**为什么 `clean` 没有清掉 `~/.cache`，也没有 autoremove？**  
用户缓存里常有应用数据，自动 `autoremove` 可能误卸软件。这两件事都留给你自己确认。

**`web` 打开是 401？**  
这是预期行为。用启动时打印的 token，或自己通过 `--token` 传入。不要把带 token 的链接发到公网。

**Arch 为什么不帮我升级？**  
滚动发行版只同步不升级会造成半升级。`update --apply` 在 pacman 上会直接拒绝。

**没有 systemd 能用吗？**  
能。`service` 会提示装不了，其他命令照常。容器或 WSL 里常见这种情况。

**会不会把我锁在门外？**  
SSH 密码登录不会被自动关掉。启用 ufw/firewalld 前会先放行探测到的 SSH 端口；探测不到就拒绝启用。即便如此，也请留好云厂商控制台或 VNC。

## 支持

- Debian / Ubuntu（apt）
- RHEL / CentOS / Rocky（dnf/yum）
- Arch（pacman，只检查更新，不自动升级）
- 防火墙识别 ufw / firewalld / nftables / iptables
- 需要 Python 3，无第三方依赖

非 root、缺少 `ss`/`ufw`、或机器没跑 systemd 时，相关检查会标明“查不到/需 sudo/跳过”，不会假装一切正常。

## 路线图

- [ ] 告警推送（Webhook / Telegram / 企业微信）
- [ ] 登录地异常检测、异地登录提醒
- [x] 更新补丁 / DNS / 磁盘 / doctor 一键体检
- [x] optimize 系统优化（可逆）/ service systemd 可选常驻 / uninstall 完整卸载
- [ ] 开机自启服务清单与禁用建议
- [x] Web 面板（只读）
- [x] fleet 多机管理 / ports 端口巡检与扫描 / sg 云安全组引导

## License

MIT。按「现状」提供，无任何担保，详见上方重要声明和 [LICENSE](LICENSE)。
