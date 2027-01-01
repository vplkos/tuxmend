<div align="center">
  <img src="docs/logo.svg" width="76" height="76" alt="tuxmend logo" />
  <h1>tuxmend</h1>
  <p>轻量、零依赖的 Linux 服务器体检与安全运维管家</p>
  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white" alt="Python 3" /></a>
    <a href="#安全设计"><img src="https://img.shields.io/badge/dependencies-stdlib%20only-2ea44f" alt="Zero Dependencies" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
    <a href="#支持平台"><img src="https://img.shields.io/badge/distros-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Arch-orange" alt="Distros" /></a>
    <a href="https://github.com/vplkos/tuxmend"><img src="https://img.shields.io/badge/version-v0.8.0-informational" alt="v0.8.0" /></a>
  </p>
  <p>简体中文 · <a href="README_EN.md">English</a></p>
  <p>
    <a href="#快速开始">快速开始</a> ·
    <a href="#核心能力">核心能力</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#命令参考">命令参考</a> ·
    <a href="#安全设计">安全设计</a> ·
    <a href="#常见问题">常见问题</a>
  </p>
</div>

tuxmend 是一个单文件 Python 3 工具，用来体检 Linux 服务器、给出可执行的下一步，并在确认后完成修复。新机初始化、安全更新、DNS、磁盘、端口、网络与域名证书诊断、本机操作面板和多机巡检都在同一个脚本里。命令行界面目前为中文。

## 核心能力

| 能力 | 说明 |
|---|---|
| 零依赖单文件 | 只用 Python 3 标准库。拷贝 `linux_guardian.py` 即可运行，安装后命令名为 `tuxmend`，并提供简写 `tmd`。 |
| 默认 Dry-Run 与两步确认 | 会改系统的命令不加 `--apply` 只出计划。Web 面板先预览，再二次确认执行。 |
| 交互式终端修复 | `sudo tuxmend doctor -i` 或 `sudo tuxmend fix` 按编号逐项处理，可跳过，修完立刻刷新状态。 |
| 五分类 Web 控制面板 | `tuxmend web` 默认监听 `127.0.0.1:8765`，按体检与概览 / 系统维护 / 性能与基础 / 安全防护 / 运维扩展组织操作。 |
| 防锁死安全边界 | SSH 加固默认 dry-run，关密码登录前必须已有公钥；启用防火墙前必须先放行探测到的 SSH 端口。业务端口需用 `init --allow-port` 显式放行。 |
| 网络与证书诊断 | `tuxmend net check` 做只读网络体检；`tuxmend net domain` 检查域名、IP 或 HTTP(S) URL 的解析、TCP、TLS 证书和 HTTP 状态。 |

## 界面预览

**Web 操作面板**（`tuxmend web`）。默认两步确认：先预览 dry-run 计划，再确认执行。修完后分数和清单立刻刷新。需要纯只读时加 `--readonly`。

![tuxmend v0.8.0 安全防护操作面板](docs/web-panel.svg)

**交互式终端体检**。不带参数的 `tuxmend doctor` 只读。`sudo tuxmend doctor -i`、`sudo tmd doctor -i` 或 `sudo tuxmend fix` 按编号处理剩余红黄项，可跳过，修完立刻刷新分数。

![tuxmend doctor v0.8.0 交互式逐项修复](docs/doctor.svg)

示例主机仍走默认 SSH 端口 22、密码登录未关，Fail2ban / 自动安全更新 / 内核网络防护未达标，nofile 与 BBR 也未开启。tuxmend 把这些检查结果列出来，由你逐项决定是否处理。

## 快速开始

推荐安装方式：

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sudo sh
```

非 root 用户安装到 `~/.local/bin/tuxmend`：

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sh
```

先检查安装脚本再执行：

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh -o install.sh
less install.sh
sudo sh install.sh
```

也可以从源码运行，或手动安装系统命令：

```bash
git clone https://github.com/vplkos/tuxmend.git
cd tuxmend
python3 linux_guardian.py doctor
sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend
```

安装脚本支持 `TUXMEND_REF`（默认 `main`，可钉到 `v0.8.0` 这类 tag 或 commit）、`TUXMEND_INSTALL_DIR` 和可选的 `TUXMEND_SHA256`。以 root 装到 `/usr/local/bin` 或 `/usr/bin` 且本机在跑 systemd 时，交互安装会询问是否顺便装上 systemd 常驻服务（默认否）。脚本安装可用 `--with-service` / `--no-service`，或 `TUXMEND_SERVICE=yes` / `TUXMEND_SERVICE=no`。

装好后按这三步走：

```bash
tuxmend doctor
sudo tuxmend doctor -i
sudo tuxmend web
```

1. `tuxmend doctor` 只读体检，不改任何配置。
2. 看懂结论后，用 `sudo tuxmend doctor -i`（或 `sudo tuxmend fix`）逐项修复。
3. 需要图形化操作时，打开 `sudo tuxmend web`。

安装后同时提供简写命令 `tmd`，如 `tmd doctor`、`sudo tmd fix`、`sudo tmd web`。`tuxmend --version` 或 `tmd --version` 可确认当前版本。

### 无损卸载

先看计划，确认后再执行。卸载会停用并删除 systemd 单元、还原 `optimize` 改动，并移除 `/usr/local/bin/tuxmend`、`tmd` 简写链接，以及 tuxmend 自己的数据和配置：

```bash
tmd uninstall
sudo tmd uninstall --apply
sudo tmd uninstall --apply --keep-config
```

`--keep-config` 会保留 `~/.config/tuxmend`。

## 推荐工作流

1. 云主机先跑 `tuxmend sg` 看安全组原则。准备放行 SSH 时，再用 `tuxmend sg --provider tencent --port 22 --source <你的公网IP>` 生成控制台步骤，并确认自己的 IP 仍能连上。
2. `tuxmend init` 查看初始化计划，确认后执行 `sudo tuxmend init --apply`。Debian/Ubuntu 和 RHEL 系会刷新软件源（apt）、安装安全更新、装基础工具、设置时区和 NTP，并在确认 SSH 端口后启用防火墙。网站等业务端口用 `--allow-port 443/tcp` 显式放行。
3. Arch 请自行执行 `pacman -Syu`。`init` 和 `update --apply` 都不会替你升级滚动发行版。
4. 用 `tuxmend dns`、`tuxmend disk`、`tuxmend ports`、`tuxmend net check` 做专项检查，再用 `tuxmend doctor` 看总评。域名和证书用 `tuxmend net domain example.com`。
5. 需要动手时运行 `sudo tuxmend doctor -i`，或打开 `sudo tuxmend web`。机器多了再用 `tuxmend fleet`。

每天 9 点把报告追加到日志：

```cron
0 9 * * * /usr/local/bin/tuxmend check >> /var/log/tuxmend.log 2>&1
```

也可以安装可选的 systemd timer：`sudo tuxmend service install --apply`。

## 命令参考

会改系统的命令默认 dry-run，必须显式加 `--apply`。报告类命令都可以加 `--json`。下面几处例外请单独记住：

- `web` 启动网页面板，不会打印 JSON。
- `fix --json` 和 `doctor -i --json` 会跳过交互循环，直接打印与 `doctor --json` 相同的体检结果。
- `notify show` / `notify test` 支持 `--json`；`notify set` 写入配置后只打印确认信息。
- `fleet remove` 只打印删除结果。

| 命令 | 作用 | 常用参数 |
|---|---|---|
| `init` | 新机初始化计划：更新软件源、走 `update` 安全门、装基础工具、时区、NTP、防火墙放行 SSH、SSH 加固提示 | `--apply` `--allow-port` `--json` |
| `clean` | 清理包管理器缓存，并在有 `journalctl` 时把日志 vacuum 到 7 天；先估算可回收空间。有 Docker 时额外预览悬空镜像和构建缓存 | `--apply` `--docker` `--json` |
| `monitor` | 监控快照：负载、内存、磁盘、监听端口、失败服务、SSH 登录失败次数、待更新包 | `--json` |
| `audit` | 安全巡检评分：SSH root/密码登录、防火墙、fail2ban、自动更新、磁盘水位 | `--json` |
| `check` | `monitor` + `audit`；发现红灯时可推送摘要 | `--json` `--notify` |
| `update` | 看待更新包清单、安全更新、是否需重启/锁/磁盘；默认只装安全补丁，`--all` 才做全部系统更新；可开关自动安全更新。永不自动重启 | `--apply` `--all` `--auto on/off` `--json` |
| `dns` | DNS 体检：nameserver 实测、识别 `100.64.0.0/10` 内网 DNS 被 Tailscale 吞掉的情况 | `--apply` `--servers` `--json` |
| `net` | 只读网络诊断。`check` 看路由、网关、公网连通、DNS、HTTPS 和本机监听；`domain` 查域名/IP/URL 的解析、TCP、证书和 HTTP 状态 | `check`/`domain`，`--ports` `--port` `--timeout` `--warn-days` `--i-own-it` `--json` |
| `disk` | 磁盘体检：容量/inode/journal/apt/docker 占用/大目录/SMART，只报不删 | `--json` |
| `doctor` | 一键体检：红黄绿结论 + 每条可复制修复命令。`-i` 进入交互式逐项修复 | `--json` `--notify` `-i`/`--interactive` |
| `fix` | 交互式逐项修复，等同 `doctor -i`。非交互终端会直接退出；加 `--json` 则只打印体检 JSON | `--json` |
| `logins` | 登录来源与 SSH 暴破检测，只读 | `--json` |
| `startup` | 开机自启服务清单与禁用建议；核心服务禁止禁用 | `status`/`list`/`disable`/`enable`，`--apply` `--json` |
| `notify` | 告警推送：Webhook / Telegram / 企业微信 | `show`/`set`/`test`，`--webhook` `--wecom-webhook` `--telegram-token` `--telegram-chat` `--config`；`show`/`test` 可用 `--json` |
| `web` | 五分类操作面板：体检清单可逐项预览/跳过，修完自动刷新；默认 `127.0.0.1:8765` + token；`--readonly` 退回只读 | `--host` `--port` `--token` `--readonly` `--show-token` |
| `fleet` | 用 SSH 密钥批量巡检你自己的多台机器 | `list`/`add`/`remove`/`check`，`--name` `--host` `--user` `--port` `--identity` `--config`；`list`/`add`/`check` 可用 `--json` |
| `ports` | 本机监听端口巡检；可选扫描自己机器的开放端口 | `--scan` `--ports` `--i-own-it` `--json` |
| `sg` | 云安全组引导；不带 `--port` 时只打印通用原则 | `--provider` `--port` `--proto` `--source` `--json` |
| `optimize` | 可逆系统优化：高并发连接、BBR、nofile、journald 等；`--restore` 还原 | `--apply` `--restore` `--only` `--list` `--swap-size` `--json` |
| `ssh` | SSH 状态、公钥管理、防锁死加固与一键回滚 | `status`/`keys`/`add-key`/`remove-key`/`harden`/`restore`，`--apply` `--force` `--json` |
| `security` | Fail2ban、自动安全更新、内核网络防护 | `status`/`net`/`fail2ban`/`auto-updates`，`--apply` `--restore` `--json` |
| `forward` | IPv4/IPv6 路由转发开关，默认不开启 | `status`，`--ipv4 on/off` `--ipv6 on/off` `--apply` `--json` |
| `swap` | 查看或创建/移除 tuxmend 管理的 Swap | `status`/`create`/`remove`，`--size` `--apply` `--json` |
| `mirror` | 测速并切换发行版主源（官方 / 清华 / 中科大 / 阿里云 / 腾讯云），失败自动回滚 | `test`/`status`/`set`，`--apply` `--json` |
| `tz` | 查看/设置时区，开关 NTP 校时 | `set`/`ntp`，`--apply` `--json` |
| `hostname` | 查看/修改主机名（RFC 1123 校验） | `set`，`--apply` `--json` |
| `service` | 可选 systemd 常驻：本机操作面板 + 每日体检 | `install`/`status`/`uninstall`，`--apply` `--json` |
| `uninstall` | 完整卸载：停服务、还原优化、删本工具自己的文件，并写明哪些不动 | `--apply` `--keep-config` `--json` |

<details>
<summary>展开查看全部子命令详细用法</summary>

### 体检与概览

#### `doctor` / `fix`

```bash
tuxmend doctor
tuxmend doctor --json
sudo tuxmend doctor -i
sudo tuxmend fix
```

- 不带参数的 `tuxmend doctor`、`--json`、以及非 TTY（脚本/cron/CI）始终只读、不交互。
- `-i` / `--interactive` 或 `tuxmend fix` 进入交互循环：先体检，再按编号处理剩余红黄项。`s <编号>` 跳过，`r` 重新体检，`u` 显示或恢复已跳过项，`q` 退出。
- 标了 `[可交互修复]` 的项会先出 dry-run 预览，再问 `确认执行？[y/N]`（默认 N）。更新可选「仅装安全更新 / 安装全部更新 / 取消」。
- 标了 `[仅引导·防锁死]` 的项只给步骤，不自动改 SSH、防火墙、高危端口。
- 非 root 只能预览。非交互终端运行 `-i`/`fix` 会退出，不会挂起。
- `fix --json` 或 `doctor -i --json` 不会进入交互，只打印体检 JSON。

#### `check` / `monitor` / `audit` / `disk`

```bash
tuxmend check
tuxmend monitor --json
tuxmend audit
tuxmend disk
tuxmend doctor --json
```

`audit` 会读取 `sshd_config` 及其 `Include` 文件。非 root 读不到防火墙状态时标为“未知/需 sudo”，不会把 unknown 当成已经开启。没有 systemd 时，失败服务检查会标明跳过。`disk` 只报告容量、inode、journal、软件源缓存、Docker 占用、大目录和 SMART，不删除文件。

### 系统维护

#### `init`

```bash
tuxmend init
tuxmend init --allow-port 443/tcp --allow-port 53/udp
sudo tuxmend init --allow-port 443/tcp --apply
```

- Debian/Ubuntu：`apt-get update`，再走 `tuxmend update --apply` 安全门，然后安装 `curl wget vim htop git ufw fail2ban unattended-upgrades`。
- RHEL/CentOS/Rocky：走 `update` 安全门，安装 `curl wget vim htop git firewalld fail2ban`。
- Arch：不自动 `pacman -Syu`，只提示你手动升级和装包。
- 时区设为 `Asia/Shanghai`，并打开 NTP。这两步走 `timedatectl`，没有 systemd 时会失败并停在该步。
- 防火墙：apt 系会在装完 `ufw` 后再放行实际 SSH 端口并启用；dnf/yum 系对 `firewalld` 做同样的事先放行。确认不了 SSH 端口就拒绝启用。
- `--allow-port PORT/PROTO` 可重复，格式如 `443/tcp` 或 `53/udp`。未写出的监听端口只列为候选，不会自动放行。启用失败会回滚本次新增的放行规则。
- SSH 加固只备份 `sshd_config`，不自动关密码登录。先确认密钥能登录，再自己改。

#### `update`

```bash
tuxmend update
sudo tuxmend update --apply
```

- 默认只读：待更新数、安全更新数、待更新包清单、是否需重启、包管理锁、根分区和 `/boot` 剩余空间、自动安全更新状态。
- `--apply` 安全门：必须 root、磁盘够用、没有包管理器在跑。
- 默认只装安全补丁。全部系统更新必须显式 `--all`，并提示可能短暂重启服务。
- apt：默认安全更新会先刷新索引，再用系统 `python3-apt` 只提交当前发行版安全源里的候选版本。`--all` 才走非交互 `apt-get upgrade`（`DEBIAN_FRONTEND=noninteractive`，并带 `--force-confdef --force-confold` 保留原配置）。配置了自动重启仍会拒绝。
- dnf/yum：默认 `upgrade --security -y`；`--all` 才全量 `upgrade -y`。
- `tuxmend update --auto on/off` 可开关定期自动安全补丁（`unattended-upgrades` / `dnf-automatic` / systemd timer），同样默认 dry-run。dnf/yum 需要 systemd；apt 在没装 `unattended-upgrades` 且没有 systemd 时无法开启。
- Arch/pacman：永不自动升级，只提示你手动 `pacman -Syu`。
- 永不自动重启。装完如果需要重启，由你选择业务低峰自行重启。

#### `clean`

```bash
tuxmend clean
sudo tuxmend clean --apply
```

- 会做的：`apt-get clean` 或 `dnf/yum clean all`；本机有 `journalctl` 时再执行 `journalctl --vacuum-time=7d`。
- 本机有 `docker` 且 daemon 可用时，预览里会额外列出可回收的构建缓存和悬空镜像。
- 不会自动 `autoremove`。想卸先自己跑 `apt-get -s autoremove` 看清单。
- 不会清理 `~/.cache`。
- 不会默认删 Docker 数据。只有显式 `--docker` 或面板单独确认，才执行 `docker builder prune` 和 `docker image prune`；不删正在使用的容器和卷。
- `--apply` 需要 root。

#### `mirror`

```bash
tuxmend mirror test
tuxmend mirror set tuna
sudo tuxmend mirror set tuna --apply
```

- 内置官方源、清华 TUNA、中科大 USTC、阿里云、腾讯云。`test` 用标准库实测连通性和延迟，并给出推荐源。`status` 与 `test` 相同。
- 只替换发行版官方主源。Docker / Nginx / NodeSource 等第三方源不动。
- 兼容传统 `/etc/apt/sources.list`，以及 Ubuntu 24.04+ / Debian 的 DEB822 `ubuntu.sources` / `debian.sources`；RHEL/Rocky/Alma 只处理主 repo。
- 切换前备份原文件并原子写入；切完立刻刷新索引（`apt-get update` / `dnf makecache`），失败自动回滚并返回非 0。

### 性能与基础

#### `optimize`

```bash
tuxmend optimize
tuxmend optimize --list
sudo tuxmend optimize --apply
sudo tuxmend optimize --only swappiness,journald --apply
sudo tuxmend optimize --restore --apply
```

- 高并发连接：只上调低于目标的值，`somaxconn=65535`、`netdev_max_backlog=16384`、`tcp_max_syn_backlog=8192`、`ip_local_port_range=1024 65535`、`tcp_tw_reuse=1`。已高于目标的现有值保持不变。
- BBR：若内核尚未加载 `tcp_bbr`，会先 `modprobe -n tcp_bbr` 探测；`--apply` 时自动 `modprobe tcp_bbr`，并写入 `/etc/modules-load.d/tuxmend-bbr.conf`。`--restore` 会删掉这份托管文件。
- nofile：写入 `/etc/security/limits.d/99-tuxmend-nofile.conf`，有 systemd 时再写 `/etc/systemd/system.conf.d/99-tuxmend-nofile.conf`。
- Swap 自动建议仍只针对内存 ≤2G 的机器。任意内存都可用 `tmd swap create --size 2G --apply` 手动创建。

#### `swap`

```bash
tuxmend swap
tuxmend swap status
sudo tuxmend swap create --size 2G --apply
sudo tuxmend swap remove --apply
```

- 支持 `512M` / `1G` / `2G` / `4G` / `8G` 或自定义大小。创建前检查剩余磁盘至少为 Swap 大小 + 1G。
- 只创建/删除带 `# tuxmend-swap` 标记的文件。容器、btrfs/zfs 等环境会拒绝并说明原因。
- 面板「性能与基础」有 Swap 卡片，可看用量、选大小、创建或移除。

#### `forward`

```bash
tuxmend forward
sudo tuxmend forward --ipv4 on --ipv6 off --apply
```

- 查看或开关 `net.ipv4.ip_forward` 与 `net.ipv6.conf.all.forwarding`，持久化到 `/etc/sysctl.d/99-tuxmend-forward.conf`。
- **不会**在普通 `optimize --apply` 里自动打开。Docker、WireGuard、Tailscale、中转节点才常用。

可逐项选择的优化有这 8 项：

1. `swappiness`：把 `vm.swappiness` 调到 `10`。
2. `somaxconn`：把连接队列和端口范围上调到高并发目标（已高于目标则保持原值）。
3. `bbr`：开启 BBR + `fq`；模块未加载时会尝试自动 `modprobe tcp_bbr`。
4. `fstrim`：启用 `fstrim.timer`。没有 systemd 时跳过。
5. `journald`：写入 `/etc/systemd/journald.conf.d/99-tuxmend.conf`，把日志上限设为 `SystemMaxUse=200M`。没有 systemd 时跳过。
6. `filemax`：按需调整 `fs.file-max` 与 `net.ipv4.tcp_fastopen`。
7. `nofile`：把进程打开文件上限放到 `1048576`。
8. `swap`：内存不超过 2G 且没有 Swap 时，建议创建带 `# tuxmend-swap` 标记的 swapfile（权限 `0600`）。更大内存请用 `tmd swap create`。

- `--list` 查看各项，`--only swappiness,journald` 只做指定项，`--restore` 一键还原。
- 改前把原值记进 `/var/lib/tuxmend/state.json`，持久化写 `/etc/sysctl.d/99-tuxmend.conf`。
- 目标文件若已存在但不是 tuxmend 管理的，或它是符号链接，拒绝覆盖。
- OpenVZ / LXC / Docker 等容器，以及 Btrfs 等不支持常规 swapfile 的根文件系统，会拒绝创建 Swap 并说明原因。还原和卸载只清理 tuxmend 自己创建、且带标记的 swapfile。
- CPU 调速、透明大页、fstab noatime、内核参数大调这类因机而异的项不自动动。

#### `tz` / `hostname`

```bash
tuxmend tz
tuxmend tz set Asia/Shanghai
sudo tuxmend tz set Asia/Shanghai --apply
sudo tuxmend tz ntp on --apply
tuxmend hostname
tuxmend hostname set web-01
sudo tuxmend hostname set web-01 --apply
```

- 常用时区可直接选：`Asia/Shanghai`、`Asia/Tokyo`、`Asia/Hong_Kong`、`Asia/Singapore`、`UTC`、`America/Los_Angeles`、`Europe/London` 等。
- 时区名和主机名都会校验，拒绝路径穿越和命令注入。主机名必须符合 RFC 1123。
- 改时区和开关 NTP 走 `timedatectl`，需要 systemd。改主机名在没有 systemd 时会退回 `hostname` 命令。
- 面板“基础设置”可以下拉选时区、开启 NTP、查看或修改主机名，同样先预览再确认。

#### `startup`

```bash
tuxmend startup
tuxmend startup disable cups.service
sudo tuxmend startup disable cups.service --apply
sudo tuxmend startup enable cups.service --apply
```

- 列出 systemd enabled 服务，分成核心保护 / 建议保留 / 可考虑禁用。`list` 与默认的 `status` 相同。
- `ssh`/`sshd`/`networking`/`systemd-networkd`/`NetworkManager`/`ufw`/`firewalld`/`systemd-journald` 等核心服务禁止禁用。
- 默认 dry-run。非 systemd 环境只提示，不崩溃。

### 安全防护

#### `dns`

```bash
tuxmend dns
sudo tuxmend dns --apply
sudo tuxmend dns --apply --servers 223.5.5.5,119.29.29.29
```

- 只接受公网 DNS；内网、回环、`100.64.0.0/10` 一律拒绝。
- `--apply` 前会直测候选服务器，没响应就拒绝写入。
- `systemd-resolved` 在跑时走 `resolvectl`；`resolv.conf` 是 NetworkManager 或其他软链时拒绝直改。没有 systemd 时，只要 `resolv.conf` 是普通文件，仍可检查和改写。
- 改前备份，改后实测解析，失败自动回滚。

#### `logins`

```bash
tuxmend logins
tuxmend doctor
```

- 只读读取 `journalctl`、`/var/log/auth.log`、`/var/log/secure`、`last`，缺哪个就跳过哪个。
- 汇总成功登录 IP、需核对的公网 IP、高频 SSH 失败来源。结果也会出现在 `audit` / `doctor` 和 Web 面板。

#### `ports`

```bash
tuxmend ports
tuxmend ports --scan 1.2.3.4 --ports 22,80,443 --i-own-it
```

- 本机部分看 `ss` 监听地址，标出绑在 `0.0.0.0` / 公网 IP 上的服务。缺少 `ss` 时会明确说查不到，而不是假装没有监听。
- `--scan` 必须同时加 `--i-own-it`。单次最多 2048 个端口。
- 只扫自己拥有或已获授权的机器。

#### `net`

```bash
tuxmend net check
tuxmend net check --ports 22,80,443
tuxmend net domain example.com
tuxmend net domain https://example.com --warn-days 21
```

- `tuxmend net` 不带子命令时等同 `net check`。全程只读，不改路由、DNS 或防火墙。
- `check` 检查默认路由、网关、公网 TCP、系统解析、若干 HTTPS 目标和本机监听。`--ports` 可指定要核对的本机 TCP 端口。
- `domain` 一次最多 10 个目标，接受域名、IP 或 `http`/`https` URL。默认 HTTPS 443、HTTP 80。
- `--warn-days` 默认 30，最少 7，只对 HTTPS 生效。证书剩余天数低于该值标黄，低于 7 天或校验失败标红。
- 非公网地址、localhost 或非标准端口必须加 `--i-own-it`。`--timeout` 是整批预算，范围 0.5 到 15 秒。

#### `sg`

```bash
tuxmend sg
tuxmend sg --provider tencent --port 22 --source 1.2.3.4
```

- `--provider` 支持 `aliyun` / `tencent` / `huawei` / `aws` / `oracle`，不填或认不出就走通用步骤。
- 不带 `--port` 只打印通用原则；带了端口才给出该厂商控制台的逐步操作。
- `--proto` 默认 `tcp`。SSH 不填 `--source` 时用来源占位 `<你的公网IP>/32`，并提醒不要对全网放行。
- 只做引导，不登录云账号、不代改规则。

#### `ssh`

```bash
tuxmend ssh
tuxmend ssh keys --user ubuntu
sudo tuxmend ssh add-key "ssh-ed25519 AAAA... comment" --user ubuntu --apply
sudo tuxmend ssh harden --disable-password --root prohibit-password --apply
sudo tmd ssh harden --port 2222 --disable-password --apply
sudo tuxmend ssh restore --apply
```

- `status` 显示生效端口、密码/Root 登录、公钥、socket 状态和风险提示。
- 公钥会校验类型和 base64 blob，按类型+blob 去重，并校正 `~/.ssh` 0700、`authorized_keys` 0600。
- 加固默认 dry-run。关密码登录前必须已有公钥；`PermitRootLogin no` 前必须已有可 sudo 的非 root 用户。可用 `--force` 跳过，但风险自负。
- 按 OpenSSH first-match-wins 写入托管块，并处理 Ubuntu `ssh.socket`。改端口前先放行新端口。`sshd -t` 失败会自动回滚。改完请另开新会话，并同步云安全组。

#### `security`

```bash
tuxmend security
sudo tuxmend security net --apply
sudo tuxmend security net --restore --apply
sudo tuxmend security fail2ban --apply
sudo tuxmend security auto-updates --apply
```

- 查看 Fail2ban、自动安全更新和内核网络防护（syncookies、rp_filter、禁 ICMP 重定向/源路由）。
- 内核防护写入 `/etc/sysctl.d/99-tuxmend-security.conf`，可 `--restore`。

### 运维扩展

#### `web`

```bash
tuxmend web
sudo tuxmend web
tuxmend web --readonly
tuxmend web --show-token
```

- 默认只监听 `127.0.0.1:8765`。远程查看请走 SSH 隧道或 Tailscale 等内网通道。
- 始终需要 token。未传 `--token` 时从本机 token 文件读取或自动生成：普通用户是 `~/.config/tuxmend/web.token`，root 是 `/var/lib/tuxmend/web.token`，权限 `0600`。token 不会写进 systemd unit 或命令行。`--show-token` 可再查看。
- 顶部只有 5 个分类：体检与概览（默认）、系统维护、性能与基础、安全防护、运维扩展。
- 体检与概览显示综合健康分、安全审计分、绿/黄/红计数，以及一键体检 / 一键清理 / 一键打安全补丁 / 一键加速优化。清单里可交互修复的项能点按钮走预览→确认→执行；也可点「暂不处理」跳过。任意分类里写操作成功后，分数和清单会立刻刷新。
- 默认是带两步确认的操作面板：先预览 dry-run 计划，弹窗确认后才执行。可做清理、安全更新、全部更新、优化/还原、换源、时区/NTP/主机名、notify/fleet 表单、非核心自启服务开关、多机巡检。
- 告警、多机都可以在面板里填表保存。密钥只显示“已配置”。
- 所有 POST 写接口都校验同源 Origin/Host 和 CSRF token。
- `--readonly` 退回纯只读：写接口 405，页面隐藏操作按钮。
- 非 root 可以预览，真正执行会提示改用 `sudo tuxmend web`。
- 「安全防护」可预览并应用 SSH 加固、公钥管理、Fail2ban、自动安全更新和内核网络防护；关密码登录仍受防锁死检查。防火墙重置仍只给可复制命令。
- 面板写操作会记到本机审计日志，页面可看最近记录。
- 没有 systemd 时面板仍可手动启动；时区、NTP、自启服务这类依赖 systemd 的按钮会隐藏或提示不可用。

#### `fleet`

```bash
tuxmend fleet add --name bj-01 --host 1.2.3.4 --user root --identity ~/.ssh/id_ed25519
tuxmend fleet list
tuxmend fleet
tuxmend fleet remove --name bj-01
```

- 默认动作是 `check`：逐台 SSH 巡检。远程有 `tuxmend` 就跑 `doctor --json`，否则退回基础信息。
- 配置文件默认 `~/.config/tuxmend/fleet.json`，可用 `--config` 改路径。只存主机和密钥路径，不存密码。
- `host`/`user`/`identity` 会做校验，拒绝把 SSH 选项塞进配置。IPv6 地址会按 `[addr]` 形式连接。

#### `notify`

```bash
tuxmend notify set --webhook https://example.com/hook
tuxmend notify set --telegram-token 123:ABC --telegram-chat 42
tuxmend notify set --wecom-webhook https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...
tuxmend notify test
tuxmend doctor --notify
tuxmend check --notify
```

- 只用标准库发 HTTPS POST。配置默认在 `~/.config/tuxmend/notify.json`，权限 `0600`。可用 `--config` 改路径。
- `notify show` 只显示“已配置”，不回显密钥。日志里也不写 webhook/token。
- `doctor --notify` / `check --notify` 在发现红灯时推送摘要。
- `notify show --json` 和 `notify test --json` 输出 JSON；`notify set` 写入后只打印确认信息。

#### `service`

```bash
tuxmend service
sudo tuxmend service install --apply
sudo tuxmend service uninstall --apply
```

- 不装完全可以，手动跑 `doctor` / `web` 即可。
- 装上后是 `tuxmend-web.service`（只绑 `127.0.0.1:8765`，token 从 `/var/lib/tuxmend/web.token` 读取，不写进 unit）和 `tuxmend-doctor.timer`（每天体检一次，结果看 `journalctl -u tuxmend-doctor`）。
- 单元带 `NoNewPrivileges` / `ProtectSystem=full` / `ProtectHome=read-only` 等硬化。
- 已存在同名但非 tuxmend 管理的单元，或目标是符号链接，拒绝覆盖/删除。
- 服务以 root 运行，只接受 root 拥有且路径安全的 `/usr/local/bin/tuxmend` 或 `/usr/bin/tuxmend`。
- 没有 systemd 时会明确提示装不了。

#### `uninstall`

```bash
tuxmend uninstall
sudo tuxmend uninstall --apply
sudo tuxmend uninstall --apply --keep-config
```

- 删：systemd 单元（先停用）、optimize 的 sysctl 文件并还原运行时原值、`/etc/systemd/journald.conf.d/99-tuxmend.conf`、`99-tuxmend-security.conf`、`99-tuxmend-forward.conf`、`tuxmend-bbr.conf`、`99-tuxmend-nofile.conf`、停用 optimize 打开的 fstrim、tuxmend 创建且带 `# tuxmend-swap` 标记的 swapfile、`/usr/local/bin/tuxmend`、指向它的 `/usr/local/bin/tmd` 简写链接、`~/.config/tuxmend`（含 sudo 原用户那份）、`/var/lib/tuxmend`、日志。
- 不动：`.bak-*` 备份、init 装的软件包、防火墙/DNS/时区等已生效改动、git clone 的源码目录、其他用户的配置。
- 二进制里没有 tuxmend 标记、或单元/文件不是 tuxmend 管理的，拒绝删。`/usr/local/bin/tmd` 若是普通文件或指向其他程序的链接，同样留下。
- `--keep-config` 保留 `~/.config/tuxmend`。
- 用户安装到 `~/.local/bin/tuxmend` 或自定义目录时，卸载命令不会删除那份二进制，需要自行移除。若 `~/.local/bin/tmd` 是指向同目录 `tuxmend` 的符号链接，卸载会把它列入计划并删除。

</details>

## 安全设计

tuxmend 按下面这些默认边界工作。完整范围见本节后半的声明。

- **默认 dry-run。** 会改系统的命令先打印计划，确认后再加 `--apply`。Web 面板写操作必须两步确认。
- **原子写入与时间戳备份。** 改 `sshd_config`、`resolv.conf`、软件源和 optimize 持久化文件前，会留下 `.bak-YYYYMMDDHHMMSS` 备份；关键文件用同目录临时文件再替换写入。
- **SSH / 防火墙防锁死。** SSH 加固默认 dry-run；关闭密码登录前必须已有公钥，且失败会自动回滚。启用 ufw/firewalld 前必须先放行探测到的 SSH 端口；探测不到就拒绝启用。即便如此，仍请保留云厂商控制台或 VNC。
- **本机面板。** `web` 默认绑定 `127.0.0.1:8765`，始终校验 token。所有 POST 写接口检查同源 Origin/Host 和 CSRF token。需要纯只读时加 `--readonly`。
- **更新策略。** 默认只装安全更新；全部更新需显式 `--all`。永不自动重启。
- **数据留在本机。** 巡检结果、面板数据和 `fleet` 清单只存在本机。`fleet` 只用你自己的 SSH 密钥连接你自己的机器。
- **扫描与安全组。** `ports --scan` 只能用于你拥有或已获明确授权的机器。`sg` 只打印阿里云 / 腾讯云 / 华为云 / AWS / Oracle 的控制台步骤，不登录云账号、不代改规则。不要把 SSH、MySQL、Redis 等端口对 `0.0.0.0/0` 放行。

**范围与免责声明。** tuxmend 用于初始化、巡检和加固辅助，不是杀毒软件，也不替代备份、EDR 或正规运维。评分只说明已执行的检查没有发现明显问题。本项目以 MIT 协议开源，按「现状」提供，无任何担保。因使用本工具造成的锁死、数据丢失或服务中断，作者不承担责任。详见 [LICENSE](LICENSE)。

## 常见问题

**一定要 root 吗？**  
体检、监控、巡检、面板预览可以普通用户跑。真正改系统需要 `sudo`：`init` / `clean` / `update` / `dns` / `optimize` / `mirror` / `tz` / `hostname` 的 `--apply`，`startup disable` / `startup enable` 的 `--apply`，`service install` / `service uninstall` 的 `--apply`，以及 `uninstall --apply`。`sudo tuxmend doctor -i`、`sudo tuxmend fix` 和 `sudo tuxmend web` 才能真正执行修复；普通用户只能预览。

**为什么 `clean` 没有清掉 `~/.cache`，也没有 autoremove？**  
用户缓存里常有应用数据，自动 `autoremove` 可能误卸软件。这两件事都留给你自己确认。

**`web` 打开是 401？**  
这是预期行为。用启动时打印的 token，或 `tuxmend web --show-token`。不要把带 token 的链接发到公网。

**面板上点了修复却提示要 root？**  
普通用户只能预览计划，真正执行请 `sudo tuxmend web`。

**Arch 为什么不帮忙升级？**  
滚动发行版只同步不升级会造成半升级。`update --apply` 在 pacman 上会直接拒绝。

**没有 systemd 能用吗？**  
大部分功能可用。核心体检，以及 `clean`、`update`、`mirror`、`dns`、`disk`、`ports`、`web`，在没有 systemd 的环境里也能跑。依赖 systemd 的功能会检测环境并跳过或明确拒绝：`service` 装不了单元，`startup` 列不出开机服务，`tz set` / `tz ntp` 需要 `timedatectl`，`update --auto` 在 dnf/yum 上需要 systemd timer，`optimize` 会跳过 `fstrim.timer` 和 journald 上限。容器或 WSL 里常见这种情况。

**会不会把我锁在门外？**  
普通 `init` / `doctor` 不会擅自关掉 SSH 密码登录。要用 `tmd ssh harden --apply` 时，必须先确认密钥能登录；校验失败会自动回滚。启用 ufw/firewalld 前会先放行探测到的 SSH 端口。即便如此，也请留好云厂商控制台或 VNC。

**用户安装后为什么找不到 `tuxmend`？**  
非 root 安装会写到 `~/.local/bin/tuxmend`。如果该目录不在 `PATH` 里，按安装结束时的提示把它加进去。

## 支持平台

- Debian / Ubuntu（apt）
- RHEL / CentOS / Rocky（dnf/yum）
- Arch（pacman，只检查更新，不自动升级）
- 防火墙识别 ufw / firewalld / nftables / iptables
- 需要 Python 3，无第三方依赖

非 root、缺少 `ss`/`ufw`、或机器没跑 systemd 时，相关检查会标明“查不到/需 sudo/跳过”，不会把未完成的检查写成正常。

## License

MIT。按「现状」提供，无任何担保。详见 [安全设计](#安全设计) 和 [LICENSE](LICENSE)。
