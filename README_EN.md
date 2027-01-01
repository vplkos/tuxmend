<div align="center">
  <img src="docs/logo.svg" width="76" height="76" alt="tuxmend logo" />
  <h1>tuxmend</h1>
  <p>Zero-dependency health check, interactive repair, and local control panel for Linux servers.</p>
  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white" alt="Python 3" /></a>
    <a href="#security-design"><img src="https://img.shields.io/badge/dependencies-stdlib%20only-2ea44f" alt="Zero Dependencies" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" /></a>
    <a href="#supported-platforms"><img src="https://img.shields.io/badge/distros-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Arch-orange" alt="Distros" /></a>
    <a href="https://github.com/vplkos/tuxmend"><img src="https://img.shields.io/badge/version-v0.8.0-informational" alt="v0.8.0" /></a>
  </p>
  <p><a href="README.md">Simplified Chinese</a> · English</p>
  <p>
    <a href="#quick-start">Quick Start</a> ·
    <a href="#core-capabilities">Core Capabilities</a> ·
    <a href="#visual-showcase">Visual Showcase</a> ·
    <a href="#command-reference">Command Reference</a> ·
    <a href="#security-design">Security Design</a> ·
    <a href="#faq">FAQ</a>
  </p>
</div>

tuxmend is a single-file Python 3 tool for inspecting a Linux server, naming the next command to run, and applying repairs after confirmation. Bootstrap, security updates, DNS, disks, ports, network and certificate checks, a local operations panel, and multi-host checks live in one script. The command-line interface and web panel currently display Chinese labels.

## Core Capabilities

| Capability | What it does |
|---|---|
| Single file, no packages | Uses only the Python 3 standard library. Copy `linux_guardian.py` and run it. After install, the command is `tuxmend`, with the short alias `tmd`. |
| Dry-run and two-step confirmation | Commands that change the system print a plan unless you pass `--apply`. The web panel previews first, then asks you to confirm. |
| Interactive terminal repair | `sudo tuxmend doctor -i` or `sudo tuxmend fix` walks remaining findings one by one. You can skip items. Each successful change refreshes the live score. |
| Five-category web panel | `tuxmend web` binds to `127.0.0.1:8765` by default and groups work into Overview, Maintenance, Performance, Security, and Ops. |
| Lockout guards | SSH hardening stays in dry-run until you apply it, and password login cannot be turned off unless a public key is already present. Host firewalls are enabled only after the detected SSH ports are allowed. Extra service ports need an explicit `init --allow-port`. |
| Network and certificate checks | `tuxmend net check` runs a read-only network checkup. `tuxmend net domain` inspects DNS, TCP, TLS certificates, and HTTP status for a domain, IP, or HTTP(S) URL. |

## Visual Showcase

**Web operations panel** (`tuxmend web`). Two-step confirmation is the default: preview the dry-run plan, then confirm. After a successful fix the scores and checklist refresh immediately. Pass `--readonly` for a view-only mode. The live tabs are labeled in Chinese.

![tuxmend v0.8.0 security operations panel](docs/web-panel.svg)

**Interactive terminal checkup.** Plain `tuxmend doctor` stays read-only. `sudo tuxmend doctor -i`, `sudo tmd doctor -i`, or `sudo tuxmend fix` lets you pick remaining items, skip some, and refresh the live score after each safe fix.

![tuxmend doctor v0.8.0 interactive fix](docs/doctor.svg)

The example host still uses default SSH port 22 with password login enabled. Fail2ban, automatic security updates, kernel network protection, nofile, and BBR are not yet in the recommended state. tuxmend lists those findings and leaves the decision on each item to you.

## Quick Start

Recommended install:

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sudo sh
```

User install to `~/.local/bin/tuxmend` when you are not root:

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh | sh
```

Inspect the installer before running it:

```bash
curl -fsSL https://raw.githubusercontent.com/vplkos/tuxmend/main/install.sh -o install.sh
less install.sh
sudo sh install.sh
```

Or run from a checkout, or install the system command by hand:

```bash
git clone https://github.com/vplkos/tuxmend.git
cd tuxmend
python3 linux_guardian.py doctor
sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend
```

The installer honors `TUXMEND_REF` (default `main`; pin a tag or commit such as `v0.8.0`), `TUXMEND_INSTALL_DIR`, and an optional `TUXMEND_SHA256`. When a root install lands in `/usr/local/bin` or `/usr/bin` and systemd is running, an interactive session asks whether to add the optional systemd service (default no). Scripted installs can pass `--with-service` / `--no-service`, or `TUXMEND_SERVICE=yes` / `TUXMEND_SERVICE=no`.

Then follow these three steps:

```bash
tuxmend doctor
sudo tuxmend doctor -i
sudo tuxmend web
```

1. `tuxmend doctor` is a read-only checkup. It does not change the system.
2. After you read the findings, run `sudo tuxmend doctor -i` or `sudo tuxmend fix` to repair items one by one.
3. Open `sudo tuxmend web` when you want the local operations panel.

After install, the short alias `tmd` is also available, for example `tmd doctor`, `sudo tmd fix`, and `sudo tmd web`. `tuxmend --version` or `tmd --version` prints the installed version.

### Uninstall

Preview the plan first, then apply it. Uninstall stops and removes the systemd units, restores `optimize` changes, and deletes `/usr/local/bin/tuxmend`, the `tmd` symlink, and tuxmend data and config:

```bash
tmd uninstall
sudo tmd uninstall --apply
sudo tmd uninstall --apply --keep-config
```

`--keep-config` keeps `~/.config/tuxmend`.

## Recommended Workflow

1. On a cloud VPS, start with `tuxmend sg`. When you are ready to open SSH, run `tuxmend sg --provider aws --port 22 --source <your-public-ip>` and confirm you can still connect from your own address.
2. Run `tuxmend init`, review the plan, then `sudo tuxmend init --apply`. On Debian/Ubuntu and RHEL-family systems this refreshes package indexes on apt, installs security updates, installs baseline tools, sets timezone and NTP, and enables the host firewall after the SSH port is confirmed. Open a service port explicitly with `--allow-port 443/tcp`.
3. On Arch, upgrade yourself with `pacman -Syu`. Neither `init` nor `update --apply` upgrades a rolling release.
4. Check `tuxmend dns`, `tuxmend disk`, `tuxmend ports`, and `tuxmend net check`, then run `tuxmend doctor` for the overall picture. Use `tuxmend net domain example.com` for DNS, TLS, and HTTP status.
5. To act on findings, use `sudo tuxmend doctor -i` or `sudo tuxmend web`. Add `tuxmend fleet` once you have more than one machine.

Append a daily report at 09:00:

```cron
0 9 * * * /usr/local/bin/tuxmend check >> /var/log/tuxmend.log 2>&1
```

Or install the optional timer with `sudo tuxmend service install --apply`.

## Command Reference

Commands that change the system stay in dry-run mode until you add `--apply`. Report-style commands can print structured JSON with `--json`. A few cases behave differently:

- `web` starts the dashboard and does not print JSON.
- `fix --json` and `doctor -i --json` skip the interactive loop and print the same JSON report as `doctor --json`.
- `notify show` and `notify test` honor `--json`. `notify set` writes the config and prints a confirmation line.
- `fleet remove` prints a short status line.

| Command | What it does | Common flags |
|---|---|---|
| `init` | New-machine plan: refresh packages, run the `update` safety gate, install baseline tools, set timezone/NTP, open SSH on the host firewall, and remind you to harden SSH | `--apply` `--allow-port` `--json` |
| `clean` | Estimate reclaimable space, then clear package-manager caches and, when `journalctl` is present, vacuum journals older than 7 days. If Docker is available, also preview dangling images and build cache | `--apply` `--docker` `--json` |
| `monitor` | Load, memory, disks, listening ports, failed services, SSH login failures, pending updates | `--json` |
| `audit` | Score SSH root/password login, firewall, fail2ban, automatic updates, and disk pressure | `--json` |
| `check` | `monitor` + `audit`. Can send a summary when a red finding is present | `--json` `--notify` |
| `update` | Show pending packages, security updates, reboot state, locks, and free disk. Default `--apply` installs security updates only; `--all` upgrades everything. Can toggle automatic security updates. Never reboots | `--apply` `--all` `--auto on/off` `--json` |
| `dns` | Test resolvers and flag the Tailscale / `100.64.0.0/10` DNS trap | `--apply` `--servers` `--json` |
| `net` | Read-only network diagnostics. `check` covers routes, gateways, public TCP, DNS, HTTPS, and local listeners. `domain` checks resolution, TCP, certificates, and HTTP status for a domain, IP, or URL | `check` / `domain`, `--ports` `--port` `--timeout` `--warn-days` `--i-own-it` `--json` |
| `disk` | Capacity, inodes, journals, package caches, Docker usage, large directories, SMART. Reports only | `--json` |
| `doctor` | One-shot red/yellow/green checkup with copyable next commands. `-i` starts interactive item-by-item repair | `--json` `--notify` `-i`/`--interactive` |
| `fix` | Interactive item-by-item repair, same as `doctor -i`. Exits on a non-TTY. With `--json`, prints the checkup report | `--json` |
| `logins` | Successful login sources and SSH brute-force detection, read-only | `--json` |
| `startup` | Enabled-service inventory and disable suggestions; core units cannot be disabled | `status` / `list` / `disable` / `enable`, `--apply` `--json` |
| `notify` | Alert delivery over Webhook / Telegram / WeCom | `show` / `set` / `test`, `--webhook` `--wecom-webhook` `--telegram-token` `--telegram-chat` `--config`; `--json` for `show` / `test` |
| `web` | Five-category operations panel: preview or skip checklist items, auto-refresh after a successful fix. Default `127.0.0.1:8765` + token; `--readonly` restores view-only mode | `--host` `--port` `--token` `--readonly` `--show-token` |
| `fleet` | Check machines you own over SSH keys | `list` / `add` / `remove` / `check`, `--name` `--host` `--user` `--port` `--identity` `--config`; `--json` for `list` / `add` / `check` |
| `ports` | Inspect local listeners; optionally scan a host you own | `--scan` `--ports` `--i-own-it` `--json` |
| `sg` | Cloud security-group walkthrough. Without `--port`, prints general rules only | `--provider` `--port` `--proto` `--source` `--json` |
| `optimize` | Reversible tuning for high-concurrency queues, BBR, nofile, journald, and related items; `--restore` puts saved values back | `--apply` `--restore` `--only` `--list` `--swap-size` `--json` |
| `ssh` | SSH status, public-key management, lockout-safe hardening, and rollback | `status` / `keys` / `add-key` / `remove-key` / `harden` / `restore`, `--apply` `--force` `--json` |
| `security` | Fail2ban, automatic security updates, and kernel network hardening | `status` / `net` / `fail2ban` / `auto-updates`, `--apply` `--restore` `--json` |
| `forward` | IPv4/IPv6 forwarding toggle. Off by default | `status`, `--ipv4 on/off` `--ipv6 on/off` `--apply` `--json` |
| `swap` | Show or create/remove a tuxmend-managed swapfile | `status` / `create` / `remove`, `--size` `--apply` `--json` |
| `mirror` | Speed-test and switch the distro main mirror (official / TUNA / USTC / Aliyun / Tencent). Failed refresh rolls back | `test` / `status` / `set`, `--apply` `--json` |
| `tz` | Show or set the timezone and toggle NTP | `set` / `ntp`, `--apply` `--json` |
| `hostname` | Show or change the hostname after RFC 1123 checks | `set`, `--apply` `--json` |
| `service` | Optional systemd units: local dashboard + daily checkup | `install` / `status` / `uninstall`, `--apply` `--json` |
| `uninstall` | Remove tuxmend-managed files, restore optimize changes, and list what is left untouched | `--apply` `--keep-config` `--json` |

<details>
<summary>Show detailed usage for every subcommand</summary>

### Overview

#### `doctor` / `fix`

```bash
tuxmend doctor
tuxmend doctor --json
sudo tuxmend doctor -i
sudo tuxmend fix
```

- Plain `tuxmend doctor`, `--json`, and non-TTY runs (scripts, cron, CI) stay read-only and non-interactive.
- `-i` / `--interactive` or `tuxmend fix` starts the loop: run the checkup, then pick a remaining red/yellow item by number. `s <n>` skips, `r` rescans, `u` shows or restores skipped items, and `q` quits.
- Items that can be fixed interactively show a dry-run preview, then ask you to confirm. The default answer is no. For updates you can install security patches only, install everything, or cancel.
- SSH, firewall, and exposed-port findings only print guidance. Those settings are never changed automatically.
- Non-root sessions can preview only. A non-TTY `-i`/`fix` exits cleanly instead of hanging.
- `fix --json` or `doctor -i --json` skips the interactive loop and prints the checkup JSON.

The terminal UI is Chinese. In that loop, a fixable item is tagged for interactive repair, and a lockout-sensitive item is tagged as guidance only.

#### `check` / `monitor` / `audit` / `disk`

```bash
tuxmend check
tuxmend monitor --json
tuxmend audit
tuxmend disk
tuxmend doctor --json
```

`audit` reads `sshd_config` and its `Include` files. If the firewall state cannot be read without root, the result is reported as unknown / needs sudo, not as enabled. Without systemd, the failed-service check is marked as skipped. `disk` reports capacity, inodes, journals, package caches, Docker usage, large directories, and SMART. It does not delete files.

### Maintenance

#### `init`

```bash
tuxmend init
tuxmend init --allow-port 443/tcp --allow-port 53/udp
sudo tuxmend init --allow-port 443/tcp --apply
```

- Debian/Ubuntu: `apt-get update`, then the `tuxmend update --apply` safety gate, then `curl wget vim htop git ufw fail2ban unattended-upgrades`.
- RHEL/CentOS/Rocky: the same update gate, then `curl wget vim htop git firewalld fail2ban`.
- Arch: no automatic `pacman -Syu`. The plan tells you to upgrade and install packages yourself so you do not create a partial upgrade.
- Sets the timezone to `Asia/Shanghai` and enables NTP. Both steps use `timedatectl` and stop with an error if systemd is not running.
- On apt systems the firewall step still runs even if `ufw` was not installed yet; after packages land, tuxmend opens the detected SSH ports and then enables the firewall. dnf/yum does the same with firewalld. If the SSH port cannot be confirmed, the firewall is left alone.
- `--allow-port PORT/PROTO` can be repeated, for example `443/tcp` or `53/udp`. Other listening ports are listed as candidates and are not opened automatically. If enable fails, tuxmend rolls back the rules it just added.
- SSH hardening only backs up `sshd_config`. Password login is never disabled automatically.

#### `update`

```bash
tuxmend update
sudo tuxmend update --apply
```

- Read-only mode reports pending updates, security updates, the package list, reboot state, package-manager locks, free space on `/` and `/boot`, and automatic-update status.
- `--apply` requires root, enough free disk, and no package manager already running.
- The default is security updates only. A full system upgrade needs explicit `--all` and warns that services may restart briefly.
- apt: the default security path refreshes indexes, then uses the system `python3-apt` bindings to commit only candidate versions from this distro's security origins. `--all` runs a noninteractive `apt-get upgrade` with `DEBIAN_FRONTEND=noninteractive` and `--force-confdef --force-confold`. Automatic reboot still causes a refusal.
- dnf/yum: `upgrade --security -y` by default; `--all` runs a full `upgrade -y`.
- `tuxmend update --auto on/off` toggles periodic security updates (`unattended-upgrades` / `dnf-automatic` / a systemd timer) and stays in dry-run until `--apply`. dnf/yum needs systemd. On apt, the toggle cannot be enabled if `unattended-upgrades` is missing and systemd is not running.
- pacman: never upgraded automatically. Run `pacman -Syu` yourself.
- Never reboots the machine.

#### `clean`

```bash
tuxmend clean
sudo tuxmend clean --apply
```

- Runs `apt-get clean` or `dnf/yum clean all`. If `journalctl` is present, it also runs `journalctl --vacuum-time=7d`.
- If `docker` is installed and the daemon answers, the preview also lists reclaimable build cache and dangling images.
- Does not run `autoremove`. Review `apt-get -s autoremove` yourself first.
- Does not wipe `~/.cache`.
- Does not delete Docker data by default. `--docker` or a separate panel confirmation runs `docker builder prune` and `docker image prune` only. Running containers and volumes stay untouched.
- `--apply` requires root.

#### `mirror`

```bash
tuxmend mirror test
tuxmend mirror set tuna
sudo tuxmend mirror set tuna --apply
```

- Built-in choices: official, TUNA, USTC, Aliyun, and Tencent Cloud. `test` measures HTTP/HTTPS reachability and latency with the standard library, then recommends the fastest reachable mirror. `status` is the same as `test`.
- Only the distro main source is rewritten. Docker, Nginx, NodeSource, and other third-party sources stay untouched.
- Supports classic `/etc/apt/sources.list` and DEB822 `ubuntu.sources` / `debian.sources`. On RHEL/Rocky/Alma only the main repo files are considered.
- The current files are backed up and written atomically. After the switch tuxmend refreshes the index (`apt-get update` / `dnf makecache`) and rolls back automatically if that fails.

### Performance

#### `optimize`

```bash
tuxmend optimize
tuxmend optimize --list
sudo tuxmend optimize --apply
sudo tuxmend optimize --only swappiness,journald --apply
sudo tuxmend optimize --restore --apply
```

There are eight reversible items:

1. `swappiness`: set `vm.swappiness` to `10`.
2. `somaxconn`: raise connection queues and the local port range to high-concurrency targets, without lowering values that are already higher.
3. `bbr`: enable BBR + `fq`. If `tcp_bbr` is not loaded yet, tuxmend probes `modprobe -n tcp_bbr` and loads it on `--apply`, then persists `/etc/modules-load.d/tuxmend-bbr.conf`.
4. `fstrim`: enable `fstrim.timer`. Skipped when systemd is not running.
5. `journald`: write `/etc/systemd/journald.conf.d/99-tuxmend.conf` with `SystemMaxUse=200M`. Skipped when systemd is not running.
6. `filemax`: raise `fs.file-max` and `net.ipv4.tcp_fastopen` when they are below the target.
7. `nofile`: raise the per-process open-file limit to `1048576` in limits.d and, when systemd is present, `DefaultLimitNOFILE`.
8. `swap`: when memory is 2G or less and swap is missing, offer a marked swapfile with mode `0600`. Larger machines can create swap with `tmd swap create`.

- `--list` shows every item, `--only swappiness,journald` applies a subset, and `--restore` puts saved values back.
- Original values are stored in `/var/lib/tuxmend/state.json`. Persistence goes to `/etc/sysctl.d/99-tuxmend.conf`.
- An existing file that is not managed by tuxmend, or a symlink, is not overwritten.
- OpenVZ, LXC, Docker, and filesystems such as Btrfs refuse swapfile creation with a clear reason. Restore and uninstall remove only the marked swapfile that tuxmend created.
- CPU governors, transparent huge pages, fstab, and broad kernel tuning are left alone.

#### `swap`

```bash
tuxmend swap
tuxmend swap status
sudo tuxmend swap create --size 2G --apply
sudo tuxmend swap remove --apply
```

- Accepts `512M`, `1G`, `2G`, `4G`, `8G`, or another valid size. Creation requires free disk of at least the swap size plus 1G.
- Only creates or removes a file marked `# tuxmend-swap`. Containers and filesystems such as Btrfs or ZFS are refused with a reason.
- The Performance panel has a Swap card with usage, a size dropdown, create/rebuild, and remove.

#### `forward`

```bash
tuxmend forward
sudo tuxmend forward --ipv4 on --ipv6 off --apply
```

- Shows or toggles `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`, persisted in `/etc/sysctl.d/99-tuxmend-forward.conf`.
- Generic `optimize --apply` never turns forwarding on. Docker, WireGuard, Tailscale, and relay hosts are the usual cases.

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

- Common timezones include `Asia/Shanghai`, `Asia/Tokyo`, `Asia/Hong_Kong`, `Asia/Singapore`, `UTC`, `America/Los_Angeles`, and `Europe/London`.
- Timezone and hostname values are validated to block path tricks and command injection. Hostnames must match RFC 1123.
- Changing the timezone or toggling NTP uses `timedatectl` and needs systemd. Hostname changes fall back to the `hostname` command when systemd is not running.
- The panel settings card can pick a timezone, enable NTP, and change the hostname, still with preview then confirm.

#### `startup`

```bash
tuxmend startup
tuxmend startup disable cups.service
sudo tuxmend startup disable cups.service --apply
sudo tuxmend startup enable cups.service --apply
```

- Lists systemd enabled services as protected / keep / optional. `list` is the same as the default `status` action.
- Core units such as `ssh`, `sshd`, `networking`, `systemd-networkd`, `NetworkManager`, `ufw`, `firewalld`, and `systemd-journald` cannot be disabled.
- Dry-run by default. Hosts without systemd get a clear message instead of a crash.

### Security

#### `dns`

```bash
tuxmend dns
sudo tuxmend dns --apply
sudo tuxmend dns --apply --servers 223.5.5.5,119.29.29.29
```

- Only public resolver addresses are accepted. Private, loopback, and `100.64.0.0/10` addresses are rejected.
- Candidate servers are probed before anything is written.
- If `systemd-resolved` is active, changes go through `resolvectl`. A NetworkManager or other `resolv.conf` symlink is not rewritten in place. Without systemd, a regular `resolv.conf` file can still be checked and updated.
- The current config is backed up, name resolution is tested afterwards, and a failed test rolls the change back.

#### `logins`

```bash
tuxmend logins
tuxmend doctor
```

- Reads `journalctl`, `/var/log/auth.log`, `/var/log/secure`, and `last` when they exist.
- Summarizes successful login IPs, public IPs worth checking, and high-volume SSH failure sources. The same findings appear in `audit`, `doctor`, and the web panel.

#### `ports`

```bash
tuxmend ports
tuxmend ports --scan 1.2.3.4 --ports 22,80,443 --i-own-it
```

- Local mode uses `ss` and highlights services bound to all interfaces or a public address. If `ss` is missing, the report says so instead of claiming nothing is listening.
- `--scan` also requires `--i-own-it`. A single scan is capped at 2048 ports.
- Scan only hosts you own or are authorized to test.

#### `net`

```bash
tuxmend net check
tuxmend net check --ports 22,80,443
tuxmend net domain example.com
tuxmend net domain https://example.com --warn-days 21
```

- `tuxmend net` with no subcommand is the same as `net check`. The command is read-only and does not change routing, DNS, or the firewall.
- `check` inspects default routes, gateways, public TCP reachability, system resolvers, a few HTTPS targets, and local listeners. `--ports` selects the local TCP ports to verify.
- `domain` accepts up to 10 targets: a domain, an IP, or an `http`/`https` URL. HTTPS defaults to port 443 and HTTP to port 80.
- `--warn-days` defaults to 30 and cannot be lower than 7. It applies to HTTPS only. Remaining certificate lifetime below that value is yellow; under 7 days or a failed validation is red.
- Private addresses, localhost, and non-standard ports require `--i-own-it`. `--timeout` is the budget for the whole batch and must be between 0.5 and 15 seconds.

#### `sg`

```bash
tuxmend sg
tuxmend sg --provider aws --port 22 --source 1.2.3.4
```

- `--provider` accepts `aliyun`, `tencent`, `huawei`, `aws`, and `oracle`. Unknown values fall back to a generic walkthrough.
- Without `--port`, you only get the general rules. With a port, you get console steps for that provider.
- `--proto` defaults to `tcp`. For SSH, an omitted `--source` becomes a placeholder for your public IP with a `/32` suffix.
- tuxmend does not call cloud APIs or change security-group rules.

#### `ssh`

```bash
tuxmend ssh
tuxmend ssh keys --user ubuntu
sudo tuxmend ssh add-key "ssh-ed25519 AAAA... comment" --user ubuntu --apply
sudo tuxmend ssh harden --disable-password --root prohibit-password --apply
sudo tmd ssh harden --port 2222 --disable-password --apply
sudo tuxmend ssh restore --apply
```

- `status` shows the effective port, password/root login, keys, socket state, and risk warnings.
- Public keys are checked for type and base64 blob, de-duplicated by type plus blob, and permissions are corrected to `~/.ssh` `0700` and `authorized_keys` `0600`.
- Hardening stays in dry-run until `--apply`. Disabling password login requires an existing key. `PermitRootLogin no` requires a non-root sudo user. `--force` skips those guards at your own risk.
- Changes follow OpenSSH first-match-wins, including Ubuntu `ssh.socket`. A port change opens the new firewall port first. A failed `sshd -t` rolls back automatically. Open a new session afterwards and update the cloud security group.

#### `security`

```bash
tuxmend security
sudo tuxmend security net --apply
sudo tuxmend security net --restore --apply
sudo tuxmend security fail2ban --apply
sudo tuxmend security auto-updates --apply
```

- Reports Fail2ban, automatic security updates, and kernel network settings such as syncookies, rp_filter, and disabled ICMP redirects or source routing.
- Kernel settings go to `/etc/sysctl.d/99-tuxmend-security.conf` and can be restored.

### Ops

#### `web`

```bash
tuxmend web
sudo tuxmend web
tuxmend web --readonly
tuxmend web --show-token
```

- Binds to `127.0.0.1:8765` by default. Use an SSH tunnel or a private network if you need to view it remotely.
- A token is always required. If you omit `--token`, tuxmend reads or creates a local token file: `~/.config/tuxmend/web.token` for a normal user, `/var/lib/tuxmend/web.token` for root, mode `0600`. The token is never written into the systemd unit or process command line. `--show-token` prints the saved value.
- The top navigation has five categories: Overview (default), Maintenance, Performance, Security, and Ops. The live panel labels those tabs in Chinese.
- Overview shows the overall health score, security audit score, green/yellow/red counts, and four shortcut buttons. Fixable checklist items can be previewed and applied; Skip for now hides an item for this session. Any successful write in any category refreshes the scores and lists immediately.
- By default this is an operations panel with two-step confirmation: preview the dry-run plan, then confirm before applying. It can clean caches, install security or full updates, apply or restore optimize changes, switch mirrors, change timezone/NTP/hostname, save notify/fleet forms, disable or re-enable non-core startup units, and refresh fleet checks.
- Notify and fleet can be filled in on the page. Secrets are shown only as configured, never echoed back.
- Every POST write checks same-origin Host/Origin and a CSRF token, so a malicious page in the local browser cannot trigger actions.
- `--readonly` restores view-only mode: write APIs return 405 and action buttons are hidden.
- A non-root session can preview plans; applying changes requires `sudo tuxmend web`.
- The Security tab can preview and apply SSH hardening, key management, Fail2ban, automatic updates, and kernel network settings. Password-login changes still go through the lockout guards. Firewall resets stay copy-paste guidance.
- Panel writes are appended to a local audit log that the UI can display.
- Without systemd the panel can still be started by hand. Timezone, NTP, and startup-service actions that need systemd are hidden or reported as unavailable.

#### `fleet`

```bash
tuxmend fleet add --name nyc-01 --host 1.2.3.4 --user root --identity ~/.ssh/id_ed25519
tuxmend fleet list
tuxmend fleet
tuxmend fleet remove --name nyc-01
```

- The default action is `check`. If the remote host has `tuxmend`, it runs `doctor --json`; otherwise it falls back to basic host facts.
- Inventory lives in `~/.config/tuxmend/fleet.json` unless you pass `--config`. Passwords are never stored.
- Host, user, and identity values are validated so SSH options cannot be smuggled in. IPv6 targets are contacted as `[addr]`.

#### `notify`

```bash
tuxmend notify set --webhook https://example.com/hook
tuxmend notify set --telegram-token 123:ABC --telegram-chat 42
tuxmend notify set --wecom-webhook https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...
tuxmend notify test
tuxmend doctor --notify
tuxmend check --notify
```

- Uses only the standard library to send HTTPS POST requests. Config lives in `~/.config/tuxmend/notify.json` with mode `0600`. Pass `--config` to use another path.
- `notify show` reports that a channel is configured and never prints secrets.
- `doctor --notify` / `check --notify` send a summary when a red finding is present.
- `notify show --json` and `notify test --json` print JSON. `notify set` writes the file and prints a confirmation line.

#### `service`

```bash
tuxmend service
sudo tuxmend service install --apply
sudo tuxmend service uninstall --apply
```

- Optional. Manual `doctor` / `web` works without it.
- Installs `tuxmend-web.service` (localhost only; token comes from `/var/lib/tuxmend/web.token`, not the unit file) and `tuxmend-doctor.timer` (daily checkup; see `journalctl -u tuxmend-doctor`).
- Units set `NoNewPrivileges`, `ProtectSystem=full`, and `ProtectHome=read-only`.
- Existing units that tuxmend does not manage, and symlink targets, are not overwritten or deleted.
- The root service only starts from a root-owned, non-writable `/usr/local/bin/tuxmend` or `/usr/bin/tuxmend`.
- Without systemd, install is refused with a clear message.

#### `uninstall`

```bash
tuxmend uninstall
sudo tuxmend uninstall --apply
sudo tuxmend uninstall --apply --keep-config
```

- Removes managed systemd units, the optimize sysctl file after restoring runtime values, `/etc/systemd/journald.conf.d/99-tuxmend.conf`, `99-tuxmend-security.conf`, `99-tuxmend-forward.conf`, `tuxmend-bbr.conf`, `99-tuxmend-nofile.conf`, fstrim if tuxmend enabled it, the marked swapfile that tuxmend created, `/usr/local/bin/tuxmend`, the `/usr/local/bin/tmd` alias when it is a symlink to that binary, `~/.config/tuxmend` (including the original sudo user), `/var/lib/tuxmend`, and the log file.
- Leaves timestamped `.bak-*` files, packages installed by `init`, firewall/DNS/timezone changes, the git checkout, and other users' config directories.
- Refuses to delete a binary without the tuxmend marker, or a unit/file that tuxmend does not manage. A regular file or unrelated symlink at `/usr/local/bin/tmd` is left in place.
- `--keep-config` keeps `~/.config/tuxmend`.
- A user install at `~/.local/bin/tuxmend`, or a custom install directory, is not removed by uninstall. Delete that binary yourself. If `~/.local/bin/tmd` is a symlink to `tuxmend` in the same directory, uninstall includes that alias in the plan and removes it.

</details>

## Security Design

These are the operating defaults.

- **Dry-run by default.** System-changing commands print a plan unless you pass `--apply`. Panel writes need two-step confirmation.
- **Atomic writes and timestamped backups.** `sshd_config`, `resolv.conf`, mirror files, and optimize drop-ins are copied aside as `.bak-YYYYMMDDHHMMSS` before edits. Critical files are written through a same-directory temporary file and then replaced.
- **SSH and firewall lockout guards.** SSH hardening stays in dry-run until you apply it. Password login is not disabled unless a public key is already present, and a failed `sshd -t` rolls back. ufw/firewalld is enabled only after the detected SSH ports are allowed. If those ports cannot be confirmed, the firewall step is refused. Keep a cloud console or VNC session anyway.
- **Local panel.** `web` binds to `127.0.0.1:8765` by default and always requires a token. Every POST write checks same-origin Host/Origin and a CSRF token. Pass `--readonly` for a view-only panel.
- **Update policy.** The default installs security updates only. A full upgrade needs `--all`. Updates never reboot the box.
- **Data stays on the machine.** Reports, dashboard data, and `fleet` inventory are local. `fleet` uses your own SSH keys to reach your own hosts.
- **Scans and security groups.** `ports --scan` is only for machines you own or are authorized to test. `sg` prints console steps for Aliyun, Tencent Cloud, Huawei Cloud, AWS, and Oracle. It never logs into a cloud account or changes rules. Do not expose SSH, MySQL, Redis, or similar ports to `0.0.0.0/0`.

**Scope and warranty.** tuxmend helps with bootstrap, inspection, and hardening. It is not antivirus and does not replace backups, EDR, or ordinary operations work. A clean report only means the checks that ran did not find an obvious problem. The software is MIT-licensed and provided as-is, without warranty. The authors are not liable for lockouts, data loss, or downtime. See [LICENSE](LICENSE).

## FAQ

**Do I need root?**  
Read-only checks, monitoring, and panel previews can run as a normal user. Applying changes needs `sudo`: `--apply` for `init`, `clean`, `update`, `dns`, `optimize`, `mirror`, `tz`, and `hostname`; `--apply` for `startup disable` / `startup enable`; `--apply` for `service install` / `service uninstall`; and `uninstall --apply`. `sudo tuxmend doctor -i`, `sudo tuxmend fix`, and `sudo tuxmend web` are required to apply repairs. A normal user can preview only.

**Why doesn't `clean` wipe `~/.cache` or run autoremove?**  
User caches often contain application data, and autoremove can remove packages you still need. Both stay manual.

**Why does the dashboard return 401?**  
That is expected without the token. Use the URL printed at startup, or `tuxmend web --show-token`. Do not publish a tokenized URL.

**Why does the panel say it needs root to apply a fix?**  
A normal user can preview the plan. Run `sudo tuxmend web` when you actually want to apply changes.

**Why won't Arch upgrade automatically?**  
A sync without a full upgrade can brick a rolling release. `update --apply` refuses to run under pacman.

**Does this work without systemd?**  
Most of it does. Core checks, `clean`, `update`, `mirror`, `dns`, `disk`, `ports`, and `web` still run. Features that need systemd detect the environment and skip or refuse cleanly: `service` cannot install units, `startup` cannot list boot services, `tz set` / `tz ntp` need `timedatectl`, `update --auto` on dnf/yum needs a systemd timer, and `optimize` skips `fstrim.timer` and the journald size cap. This is common in containers and some WSL setups.

**Can this lock me out of SSH?**  
Plain `init` and `doctor` do not turn password login off for you. `tmd ssh harden --apply` refuses to disable passwords until a key works, and a failed check rolls back. ufw/firewalld is enabled only after the detected SSH ports are allowed. Keep a cloud console or VNC session anyway.

**Why is `tuxmend` not found after a user install?**  
A non-root install writes `~/.local/bin/tuxmend`. If that directory is not on `PATH`, add it using the hint printed at the end of the installer.

## Supported Platforms

- Debian / Ubuntu (apt)
- RHEL / CentOS / Rocky (dnf/yum)
- Arch (pacman: updates are reported, never applied automatically)
- Firewalls: ufw, firewalld, nftables, iptables
- Python 3, no third-party dependencies

When the process is not root, `ss`/`ufw` is missing, or systemd is not running, the corresponding checks say they could not be completed. They do not pretend the host is healthy.

## License

MIT. Provided as-is, without warranty. See [Security Design](#security-design) and [LICENSE](LICENSE).
