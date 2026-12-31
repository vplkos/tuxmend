# tuxmend — a practical safety toolkit for Linux servers

[简体中文](README.md) | English

[![Python 3](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-2ea44f)](#security-principles)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Distros](https://img.shields.io/badge/distros-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Arch-orange)](#supported-platforms)

You just got a VPS, and the next step is a pile of half-remembered commands. **tuxmend shows you what is actually wrong, then tells you what to run next.**

It is a single Python 3 script with no third-party packages. Use it to inspect a new box, review updates, DNS, disks, and listening ports, open a read-only local dashboard, or check several machines you already own over SSH.

> The project used to be called tuxguard. After install the command is `tuxmend`; the script file is still `linux_guardian.py`. Current version: **0.4.1**. Repository: <https://github.com/vplkos/tuxmend>.

## Quick Start

On a fresh machine you can be looking at a health report in about a minute. Start with a read-only check:

```bash
git clone https://github.com/vplkos/tuxmend.git
cd tuxmend
python3 linux_guardian.py doctor
```

To install the `tuxmend` command:

```bash
sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend
tuxmend doctor
```

`doctor` does not change the system. Read the findings first, then decide whether a write action such as `sudo tuxmend init --apply` is worth running.

## What it looks like

**Read-only web panel** (`tuxmend web`): health summary, memory/disk, and each finding with a command you can copy.

![tuxmend read-only web panel](docs/web-panel.svg)

**One-shot terminal checkup** (`tuxmend doctor`): red/yellow/green results, a score, and suggested next commands.

![tuxmend doctor checkup](docs/doctor.svg)

> Both screenshots come from a real machine: memory was exhausted, 163 security updates were pending, and SSH password login was still enabled. tuxmend puts those hidden problems in front of you and tells you what to type next.

---

## Important notices

- **Not antivirus.** tuxmend helps with bootstrap, inspection, and hardening. It does not detect malware and does not replace backups, EDR, or ordinary operations work.
- **A clean report is not a guarantee.** A good score only means the checks that ran did not find an obvious problem.
- **Dry-run by default.** Commands that change the system (`init`, `clean`, `update`, `dns`, `optimize`, `service`, `uninstall`) only print a plan unless you pass `--apply`.
- **Backups before edits.** Config changes are backed up with a timestamp, but you should still keep your own backups and a console/VNC path in case you lock yourself out.
- **Scan only machines you own or are authorized to test.** `ports --scan` is not a license to probe other people's systems.
- **Cloud security groups stay your responsibility.** `sg` prints console steps for Aliyun, Tencent Cloud, Huawei Cloud, AWS, and Oracle. It never logs into a cloud account or changes rules for you. Do not expose SSH, MySQL, Redis, or similar ports to `0.0.0.0/0`.
- **Data stays on the machine.** Reports, dashboard data, and `fleet` inventory are local. `fleet` uses your own SSH keys to reach your own hosts.
- **MIT, no warranty.** The software is provided as-is. The authors are not liable for lockouts, data loss, or downtime.

---

## Command overview

Every subcommand accepts `--json` except `web`, which starts the dashboard instead of printing a report. Commands that change the system stay in dry-run mode until you add `--apply`.

| Command | What it does | Common flags |
|---|---|---|
| `init` | New-machine plan: refresh packages, run the `update` safety gate, install baseline tools, set timezone/NTP, open SSH on the host firewall, and remind you to harden SSH | `--apply` `--json` |
| `clean` | Estimate reclaimable space, then clear package-manager caches and vacuum systemd journals older than 7 days | `--apply` `--json` |
| `monitor` | Load, memory, disks, listening ports, failed services, SSH login failures, pending updates | `--json` |
| `audit` | Score SSH root/password login, firewall, fail2ban, automatic updates, and disk pressure | `--json` |
| `check` | `monitor` + `audit` | `--json` |
| `update` | Show pending/security updates, reboot state, locks, and free disk. `--apply` installs security updates only, refuses unsafe conditions, and **never reboots** | `--apply` `--json` |
| `dns` | Test resolvers and flag the Tailscale / `100.64.0.0/10` DNS trap | `--apply` `--servers` `--json` |
| `disk` | Capacity, inodes, journals, package caches, Docker usage, large directories, SMART. Reports only | `--json` |
| `doctor` | One-shot red/yellow/green checkup with copyable next commands | `--json` |
| `web` | Read-only dashboard, default `127.0.0.1:8765`, token required | `--host` `--port` `--token` |
| `fleet` | Check machines you own over SSH keys | `list` / `add` / `remove` / `check`, `--name` `--host` `--user` `--port` `--identity` `--config` `--json` |
| `ports` | Inspect local listeners; optionally scan a host you own | `--scan` `--ports` `--i-own-it` `--json` |
| `sg` | Cloud security-group walkthrough. Without `--port`, prints general rules only | `--provider` `--port` `--proto` `--source` `--json` |
| `optimize` | Reversible tuning for swappiness, somaxconn, BBR, and fstrim | `--apply` `--json` |
| `service` | Optional systemd units: local dashboard + daily checkup | `install` / `status` / `uninstall`, `--apply` `--json` |
| `uninstall` | Remove tuxmend-managed files, restore optimize changes, and list what is left untouched | `--apply` `--keep-config` `--json` |

## Suggested first-day workflow

1. `tuxmend sg` for the ground rules, then `tuxmend sg --provider aws --port 22 --source <your-public-ip>` when you are ready to open a specific port.
2. `tuxmend init`, review the plan, then `sudo tuxmend init --apply`.
3. `tuxmend update`, then `sudo tuxmend update --apply` if the safety checks pass. Reboot yourself if the report says one is required.
4. `tuxmend dns`, `tuxmend disk`, and `tuxmend ports`.
5. `tuxmend doctor` for the overall picture.
6. Add `tuxmend fleet` and `tuxmend web` once you have more than one machine.

## Command notes

### `init`

```bash
tuxmend init
sudo tuxmend init --apply
```

- Debian/Ubuntu: `apt-get update`, then the `tuxmend update --apply` safety gate, then `curl wget vim htop git ufw fail2ban unattended-upgrades`.
- RHEL/CentOS/Rocky: the same update gate, then `curl wget vim htop git firewalld fail2ban`.
- Arch: no automatic `pacman -Syu`. The plan tells you to upgrade and install packages yourself so you do not create a partial upgrade.
- Sets the timezone to `Asia/Shanghai` and enables NTP.
- On apt systems the firewall step still runs even if `ufw` was not installed yet; after packages land, tuxmend opens the detected SSH ports and then enables the firewall. dnf/yum does the same with firewalld. If the SSH port cannot be confirmed, the firewall is left alone.
- SSH hardening only backs up `sshd_config`. Password login is **never** disabled automatically.

### `clean`

```bash
tuxmend clean
sudo tuxmend clean --apply
```

- Runs `apt-get clean` or `dnf/yum clean all`, plus `journalctl --vacuum-time=7d`.
- Does **not** run `autoremove`. Review `apt-get -s autoremove` yourself first.
- Does **not** wipe `~/.cache`.
- `--apply` requires root.

### `update`

```bash
tuxmend update
sudo tuxmend update --apply
```

- Read-only mode reports pending updates, security updates, reboot state, package-manager locks, and free space on `/` and `/boot`.
- `--apply` requires root, enough free disk, and no package manager already running.
- apt: `apt-get update`, then `unattended-upgrade`. The run is refused if `unattended-upgrades` is missing, automatic reboot is enabled, or Allowed-Origins includes a non-security source.
- dnf/yum: `upgrade --security -y`.
- pacman: **never upgraded automatically**. Run `pacman -Syu` yourself.
- **Never reboots the machine.**

### `dns`

```bash
tuxmend dns
sudo tuxmend dns --apply
sudo tuxmend dns --apply --servers 223.5.5.5,119.29.29.29
```

- Only public resolver addresses are accepted. Private, loopback, and `100.64.0.0/10` addresses are rejected.
- Candidate servers are probed before anything is written.
- If `systemd-resolved` is active, changes go through `resolvectl`. A NetworkManager or other `resolv.conf` symlink is not rewritten in place.
- The current config is backed up, name resolution is tested afterwards, and a failed test rolls the change back.

### `web`

```bash
tuxmend web
tuxmend web --host 127.0.0.1 --port 8765 --token 'choose-your-own'
```

- Binds to `127.0.0.1:8765` by default. Use an SSH tunnel or a private network if you need to view it remotely.
- **A token is always required.** If you omit `--token`, tuxmend generates one and prints the `?token=` URL once. Send it as the `X-Tuxmend-Token` header or as a query parameter.
- The panel is read-only. Write methods are rejected.
- The optional systemd unit starts the same local dashboard. Read the generated token from `journalctl -u tuxmend-web`.

### `fleet`

```bash
tuxmend fleet add --name nyc-01 --host 1.2.3.4 --user root --identity ~/.ssh/id_ed25519
tuxmend fleet list
tuxmend fleet
tuxmend fleet remove --name nyc-01
```

- The default action is `check`. If the remote host has `tuxmend`, it runs `doctor --json`; otherwise it falls back to basic host facts.
- Inventory lives in `~/.config/tuxmend/fleet.json` unless you pass `--config`. Passwords are never stored.
- Host, user, and identity values are validated so SSH options cannot be smuggled in. IPv6 targets are contacted as `[addr]`.

### `ports`

```bash
tuxmend ports
tuxmend ports --scan 1.2.3.4 --ports 22,80,443 --i-own-it
```

- Local mode uses `ss` and highlights services bound to all interfaces or a public address. If `ss` is missing, the report says so instead of claiming nothing is listening.
- `--scan` also requires `--i-own-it`. A single scan is capped at 2048 ports.
- Scan only hosts you own or are authorized to test.

### `sg`

```bash
tuxmend sg
tuxmend sg --provider aws --port 22 --source 1.2.3.4
```

- `--provider` accepts `aliyun`, `tencent`, `huawei`, `aws`, and `oracle`. Unknown values fall back to a generic walkthrough.
- Without `--port`, you only get the general rules. With a port, you get console steps for that provider.
- `--proto` defaults to `tcp`. For SSH, an omitted `--source` becomes the placeholder `<your-public-ip>/32`.
- tuxmend does not call cloud APIs or change security-group rules.

### `optimize`

```bash
tuxmend optimize
sudo tuxmend optimize --apply
```

- Only four reversible items: `vm.swappiness=10`, `net.core.somaxconn=1024`, BBR+fq when the kernel already supports it, and `fstrim.timer`.
- Original values are stored in `/var/lib/tuxmend/state.json`. Persistence goes to `/etc/sysctl.d/99-tuxmend.conf`.
- An existing file that is not managed by tuxmend, or a symlink, is not overwritten.
- CPU governors, transparent huge pages, fstab, and broad kernel tuning are left alone.

### `service`

```bash
tuxmend service
sudo tuxmend service install --apply
sudo tuxmend service uninstall --apply
```

- Optional. Manual `doctor` / `web` works without it.
- Installs `tuxmend-web.service` (localhost only) and `tuxmend-doctor.timer` (daily checkup; see `journalctl -u tuxmend-doctor`).
- Units set `NoNewPrivileges`, `ProtectSystem=full`, and `ProtectHome=read-only`.
- Existing units that tuxmend does not manage, and symlink targets, are not overwritten or deleted.
- The root service only starts from a root-owned, non-writable `/usr/local/bin/tuxmend` or `/usr/bin/tuxmend`.

### `uninstall`

```bash
tuxmend uninstall
sudo tuxmend uninstall --apply
sudo tuxmend uninstall --apply --keep-config
```

- Removes managed systemd units, the optimize sysctl file after restoring runtime values, fstrim if tuxmend enabled it, `/usr/local/bin/tuxmend`, `~/.config/tuxmend` (including the original sudo user), `/var/lib/tuxmend`, and the log file.
- Leaves timestamped `.bak-*` files, packages installed by `init`, firewall/DNS/timezone changes, the git checkout, and other users' config directories.
- Refuses to delete a binary without the tuxmend marker, or a unit/file that tuxmend does not manage.
- `--keep-config` keeps `~/.config/tuxmend`.

### Other read-only commands

```bash
tuxmend check
tuxmend monitor --json
tuxmend audit
tuxmend disk
tuxmend doctor --json
```

`audit` reads `sshd_config` and its `Include` files. If the firewall state cannot be read without root, the result is reported as unknown / needs sudo, not as “enabled”.

## Security principles

- **Dry-run by default.** System-changing commands print a plan unless you pass `--apply`.
- **Backup before edit.** `sshd_config`, `resolv.conf`, and optimize drop-in files are copied aside with a timestamp.
- **Do not lock yourself out.** SSH password login is never turned off automatically. Host firewalls are enabled only after the detected SSH ports are allowed.
- **The dashboard is not left open.** `web` binds to `127.0.0.1:8765` by default, always requires a token, and stays read-only.
- **Updates never reboot the box.** `update --apply` installs security updates only.
- **Standard library only.** Copy the script and run it with Python 3.

## Scheduled checks

Append a daily report at 09:00:

```cron
0 9 * * * /usr/local/bin/tuxmend check >> /var/log/tuxmend.log 2>&1
```

Or install the optional timer with `sudo tuxmend service install --apply`.

## FAQ

**Do I need root?**  
Read-only commands can run as a normal user. `--apply` for `init`, `clean`, `update`, `dns`, and `optimize`, plus systemd install/uninstall and removal of system paths, need `sudo`.

**Why doesn't `clean` wipe `~/.cache` or run autoremove?**  
User caches often contain application data, and autoremove can remove packages you still need. Both stay manual.

**Why does the dashboard return 401?**  
That is expected without the token. Use the URL printed at startup, or pass `--token` yourself. Do not publish a tokenized URL.

**Why won't Arch upgrade automatically?**  
A sync without a full upgrade can brick a rolling release. `update --apply` refuses to run under pacman.

**Does this work without systemd?**  
Yes. `service` will say it cannot install units; the other commands still run. That is common in containers and some WSL setups.

**Can this lock me out of SSH?**  
Password login is not disabled for you. ufw/firewalld is enabled only after the detected SSH ports are allowed; if those ports cannot be confirmed, the firewall step is refused. Keep a cloud console or VNC session anyway.

## Supported platforms

- Debian / Ubuntu (apt)
- RHEL / CentOS / Rocky (dnf/yum)
- Arch (pacman: updates are reported, never applied automatically)
- Firewalls: ufw, firewalld, nftables, iptables
- Python 3, no third-party dependencies

When the process is not root, `ss`/`ufw` is missing, or systemd is not running, the corresponding checks say they could not be completed. They do not pretend the host is healthy.

## Roadmap

- [ ] Alert delivery (Webhook / Telegram / WeCom)
- [ ] Unusual login location detection
- [x] Updates / DNS / disk / doctor checkup
- [x] Reversible optimize / optional systemd service / full uninstall
- [ ] Boot-time service inventory and disable suggestions
- [x] Read-only web panel
- [x] fleet / ports / sg

## License

MIT. Provided as-is, without warranty. See the notices above and [LICENSE](LICENSE).
