#!/usr/bin/env python3
"""tuxmend（Linux 安全管家）：初始化 / 清理 / 监控 / 更新 / DNS / 磁盘 / 体检 / 网页面板 / 多机 / 端口 / 安全组 / 优化 / systemd 服务 / 完整卸载。

声明：不是杀毒软件，不保证绝对安全；默认 dry-run，改前备份；
端口扫描仅限自有机器；云安全组责任在用户；数据只在本机。

零依赖（仅标准库）。所有会改系统的动作默认 dry-run，
必须显式加 --apply 才会执行；改配置文件前自动备份。
"""
from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

VERSION = "0.4.1"


def run(cmd, timeout=15):
    """只接受 argv 列表，禁止把字符串交给 shell，避免拼接注入。"""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return 1, "", "内部错误：命令必须是非空参数列表"
    if not all(isinstance(x, str) for x in cmd):
        return 1, "", "内部错误：命令参数必须是字符串"
    try:
        p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def _atomic_write(path, text, mode=0o644):
    """同目录临时文件 + O_EXCL/O_NOFOLLOW 写入后 replace，避免跟随符号链接。"""
    p = Path(path)
    if p.is_symlink():
        raise OSError(f"{p} 是符号链接，拒绝写入")
    tmp = p.with_name(p.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if tmp.exists() or tmp.is_symlink():
        if tmp.is_symlink() or not tmp.is_file():
            raise OSError(f"临时文件 {tmp} 不是普通文件，拒绝写入")
        tmp.unlink()
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.chmod(tmp, mode)
    os.replace(tmp, p)


def which(name):
    return shutil.which(name) is not None


def human(n):
    for unit in ("B", "K", "M", "G", "T"):
        if abs(n) < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}P"


def dir_size(path):
    total = 0
    p = Path(path)
    if not p.exists():
        return 0
    for root, _dirs, files in os.walk(p, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def read_os_release():
    info = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k] = v.strip().strip('"')
    except OSError:
        pass
    return info


def pkg_manager():
    for name in ("apt-get", "dnf", "yum", "pacman", "apk", "zypper"):
        if which(name):
            return name
    return None


# ---------- 监控 ----------
def mem_info():
    data = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                data[parts[0].rstrip(":")] = int(parts[1]) * 1024
    except OSError:
        return {}
    total = data.get("MemTotal", 0)
    avail = data.get("MemAvailable", data.get("MemFree", 0))
    return {"total": total, "available": avail,
            "used_percent": round((total - avail) * 100 / total, 1) if total else None,
            "swap_total": data.get("SwapTotal", 0), "swap_free": data.get("SwapFree", 0)}


def disk_info():
    out = []
    seen = set()
    try:
        lines = Path("/proc/mounts").read_text().splitlines()
    except OSError:
        lines = []
    lines.sort(key=lambda l: len(l.split()[1]) if len(l.split()) > 1 else 0)
    real_fs = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat",
               "exfat", "ntfs", "ntfs3", "nfs", "nfs4", "cifs"}
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = parts[0], parts[1], parts[2]
        if fstype not in real_fs:
            continue
        if device in seen:  # bind mount 同一设备只报一次，保留最短挂载点
            continue
        seen.add(device)
        try:
            u = shutil.disk_usage(mount)
        except OSError:
            continue
        out.append({"mount": mount, "total": u.total, "free": u.free,
                    "used_percent": round(u.used * 100 / u.total, 1) if u.total else None})
    return out


def load_info():
    try:
        load = os.getloadavg()
    except OSError:
        load = (None, None, None)
    uptime = None
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return {"load1": load[0], "load5": load[1], "load15": load[2],
            "cpus": os.cpu_count(), "uptime_seconds": uptime}


def listening_ports():
    ports = []
    if which("ss"):
        _, out, _ = run(["ss", "-tulnp"])
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
                continue
            local = parts[4]
            if ":" not in local:
                continue
            _addr, _, port_s = local.rpartition(":")
            if not port_s.isdigit():
                continue
            proto = parts[0]
            proc = ""
            pm = re.search(r'users:\(\("([^"]+)"', line)
            if pm:
                proc = pm.group(1)
            ports.append({"proto": proto, "port": int(port_s), "process": proc})
    # 去重
    uniq = {(p["proto"], p["port"], p["process"]): p for p in ports}
    return sorted(uniq.values(), key=lambda x: (x["port"], x["proto"]))


def failed_services():
    if not which("systemctl"):
        return []
    _, out, _ = run(["systemctl", "--failed", "--no-legend", "--plain"])
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def failed_logins(limit=200):
    """统计近期 SSH 登录失败次数（journalctl / auth.log）。"""
    count = None
    if which("journalctl"):
        _, out, _ = run(["journalctl", "-u", "ssh", "-u", "sshd",
                         "--since", "-24h", "--no-pager", "-q"], timeout=20)
        if out:
            count = out.count("Failed password") + out.count("Invalid user")
    if count is None:
        for path in ("/var/log/auth.log", "/var/log/secure"):
            try:
                text = Path(path).read_text(errors="ignore")
                count = text.count("Failed password") + text.count("Invalid user")
                break
            except OSError:
                continue
    return count


def pending_updates():
    pm = pkg_manager()
    if pm == "apt-get":
        pending, _security, _pkgs = _apt_pending()
        return pending
    if pm in ("dnf", "yum"):
        pending, _security, _pkgs = _dnf_pending(pm)
        return pending
    if pm == "pacman":
        pending, _pkgs = _pacman_pending()
        return pending
    return None


def monitor():
    return {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": platform.node(),
        "os": read_os_release().get("PRETTY_NAME", platform.platform()),
        "kernel": platform.release(),
        "load": load_info(),
        "memory": mem_info(),
        "disks": disk_info(),
        "listening": listening_ports(),
        "failed_services": failed_services(),
        "ssh_failed_logins_24h": failed_logins(),
        "pending_updates": pending_updates(),
    }


# ---------- 安全巡检 ----------
def _sshd_include_files(pattern, base_dir):
    """展开 sshd Include；只接受落在 ssh 配置目录内的普通文件，防路径逃逸。"""
    raw = str(pattern or "").strip().strip('"')
    if not raw or "\x00" in raw:
        return []
    if not os.path.isabs(raw):
        raw = str(Path(base_dir) / raw)
    allowed = Path(base_dir).resolve()
    out = []
    for match in sorted(glob.glob(raw)):
        p = Path(match)
        try:
            resolved = p.resolve()
            resolved.relative_to(allowed)
        except (OSError, ValueError):
            continue
        if resolved.is_file() and not p.is_symlink():
            out.append(resolved)
    return out


def _sshd_config_lines(config_path, seen=None):
    """按 sshd 读取顺序产出全局指令行（Include 就地展开，Match 之后忽略）。"""
    path = Path(config_path)
    seen = seen if seen is not None else set()
    try:
        key = str(path.resolve())
    except OSError:
        key = str(path)
    if key in seen:
        return
    seen.add(key)
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return
    base = str(path.parent)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        keyword = parts[0].lower()
        if keyword == "match":
            return
        if keyword == "include" and len(parts) == 2:
            for child in _sshd_include_files(parts[1], base):
                yield from _sshd_config_lines(child, seen)
            continue
        yield line


def _sshd_effective_settings(config_path="/etc/ssh/sshd_config"):
    """优先 sshd -T（生效配置）；失败则解析 sshd_config 及 Include。先出现的值生效。"""
    if which("sshd"):
        code, out, _ = run(["sshd", "-T"], timeout=10)
        if code == 0 and out:
            active = {}
            for line in out.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    active[parts[0].lower()] = parts[1].strip()
            if active:
                return active, None
    cfg = Path(config_path)
    if not cfg.exists():
        return None, "missing"
    try:
        cfg.read_text(errors="ignore")
    except OSError:
        return None, "denied"
    active = {}
    for line in _sshd_config_lines(cfg):
        parts = line.split(None, 1)
        if len(parts) == 2:
            key = parts[0].lower()
            if key not in active:  # sshd 先取得的值生效
                active[key] = parts[1].strip()
    return active, None


def check_sshd(config_path="/etc/ssh/sshd_config"):
    findings = []
    active, err = _sshd_effective_settings(config_path)
    if err == "missing":
        return [{"item": "SSH 服务", "status": "info", "detail": "未发现 sshd_config"}]
    if err == "denied" or active is None:
        return [{"item": "SSH 配置", "status": "warn", "detail": "无权限读取 sshd_config（试试 sudo）"}]
    root = active.get("permitrootlogin", "").lower()
    if root in ("yes", ""):
        findings.append({"item": "SSH root 登录", "status": "warn",
                         "detail": "PermitRootLogin 未禁用，建议 prohibit-password 或 no"})
    else:
        findings.append({"item": "SSH root 登录", "status": "ok",
                         "detail": f"PermitRootLogin={active['permitrootlogin']}"})
    pwd = active.get("passwordauthentication", "").lower()
    if pwd == "yes":
        findings.append({"item": "SSH 密码登录", "status": "warn",
                         "detail": "建议改密钥登录后关闭 PasswordAuthentication"})
    elif "passwordauthentication" in active:
        findings.append({"item": "SSH 密码登录", "status": "ok",
                         "detail": f"PasswordAuthentication={active['passwordauthentication']}"})
    else:
        findings.append({"item": "SSH 密码登录", "status": "info",
                         "detail": "未显式设置（默认开启），建议改密钥登录"})
    return findings


def _firewall_audit_item():
    """防火墙巡检：读不到状态时标 info，避免把 unknown 当成已开启。"""
    if which("ufw"):
        code, out, err = run(["ufw", "status"])
        text = (out or err or "").strip()
        low = text.lower()
        if "status: active" in low:
            return {"item": "防火墙", "status": "ok", "detail": "ufw: active"}
        if "status: inactive" in low:
            return {"item": "防火墙", "status": "warn", "detail": "ufw: inactive"}
        if code != 0 or "root" in low or "permission" in low or "need to be root" in low:
            return {"item": "防火墙", "status": "info",
                    "detail": "ufw 已安装，但当前权限读不到状态（试试 sudo ufw status）"}
        return {"item": "防火墙", "status": "warn",
                "detail": "ufw: " + (text.splitlines()[0] if text else "unknown")}
    if which("firewall-cmd"):
        code, out, err = run(["firewall-cmd", "--state"])
        state = (out or err or "").strip()
        low = state.lower()
        if low == "running":
            return {"item": "防火墙", "status": "ok", "detail": "firewalld: running"}
        if "not running" in low or low in ("not running", "notrunning"):
            return {"item": "防火墙", "status": "warn", "detail": "firewalld: not running"}
        return {"item": "防火墙", "status": "info",
                "detail": "firewalld 已安装，但读不到状态："
                          + (state or f"exit={code}") + "（试试 sudo firewall-cmd --state）"}
    if which("nft"):
        code, out, err = run(["nft", "list", "ruleset"], timeout=10)
        text = (out or "").strip()
        if code == 0:
            if text:
                return {"item": "防火墙", "status": "ok", "detail": "nftables 有规则"}
            return {"item": "防火墙", "status": "warn", "detail": "nftables 规则为空"}
        return {"item": "防火墙", "status": "info",
                "detail": "nftables 已安装，但读不到规则（试试 sudo nft list ruleset）"}
    if which("iptables"):
        code, out, err = run(["iptables", "-S"], timeout=10)
        if code == 0:
            rules = [ln for ln in (out or "").splitlines() if ln.startswith("-A ")]
            if rules:
                return {"item": "防火墙", "status": "ok",
                        "detail": f"iptables 有 {len(rules)} 条规则"}
            return {"item": "防火墙", "status": "warn",
                    "detail": "iptables 无自定义规则（仅默认策略）"}
        return {"item": "防火墙", "status": "info",
                "detail": "iptables 已安装，但读不到规则（试试 sudo iptables -S）"}
    return {"item": "防火墙", "status": "warn",
            "detail": "未发现 ufw/firewalld/nft/iptables"}


def audit():
    items = []
    items += check_sshd()
    items.append(_firewall_audit_item())
    # fail2ban
    items.append({"item": "fail2ban", "status": "ok" if which("fail2ban-client") else "warn",
                  "detail": "已安装" if which("fail2ban-client") else "未安装，公网 SSH 建议装"})
    # 自动安全更新
    auto = Path("/etc/apt/apt.conf.d/20auto-upgrades").exists() or which("dnf-automatic")
    items.append({"item": "自动安全更新", "status": "ok" if auto else "info",
                  "detail": "已配置" if auto else "未发现 unattended-upgrades/dnf-automatic"})
    # 磁盘
    for d in disk_info():
        if d["used_percent"] is not None and d["used_percent"] >= 85:
            items.append({"item": f"磁盘 {d['mount']}", "status": "warn",
                          "detail": f"已用 {d['used_percent']}%，剩余 {human(d['free'])}"})
    # 失败服务
    fs = failed_services()
    items.append({"item": "systemd 失败服务", "status": "warn" if fs else "ok",
                  "detail": ", ".join(fs) if fs else "无"})
    # 待更新
    pu = pending_updates()
    if pu is not None:
        items.append({"item": "待更新软件包", "status": "warn" if pu else "ok",
                      "detail": f"{pu} 个"})
    score = 100
    for it in items:
        if it["status"] == "warn":
            score -= 10
        elif it["status"] == "info":
            score -= 3
    return {"score": max(0, score), "items": items}


# ---------- 清理 ----------
def clean_plan():
    plan = []
    targets = [
        ("/var/cache/apt/archives", "apt 安装包缓存"),
        ("/var/cache/dnf", "dnf 缓存"),
        ("/var/log/journal", "systemd 日志（实际按 7 天 vacuum，不是整目录删除）"),
    ]
    for path, label in targets:
        size = dir_size(path)
        if size:
            plan.append({"path": path, "label": label, "size": size})
    return plan


def do_clean(apply=False):
    plan = clean_plan()
    total = sum(p["size"] for p in plan)
    actions = []
    pm = pkg_manager()
    if pm == "apt-get":
        actions.append(["apt-get", "clean"])
    elif pm in ("dnf", "yum"):
        actions.append([pm, "clean", "all"])
    if which("journalctl"):
        actions.append(["journalctl", "--vacuum-time=7d"])
    results = []
    if apply:
        if os.geteuid() != 0:
            return {"plan": plan, "reclaimable_estimate": total,
                    "note": "不自动 autoremove（防误卸）；想卸先 apt-get -s autoremove 看清单",
                    "actions": [" ".join(a) for a in actions],
                    "applied": False, "results": [],
                    "error": "需要 root：sudo tuxmend clean --apply"}
        for cmd in actions:
            code, out, err = run(cmd, timeout=300)
            results.append({"cmd": " ".join(cmd), "code": code,
                            "output": (out or err)[-500:]})
    ok = apply and results and all(r["code"] == 0 for r in results)
    if apply and not actions:
        ok = True
    return {"plan": plan, "reclaimable_estimate": total,
            "note": "不自动 autoremove（防误卸）；想卸先 apt-get -s autoremove 看清单。"
                    "不自动清理 ~/.cache（里面常有应用数据）",
            "actions": [" ".join(a) for a in actions],
            "applied": bool(ok), "results": results,
            "error": None if (not apply or ok) else "部分清理命令失败，看 results"}


# ---------- 初始化 ----------
def init_plan():
    pm = pkg_manager()
    steps = []
    if pm == "apt-get":
        steps.append({"name": "更新软件源", "cmd": "apt-get update"})
        steps.append({"name": "安全更新（走 update 安全门）", "cmd": "tuxmend update --apply"})
        steps.append({"name": "装基础工具", "cmd": "apt-get install -y curl wget vim htop git ufw fail2ban unattended-upgrades"})
    elif pm in ("dnf", "yum"):
        steps.append({"name": "安全更新（走 update 安全门）", "cmd": "tuxmend update --apply"})
        steps.append({"name": "装基础工具", "cmd": f"{pm} install -y curl wget vim htop git firewalld fail2ban"})
    elif pm == "pacman":
        steps.append({"name": "升级系统（手动，防半升级）", "cmd": "MANUAL:pacman -Syu"})
        steps.append({"name": "装基础工具（升级后手动）", "cmd": "MANUAL:pacman -S curl wget vim htop git ufw fail2ban"})
    steps.append({"name": "时区设为 Asia/Shanghai", "cmd": "timedatectl set-timezone Asia/Shanghai"})
    steps.append({"name": "开启 NTP 对时", "cmd": "timedatectl set-ntp true"})
    # 计划阶段 ufw/firewalld 可能还没装上，不能用 which() 决定要不要这一步
    if pm == "apt-get" or which("ufw"):
        steps.append({"name": "防火墙放行 SSH 并启用",
                      "cmd": "UFW_SSH"})
    elif pm in ("dnf", "yum") or which("firewall-cmd"):
        steps.append({"name": "firewalld 放行 SSH 并启用",
                      "cmd": "FIREWALLD_SSH"})
    steps.append({"name": "SSH 加固（改前备份 sshd_config）",
                  "cmd": "PermitRootLogin prohibit-password（手动确认密钥能登录后再关密码登录）"})
    return steps


def _ssh_listen_ports():
    """收集当前 SSH 端口：监听进程、SSH_CONNECTION、sshd -T、sshd_config。"""
    ports = {x["port"] for x in listening_ports()
             if x["process"] in ("sshd", "ssh")}
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4 and conn[3].isdigit():
        ports.add(int(conn[3]))
    if which("sshd"):
        _, out, _ = run(["sshd", "-T"])
        for line in out.splitlines():
            m = re.match(r"port\s+(\d+)", line.strip())
            if m:
                ports.add(int(m.group(1)))
    try:
        for line in _sshd_config_lines("/etc/ssh/sshd_config"):
            m = re.match(r"port\s+(\d+)", line, re.I)
            if m:
                ports.add(int(m.group(1)))
    except OSError:
        pass
    return ports


def backup_file(path):
    p = Path(path)
    if not p.exists():
        return None
    bak = p.with_name(p.name + ".bak-" + time.strftime("%Y%m%d%H%M%S"))
    shutil.copy2(p, bak)
    return str(bak)


def do_init(apply=False):
    steps = init_plan()
    results = []
    if apply:
        if os.geteuid() != 0:
            return {"steps": steps, "applied": False,
                    "error": "需要 root：sudo tuxmend init --apply"}
        for s in steps:
            cmd = s["cmd"]
            if cmd.startswith("MANUAL:"):
                results.append({"step": s["name"], "code": 0,
                                "output": f"未自动执行，请手动：{cmd[7:]}"})
                continue
            if cmd == "tuxmend update --apply":
                r = do_update(apply=True)
                results.append({"step": s["name"], "code": 0 if not r.get("refused") else 1,
                                "output": "；".join(r.get("blockers") or ["安全更新完成"])})
                if r.get("refused"):
                    break
                continue
            if cmd == "UFW_SSH":
                if not which("ufw"):
                    results.append({"step": s["name"], "code": 1,
                                    "output": "ufw 仍未安装，跳过启用防火墙；装好后手动 ufw allow <SSH端口>/tcp && ufw enable"})
                    continue
                ports = _ssh_listen_ports()
                if not ports:
                    results.append({"step": s["name"], "code": 1,
                                    "output": "确认不了 SSH 端口，拒绝启用 ufw 防锁死；手动 ufw allow <端口>/tcp 后再 enable"})
                    continue
                ok = True
                for port in sorted(ports):
                    code, out, err = run(["ufw", "allow", f"{port}/tcp"])
                    ok = ok and code == 0
                code, out, err = run(["ufw", "--force", "enable"]) if ok else (1, "", "allow 失败")
                results.append({"step": s["name"], "code": code,
                                "output": f"已放行 SSH 端口 {sorted(ports)} 并启用 ufw" if code == 0 else (out or err)[-300:]})
                continue
            if cmd == "FIREWALLD_SSH":
                if not which("firewall-cmd"):
                    results.append({"step": s["name"], "code": 1,
                                    "output": "firewalld 仍未安装，跳过；装好后手动放行 SSH 再启用"})
                    continue
                ports = _ssh_listen_ports()
                if not ports:
                    results.append({"step": s["name"], "code": 1,
                                    "output": "确认不了 SSH 端口，拒绝改 firewalld 防锁死；手动放行后再启用"})
                    continue
                if which("systemctl"):
                    run(["systemctl", "enable", "--now", "firewalld"], timeout=60)
                ok = True
                err_text = ""
                for port in sorted(ports):
                    code, out, err = run(["firewall-cmd", "--permanent",
                                          f"--add-port={port}/tcp"])
                    ok = ok and code == 0
                    err_text = out or err
                code, out, err = run(["firewall-cmd", "--reload"]) if ok else (1, "", err_text or "allow 失败")
                results.append({"step": s["name"], "code": code,
                                "output": f"已放行 SSH 端口 {sorted(ports)} 并重载 firewalld" if code == 0 else (out or err)[-300:]})
                continue
            if cmd.startswith("PermitRootLogin"):
                bak = backup_file("/etc/ssh/sshd_config")
                results.append({"step": s["name"], "code": 0,
                                "output": f"已备份 {bak}；SSH 加固请手动改，防锁死"})
                continue
            try:
                argv = shlex.split(cmd)
            except ValueError as e:
                results.append({"step": s["name"], "code": 1, "output": f"命令解析失败：{e}"})
                break
            if not argv:
                results.append({"step": s["name"], "code": 1, "output": "空命令，已跳过"})
                break
            code, out, err = run(argv, timeout=1800)
            results.append({"step": s["name"], "code": code,
                            "output": (out or err)[-500:]})
            if code != 0:
                break
    failed = any(r.get("code") for r in results)
    return {"steps": steps, "applied": bool(apply and results and not failed),
            "results": results,
            "error": None if (not apply or not failed) else "部分初始化步骤失败，看 results"}


# ================= update：更新补丁 =================
MIN_FREE_BYTES = 1 * 1024 ** 3          # --apply 前 / 至少剩 1G
_PKG_PROCESSES = {"apt", "apt-get", "dpkg", "unattended-upgrade",
                  "unattended-upgr", "dnf", "yum", "pacman", "packagekitd"}


def _running_pkg_processes():
    """扫 /proc 看有没有包管理器正在跑（只读）。"""
    found = []
    me = str(os.getpid())
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit() and p != me]
    except OSError:
        return found
    for pid in pids:
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            continue
        if comm in _PKG_PROCESSES:
            found.append({"pid": int(pid), "name": comm})
    return found


def _apt_lock_held():
    """尝试对 dpkg/apt 锁文件加非阻塞 flock；拿到就立刻放掉。只读探测，
    不创建锁文件。无权限打开时返回 None（未知），不误报。"""
    import fcntl
    for path in ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock",
                 "/var/cache/apt/archives/lock"):
        try:
            fd = os.open(path, os.O_RDWR)
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            return path          # 锁被别人占着
        finally:
            os.close(fd)
    return None


def pkg_lock_info(pm=None):
    """包管理锁状态：{locked, detail, processes}。"""
    pm = pm or pkg_manager()
    procs = _running_pkg_processes()
    if procs:
        names = ", ".join(f"{p['name']}(pid {p['pid']})" for p in procs)
        return {"locked": True, "processes": procs,
                "detail": f"有包管理器正在运行：{names}，等它跑完再更新"}
    if pm == "pacman" and Path("/var/lib/pacman/db.lck").exists():
        return {"locked": True, "processes": [],
                "detail": "pacman 锁文件 /var/lib/pacman/db.lck 存在（可能上次中断残留，确认无 pacman 在跑后手动删）"}
    if pm == "apt-get":
        held = _apt_lock_held()
        if held:
            return {"locked": True, "processes": [],
                    "detail": f"apt/dpkg 锁被占用：{held}"}
    return {"locked": False, "processes": [], "detail": "无锁"}


def _apt_pending():
    """(待更新数, 安全更新数, 包名列表)。优先 apt-check（一次给两个数），
    否则解析 apt list --upgradable（安全更新看源名带 -security）。只读，
    用本地已有软件源索引，不跑 apt-get update。"""
    checker = "/usr/lib/update-notifier/apt-check"
    if Path(checker).exists():
        code, out, err = run([checker], timeout=60)
        m = re.match(r"\s*(\d+);(\d+)", err or out)
        if m:
            return int(m.group(1)), int(m.group(2)), []
    if not which("apt"):
        return None, None, []
    _, out, _ = run(["apt", "list", "--upgradable"], timeout=60)
    pkgs, security = [], 0
    for line in out.splitlines():
        m = re.match(r"^([^/\s]+)/(\S+)\s", line)
        if not m:
            continue
        pkgs.append(m.group(1))
        if "-security" in m.group(2):
            security += 1
    return len(pkgs), security, pkgs[:50]


_RPM_ARCHES = {
    "x86_64", "aarch64", "i386", "i686", "noarch", "ppc64", "ppc64le",
    "s390x", "armv7hl", "armv6hl", "src", "ia64",
}


def _parse_rpm_check_update(out):
    """解析 dnf/yum check-update：三列 name.arch / version / repo。
    长包名可能折到下一行；Obsoleting Packages 之后的不是待升级列表本身。"""
    pkgs = []
    carry = None
    for raw in (out or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("obsoleting"):
            break
        parts = line.split()
        if carry and len(parts) == 2:
            parts = [carry, parts[0], parts[1]]
            carry = None
        elif len(parts) == 1 and "." in parts[0] and not parts[0].endswith(":"):
            carry = parts[0]
            continue
        else:
            carry = None
        if len(parts) < 3:
            continue
        name_arch, version = parts[0], parts[1]
        if "." not in name_arch or not re.search(r"\d", version):
            continue
        arch = name_arch.rsplit(".", 1)[-1]
        if arch not in _RPM_ARCHES:
            continue
        pkgs.append(name_arch)
    return pkgs


def _dnf_pending(pm):
    """dnf/yum 待更新与安全更新数。--cacheonly 保证只读（不刷新元数据），
    代价是结果可能不是最新，detail 里会说明。check-update 退出码 100=有更新。"""
    def count(extra):
        code, out, _ = run([pm, "-q", "--cacheonly", "check-update"] + extra,
                           timeout=120)
        if code not in (0, 100):
            # 部分旧 yum 不认 --cacheonly，退回 -C
            code, out, _ = run([pm, "-q", "-C", "check-update"] + extra, timeout=120)
        if code not in (0, 100):
            return None, []
        pkgs = _parse_rpm_check_update(out)
        return len(pkgs), pkgs[:50]
    total, pkgs = count([])
    security, _ = count(["--security"])
    return total, security, pkgs


def _pacman_pending():
    """pacman 只查不升：优先 checkupdates（不碰本地同步库），否则 pacman -Qu
    （只看本地已有同步库）。绝不跑 pacman -Sy——只同步不升级=半升级，
    是 Arch 系最常见的滚挂原因。"""
    if which("checkupdates"):
        code, out, _ = run(["checkupdates"], timeout=120)
        if code in (0, 2):      # 2 = 无更新
            pkgs = [l.split()[0] for l in out.splitlines() if l.strip()]
            return len(pkgs), pkgs[:50]
    _, out, _ = run(["pacman", "-Qu"], timeout=60)
    pkgs = [l.split()[0] for l in out.splitlines() if l.strip()]
    return len(pkgs), pkgs[:50]


def reboot_required_info(pm=None):
    """是否需要重启：Debian 系看 /var/run/reboot-required(+.pkgs)，
    RHEL 系看 needs-restarting -r（退出码 1=需要）。"""
    pm = pm or pkg_manager()
    pkgs = []
    flag = Path("/var/run/reboot-required")
    if flag.exists():
        try:
            pkgs = [l.strip() for l in
                    Path("/var/run/reboot-required.pkgs").read_text().splitlines()
                    if l.strip()]
        except OSError:
            pass
        return {"required": True, "packages": pkgs,
                "detail": "系统已标记需要重启" + (f"（触发包：{', '.join(pkgs)}）" if pkgs else "")}
    if pm in ("dnf", "yum") and which("needs-restarting"):
        code, _, _ = run(["needs-restarting", "-r"], timeout=60)
        if code == 1:
            return {"required": True, "packages": [],
                    "detail": "needs-restarting 判定核心组件已更新，需要重启"}
    return {"required": False, "packages": [], "detail": "不需要重启"}


def _disk_free(path="/"):
    try:
        u = shutil.disk_usage(path)
        return {"path": path, "total": u.total, "free": u.free,
                "used_percent": round(u.used * 100 / u.total, 1) if u.total else None}
    except OSError:
        return {"path": path, "total": None, "free": None, "used_percent": None}


def update_check():
    """只读检查：待更新/安全更新/需重启/内核/锁/磁盘。返回 dict 供 JSON。"""
    pm = pkg_manager()
    pending = security = None
    pkgs, note = [], ""
    if pm == "apt-get":
        pending, security, pkgs = _apt_pending()
        note = "基于本地软件源索引，可能不是最新（apt-get update 后更准）"
    elif pm in ("dnf", "yum"):
        pending, security, pkgs = _dnf_pending(pm)
        note = "基于本地缓存元数据（--cacheonly 只读），可能不是最新"
    elif pm == "pacman":
        pending, pkgs = _pacman_pending()
        security = None
        note = "滚动发行版不区分安全更新；只提示，永不自动升级"
    boot = _disk_free("/boot") if Path("/boot").exists() else None
    return {
        "pkg_manager": pm,
        "pending_updates": pending,
        "security_updates": security,
        "pending_packages_sample": pkgs,
        "note": note,
        "reboot": reboot_required_info(pm),
        "kernel_running": platform.release(),
        "lock": pkg_lock_info(pm),
        "disk_root": _disk_free("/"),
        "disk_boot": boot if boot and boot["total"] != _disk_free("/")["total"] else None,
        "unattended_upgrade_installed": which("unattended-upgrade"),
    }


def _update_blockers(check):
    """--apply 前置安全门：任一不过就拒绝执行，逐条给人话原因。"""
    blockers = []
    if os.geteuid() != 0:
        blockers.append("需要 root：sudo tuxmend update --apply")
    pm = check["pkg_manager"]
    if pm is None:
        blockers.append("没找到包管理器（apt/dnf/yum/pacman），无法自动更新")
    elif pm == "pacman":
        blockers.append("pacman 是滚动发行版，半升级/无人值守升级容易滚挂，"
                        "tuxmend 永不自动执行；请自己在终端跑 pacman -Syu 并盯着输出")
    elif pm not in ("apt-get", "dnf", "yum"):
        blockers.append(f"{pm} 暂不支持自动更新，请手动更新")
    free = check["disk_root"]["free"]
    if free is None:
        blockers.append("读不到 / 的剩余空间，为安全拒绝执行")
    elif free < MIN_FREE_BYTES:
        blockers.append(f"/ 剩余空间只有 {human(free)}（要求 ≥1G），"
                        "先 tuxmend clean 清理再更新，免得升级中途写满磁盘")
    boot = check.get("disk_boot")
    if boot and boot["free"] is not None and boot["free"] < 200 * 1024 ** 2:
        blockers.append(f"/boot 剩余只有 {human(boot['free'])}（<200M），"
                        "装新内核可能失败，先删旧内核再更新")
    if check["lock"]["locked"]:
        blockers.append(check["lock"]["detail"])
    return blockers


def do_update(apply=False):
    """默认只读检查；apply=True 且前置检查全过才装安全更新。
    apt：优先 unattended-upgrade（只装安全源）；没装则先模拟 upgrade，
    模拟发现要卸载包就拒绝（防连带卸掉关键组件），通过才 upgrade，
    conffile 冲突保留旧配置（--force-confold）免得卡在交互提问。
    dnf/yum：upgrade --security。pacman：永远拒绝，只给手动命令。
    永不自动重启，装完报告是否需要重启，由人决定。"""
    check = update_check()
    result = {"check": check, "applied": False, "refused": False,
              "blockers": [], "results": [], "reboot_after": None}
    if not apply:
        result["hint"] = ("dry-run，未执行。确认后：sudo tuxmend update --apply"
                          if check["pkg_manager"] != "pacman"
                          else "pacman 请手动：pacman -Syu（不要只跑 pacman -Sy）")
        return result

    blockers = _update_blockers(check)
    if blockers:
        result.update(refused=True, blockers=blockers)
        return result

    pm = check["pkg_manager"]
    env = ["env", "DEBIAN_FRONTEND=noninteractive"]
    steps = []
    if pm == "apt-get":
        steps.append(env + ["apt-get", "update"])
        if not check["unattended_upgrade_installed"]:
            result.update(refused=True, blockers=[
                "未装 unattended-upgrades，拒绝全量 upgrade 冒充安全更新；"
                "先 sudo apt-get install -y unattended-upgrades，或手动 apt upgrade 盯着看"])
            return result
        _, cfg, _ = run(["apt-config", "dump"])
        if re.search(r'Unattended-Upgrade::Automatic-Reboot\s+"true"', cfg):
            result.update(refused=True, blockers=[
                "unattended-upgrades 配置了 Automatic-Reboot true，可能自动重启，已拒绝；"
                "改成 false 后再跑"])
            return result
        origins = re.findall(r'Unattended-Upgrade::Allowed-Origins::\s+"([^"]+)"', cfg)
        bad = [o for o in origins if "security" not in o.lower() and "esm" not in o.lower()]
        if bad:
            result.update(refused=True, blockers=[
                f"unattended-upgrades 生效配置含非安全源 {bad}，已拒绝；"
                "只保留 security 源后再跑"])
            return result
        steps.append(env + ["unattended-upgrade", "-v"])
    else:  # dnf / yum
        steps.append([pm, "upgrade", "--security", "-y"])

    for cmd in steps:
        code, out, err = run(cmd, timeout=1800)
        result["results"].append({"cmd": " ".join(cmd), "code": code,
                                  "output": (out or err)[-1000:]})
        if code != 0:
            result["error"] = f"命令失败（exit={code}）：{' '.join(cmd)}，已停下，后续步骤未执行"
            break
    else:
        result["applied"] = True
    result["reboot_after"] = reboot_required_info(pm)
    result["pending_after"] = update_check()["pending_updates"]
    return result


def print_update(r):
    c = r["check"]
    print(f"包管理器 {c['pkg_manager'] or '未找到'}  运行内核 {c['kernel_running']}")
    if c["pending_updates"] is None:
        print("待更新 未知（查不到）")
    else:
        line = f"待更新 {c['pending_updates']} 个"
        if c["security_updates"] is not None:
            line += f"，其中安全更新 {c['security_updates']} 个"
        print(line)
        if c["pending_packages_sample"]:
            print("  例：" + ", ".join(c["pending_packages_sample"][:10]))
    if c["note"]:
        print(f"  注：{c['note']}")
    print(f"重启 {'需要' if c['reboot']['required'] else '不需要'}：{c['reboot']['detail']}")
    print(f"包管理锁 {'被占用' if c['lock']['locked'] else '无'}：{c['lock']['detail']}")
    d = c["disk_root"]
    if d["free"] is not None:
        print(f"磁盘 / 已用 {d['used_percent']}%  剩余 {human(d['free'])}")
    if r.get("hint"):
        print(r["hint"])
    if r["refused"]:
        print("已拒绝执行：")
        for b in r["blockers"]:
            print(f"  - {b}")
    for res in r["results"]:
        print(f"$ {res['cmd']}  exit={res['code']}")
    if r.get("error"):
        print(r["error"])
    if r["applied"]:
        print(f"安全更新已安装。剩余待更新 {r['pending_after']} 个；"
              f"{'需要重启才生效（tuxmend 不会自动重启）' if r['reboot_after']['required'] else '不需要重启'}")


# ================= dns：DNS 检查/修复 =================
DEFAULT_PUBLIC_DNS = ["223.5.5.5", "119.29.29.29"]   # 阿里 / 腾讯，国内直连快
KNOWN_DNS = {"223.5.5.5": "阿里公共 DNS", "223.6.6.6": "阿里公共 DNS",
             "119.29.29.29": "腾讯公共 DNS", "114.114.114.114": "114 公共 DNS",
             "8.8.8.8": "Google 公共 DNS", "1.1.1.1": "Cloudflare 公共 DNS",
             "9.9.9.9": "Quad9 公共 DNS", "127.0.0.53": "systemd-resolved 本地存根"}
TEST_DOMAINS = ["example.com", "cloudflare.com", "github.com"]
_CGNAT = ipaddress.ip_network("100.64.0.0/10")       # 运营商级 NAT 段


def _parse_resolv_conf(path="/etc/resolv.conf"):
    p = Path(path)
    info = {"path": path, "exists": p.exists() or p.is_symlink(),
            "is_symlink": p.is_symlink(),
            "symlink_target": os.readlink(p) if p.is_symlink() else None,
            "nameservers": [], "search": [], "options": []}
    try:
        text = p.read_text(errors="ignore")
    except OSError as e:
        info["error"] = str(e)
        return info
    for line in text.splitlines():
        parts = line.split("#")[0].split(";")[0].split()
        if len(parts) < 2:
            continue
        if parts[0] == "nameserver":
            info["nameservers"].append(parts[1])
        elif parts[0] in ("search", "domain"):
            info["search"] += parts[1:]
        elif parts[0] == "options":
            info["options"] += parts[1:]
    return info


def _resolved_info():
    """systemd-resolved 状态：是否在跑、resolvectl 报告的上游 DNS。"""
    info = {"installed": which("resolvectl"), "active": False,
            "upstream_dns": [], "detail": ""}
    if not info["installed"]:
        return info
    if which("systemctl"):
        _, out, _ = run(["systemctl", "is-active", "systemd-resolved"])
        info["active"] = out.strip() == "active"
    if info["active"]:
        _, out, _ = run(["resolvectl", "status"], timeout=15)
        for line in out.splitlines():
            m = re.search(r"DNS Servers:\s*(.+)", line)
            if m:
                info["upstream_dns"] += [s for s in m.group(1).split()
                                         if _is_ip(s)]
        info["detail"] = "systemd-resolved 运行中，改 DNS 应走 resolvectl，不要直接改 resolv.conf"
    return info


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _dns_query(server, domain="example.com", timeout=3.0):
    """直接向指定 DNS 服务器发一个 A 记录查询（UDP 53），测它活不活、多久回。
    纯标准库手拼报文；只看 rcode 和答案数，不解析具体记录。"""
    start = time.time()
    txid = struct.unpack(">H", os.urandom(2))[0]
    qname = b"".join(bytes([len(part)]) + part.encode()
                     for part in domain.rstrip(".").split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(2048)
    except PermissionError:
        # 本机沙箱/防火墙不让直发 UDP 53，不代表服务器死了，别误报
        return {"server": server, "ok": False, "blocked": True,
                "ms": round((time.time() - start) * 1000),
                "error": "本机不允许直发 UDP 查询（沙箱/防火墙拦截），无法直测"}
    except OSError as e:
        return {"server": server, "ok": False,
                "ms": round((time.time() - start) * 1000),
                "error": f"{type(e).__name__}: {e}"}
    ms = round((time.time() - start) * 1000)
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != txid:
        return {"server": server, "ok": False, "ms": ms, "error": "响应报文对不上"}
    _, flags, _, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x000F
    return {"server": server, "ok": rcode == 0 and ancount > 0, "ms": ms,
            "rcode": rcode, "answers": ancount,
            "error": None if rcode == 0 else f"DNS 返回错误码 rcode={rcode}"}


def _resolve_timed(domain, timeout=5.0):
    """走系统解析器（getaddrinfo）实测一个域名耗时；子线程+超时防卡死。"""
    box = {}

    def work():
        start = time.time()
        try:
            infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
            box["ips"] = sorted({i[4][0] for i in infos})
            box["ok"] = bool(box["ips"])
        except OSError as e:
            box["ok"] = False
            box["error"] = str(e)
        box["ms"] = round((time.time() - start) * 1000)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return {"domain": domain, "ok": False, "ms": None,
                "error": f"超过 {timeout:.0f}s 没解析出来（DNS 多半已死）"}
    return {"domain": domain, **box}


def _tailscale_present():
    if which("tailscale"):
        return True
    return Path("/sys/class/net/tailscale0").exists()


def dns_check(test_domains=None):
    """只读检查：resolv.conf / systemd-resolved / nameserver 逐个直测 /
    系统解析实测耗时 / 已知坑识别。返回 dict 供 JSON。"""
    rc = _parse_resolv_conf()
    resolved = _resolved_info()
    servers = rc["nameservers"]
    # resolved 场景下 resolv.conf 里是 127.0.0.53 存根，真上游看 resolvectl
    effective = resolved["upstream_dns"] if (resolved["active"]
                                             and resolved["upstream_dns"]) else servers
    direct = [_dns_query(s) for s in dict.fromkeys(effective) if _is_ip(s)]
    resolution = [_resolve_timed(d) for d in (test_domains or TEST_DOMAINS)]

    findings = []

    def add(status, item, detail, advice=""):
        findings.append({"status": status, "item": item,
                         "detail": detail, "advice": advice})

    if not servers:
        add("warn", "nameserver", "resolv.conf 里一个 nameserver 都没有",
            "跑 sudo tuxmend dns --apply 设置公共 DNS")
    for s in dict.fromkeys(effective):
        label = KNOWN_DNS.get(s, "")
        if not _is_ip(s):
            add("warn", f"nameserver {s}", "不是合法 IP 地址",
                "删掉这行或换成公共 DNS")
            continue
        ip = ipaddress.ip_address(s)
        if ip in _CGNAT:
            # 经典坑：阿里云内网 DNS 100.100.2.136/138、华为云内网解析等
            # 落在 100.64/10，装 Tailscale 后回包被 ts-input 的
            # 「-s 100.64.0.0/10 ! -i tailscale0 -j DROP」吞掉，DNS 全超时。
            if _tailscale_present():
                add("warn", f"nameserver {s}",
                    "这是云厂商内网 DNS（100.64/10 段），本机装了 Tailscale，"
                    "它的回包会被 Tailscale 的防火墙规则吞掉，表现为 DNS 全超时、"
                    "apt/域名解析全部卡死",
                    "换成公共 DNS（如 223.5.5.5 / 119.29.29.29）："
                    "sudo tuxmend dns --apply。不要去改 iptables 绕")
            else:
                add("info", f"nameserver {s}",
                    "云厂商内网 DNS（100.64/10 段）；现在能用，但以后装 Tailscale 会被吞",
                    "建议提前换公共 DNS：sudo tuxmend dns --apply")
        elif ip.is_loopback and s != "127.0.0.53":
            add("info", f"nameserver {s}", "指向本机（本地 DNS 服务如 dnsmasq）")
        elif ip.is_private:
            add("info", f"nameserver {s}", f"内网/路由器 DNS{('（' + label + '）') if label else ''}")
        else:
            add("ok", f"nameserver {s}", label or "公网 DNS")
    if "127.0.0.53" in servers:
        if resolved["active"]:
            add("ok", "systemd-resolved", "resolv.conf 指向本地存根 127.0.0.53，服务正常")
        else:
            add("warn", "systemd-resolved",
                "resolv.conf 指向 127.0.0.53 但 systemd-resolved 没在跑，解析必然失败",
                "systemctl start systemd-resolved，或 sudo tuxmend dns --apply 改公共 DNS")
    if rc["is_symlink"] and rc["symlink_target"] and "NetworkManager" in rc["symlink_target"]:
        add("info", "resolv.conf", "由 NetworkManager 管理，直接改文件会被覆盖",
            "用 nmcli 改连接的 DNS，或 tuxmend dns --apply 会拒绝直改并说明")
    for d in direct:
        if d.get("blocked"):
            add("info", f"直测 {d['server']}", d["error"] + "，以系统解析实测为准")
        elif not d["ok"]:
            add("warn", f"直测 {d['server']}",
                f"直接查询无响应/失败（{d.get('error') or '无答案'}）",
                "这个 DNS 服务器已死或被防火墙挡，换公共 DNS")
    ok_count = sum(1 for r in resolution if r["ok"])
    if resolution and ok_count == 0:
        add("warn", "系统解析", "测试域名全部解析失败，DNS 已不可用",
            "sudo tuxmend dns --apply 设置公共 DNS（改前备份、失败自动回滚）")
    elif ok_count < len(resolution):
        add("info", "系统解析", f"{ok_count}/{len(resolution)} 个域名解析成功，不稳定")

    return {"resolv_conf": rc, "systemd_resolved": resolved,
            "effective_nameservers": list(dict.fromkeys(effective)),
            "direct_tests": direct, "resolution_tests": resolution,
            "tailscale_present": _tailscale_present(), "findings": findings}


def _validate_public_dns(servers):
    """校验待设置的 DNS：必须是合法的公网 IP（拒绝内网/回环/组播/100.64 段，
    防把自己又改回坑里）、去重、最多 3 个。返回 (合法列表, 错误列表)。"""
    valid, errors = [], []
    for s in servers or []:
        s = str(s).strip()
        if not s:
            continue
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            errors.append(f"{s} 不是合法 IP 地址")
            continue
        if not ip.is_global:
            errors.append(f"{s} 不是公网 IP（内网/回环/100.64 段都不许设，防改回坑里）")
            continue
        if s not in valid:
            valid.append(s)
    if not valid and not errors:
        errors.append("没有给出要设置的 DNS 服务器")
    if len(valid) > 3:
        errors.append("最多设 3 个 nameserver，多了也不会被用")
        valid = valid[:3]
    return valid, errors


def _default_iface():
    """从 /proc/net/route 找默认路由网卡（resolvectl 按网卡设 DNS 用）。"""
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "00000000":
                return parts[0]
    except OSError:
        pass
    return None


def _resolvectl_dns(iface):
    """读某网卡当前 resolvectl DNS（回滚用）；读不到返回 []。"""
    code, out, _ = run(["resolvectl", "dns", iface])
    if code != 0:
        return None
    toks = []
    for tok in out.split():
        base = tok.split("#")[0]
        if base.count(":") == 1:  # IPv4:port 形式
            base = base.rsplit(":", 1)[0]
        if _is_ip(base):
            toks.append(tok)  # 原样保留端口/SNI，回滚不丢参数
    return toks


def _write_resolv_conf(servers, old):
    """重写 resolv.conf：保留原 search/options，只换 nameserver 行。
    临时文件 + os.replace 原子替换，保留原权限。"""
    p = Path("/etc/resolv.conf")
    lines = ["# 由 tuxmend dns --apply 写入（原文件已备份）"]
    lines += [f"nameserver {s}" for s in servers]
    if old["search"]:
        lines.append("search " + " ".join(old["search"]))
    if old["options"]:
        lines.append("options " + " ".join(old["options"]))
    if p.is_symlink():
        raise OSError("resolv.conf 是符号链接，拒绝直写")
    mode = 0o644
    try:
        mode = p.stat().st_mode & 0o777
    except OSError:
        pass
    _atomic_write(p, "\n".join(lines) + "\n", mode=mode)


def _dns_works(test_domains=None):
    """改后实测：系统解析至少过半成功才算好。"""
    tests = [_resolve_timed(d) for d in (test_domains or TEST_DOMAINS)]
    ok = sum(1 for t in tests if t["ok"])
    return ok * 2 > len(tests), tests


def do_dns(apply=False, servers=None, test_domains=None):
    """默认只读检查；apply=True 把 DNS 设为公共 DNS（默认阿里+腾讯）。
    安全门：root、IP 合法且为公网、每个候选服务器改前直测必须有响应
    （改到一个死 DNS 上等于自断网）、改前备份、改后实测、失败自动回滚。
    systemd-resolved 场景走 resolvectl 按网卡设置（运行时生效，
    重启/NetworkManager 可能覆盖，结果里会注明），不直接改 resolv.conf；
    NetworkManager 管理的 resolv.conf 拒绝直改。"""
    check = dns_check(test_domains)
    wanted = servers or DEFAULT_PUBLIC_DNS
    valid, errors = _validate_public_dns(wanted)
    resolved = check["systemd_resolved"]
    method = "resolvectl" if (resolved["active"] and which("resolvectl")) else "resolv.conf"
    result = {"check": check, "applied": False, "refused": False,
              "blockers": [], "method": method, "servers": valid,
              "backup": None, "rolled_back": False, "results": []}
    if not apply:
        result["hint"] = (f"dry-run，未执行。确认后：sudo tuxmend dns --apply"
                          f"（将通过 {method} 设为 {', '.join(valid)}，改前备份、失败自动回滚）")
        return result

    blockers = list(errors)
    if os.geteuid() != 0:
        blockers.append("需要 root：sudo tuxmend dns --apply")
    rc = check["resolv_conf"]
    if method == "resolv.conf" and rc["is_symlink"]:
        target = rc["symlink_target"] or ""
        if "NetworkManager" in target:
            blockers.append("resolv.conf 由 NetworkManager 管理，直改会被覆盖已拒绝；"
                            "请用 nmcli connection modify <连接名> ipv4.dns \""
                            + " ".join(valid) + "\" 后重连")
        elif "systemd" in target or "resolved" in target:
            blockers.append("resolv.conf 是 systemd-resolved 的软链但服务没在跑；"
                            "先 systemctl start systemd-resolved 再试，或手动处理软链")
        else:
            blockers.append(f"resolv.conf 是软链（指向 {target}），为防改错文件已拒绝直改")
    # 改前直测候选服务器：有一个不响应就拒绝，绝不把 DNS 改到死服务器上
    pretests = [_dns_query(s) for s in valid]
    result["pretests"] = pretests
    for t in pretests:
        if not t["ok"]:
            blockers.append(f"候选 DNS {t['server']} 直测无响应（{t.get('error') or '无答案'}），"
                            "拒绝写入，免得改完断网")
    if blockers:
        result.update(refused=True, blockers=blockers)
        return result

    if method == "resolvectl":
        iface = _default_iface()
        if not iface:
            result.update(refused=True,
                          blockers=["找不到默认路由网卡，resolvectl 无处下手，已拒绝"])
            return result
        old_dns = _resolvectl_dns(iface)
        if old_dns is None:
            result.update(refused=True,
                          blockers=["读不到当前 resolvectl DNS，无法保证回滚，已拒绝修改"])
            return result
        result["backup"] = backup_file("/etc/resolv.conf")
        result["iface"] = iface
        result["previous_dns"] = old_dns
        code, out, err = run(["resolvectl", "dns", iface] + valid)
        result["results"].append({"cmd": f"resolvectl dns {iface} {' '.join(valid)}",
                                  "code": code, "output": (out or err)[-500:]})
        run(["resolvectl", "flush-caches"])
        works, tests = (False, []) if code != 0 else _dns_works(test_domains)
        result["post_tests"] = tests
        if not works:
            # 回滚：恢复旧 DNS；旧的为空就 revert 到自动获取
            rb_code, _, rb_err = run(["resolvectl", "dns", iface] + old_dns) if old_dns \
                else run(["resolvectl", "revert", iface])
            run(["resolvectl", "flush-caches"])
            if rb_code != 0:
                result.update(refused=True, rolled_back=False, blockers=[
                    f"设置后解析失败且回滚失败（{rb_err}），请立即手动恢复 DNS"])
            else:
                result.update(refused=True, rolled_back=True, blockers=[
                    "设置后解析实测失败，已自动回滚到原 DNS"])
            return result
        result["applied"] = True
        result["note"] = ("resolvectl 设置为运行时生效；重启或 NetworkManager 重连后"
                          "可能被覆盖，如需持久化请在连接配置里固定 DNS")
        return result

    # 普通文件场景：备份 -> 原子写 -> 实测 -> 失败回滚
    result["backup"] = backup_file("/etc/resolv.conf")
    try:
        _write_resolv_conf(valid, rc)
    except OSError as e:
        result.update(refused=True, blockers=[f"写入 resolv.conf 失败：{e}"])
        return result
    works, tests = _dns_works(test_domains)
    result["post_tests"] = tests
    if not works:
        if result["backup"]:
            shutil.copy2(result["backup"], "/etc/resolv.conf")
        else:
            Path("/etc/resolv.conf").unlink(missing_ok=True)
        result.update(refused=True, rolled_back=True, blockers=[
            "写入后解析实测失败，已自动回滚到备份的 resolv.conf"])
        return result
    result["applied"] = True
    return result


def print_dns(r):
    c = r["check"]
    rc = c["resolv_conf"]
    print(f"resolv.conf nameserver：{', '.join(rc['nameservers']) or '无'}"
          + (f"（软链 -> {rc['symlink_target']}）" if rc["is_symlink"] else ""))
    if c["systemd_resolved"]["active"]:
        print(f"systemd-resolved 运行中，上游 DNS："
              f"{', '.join(c['systemd_resolved']['upstream_dns']) or '未知'}")
    for d in c["direct_tests"]:
        print(f"直测 {d['server']}：{'通' if d['ok'] else '不通'} {d['ms']}ms"
              + (f"（{d['error']}）" if d.get("error") else ""))
    for t in c["resolution_tests"]:
        print(f"解析 {t['domain']}："
              + (f"成功 {t['ms']}ms -> {', '.join(t.get('ips', [])[:2])}"
                 if t["ok"] else f"失败（{t.get('error', '未知')}）"))
    mark = {"ok": "✓", "warn": "!", "info": "i"}
    for f in c["findings"]:
        print(f"[{mark.get(f['status'], '?')}] {f['item']}：{f['detail']}")
        if f["advice"]:
            print(f"    建议：{f['advice']}")
    if r.get("hint"):
        print(r["hint"])
    if r["refused"]:
        print("已拒绝执行" + ("（已自动回滚）" if r["rolled_back"] else "") + "：")
        for b in r["blockers"]:
            print(f"  - {b}")
    if r["applied"]:
        print(f"DNS 已通过 {r['method']} 设为 {', '.join(r['servers'])}，"
              f"实测解析正常。备份：{r['backup']}")
        if r.get("note"):
            print(f"注：{r['note']}")

# =====================================================================
# 磁盘体检 disk
# =====================================================================

_PSEUDO_FS = {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
              "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
              "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc",
              "ramfs", "squashfs", "overlay", "nsfs", "rpc_pipefs", "erofs"}  # erofs/squashfs 只读镜像恒 100%，报了误导
_REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat",
            "exfat", "ntfs", "ntfs3", "nfs", "nfs4", "cifs", "smb3"}
_SKIP_DIRS = {"/proc", "/sys", "/dev", "/run", "/snap"}  # 伪文件系统/重复挂载，永不下钻


def _unescape_mount(s):
    """还原 /proc/mounts 里 \\040(空格) \\011 \\012 \\134 等八进制转义。"""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _mounts():
    """各挂载点容量 + inode。返回 list[dict]，同一设备 bind mount 只报最短挂载点。"""
    try:
        lines = Path("/proc/mounts").read_text(errors="ignore").splitlines()
    except OSError:
        lines = []
    rows = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 3:
            rows.append((parts[0], _unescape_mount(parts[1]), parts[2]))
    rows.sort(key=lambda r: len(r[1]))
    out, seen_dev = [], set()
    for device, mount, fstype in rows:
        if fstype in _PSEUDO_FS or fstype not in _REAL_FS:
            continue
        if device in seen_dev or not os.path.isdir(mount):
            continue  # bind 到单个文件（如 /etc/hosts）不是磁盘，跳过
        seen_dev.add(device)
        try:
            st = os.statvfs(mount)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize          # 普通用户可用（扣 root 保留块）
        used = total - st.f_bfree * st.f_frsize
        inode_total = st.f_files if st.f_files > 0 else 0  # btrfs 等报 0/负数=不适用
        inode_free = max(0, st.f_favail) if inode_total else 0
        inode_used = max(0, inode_total - st.f_ffree) if inode_total else 0
        out.append({
            "mount": mount, "device": device, "fstype": fstype,
            "total": total, "used": used, "free": free,
            "used_percent": round(used * 100 / total, 1) if total else None,
            "inode_total": inode_total, "inode_used": inode_used,
            "inode_free": inode_free,
            "inode_used_percent": (round(inode_used * 100 / inode_total, 1)
                                   if inode_total else None),
        })
    return out


class _Budget:
    """扫描预算：截止时间 + 条目上限，全局共享，保证有界不卡死。"""

    def __init__(self, timeout, max_entries):
        self.deadline = time.monotonic() + timeout
        self.max_entries = max_entries
        self.entries = 0
        self.truncated = False

    def exhausted(self):
        if self.entries >= self.max_entries or time.monotonic() >= self.deadline:
            self.truncated = True
            return True
        return False


def _bounded_dir_size(path, budget):
    """迭代扫描目录实际占用（st_blocks*512，稀疏文件不虚报）。

    不跟随符号链接、不跨文件系统下钻（bind mount/子挂载只算挂载点本身，
    避免重复计数和钻进 /proc 之类伪文件系统）、无权限静默跳过。
    返回 (bytes, truncated_bool)。
    """
    try:
        root_st = os.lstat(path)
    except OSError:
        return 0, False
    if not os.path.isdir(path) or os.path.islink(path):
        return getattr(root_st, "st_blocks", 0) * 512 or root_st.st_size, False
    root_dev = root_st.st_dev
    total, stack, truncated = 0, [path], False
    while stack:
        if budget.exhausted():
            truncated = True
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            budget.entries += 1
            if budget.entries % 2000 == 0 and budget.exhausted():
                truncated = True
                break
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            total += getattr(st, "st_blocks", 0) * 512
            if e.is_dir(follow_symlinks=False):
                if e.path in _SKIP_DIRS or st.st_dev != root_dev:
                    continue  # 伪文件系统 / 跨挂载点：不下钻
                stack.append(e.path)
    return total, truncated


def _top_dirs(budget, top_n=10):
    """大目录 Top：只扫一层候选（/var、/home、/opt、/usr、/root、/tmp 的直接子目录），
    每个候选有界计量；预算耗尽后剩余候选标 size=None（未扫完）而不是假装 0。
    注：候选之间可能嵌套（如 /var/lib 与 /var/log 不嵌套，但 /home/user 与其子目录不重复出现）。"""
    candidates = []
    for root in ("/var", "/home", "/opt", "/usr", "/root", "/tmp", "/srv"):
        if root in _SKIP_DIRS or not os.path.isdir(root):
            continue
        try:
            with os.scandir(root) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False) and e.path not in _SKIP_DIRS:
                            candidates.append(e.path)
                    except OSError:
                        continue
        except OSError:
            continue
    results = []
    for path in candidates:
        if budget.exhausted():
            results.append({"path": path, "size": None, "truncated": True})
            continue
        size, trunc = _bounded_dir_size(path, budget)
        results.append({"path": path, "size": size, "truncated": trunc})
    results.sort(key=lambda r: (r["size"] is not None, r["size"] or 0), reverse=True)
    return results[:top_n]


def _largest_log_files(budget, limit=5):
    """ /var/log 下最大的单个日志文件（含轮转 .gz），只扫两层，有界。"""
    found, stack = [], [("/var/log", 0)]
    while stack and not budget.exhausted():
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    budget.entries += 1
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if depth < 1 and e.path != "/var/log/journal":
                                stack.append((e.path, depth + 1))
                        elif e.is_file(follow_symlinks=False):
                            found.append({"path": e.path,
                                          "size": e.stat(follow_symlinks=False).st_size})
                    except OSError:
                        continue
        except OSError:
            continue
    found.sort(key=lambda r: r["size"], reverse=True)
    return found[:limit]


def _known_usage(budget):
    """journal / 包缓存 / docker / 日志占用。每项带安全清理命令（只建议，不执行）。"""
    items = []

    def add(key, label, path, fix_cmd, detail=""):
        exists = os.path.exists(path)
        size, trunc = _bounded_dir_size(path, budget) if exists else (0, False)
        items.append({"key": key, "label": label, "path": path, "exists": exists,
                      "size": size if exists else None, "truncated": trunc,
                      "detail": detail, "fix_cmd": fix_cmd if exists and size else None})

    # journal：优先 journalctl --disk-usage 的官方口径，目录大小兜底
    journal_detail = ""
    if which("journalctl"):
        _, out, _ = run(["journalctl", "--disk-usage"], timeout=10)
        journal_detail = out.splitlines()[-1] if out else ""
    add("journal", "systemd 日志 (journal)", "/var/log/journal",
        "sudo journalctl --vacuum-size=500M", journal_detail)

    # 包管理器缓存（按实际存在的报）
    for key, label, path, fix in (
        ("apt", "apt 安装包缓存", "/var/cache/apt/archives", "sudo apt-get clean"),
        ("dnf", "dnf/yum 缓存", "/var/cache/dnf", "sudo dnf clean all"),
        ("pacman", "pacman 包缓存", "/var/cache/pacman/pkg",
         "sudo paccache -r   # 需 pacman-contrib；只留最近 3 版"),
        ("apk", "apk 缓存", "/var/cache/apk", "sudo rm /var/cache/apk/*   # 确认后再执行"),
    ):
        if os.path.isdir(path):
            extra = ""
            if key == "apt":
                try:
                    debs = [f for f in os.listdir(path) if f.endswith(".deb")]
                    extra = f"{len(debs)} 个 .deb"
                except OSError:
                    pass
            add(key, label, path, fix, extra)

    # docker：优先 docker system df（镜像/容器/卷/构建缓存分开），失败再量目录
    docker_item = None
    if which("docker"):
        code, out, _ = run(["docker", "system", "df", "--format", "{{json .}}"], timeout=20)
        rows = []
        if code == 0 and out:
            for line in out.splitlines():
                try:
                    r = json.loads(line)
                    rows.append({"type": r.get("Type"), "size": r.get("Size"),
                                 "reclaimable": r.get("Reclaimable"),
                                 "active": r.get("Active"), "total": r.get("TotalCount")})
                except (ValueError, AttributeError):
                    continue
        if rows:
            docker_item = {"key": "docker", "label": "Docker 占用", "path": "/var/lib/docker",
                           "exists": True, "size": None, "truncated": False,
                           "detail": "；".join(
                               f"{r['type']} {r['size']}（可回收 {r['reclaimable']}）"
                               for r in rows),
                           "docker_rows": rows,
                           "fix_cmd": "docker image prune   # 只删悬空镜像；"
                                      "docker builder prune   # 构建缓存。"
                                      "别用 prune -a --volumes，会删未用镜像和数据卷"}
    if docker_item is None and os.path.isdir("/var/lib/docker"):
        add("docker", "Docker 数据目录", "/var/lib/docker",
            "docker system df   # 先看清再决定；不要手动删 /var/lib/docker 里的文件",
            "docker 命令不可用或无权限，以下为目录大小")
    elif docker_item is not None:
        items.append(docker_item)

    # 普通日志（journal 之外）
    add("logs", "系统日志 /var/log（不含 journal 子目录口径见上）", "/var/log",
        "sudo logrotate -f /etc/logrotate.conf   # 强制轮转；大日志先看下面 Top 文件，"
        "别直接 rm 正在写的日志（空间不会释放），要截断用 sudo truncate -s 0 <文件>")
    return items


def _smart():
    """SMART 健康：smartctl 有才查；无权限/虚拟盘标 unknown，不误报故障。"""
    if not which("smartctl"):
        return {"available": False, "devices": [],
                "detail": "未装 smartctl（smartmontools），跳过硬盘健康检查",
                "fix_cmd": "sudo apt-get install -y smartmontools   # 想查再装，不装不影响使用"}
    devices = []
    if which("lsblk"):
        _, out, _ = run(["lsblk", "-dn", "-o", "NAME,TYPE"], timeout=10)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == "disk":
                devices.append("/dev/" + parts[0])
    if not devices:  # lsblk 不可用时兜底 glob
        import glob
        devices = sorted(glob.glob("/dev/sd[a-z]") + glob.glob("/dev/nvme[0-9]n[0-9]")
                         + glob.glob("/dev/vd[a-z]"))
    results = []
    for dev in devices[:8]:  # 上限 8 块，防多盘机器查太久
        # -n standby：休眠盘不唤醒；-H 健康结论；超时 10s
        code, out, err = run(["smartctl", "-n", "standby", "-H", dev], timeout=10)
        text = out + "\n" + err
        if "PASSED" in text:
            status, detail = "ok", "SMART 自检 PASSED"
        elif "FAILED" in text:
            status, detail = "fail", "SMART 自检 FAILED，硬盘可能要坏，尽快备份！"
        elif code == 2 or "Permission denied" in text or "must be root" in text:
            status, detail = "unknown", "无权限读 SMART（试试 sudo 运行）"
        elif "standby" in text.lower() or code == 0:
            status, detail = "unknown", "硬盘休眠或不支持 SMART，未唤醒检查"
        else:
            status, detail = "unknown", (text.strip().splitlines() or ["无输出"])[-1][:120]
        # 顺手抓温度/重分配扇区（有才报，-A 一次拿全；失败不影响上面结论）
        attrs = {}
        if status == "ok":
            _, aout, _ = run(["smartctl", "-n", "standby", "-A", dev], timeout=10)
            for name, pat in (("temperature_c", r"Temperature_Celsius.*?(\d+)\s*$"),
                              ("reallocated_sectors", r"Reallocated_Sector_Ct.*?(\d+)\s*$"),
                              ("pending_sectors", r"Current_Pending_Sector.*?(\d+)\s*$"),
                              ("nvme_wear_percent", r"Percentage Used:\s*(\d+)%"),
                              ("nvme_temp_c", r"Temperature:\s*(\d+) Celsius")):
                m = re.search(pat, aout, re.M)
                if m:
                    attrs[name] = int(m.group(1))
        results.append({"device": dev, "status": status, "detail": detail, "attrs": attrs})
    return {"available": True, "devices": results, "detail": "", "fix_cmd": None}


def _disk_findings(mounts, known, smart):
    """人话结论：红/黄/绿 findings + 安全清理建议（只给命令，绝不自动删）。"""
    findings, suggestions = [], []
    for m in mounts:
        pct, ipct = m["used_percent"], m["inode_used_percent"]
        if pct is not None and pct >= 90:
            findings.append({"level": "red", "item": f"磁盘 {m['mount']}",
                             "detail": f"已用 {pct}%，只剩 {human(m['free'])}，"
                                       "再满下去服务会写不了日志/数据库",
                             "fix_cmd": "先看下面大目录 Top 和可清理项，手动确认后再删"})
        elif pct is not None and pct >= 80:
            findings.append({"level": "yellow", "item": f"磁盘 {m['mount']}",
                             "detail": f"已用 {pct}%，剩余 {human(m['free'])}，该清理了",
                             "fix_cmd": None})
        if ipct is not None and ipct >= 90:
            findings.append({"level": "red", "item": f"inode {m['mount']}",
                             "detail": f"inode 已用 {ipct}%（{m['inode_used']}/{m['inode_total']}），"
                                       "容量没满也会报 No space left，多半是海量小文件",
                             "fix_cmd": f"sudo du --inodes -d1 {m['mount']} 2>/dev/null | sort -n | tail"})
        elif ipct is not None and ipct >= 80:
            findings.append({"level": "yellow", "item": f"inode {m['mount']}",
                             "detail": f"inode 已用 {ipct}%，留意小文件堆积", "fix_cmd": None})
    # 已知可清理项：>500M 才建议，免得为几十 M 折腾
    reclaimable = 0
    for it in known:
        if it["key"] == "logs":
            continue  # /var/log 含 journal，避免与 journal 重复计入可回收
        if it["size"] and it["size"] >= 500 * 1024 * 1024 and it["fix_cmd"]:
            reclaimable += it["size"]
            suggestions.append({"item": it["label"], "size": it["size"],
                                "fix_cmd": it["fix_cmd"]})
    for d in smart.get("devices", []):
        if d["status"] == "fail":
            findings.append({"level": "red", "item": f"硬盘 {d['device']}",
                             "detail": d["detail"],
                             "fix_cmd": f"先备份数据，再看详情：sudo smartctl -a {d['device']}"})
        a = d.get("attrs", {})
        if a.get("reallocated_sectors", 0) > 0 or a.get("pending_sectors", 0) > 0:
            findings.append({"level": "yellow", "item": f"硬盘 {d['device']}",
                             "detail": f"重分配扇区 {a.get('reallocated_sectors', 0)}、"
                                       f"待处理扇区 {a.get('pending_sectors', 0)}，"
                                       "有坏道迹象，重要数据别只放这一块盘",
                             "fix_cmd": f"sudo smartctl -t short {d['device']}   # 跑一次短自检"})
        temp = a.get("temperature_c") or a.get("nvme_temp_c")
        if temp and temp >= 60:
            findings.append({"level": "yellow", "item": f"硬盘 {d['device']} 温度",
                             "detail": f"{temp}°C 偏高，检查散热/风道", "fix_cmd": None})
    if not findings:
        worst = max((m["used_percent"] or 0) for m in mounts) if mounts else 0
        findings.append({"level": "green", "item": "磁盘总体",
                         "detail": f"各挂载点最满 {worst}%，容量和 inode 都健康",
                         "fix_cmd": None})
    level = ("red" if any(f["level"] == "red" for f in findings)
             else "yellow" if any(f["level"] == "yellow" for f in findings) else "green")
    conclusion = {"red": "磁盘有红色问题，先处理上面标红的",
                  "yellow": "磁盘基本能用，有几处该清理/留意",
                  "green": "磁盘健康，不用管"}[level]
    if suggestions:
        conclusion += f"；安全清理约可回收 {human(reclaimable)}（命令在建议里，自己确认后执行）"
    return level, conclusion, findings, suggestions, reclaimable


def disk_report(timeout=10, top_n=10, max_entries=300000):
    """磁盘体检入口。返回 dict（可直接 json.dumps）。

    timeout 是目录扫描总预算（秒）；挂载点/SMART/docker 查询另有各自小超时，
    整体最坏情况约 timeout + 30s，不会无限卡。只读，绝不删任何文件。
    """
    started = time.monotonic()
    budget = _Budget(timeout, max_entries)
    mounts = _mounts()
    known = _known_usage(budget)
    top = _top_dirs(budget, top_n=top_n)
    log_files = _largest_log_files(budget)
    smart = _smart()
    level, conclusion, findings, suggestions, reclaimable = _disk_findings(
        mounts, known, smart)
    return {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "level": level, "conclusion": conclusion,
        "mounts": mounts, "known_usage": known,
        "top_dirs": top, "largest_log_files": log_files,
        "smart": smart, "findings": findings, "suggestions": suggestions,
        "reclaimable_estimate": reclaimable,
        "scan": {"entries_scanned": budget.entries, "truncated": budget.truncated,
                 "timeout_seconds": timeout,
                 "elapsed_seconds": round(time.monotonic() - started, 2),
                 "skipped": sorted(_SKIP_DIRS)},
        "note": "只读体检，未删除任何文件；清理命令需自己确认后手动执行",
    }


def print_disk(d):
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    print(f"{mark.get(d['level'], '⚪')} 磁盘体检：{d['conclusion']}")
    for m in d["mounts"]:
        inode = (f"  inode {m['inode_used_percent']}%"
                 if m["inode_used_percent"] is not None else "")
        print(f"  {m['mount']}（{m['device']} {m['fstype']}）已用 {m['used_percent']}% "
              f"{human(m['used'])}/{human(m['total'])} 剩余 {human(m['free'])}{inode}")
    print("已知占用：")
    for it in d["known_usage"]:
        size = human(it["size"]) if it["size"] is not None else "见详情"
        trunc = "（未扫完，实际更大）" if it.get("truncated") else ""
        print(f"  {it['label']} {it['path']}  {size}{trunc}"
              + (f"  {it['detail']}" if it["detail"] else ""))
    print("大目录 Top（只报位置，不自动删；处理前自己确认里面是什么）：")
    for t in d["top_dirs"]:
        size = human(t["size"]) if t["size"] is not None else "未扫完"
        print(f"  {size:>8}  {t['path']}" + ("（下限，预算内未扫完）" if t["truncated"] and t["size"] is not None else ""))
    if d["largest_log_files"]:
        print("最大日志文件：" + "；".join(
            f"{f['path']} {human(f['size'])}" for f in d["largest_log_files"]))
    smart = d["smart"]
    if not smart["available"]:
        print(f"SMART：{smart['detail']}")
    else:
        for dev in smart["devices"]:
            print(f"SMART {dev['device']}：{dev['detail']}"
                  + (f"  {dev['attrs']}" if dev["attrs"] else ""))
    for f in d["findings"]:
        print(f"{mark.get(f['level'], '⚪')} {f['item']}：{f['detail']}")
        if f.get("fix_cmd"):
            print(f"   修复：{f['fix_cmd']}")
    for s in d["suggestions"]:
        print(f"💡 可清理 {s['item']} 约 {human(s['size'])}：{s['fix_cmd']}")
    if d["scan"]["truncated"]:
        print(f"（扫描达到预算上限 {d['scan']['timeout_seconds']}s/"
              f"{d['scan']['entries_scanned']} 条目，部分数字是下限；"
              "想扫全可调大 disk_report(timeout=...)）")
    print(d["note"])


# =====================================================================
# doctor 一键体检：汇总 monitor/audit/update/dns/disk/时间/SSH/防火墙
# =====================================================================
# update dict 约定（容错读取，键名对不上也能降级）：任一即可
#   {"pending": int, "security": int, "reboot_required": bool,
#    "status"/"level": "ok|warn|fail|green|yellow|red", "conclusion"/"detail": str,
#    "fix_cmd": str}
# dns dict 约定：
#   {"ok": bool, "status"/"level": ..., "resolvers"/"servers": [str],
#    "latency_ms": float, "conclusion"/"detail": str, "fix_cmd": str}
# disk dict：disk_report() 的返回值（level/conclusion/findings/mounts）。

_LEVELS = {"ok": "green", "green": "green", "pass": "green", "info": "yellow",
           "warn": "yellow", "warning": "yellow", "yellow": "yellow",
           "fail": "red", "error": "red", "critical": "red", "red": "red",
           "unknown": "yellow"}


def _norm_level(value, default="yellow"):
    return _LEVELS.get(str(value).strip().lower(), default) if value is not None else default


def _check(name, level, detail, fix_cmd=None):
    return {"name": name, "level": level, "detail": detail, "fix_cmd": fix_cmd}


def _time_sync():
    """时间同步：timedatectl 优先，chrony/ntpstat 兜底。返回一条 check。"""
    fix = "sudo timedatectl set-ntp true   # 开启 NTP 对时；时区不对再加 " \
          "sudo timedatectl set-timezone Asia/Shanghai"
    if which("timedatectl"):
        _, out, _ = run(["timedatectl", "show", "-p", "NTPSynchronized",
                         "-p", "NTP", "-p", "Timezone"], timeout=10)
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        if props.get("NTPSynchronized") == "yes":
            return _check("时间同步", "green",
                          f"NTP 已同步，时区 {props.get('Timezone', '未知')}")
        if props:
            return _check("时间同步", "yellow",
                          f"NTP 未同步（NTP={props.get('NTP', '?')}，"
                          f"时区 {props.get('Timezone', '未知')}），"
                          "时间不准会影响证书、日志和定时任务", fix)
    if which("chronyc"):
        code, out, _ = run(["chronyc", "tracking"], timeout=10)
        if code == 0 and "Leap status" in out:
            synced = "Not synchronised" not in out
            return _check("时间同步", "green" if synced else "yellow",
                          "chrony " + ("已同步" if synced else "未同步"),
                          None if synced else "sudo chronyc makestep   # 立刻校时")
    if which("ntpstat"):
        code, out, _ = run(["ntpstat"], timeout=10)
        return _check("时间同步", "green" if code == 0 else "yellow",
                      (out.splitlines() or ["ntpstat 无输出"])[0],
                      None if code == 0 else fix)
    return _check("时间同步", "yellow", "没找到 timedatectl/chronyc/ntpstat，无法确认对时", fix)


def _doctor_from_monitor(m, checks):
    mem = m.get("memory") or {}
    if mem.get("used_percent") is not None:
        pct = mem["used_percent"]
        level = "red" if pct >= 95 else "yellow" if pct >= 85 else "green"
        checks.append(_check(
            "内存", level,
            f"已用 {pct}%，可用 {human(mem.get('available', 0))}/{human(mem.get('total', 0))}",
            "free -h; ps aux --sort=-%mem | head   # 先看谁吃内存，别乱 kill" if level != "green" else None))
    load = m.get("load") or {}
    if load.get("load1") is not None and load.get("cpus"):
        ratio = load["load1"] / load["cpus"]
        level = "red" if ratio >= 2 else "yellow" if ratio >= 1 else "green"
        checks.append(_check(
            "系统负载", level,
            f"load1 {load['load1']:.2f} / {load['cpus']} 核",
            "top -o %CPU   # 看谁在吃 CPU" if level != "green" else None))
    failed = m.get("failed_services") or []
    checks.append(_check(
        "systemd 服务", "yellow" if failed else "green",
        ("失败服务：" + ", ".join(failed)) if failed else "无失败服务",
        f"systemctl status {failed[0]}   # 看失败原因，确认后再 restart" if failed else None))
    ssh_fail = m.get("ssh_failed_logins_24h")
    if ssh_fail is not None:
        level = "red" if ssh_fail >= 1000 else "yellow" if ssh_fail >= 100 else "green"
        checks.append(_check(
            "SSH 登录失败(24h)", level, f"{ssh_fail} 次",
            "装 fail2ban 并改密钥登录；公网机器被扫是常态，密码登录才是风险"
            if level != "green" else None))


def _doctor_from_update(update, m, checks):
    if update is None:  # 兜底：monitor 里的待更新数
        pu = m.get("pending_updates")
        if pu is None:
            checks.append(_check("系统更新", "yellow", "未检查更新（update 数据未传入）",
                                 "apt list --upgradable   # Debian/Ubuntu 手动看"))
        else:
            checks.append(_check("系统更新", "yellow" if pu else "green",
                                 f"{pu} 个待更新" if pu else "已是最新",
                                 "sudo apt-get update && sudo apt-get upgrade" if pu else None))
        return
    pending = next((update[k] for k in ("pending", "count", "updates", "pending_updates")
                    if isinstance(update.get(k), int)), None)
    security = update.get("security") or update.get("security_updates") or 0
    reboot_info = update.get("reboot")
    reboot = bool(update.get("reboot_required"))
    if isinstance(reboot_info, dict):
        reboot = reboot or bool(reboot_info.get("required"))
    elif reboot_info is True:
        reboot = True
    detail = update.get("conclusion") or update.get("detail") or (
        f"{pending} 个待更新" + (f"，其中安全更新 {security} 个" if security else "")
        if pending is not None else "更新状态见详情")
    if reboot:
        detail += "；已装更新需要重启才生效"
    if update.get("status") or update.get("level"):
        level = _norm_level(update.get("status") or update.get("level"))
    elif security or reboot:
        level = "yellow"
    elif pending:
        level = "yellow"
    elif pending == 0:
        level = "green"
    else:
        level = "yellow"
    fix = update.get("fix_cmd") or (
        "sudo reboot   # 挑业务低峰重启" if reboot and not pending else
        "sudo tuxmend update --apply   # 只装安全更新，带安全门"
        if level != "green" else None)
    checks.append(_check("系统更新", level, detail, fix))


def _doctor_from_dns(dns, checks):
    if dns is None:
        checks.append(_check("DNS 解析", "yellow", "未检查 DNS（dns 数据未传入）",
                             "resolvectl status; dig +short example.com   # 手动验一下"))
        return
    resolvers = (dns.get("resolvers") or dns.get("servers")
                 or dns.get("effective_nameservers") or [])
    _rt = dns.get("resolution_tests") or []
    if "ok" not in dns and _rt:
        dns = {**dns, "ok": sum(1 for x in _rt if x.get("ok")) * 2 > len(_rt)}
    _warn = [f for f in dns.get("findings", []) if f.get("status") == "warn"]
    if _warn and dns.get("ok"):
        dns = {**dns, "level": "yellow",
               "detail": "；".join(f.get("detail", "") for f in _warn)}
    detail = dns.get("conclusion") or dns.get("detail") or (
        "解析正常" + (f"，DNS 服务器 {', '.join(map(str, resolvers))}" if resolvers else ""))
    if dns.get("latency_ms") is not None:
        detail += f"，延迟约 {dns['latency_ms']}ms"
    if dns.get("status") or dns.get("level"):
        level = _norm_level(dns.get("status") or dns.get("level"))
    elif dns.get("ok") is True:
        level = "green"
    elif dns.get("ok") is False:
        level = "red"
    else:
        level = "yellow"
    fix = dns.get("fix_cmd") or (
        "tuxmend dns   # 先看诊断；修复用 sudo tuxmend dns --apply（备份+回滚）"
        if level != "green" else None)
    checks.append(_check("DNS 解析", level, detail, fix))


def _doctor_from_disk(disk, m, checks):
    if disk is None:  # 兜底：monitor 的挂载点数据
        disks = m.get("disks") or []
        if not disks:
            checks.append(_check("磁盘", "yellow", "未检查磁盘（disk 数据未传入）",
                                 "df -h; df -i   # 手动看容量和 inode"))
            return
        worst = max(disks, key=lambda d: d.get("used_percent") or 0)
        pct = worst.get("used_percent") or 0
        level = "red" if pct >= 90 else "yellow" if pct >= 80 else "green"
        checks.append(_check("磁盘", level,
                             f"最满 {worst.get('mount')} 已用 {pct}%，"
                             f"剩余 {human(worst.get('free', 0))}（粗查，inode/大目录未查）",
                             "跑 disk 体检看大目录和可清理项" if level != "green" else None))
        return
    level = _norm_level(disk.get("level"), default="yellow")
    detail = disk.get("conclusion") or "磁盘体检完成"
    reds = [f for f in disk.get("findings", []) if f.get("level") == "red"]
    fix = reds[0].get("fix_cmd") if reds else (
        disk["suggestions"][0]["fix_cmd"] if disk.get("suggestions") else None)
    checks.append(_check("磁盘", level, detail, fix))
    # SMART 红项单独拎出来，免得被磁盘总评淹没
    for dev in (disk.get("smart") or {}).get("devices", []):
        if dev.get("status") == "fail":
            checks.append(_check(f"硬盘健康 {dev['device']}", "red", dev["detail"],
                                 f"先备份数据，再看：sudo smartctl -a {dev['device']}"))


def _doctor_from_audit(a, checks):
    """SSH / 防火墙单独成条，其余 audit 项汇总成一条，避免和上面重复扣分。"""
    items = a.get("items") or []
    ssh = [i for i in items if "SSH" in i.get("item", "")]
    fw = [i for i in items if "防火墙" in i.get("item", "")]
    rest = [i for i in items if i not in ssh and i not in fw
            and not i.get("item", "").startswith("磁盘")
            and i.get("item") not in ("待更新软件包", "systemd 失败服务")]
    if ssh:
        level = max((_norm_level(i["status"]) for i in ssh),
                    key=lambda lv: {"green": 0, "yellow": 1, "red": 2}[lv])
        checks.append(_check(
            "SSH 安全", level, "；".join(f"{i['item']}：{i['detail']}" for i in ssh),
            "先确认密钥能登录，再改 /etc/ssh/sshd_config："
            "PermitRootLogin prohibit-password、PasswordAuthentication no，"
            "然后 sudo systemctl restart ssh（改前备份，别把自己锁外面）"
            if level != "green" else None))
    else:
        checks.append(_check("SSH 安全", "yellow", "未取得 SSH 巡检结果",
                             "sudo sshd -T | grep -Ei 'permitroot|passwordauth'"))
    if fw:
        level = _norm_level(fw[0]["status"])
        checks.append(_check(
            "防火墙", level, fw[0]["detail"],
            "sudo tuxmend init --apply   # 自动识别 SSH 实际端口放行后再开 ufw，防锁死"
            if level != "green" else None))
    else:
        checks.append(_check("防火墙", "yellow", "未取得防火墙巡检结果",
                             "sudo ufw status   # 或 sudo firewall-cmd --state"))
    if rest:
        bad = [i for i in rest if _norm_level(i["status"]) != "green"]
        level = "yellow" if bad else "green"
        detail = ("；".join(f"{i['item']}：{i['detail']}" for i in bad)
                  if bad else "fail2ban/自动更新等其余巡检项正常")
        fix = None
        if any("fail2ban" in i["item"] for i in bad):
            fix = "sudo apt-get install -y fail2ban && sudo systemctl enable --now fail2ban"
        elif bad:
            fix = "跑 audit 看每项详情"
        checks.append(_check("其他安全巡检", level, detail, fix))


def doctor(update=None, dns=None, disk=None, monitor_data=None, audit_data=None):
    """一键体检：汇总成扎啤版红黄绿 + 每条可复制修复命令 + 总分。

    update/dns/disk 传对应模块的 dict（约定见本节顶部注释）；
    monitor_data/audit_data 不传则调用主文件 monitor()/audit()，
    独立运行本片段时两者缺失按空数据降级（对应条目标黄，不假装绿）。
    返回 dict，可直接 json.dumps。只读，不执行任何修复命令。
    """
    m = monitor_data
    if m is None:
        try:
            m = monitor()  # noqa: F821 主文件函数
        except NameError:
            m = {}
    a = audit_data
    if a is None:
        try:
            a = audit()  # noqa: F821
        except NameError:
            a = {}
    checks = []
    _doctor_from_monitor(m, checks)
    _doctor_from_disk(disk, m, checks)
    _doctor_from_update(update, m, checks)
    _doctor_from_dns(dns, checks)
    checks.append(_time_sync())
    _doctor_from_audit(a, checks)

    counts = {lv: sum(1 for c in checks if c["level"] == lv)
              for lv in ("green", "yellow", "red")}
    score = max(0, 100 - counts["red"] * 15 - counts["yellow"] * 5)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D"
    level = "red" if counts["red"] else "yellow" if counts["yellow"] else "green"
    if level == "green":
        conclusion = "体检全绿，这台机器状态很好，不用管"
    elif level == "red":
        worst = next(c for c in checks if c["level"] == "red")
        conclusion = (f"有 {counts['red']} 处红色问题，先处理「{worst['name']}」："
                      f"{worst['detail']}")
    else:
        conclusion = f"没有大问题，{counts['yellow']} 处黄色提醒，挑顺手的先修"
    return {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": m.get("host"), "score": score, "grade": grade,
        "level": level, "conclusion": conclusion,
        "counts": counts, "checks": checks,
        "audit_score": a.get("score"),
        "note": "只读体检，未执行任何修复；修复命令请逐条确认后手动复制执行",
    }


def print_doctor(r):
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    print(f"{mark.get(r['level'], '⚪')} 一键体检 {r['score']}/100（{r['grade']} 级）"
          f"  🟢{r['counts']['green']} 🟡{r['counts']['yellow']} 🔴{r['counts']['red']}")
    print(r["conclusion"])
    for c in r["checks"]:
        print(f"{mark.get(c['level'], '⚪')} {c['name']}：{c['detail']}")
        if c.get("fix_cmd"):
            print(f"   修复：{c['fix_cmd']}")
    print(r["note"])

# ================= ports / sg / fleet：端口体检 + 安全组引导 + 多机巡检 =================
# 零依赖（仅标准库）。ports 只读（本地 ss + 可选 TCP connect 扫描，只扫自己的机器）；
# sg 只给网页控制台开端口的扎啤步骤，不调用任何云厂商 API、不碰凭据；
# fleet 用系统 ssh 密钥登录（BatchMode，不存密码、不交互输密码），只读巡检。
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

# ---------- ports：本地监听 + 可选扫描 ----------
# 常见端口 -> 服务名（查不到再问系统 getservbyport）
_PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    111: "rpcbind", 139: "netbios-ssn", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle-db",
    2049: "nfs", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls",
    2379: "etcd", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5601: "kibana", 5672: "rabbitmq", 5900: "vnc", 5984: "couchdb", 6379: "redis",
    6443: "kubernetes-api", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    8500: "consul", 9000: "http-alt", 9042: "cassandra", 9090: "prometheus",
    9200: "elasticsearch", 11211: "memcached", 15672: "rabbitmq-mgmt",
    27017: "mongodb",
}
# 公网暴露即高危的端口 -> 一句话原因（多为无认证/弱认证的数据库与管理口）
_PORT_HIGH_RISK = {
    23: "telnet 明文传输，密码在路上裸奔，公网开着等于送账号",
    111: "rpcbind 公网暴露常被用来打放大攻击/探 NFS",
    139: "NetBIOS/SMB 公网暴露是勒索病毒经典入口",
    445: "SMB 公网暴露是勒索病毒经典入口（永恒之蓝）",
    1433: "MSSQL 数据库公网暴露，易被爆破/勒索删库",
    2049: "NFS 公网暴露，配置稍松就能被挂载读走文件",
    2181: "ZooKeeper 多为无认证，公网可读写集群数据",
    2375: "Docker 未加密 API 公网暴露 = 任何人可起容器拿 root，等于机器送人",
    2379: "etcd 多为无认证，公网可读全部集群配置与密钥",
    3306: "MySQL 公网暴露易被爆破/勒索删库，数据库不应直接对公网",
    3389: "RDP 公网暴露是爆破与勒索重灾区",
    5432: "PostgreSQL 公网暴露易被爆破/勒索删库，数据库不应直接对公网",
    5900: "VNC 公网暴露易被爆破直接进桌面",
    5984: "CouchDB 公网暴露历史上多次出未授权访问",
    6379: "Redis 多为无密码，公网暴露可被写 crontab/ssh key 直接拿机器",
    8500: "Consul 公网暴露可读服务注册与 KV，配置不当能执行命令",
    9042: "Cassandra 公网暴露易被未授权读写/删库",
    9200: "Elasticsearch 多为无认证，公网暴露可被读走/删掉全部索引",
    11211: "Memcached 公网暴露可被打 UDP 放大攻击、读缓存数据",
    27017: "MongoDB 多为无认证，公网暴露可被读走/勒索删库",
}
# 公网开着要提醒、但不算高危的端口
_PORT_WARN = {
    21: "FTP 明文传输，建议换 SFTP（走 22 端口）",
    22: "SSH 对公网：务必密钥登录 + 安全组限源 IP + fail2ban",
    53: "DNS 对公网：确认不是开放递归解析器，免得被打放大攻击",
    161: "SNMP 对公网：默认 community 多为 public，等于裸奔",
    2376: "Docker TLS API 对公网：确认客户端证书校验真的开着",
    5601: "Kibana 对公网：确认开了登录认证",
    6443: "Kubernetes API 对公网：确认认证与 RBAC 没配错",
    8080: "8080 常是管理后台/测试服务，确认有登录认证",
    9090: "Prometheus 对公网：指标里可能带内网拓扑信息",
    15672: "RabbitMQ 管理台对公网：确认改了默认 guest 密码",
}
_SCAN_MAX_PORTS = 2048          # 单次扫描端口上限，防手滑扫全段
_SCAN_WORKERS = 64              # connect 并发
_SCAN_TIMEOUT = 0.6             # 单端口 connect 超时（秒）
_DEFAULT_SCAN_PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 993, 995,
                       1080, 1433, 2049, 2181, 2375, 2376, 2379, 3000, 3306,
                       3389, 5432, 5601, 5900, 5984, 6379, 6443, 8000, 8080,
                       8443, 8500, 9000, 9042, 9090, 9200, 11211, 15672, 27017]
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")   # 运营商级 NAT / Tailscale 段


def _service_name(port, proto="tcp"):
    if port in _PORT_SERVICES:
        return _PORT_SERVICES[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return ""


def _exposure(addr):
    """监听地址 -> public（所有网卡/公网 IP）/ loopback（仅本机）/ private（内网）。"""
    a = (addr or "").strip().strip("[]").split("%")[0]   # 去掉 %eth0 区域后缀
    if a in ("*", "", "0.0.0.0", "::"):
        return "public"      # 监听所有网卡：安全组/防火墙一放行即公网可达
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return "private"     # 解析不了的地址名，保守按内网标（不假装公网也不假装本机）
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local or ip in _CGNAT_NET:
        return "private"
    return "public"


def _port_risk(port, exposure):
    """(risk_level, risk_text)：high/warn/None。仅本机监听的服务不报警。"""
    if exposure == "loopback":
        return None, None
    if port in _PORT_HIGH_RISK:
        if exposure == "public":
            return "high", ("🔴 公网暴露高危：" + _PORT_HIGH_RISK[port] +
                            "。立刻在安全组关掉，只走内网/VPN/SSH 隧道")
        return "warn", "内网监听：" + _PORT_HIGH_RISK[port] + "。确认内网可信、别被安全组误放行到公网"
    if port in _PORT_WARN and exposure == "public":
        return "warn", _PORT_WARN[port]
    return None, None


def _parse_ss(out):
    """解析 `ss -tulnp` 输出。列：Netid State Recv-Q Send-Q Local Peer [Process]。"""
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue                      # 跳过表头与异常行
        proto, local = parts[0], parts[4]
        if ":" not in local:
            continue
        addr, _, port_s = local.rpartition(":")
        if not port_s.isdigit():
            continue
        port = int(port_s)
        addr = addr.strip("[]") or "*"
        procs = re.findall(r'\("([^"]+)",pid=(\d+)', line)
        process = ",".join(dict.fromkeys(p[0] for p in procs))
        pids = sorted({int(p[1]) for p in procs})
        exposure = _exposure(addr)
        level, risk = _port_risk(port, exposure)
        rows.append({"proto": proto, "addr": addr, "port": port,
                     "process": process, "pids": pids,
                     "exposure": exposure,
                     "service": _service_name(port, proto),
                     "risk_level": level, "risk": risk})
    uniq = {(r["proto"], r["addr"], r["port"], r["process"]): r for r in rows}
    return sorted(uniq.values(), key=lambda r: (r["port"], r["proto"], r["addr"]))


def _ss_listening():
    """(监听列表, 错误说明)。无 ss / 执行失败时列表为空、错误非空，不假装没监听。"""
    if not shutil.which("ss"):
        return [], "没找到 ss 命令（装 iproute2：apt install iproute2 / dnf install iproute），查不到本地监听"
    try:
        p = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True, timeout=15)
    except Exception as e:  # noqa: BLE001
        return [], f"ss 执行失败：{e}"
    if p.returncode != 0:
        return [], f"ss 执行失败（exit={p.returncode}）：{(p.stderr or '').strip()[:200]}"
    return _parse_ss(p.stdout or ""), None


def listening_detailed():
    """本地监听明细：[{proto, addr, port, process, pids, exposure, service,
    risk_level, risk}]，exposure 为 public/loopback/private，
    数据库/Docker 等高危端口公网暴露时 risk_level='high'。
    非 root 时 ss -p 只能看到自己进程的名字，process 可能为空。"""
    rows, _err = _ss_listening()
    return rows


def parse_port_spec(spec):
    """解析端口规格 -> 排序去重的端口列表。
    spec 可为 None（用默认常见端口表）、int、'22,80,8000-8010' 字符串，
    或 int/str 的 list/tuple/set。非法或超过 2048 个端口抛 ValueError。"""
    if spec is None:
        return list(_DEFAULT_SCAN_PORTS)
    tokens = []
    if isinstance(spec, int):
        tokens = [str(spec)]
    elif isinstance(spec, str):
        tokens = [t.strip() for t in spec.replace("，", ",").split(",") if t.strip()]
    elif isinstance(spec, (list, tuple, set)):
        for item in spec:
            tokens += [t.strip() for t in str(item).split(",") if t.strip()]
    else:
        raise ValueError(f"端口规格类型不支持：{type(spec).__name__}，用 '22,80,8000-8010' 这种写法")
    if not tokens:
        raise ValueError("端口规格是空的，用 '22,80,8000-8010' 这种写法")
    ports = set()
    for tok in tokens:
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", tok)
        if not m:
            raise ValueError(f"端口规格看不懂：{tok!r}，用 '22,80,8000-8010' 这种写法")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
            raise ValueError(f"端口超出 1-65535：{tok}")
        if hi < lo:
            raise ValueError(f"端口范围写反了：{tok}（应小-大，如 8000-8010）")
        if hi - lo + 1 > _SCAN_MAX_PORTS:
            raise ValueError(f"单次最多扫 {_SCAN_MAX_PORTS} 个端口，{tok} 一段就超了，请缩小范围")
        ports.update(range(lo, hi + 1))
    if len(ports) > _SCAN_MAX_PORTS:
        raise ValueError(f"单次最多扫 {_SCAN_MAX_PORTS} 个端口，你给了 {len(ports)} 个，请缩小范围")
    return sorted(ports)


def _scan_one(addrs, port):
    """对已解析的地址列表逐个 TCP connect，任一通即 open。"""
    for family, sockaddr in addrs:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(_SCAN_TIMEOUT)
                if sock.connect_ex(sockaddr[:2] if family == socket.AF_INET
                                   else sockaddr) == 0:
                    return True
        except OSError:
            continue
    return False


def _tcp_scan(host, ports):
    """TCP connect 扫描（并发 64、单端口超时 0.6s）。只应扫自己的机器。
    返回 {host, resolved, scanned, open:[{port,service,risk_level,risk}], error}；
    connect 扫不出 closed 与被防火墙丢弃（filtered）的区别，只报 open。"""
    result = {"host": host, "resolved": [], "scanned": len(ports),
              "open": [], "error": None}
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as e:
        result["error"] = f"解析不了 {host}：{e}（检查域名/IP 拼写与本机 DNS）"
        return result
    addrs, seen = [], set()
    for family, _type, _proto, _canon, sockaddr in infos:
        key = (family, sockaddr[0])
        if key not in seen:
            seen.add(key)
            addrs.append((family, sockaddr))
    result["resolved"] = [a[1][0] for a in addrs]
    if not addrs:
        result["error"] = f"{host} 解析结果为空"
        return result

    def probe(port):
        # 每个端口要把 sockaddr 的端口位换成待扫端口
        targets = [(fam, (sa[0], port) + tuple(sa[2:])) for fam, sa in addrs]
        return port, _scan_one(targets, port)

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=_SCAN_WORKERS) as pool:
        for port, is_open in pool.map(probe, ports):
            if is_open:
                level, risk = _port_risk(port, "public")
                open_ports.append({"port": port, "service": _service_name(port),
                                   "risk_level": level, "risk": risk})
    result["open"] = sorted(open_ports, key=lambda x: x["port"])
    return result


def ports_report(scan_host=None, port_spec=None):
    """端口体检：本地监听明细 + 可选 TCP connect 扫描。
    scan_host 只填自己的机器（公网 IP/域名），用来验证安全组到底开没开；
    port_spec 见 parse_port_spec（None=默认常见端口，上限 2048）。
    返回 dict，可直接 json.dumps。"""
    listening, ss_error = _ss_listening()
    warnings = []
    if ss_error:
        warnings.append(ss_error)
    if listening and os.geteuid() != 0 and not any(r["process"] for r in listening):
        warnings.append("非 root 运行，进程名可能看不全；想看全：sudo tuxmend ports")
    high = [r for r in listening if r["risk_level"] == "high"]
    if high:
        warnings.append("有 " + str(len(high)) + " 个高危端口监听在所有网卡/公网 IP 上，"
                        "安全组或防火墙一旦放行即公网可达，见下方 🔴 行")
    scan = None
    if scan_host:
        host = str(scan_host).strip()
        if not host or any(c in host for c in " \t/\\"):
            raise ValueError(f"扫描目标不合法：{scan_host!r}，只填自己机器的 IP 或域名")
        ports = parse_port_spec(port_spec)
        scan = _tcp_scan(host, ports)
        warnings.append("扫描只应针对自己的机器；connect 扫描分不清 closed 与被防火墙丢弃，"
                        "没出现在 open 里不等于端口没开")
    return {"listening": listening, "listening_count": len(listening),
            "high_risk": high, "scan": scan, "warnings": warnings}


def print_ports(r):
    exp_cn = {"public": "公网/所有网卡", "loopback": "仅本机", "private": "内网"}
    red = "\033[31m" if sys.stdout.isatty() else ""
    reset = "\033[0m" if red else ""
    print(f"本地监听 {r['listening_count']} 个：")
    if not r["listening"]:
        print("  （无，或查不到——看下方提醒）")
    for row in r["listening"]:
        addr = f"[{row['addr']}]" if ":" in row["addr"] else row["addr"]
        line = (f"  {row['proto']:3} {addr}:{row['port']:<6} "
                f"{exp_cn.get(row['exposure'], row['exposure']):<10} "
                f"{row['service'] or '-':<14} {row['process'] or '(进程名未知)'}")
        print(f"{red}{line}{reset}" if row["risk_level"] == "high" else line)
        if row["risk"]:
            print(f"      {red}{row['risk']}{reset}" if row["risk_level"] == "high"
                  else f"      ⚠ {row['risk']}")
    scan = r.get("scan")
    if scan:
        print(f"\n扫描 {scan['host']}"
              + (f"（解析为 {', '.join(scan['resolved'])}）" if scan["resolved"] else "")
              + f"，共扫 {scan['scanned']} 个 TCP 端口：")
        if scan["error"]:
            print(f"  扫描失败：{scan['error']}")
        elif not scan["open"]:
            print("  没有扫到开放端口（closed 与被防火墙/安全组挡住分不清）")
        for o in scan["open"]:
            line = f"  open {o['port']}/tcp {o['service'] or ''}".rstrip()
            print(f"{red}{line}{reset}" if o["risk_level"] == "high" else line)
            if o["risk"]:
                print(f"      {red}{o['risk']}{reset}" if o["risk_level"] == "high"
                      else f"      ⚠ {o['risk']}")
    for w in r.get("warnings", []):
        print(f"提醒：{w}")


# ---------- sg：云厂商安全组开端口引导 ----------
_SG_PROVIDERS = {
    "aliyun": ("阿里云", ("阿里云", "alibaba", "ecs", "aliyun")),
    "tencent": ("腾讯云", ("腾讯云", "tencent", "cvm", "lighthouse", "轻量")),
    "huawei": ("华为云", ("华为云", "huawei", "huaweicloud")),
    "aws": ("AWS", ("aws", "amazon", "ec2", "亚马逊")),
    "oracle": ("Oracle Cloud（甲骨文）", ("oracle", "oci", "甲骨文")),
    "generic": ("通用（其他云厂商）", ("generic", "其他", "通用", "unknown")),
}


def _sg_provider(provider):
    key = str(provider or "").strip().lower()
    for canon, (_name, aliases) in _SG_PROVIDERS.items():
        if key == canon or key in aliases:
            return canon
    return None


def _sg_source(port, source):
    """(生效的 source, 是否用户显式给了)。SSH 默认限源占位，其余默认全网但会警告。"""
    if source:
        s = str(source).strip()
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"来源 source 不合法：{source!r}，填单个 IP（如 1.2.3.4）"
                             "或网段（如 1.2.3.0/24、0.0.0.0/0 表示全网）")
        if "/" not in s:      # 裸 IP 补成 /32（IPv6 为 /128），安全组里照抄即可
            s = f"{s}/{32 if net.version == 4 else 128}"
        return s, True
    if port == 22:
        return "<你的公网IP>/32", False
    return "0.0.0.0/0", False


def sg_guide(provider, port, proto="tcp", source=None):
    """安全组开端口扎啤引导：返回 {provider, provider_name, port, proto, source,
    steps, warnings, verify_cmd}。只给网页控制台步骤，不调 API、不碰凭据。
    provider: aliyun/tencent/huawei/aws/oracle/generic（认不出按 generic 并提醒）；
    source 不填时 SSH 给限源占位、其余给 0.0.0.0/0 并警告最小权限。"""
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError(f"端口不合法：{port!r}，填 1-65535 的数字")
    if not 1 <= port <= 65535:
        raise ValueError(f"端口超出 1-65535：{port}")
    proto = str(proto or "tcp").strip().lower()
    if proto not in ("tcp", "udp"):
        raise ValueError(f"协议只支持 tcp/udp：{proto!r}")
    canon = _sg_provider(provider)
    warnings = []
    if canon is None:
        canon = "generic"
        warnings.append(f"认不出云厂商 {provider!r}，先按通用步骤走；"
                        "支持 aliyun/tencent/huawei/aws/oracle")
    src, explicit = _sg_source(port, source)
    proto_up = proto.upper()
    service = _service_name(port, proto)

    # 各厂商控制台路径（入方向规则）。端口/协议/来源已代入，照抄即可。
    paths = {
        "aliyun": [
            "浏览器打开阿里云控制台并登录（console.aliyun.com）",
            "顶部搜索框搜「云服务器 ECS」，点进去，左侧点「实例」",
            "找到你的服务器，点实例 ID 进入详情页，点上方「安全组」页签",
            "点安全组 ID 或「配置规则」，确认选的是「入方向」页签",
            "点「手动添加」：授权策略=允许，协议类型=自定义 " + proto_up +
            f"，端口范围={port}/{port}，授权对象={src}，描述=tuxmend-{port}，点「保存」",
            "（若是轻量应用服务器：控制台搜「轻量应用服务器」→点服务器→「防火墙」页签"
            f"→「添加规则」：应用类型=自定义，协议={proto_up}，端口={port}，来源={src}→确定）",
        ],
        "tencent": [
            "浏览器打开腾讯云控制台并登录（console.cloud.tencent.com）",
            "顶部搜索框搜「云服务器 CVM」，点进去，左侧点「实例」",
            "找到你的服务器，点实例 ID 进入详情页，点上方「安全组」页签",
            "点安全组 ID 进入规则页，确认选的是「入站规则」",
            "点「添加规则」：类型=自定义，来源=" + src + f"，协议端口={proto_up}:{port}，"
            "策略=允许，备注=tuxmend-" + str(port) + "，点「确定」",
            "（若是轻量应用服务器 Lighthouse：控制台搜「轻量应用服务器」→点服务器→「防火墙」页签"
            f"→「添加规则」：应用类型=自定义，协议={proto_up}，端口={port}，来源={src}→确定）",
        ],
        "huawei": [
            "浏览器打开华为云控制台并登录（console.huaweicloud.com），右上角确认区域选对",
            "顶部搜索框搜「弹性云服务器 ECS」，点进去，找到你的服务器",
            "点服务器名称进入详情页，点「安全组」页签，看它绑的是哪个安全组",
            "左侧菜单点「安全组」，点该安全组名称，确认选的是「入方向规则」",
            "点「添加规则」：优先级=1（或默认），策略=允许，协议=" + proto_up +
            f"，端口={port}，源地址={src}，描述=tuxmend-{port}，点「确定」",
        ],
        "aws": [
            "浏览器打开 AWS 控制台并登录（console.aws.amazon.com），右上角确认区域（Region）"
            "和实例所在区域一致，选错区域会找不到实例",
            "搜索框搜「EC2」，点进去，左侧点「Instances（实例）」",
            "勾选你的实例，下方点「Security（安全）」页签，点安全组链接（sg- 开头那个）",
            "点「Edit inbound rules（编辑入站规则）」→「Add rule（添加规则）」",
            f"Type（类型）=Custom {proto_up}，Port range（端口范围）={port}，"
            f"Source（来源）=Custom 并填 {src}，Description=tuxmend-{port}",
            "点「Save rules（保存规则）」",
        ],
        "oracle": [
            "浏览器打开 Oracle Cloud 控制台并登录（cloud.oracle.com），确认右上角区域选对",
            "左侧菜单 Compute（计算）→ Instances（实例），点你的实例名称",
            "在实例详情里点 Subnet（子网）链接，再点该子网用的 Security Lists（安全列表，"
            "通常叫 Default Security List）",
            "点「Add Ingress Rules（添加入站规则）」：Stateless 不勾，"
            f"Source Type=CIDR，Source CIDR={src}，IP Protocol={proto_up}，"
            f"Destination Port Range={port}，Description=tuxmend-{port}",
            "点「Add Ingress Rules」保存",
            "（若实例网卡绑了 NSG 网络安全组，规则要加在 NSG 上，步骤类似；"
            "Oracle 官方镜像系统内还自带 iptables 拦截，安全组开了还不通时查系统防火墙）",
        ],
        "generic": [
            "浏览器打开你云厂商的控制台并登录，确认区域/地域选的是服务器所在那个",
            "找到云服务器（ECS/CVM/实例）列表，点进你的服务器详情页",
            "找「安全组」或「防火墙」页签，点进去，确认选的是「入方向/入站规则」",
            f"点「添加规则」：策略=允许，协议={proto_up}，端口={port}（有的要填 {port}/{port}），"
            f"来源/授权对象={src}，备注=tuxmend-{port}，保存",
            "（找不到安全组就搜控制台顶部的搜索框：安全组、防火墙、入站规则，三个词挨个试）",
        ],
    }
    steps = list(paths[canon])
    steps.append(f"回服务器上确认服务真的在监听：tuxmend ports，看 {port}/{proto} 那行"
                 "是「公网/所有网卡」而不是「仅本机」——只监听 127.0.0.1 的话安全组开再大也连不上")
    steps.append("确认系统防火墙也放行了（安全组和系统防火墙是两道门，都要开）："
                 f"ufw 用 sudo ufw allow {port}/{proto}；"
                 f"firewalld 用 sudo firewall-cmd --permanent --add-port={port}/{proto} "
                 "&& sudo firewall-cmd --reload；没装防火墙就跳过")
    verify_cmd = f"tuxmend ports --scan <服务器公网IP> --ports {port} --i-own-it"
    steps.append(f"验证开没开：在你自己电脑上跑 {verify_cmd}，"
                 f"看到 open {port}/tcp 才算真通（扫描只扫自己的机器）")

    # 最小权限与高危端口警告
    if port in _PORT_HIGH_RISK:
        warnings.append(f"🔴 {port}（{service}）是高危端口：{_PORT_HIGH_RISK[port]}。"
                        "强烈建议不要对公网开，改走内网/VPN/SSH 隧道；"
                        "非开不可也必须把来源限死为你自己的 IP")
    if port == 22:
        warnings.append("SSH（22）不要对全网 0.0.0.0/0 开：来源限成你自己的公网 IP/32，"
                        "家里宽带 IP 会变就改完记得同步更新；同时用密钥登录、关密码登录")
        if not explicit:
            warnings.append("步骤里的 <你的公网IP> 要换成你当前出口 IP："
                            "浏览器搜「我的IP」或在自己电脑跑 curl ifconfig.me，"
                            "填成 1.2.3.4/32 这种形式")
    elif not explicit:
        warnings.append(f"来源默认给了全网 {src}（谁都能连）。能限就限："
                        "只给自己用就改成你的公网IP/32，只给内网就改成内网网段")
    if explicit and src in ("0.0.0.0/0", "::/0"):
        warnings.append("你把来源设成了全网（谁都能连），确认这个服务有登录认证、"
                        "且不是数据库/管理口")
    warnings.append("最小权限原则：一次只开一个端口、来源尽量小、不用了就回控制台删掉这条规则")
    return {"provider": canon, "provider_name": _SG_PROVIDERS[canon][0],
            "port": port, "proto": proto, "service": service, "source": src,
            "steps": steps, "warnings": warnings, "verify_cmd": verify_cmd}


def print_sg(r):
    title = f"{r['provider_name']} 安全组开端口：{r['port']}/{r['proto']}"
    if r.get("service"):
        title += f"（{r['service']}）"
    print(title + f"  来源 {r['source']}")
    for i, step in enumerate(r["steps"], 1):
        print(f"{i}. {step}")
    for w in r["warnings"]:
        print(f"⚠ {w}")


# ---------- fleet：多机巡检（ssh 密钥登录，不存密码） ----------
def _fleet_path(path=None):
    return Path(path).expanduser() if path else Path.home() / ".config" / "tuxmend" / "fleet.json"


def _fleet_load(path=None):
    """读配置 -> hosts 列表。文件不存在返回 []；内容损坏抛 ValueError（绝不覆盖）。"""
    p = _fleet_path(path)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValueError(f"fleet 配置读不了：{p}（{e}）。先手动修好或改名备份，"
                         "tuxmend 不会覆盖它")
    hosts = data.get("hosts") if isinstance(data, dict) else data
    if not isinstance(hosts, list) or not all(isinstance(h, dict) for h in hosts):
        raise ValueError(f"fleet 配置格式不对：{p}，应为 {{\"hosts\": [{{...}}, ...]}}")
    return [dict(h) for h in hosts]


def _fleet_save(hosts, path=None):
    """原子写配置（临时文件 + replace），权限 0600。"""
    p = _fleet_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(p.parent, 0o700)
    _atomic_write(p, json.dumps({"hosts": hosts}, ensure_ascii=False, indent=2) + "\n",
                  mode=0o600)
    return p


def _fleet_validate(name, host, user, port):
    """校验一条主机记录，防把 ssh 选项/命令注入塞进配置。返回规范化 dict。"""
    name = str(name or "").strip()
    host = str(host or "").strip()
    user = str(user).strip() if user else None
    if not name or any(c.isspace() for c in name):
        raise ValueError("主机名 name 不能为空、不能带空格，如 bj-02、hk-01")
    if not host or not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", host) or host.startswith("-"):
        raise ValueError(f"host 不合法：{host!r}，填 IP 或域名，如 1.2.3.4 / server.example.com")
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if ":" in bare:
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            raise ValueError(f"host 不合法：{host!r}，IPv6 请写成 2001:db8::1 或 [2001:db8::1]")
    if user and (user.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._-]+", user)):
        raise ValueError(f"user 不合法：{user!r}，填登录用户名，如 root / ubuntu")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError(f"SSH 端口不合法：{port!r}")
    if not 1 <= port <= 65535:
        raise ValueError(f"SSH 端口超出 1-65535：{port}")
    return name, host, user, port


def _fleet_identity_file(identity_file):
    """校验 SSH 私钥路径：拒绝选项形态、空字节与换行，避免被当成 ssh 参数。"""
    if identity_file is None or identity_file == "":
        return None
    ident = str(identity_file).strip()
    if (not ident or ident.startswith("-") or "\x00" in ident
            or "\n" in ident or "\r" in ident):
        raise ValueError(f"identity_file 不合法：{identity_file!r}，填本机私钥路径")
    return str(Path(ident).expanduser())


def _fleet_ssh_dest(user, host):
    """拼 ssh 目标；IPv6 必须加方括号，否则会被当成 host:port。"""
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    host_part = f"[{bare}]" if ":" in bare else bare
    return f"{user}@{host_part}" if user else host_part


def fleet_list(path=None):
    """列出已登记主机：[{name, host, user, port, identity_file?}]。不含任何密码。"""
    return _fleet_load(path)


def fleet_add(name, host, user=None, port=22, identity_file=None, path=None):
    """登记一台机器到 fleet 配置（默认 ~/.config/tuxmend/fleet.json）。
    只存 name/host/user/port/identity_file，绝不存密码——登录走 ssh 密钥，
    先在自己电脑跑 ssh-copy-id <user>@<host> 把公钥装过去。
    name 重复抛 ValueError（先 fleet_remove 再加）。返回登记的 dict。"""
    name, host, user, port = _fleet_validate(name, host, user, port)
    hosts = _fleet_load(path)
    if any(h.get("name") == name for h in hosts):
        raise ValueError(f"主机名 {name} 已存在，先删掉旧的再加（防悄悄改指向）")
    entry = {"name": name, "host": host, "user": user, "port": port}
    ident = _fleet_identity_file(identity_file)
    if ident:
        entry["identity_file"] = ident
    hosts.append(entry)
    _fleet_save(hosts, path)
    return dict(entry)


def fleet_remove(name, path=None):
    """按 name 删除一台机器。删到了返回 True，没这台返回 False。"""
    hosts = _fleet_load(path)
    kept = [h for h in hosts if h.get("name") != name]
    if len(kept) == len(hosts):
        return False
    _fleet_save(kept, path)
    return True


_FLEET_BASIC_MARK = "__TUXMEND_BASIC__"
# 远程命令：优先 tuxmend doctor --json（结构化体检），没有/失败则退回基础信息。
# 标记行用来区分两种输出；全程只读。
_FLEET_REMOTE_CMD = (
    "tuxmend doctor --json 2>/dev/null || { "
    f"echo {_FLEET_BASIC_MARK}; uname -a; uptime; df -h /; "
    "free -h 2>/dev/null || head -3 /proc/meminfo; }"
)


def _fleet_check_one(entry, timeout):
    name = entry.get("name") or entry.get("host") or "?"
    result = {"name": name, "host": entry.get("host"), "user": entry.get("user"),
              "port": entry.get("port", 22), "ok": False, "mode": "error",
              "doctor": None, "output": "", "error": None, "elapsed_ms": None}
    try:
        _n, host, user, port = _fleet_validate(name, entry.get("host"),
                                               entry.get("user"), entry.get("port", 22))
    except ValueError as e:
        result["error"] = f"配置不合法：{e}"
        return result
    if any(k in entry for k in ("password", "passwd", "pass")):
        result["error"] = "配置里不许存密码，已拒绝连接；删掉 password 字段，改用 ssh 密钥登录"
        return result
    dest = _fleet_ssh_dest(user, host)
    connect_timeout = max(1, min(10, int(timeout) - 2)) if timeout > 3 else max(1, int(timeout))
    cmd = ["ssh", "-o", "BatchMode=yes",                    # 不交互、不问密码
           "-o", "StrictHostKeyChecking=accept-new",        # 首次自动记指纹，之后指纹变了拒绝
           "-o", f"ConnectTimeout={connect_timeout}",
           "-p", str(port)]
    try:
        ident = _fleet_identity_file(entry.get("identity_file"))
    except ValueError as e:
        result["error"] = f"配置不合法：{e}"
        return result
    if ident:
        cmd += ["-i", ident, "-o", "IdentitiesOnly=yes"]
    cmd += [dest, _FLEET_REMOTE_CMD]
    start = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        result["error"] = (f"超时（{timeout}s 没跑完）：机器可能关机/网络不通/SSH 端口被安全组挡，"
                           f"先手动试 ssh {dest}")
        result["elapsed_ms"] = round((time.time() - start) * 1000)
        return result
    except OSError as e:
        result["error"] = f"ssh 跑不起来：{e}（本机没装 openssh-client？）"
        result["elapsed_ms"] = round((time.time() - start) * 1000)
        return result
    result["elapsed_ms"] = round((time.time() - start) * 1000)
    out = (p.stdout or "").strip()
    if p.returncode != 0:
        err = (p.stderr or "").strip().splitlines()
        detail = err[-1] if err else (out.splitlines()[-1] if out else f"exit={p.returncode}")
        result["error"] = detail[:300]
        if "Permission denied" in (p.stderr or ""):
            result["error"] += (f"。密钥没装上或用户不对：先跑 ssh-copy-id "
                                f"{'-p ' + str(port) + ' ' if port != 22 else ''}{dest}，"
                                "能免密登录后再巡检（fleet 不存密码）")
        elif "REMOTE HOST IDENTIFICATION HAS CHANGED" in (p.stderr or ""):
            result["error"] += ("。⚠ 主机指纹变了：可能是重装了系统，也可能是中间人；"
                                "确认是自己重装后，手动 ssh 一次按提示删旧指纹再重试")
        return result
    if _FLEET_BASIC_MARK in out:
        result["ok"] = True
        result["mode"] = "basic"
        result["output"] = out.split(_FLEET_BASIC_MARK, 1)[1].strip()
        return result
    try:
        doctor = json.loads(out)
    except ValueError:
        doctor = None
    if isinstance(doctor, dict):
        result["ok"] = True
        result["mode"] = "doctor"
        result["doctor"] = doctor
    else:
        # ssh 通了但输出不是 JSON 也没标记：原样保留前段，不假装体检过
        result["ok"] = True
        result["mode"] = "raw"
        result["output"] = out[:2000]
    return result


def fleet_check(path=None, timeout=10):
    """逐台 ssh 巡检已登记机器（并发上限 8，单机失败/超时不影响其他）。
    远程优先 tuxmend doctor --json，没有则 uname/uptime/df/free 基础信息。
    timeout 为单机总超时秒数。返回 {total, ok, failed, results:[...]}，
    results 顺序与配置一致，可直接 json.dumps。"""
    hosts = _fleet_load(path)
    if not hosts:
        return {"total": 0, "ok": 0, "failed": 0, "results": [],
                "note": f"fleet 里还没登记机器（配置 {_fleet_path(path)}）；"
                        "先 fleet_add 登记，并确保 ssh 密钥能免密登录"}
    timeout = max(1, timeout)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(hosts))) as pool:
        results = list(pool.map(lambda h: _fleet_check_one(h, timeout), hosts))
    ok = sum(1 for r in results if r["ok"])
    return {"total": len(results), "ok": ok, "failed": len(results) - ok,
            "results": results}


def print_fleet(r):
    """打印 fleet_check 的结果；传 fleet_list 的列表则只打印登记清单。"""
    if isinstance(r, list):
        if not r:
            print("fleet 里还没登记机器")
            return
        print(f"已登记 {len(r)} 台：")
        for h in r:
            dest = f"{h['user']}@" if h.get("user") else ""
            line = f"  {h.get('name')}  {dest}{h.get('host')}:{h.get('port', 22)}"
            if h.get("identity_file"):
                line += f"  密钥 {h['identity_file']}"
            print(line)
        return
    if r.get("note"):
        print(r["note"])
    print(f"多机巡检：共 {r['total']} 台，通 {r['ok']} 台，失败 {r['failed']} 台")
    mark = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
    for res in r["results"]:
        dest = f"{res['user']}@" if res.get("user") else ""
        head = f"{res['name']}（{dest}{res['host']}:{res['port']}）"
        if not res["ok"]:
            print(f"✗ {head}：{res['error']}")
        elif res["mode"] == "doctor" and isinstance(res.get("doctor"), dict):
            d = res["doctor"]
            print(f"{mark.get(d.get('level'), '✓')} {head}：体检 {d.get('score')}/100"
                  f"（{d.get('grade')} 级）{d.get('conclusion', '')}")
            for c in d.get("checks", []):
                if c.get("level") == "red":
                    print(f"    🔴 {c.get('name')}：{c.get('detail')}")
        else:
            label = "基础信息（远程没装 tuxmend）" if res["mode"] == "basic" else "原始输出"
            print(f"✓ {head}：{label}")
            for line in (res.get("output") or "").splitlines():
                print(f"    {line}")


# =====================================================================
# web 只读网页面板（片段：粘贴进 linux_guardian.py 即可，零依赖）
# 依赖主文件已有函数：monitor() / audit() / doctor() / listening_ports()
#   若主文件还有 update_check() / dns_check() / disk_report()，
#   doctor 会带上这三份数据（与 CLI doctor 口径一致）；某个失败则传
#   None 降级标黄，不拖垮整个面板。
# 路由（仅 GET，其余方法 405）：
#   GET /              HTML 面板（内嵌 CSS/JS，无任何外链）
#   GET /api/doctor    体检结果 JSON（缓存 60 秒，防刷/防重复跑重检查）
#   GET /api/monitor   监控快照 JSON
#   GET /api/ports     监听端口 JSON {"ports": [...], "count": n}
#   GET /api/audit     安全巡检 JSON
# 鉴权：始终需要 token。未给 --token 时用 secrets 自动生成（含默认 127.0.0.1）。
#   token 传法：请求头 X-Tuxmend-Token 或查询串 ?token=...，
#   比较用 secrets.compare_digest（按 UTF-8 字节，兼容非 ASCII）。
#   访问日志已关闭，防 ?token= 进日志。
# 本面板只读：不提供任何修复/执行接口，不改系统配置。
# CLI 接线示例（主文件 main() 里）：
#   p = sub.add_parser("web"); p.add_argument("--host", default="127.0.0.1")
#   p.add_argument("--port", type=int, default=8765)
#   p.add_argument("--token", default=None)
#   ... elif args.cmd == "web": return do_web(args.host, args.port, args.token)
# =====================================================================
import html
import http.server
import ipaddress
import json
import secrets
import socket
import sys
import threading
import time
import urllib.parse

_WEB_DOCTOR_CACHE_SECONDS = 60
_WEB_ROUTES = ("/", "/api/doctor", "/api/monitor", "/api/ports", "/api/audit")
_WEB_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'none'")


def _web_is_loopback(host):
    """host 是否只绑本机回环。认不出的主机名一律按非 loopback 处理
    （宁可多要一个 token，不可裸奔）。"""
    h = str(host or "").strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _web_human(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "未知"
    for unit in ("B", "K", "M", "G", "T"):
        if abs(n) < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}P"


def _web_pct(value):
    """百分比夹到 0-100；None/非法返回 None。"""
    try:
        return max(0.0, min(100.0, float(value)))
    except (TypeError, ValueError):
        return None


def _web_bar_level(pct, yellow_at, red_at):
    if pct is None:
        return "yellow"
    return "red" if pct >= red_at else "yellow" if pct >= yellow_at else "green"


def _web_run_doctor():
    """跑一次 doctor（只读）。update/dns/disk 三个辅助检查各自容错：
    哪个抛错就传 None，doctor 内部会把对应条目标黄，不假装绿。"""
    kwargs = {}
    for func_name, key in (("update_check", "update"), ("dns_check", "dns"),
                           ("disk_report", "disk")):
        fn = globals().get(func_name)
        if callable(fn):
            try:
                kwargs[key] = fn()
            except Exception:  # noqa: BLE001 降级，不拖垮面板
                kwargs[key] = None
    return doctor(**kwargs)  # noqa: F821 主文件函数


def _web_doctor_cached(server):
    """doctor 结果缓存 60 秒（monotonic 计时）；锁防并发重复跑重检查。"""
    cache = server.tuxmend_doctor_cache
    if cache["data"] is not None and time.monotonic() < cache["expires"]:
        return cache["data"]
    with server.tuxmend_doctor_lock:
        if cache["data"] is not None and time.monotonic() < cache["expires"]:
            return cache["data"]
        data = _web_run_doctor()
        cache["data"] = data
        cache["expires"] = time.monotonic() + _WEB_DOCTOR_CACHE_SECONDS
        return data


_WEB_CSS = """
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
background:#f4f6f8;color:#1c2733}
.wrap{max-width:960px;margin:0 auto;padding:20px 16px 32px}
h1{font-size:22px;margin:0 0 4px}
.sub{color:#5b6b7a;font-size:13px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.card{background:#fff;border:1px solid #dde4ea;border-radius:12px;padding:16px}
.card h2{font-size:15px;margin:0 0 12px}
.score{font-size:56px;font-weight:700;line-height:1}
.score small{font-size:16px;color:#5b6b7a;font-weight:400}
.green{color:#1a9e4b}.yellow{color:#d99400}.red{color:#d92d20}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.dot.green{background:#1a9e4b}.dot.yellow{background:#f5b301}.dot.red{background:#d92d20}
.conclusion{margin:10px 0 6px;font-size:14px}
.counts{color:#5b6b7a;font-size:13px}
ul.checks{list-style:none;margin:0;padding:0}
ul.checks li{padding:8px 0;border-bottom:1px solid #eef2f5;font-size:14px}
ul.checks li:last-child{border-bottom:none}
ul.checks code{display:block;margin-top:4px;background:#f4f6f8;border-radius:6px;
padding:6px 8px;font-size:12px;white-space:pre-wrap;word-break:break-all;color:#40536a}
.bar{height:10px;background:#e8edf1;border-radius:5px;overflow:hidden;margin:6px 0 4px}
.bar>i{display:block;height:100%}
.bar>i.green{background:#1a9e4b}.bar>i.yellow{background:#f5b301}.bar>i.red{background:#d92d20}
.row{font-size:14px;margin-bottom:12px}
.row:last-child{margin-bottom:0}
.row .meta{color:#5b6b7a;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef2f5}
th{color:#5b6b7a;font-weight:600;font-size:12px}
button{background:#1c2733;color:#fff;border:none;border-radius:8px;
padding:8px 16px;font-size:14px;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
#status{margin-left:10px;color:#5b6b7a;font-size:13px}
footer{margin-top:20px;color:#5b6b7a;font-size:13px;line-height:1.7}
"""

# JS 只用 textContent/createElement 填数据，不拼 innerHTML，防数据里带标签注入。
# token 从地址栏 ?token= 读出，刷新时放请求头，不写进页面源码。
_WEB_JS = """
(function(){
  var token = new URLSearchParams(location.search).get('token') || '';
  var btn = document.getElementById('refresh');
  var status = document.getElementById('status');
  function api(path){
    var headers = {};
    if (token) headers['X-Tuxmend-Token'] = token;
    return fetch(path, {headers: headers}).then(function(r){
      if (!r.ok) throw new Error(path + ' HTTP ' + r.status);
      return r.json();
    });
  }
  function el(tag, cls, text){
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function pct(v){
    var n = parseFloat(v);
    return isNaN(n) ? null : Math.max(0, Math.min(100, n));
  }
  function human(n){
    n = parseFloat(n);
    if (isNaN(n)) return '未知';
    var units = ['B','K','M','G','T'];
    for (var i = 0; i < units.length; i++){
      if (Math.abs(n) < 1024) return n.toFixed(1) + units[i];
      n /= 1024;
    }
    return n.toFixed(1) + 'P';
  }
  function barLevel(p, y, r){
    if (p === null) return 'yellow';
    return p >= r ? 'red' : p >= y ? 'yellow' : 'green';
  }
  function renderDoctor(d){
    var score = document.getElementById('score');
    score.textContent = (d.score == null ? '?' : d.score);
    score.className = 'score ' + (d.level || 'yellow');
    document.getElementById('grade').textContent =
      d.grade ? (' ' + d.grade + ' 级') : '';
    document.getElementById('conclusion').textContent = d.conclusion || '';
    var c = d.counts || {};
    document.getElementById('counts').textContent =
      '绿 ' + (c.green || 0) + ' · 黄 ' + (c.yellow || 0) + ' · 红 ' + (c.red || 0);
    var ul = document.getElementById('checks');
    ul.textContent = '';
    (d.checks || []).forEach(function(ch){
      var li = el('li');
      li.appendChild(el('span', 'dot ' + (ch.level || 'yellow')));
      li.appendChild(el('strong', null, ch.name || ''));
      li.appendChild(document.createTextNode('：' + (ch.detail || '')));
      if (ch.fix_cmd) li.appendChild(el('code', null, ch.fix_cmd));
      ul.appendChild(li);
    });
    if (d.time) document.getElementById('updated').textContent = d.time;
  }
  function renderMonitor(m){
    var mem = m.memory || {};
    var p = pct(mem.used_percent);
    document.getElementById('mem-text').textContent =
      '已用 ' + (p === null ? '未知' : p + '%') +
      '，可用 ' + human(mem.available) + ' / ' + human(mem.total);
    var bar = document.getElementById('mem-bar');
    bar.style.width = (p === null ? 0 : p) + '%';
    bar.className = barLevel(p, 85, 95);
    var box = document.getElementById('disks');
    box.textContent = '';
    var disks = m.disks || [];
    if (!disks.length) box.appendChild(el('div', 'row', '未读到磁盘信息'));
    disks.forEach(function(dk){
      var dp = pct(dk.used_percent);
      var row = el('div', 'row');
      row.appendChild(el('div', null,
        dk.mount + '  已用 ' + (dp === null ? '未知' : dp + '%')));
      var b = el('div', 'bar');
      var fill = el('i', barLevel(dp, 80, 90));
      fill.style.width = (dp === null ? 0 : dp) + '%';
      b.appendChild(fill);
      row.appendChild(b);
      row.appendChild(el('div', 'meta',
        '剩余 ' + human(dk.free) + ' / 共 ' + human(dk.total)));
      box.appendChild(row);
    });
  }
  function renderPorts(data){
    var tbody = document.getElementById('ports-body');
    tbody.textContent = '';
    var ports = data.ports || [];
    if (!ports.length){
      var tr = el('tr');
      var td = el('td', null, '无监听端口（或无权限读取）');
      td.colSpan = 3;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    ports.forEach(function(p){
      var tr = el('tr');
      tr.appendChild(el('td', null, String(p.port)));
      tr.appendChild(el('td', null, p.proto || ''));
      tr.appendChild(el('td', null, p.process || '—'));
      tbody.appendChild(tr);
    });
  }
  btn.addEventListener('click', function(){
    btn.disabled = true;
    status.textContent = '刷新中…';
    Promise.all([api('/api/doctor'), api('/api/monitor'), api('/api/ports')])
      .then(function(r){
        renderDoctor(r[0]); renderMonitor(r[1]); renderPorts(r[2]);
        status.textContent = '已刷新（体检结果缓存 60 秒）';
      })
      .catch(function(e){ status.textContent = '刷新失败：' + e.message; })
      .then(function(){ btn.disabled = false; });
  });
})();
"""


def _web_render_home(doc, mon, ports):
    """服务端渲染首页（数据全部 html.escape）；JS 只负责点刷新时更新。"""
    esc = lambda v: html.escape("" if v is None else str(v), quote=True)  # noqa: E731
    level = doc.get("level") if doc.get("level") in ("green", "yellow", "red") else "yellow"
    counts = doc.get("counts") or {}

    checks_html = []
    for ch in doc.get("checks") or []:
        lv = ch.get("level") if ch.get("level") in ("green", "yellow", "red") else "yellow"
        fix = f"<code>{esc(ch['fix_cmd'])}</code>" if ch.get("fix_cmd") else ""
        checks_html.append(
            f'<li><span class="dot {lv}"></span><strong>{esc(ch.get("name"))}</strong>'
            f'：{esc(ch.get("detail"))}{fix}</li>')

    mem = mon.get("memory") or {}
    mem_pct = _web_pct(mem.get("used_percent"))
    mem_level = _web_bar_level(mem_pct, 85, 95)
    mem_text = (f"已用 {mem_pct if mem_pct is not None else '未知'}"
                f"{'%' if mem_pct is not None else ''}，可用 "
                f"{_web_human(mem.get('available'))} / {_web_human(mem.get('total'))}")

    disks_html = []
    for dk in mon.get("disks") or []:
        dp = _web_pct(dk.get("used_percent"))
        disks_html.append(
            f'<div class="row"><div>{esc(dk.get("mount"))}  已用 '
            f'{dp if dp is not None else "未知"}{"%" if dp is not None else ""}</div>'
            f'<div class="bar"><i class="{_web_bar_level(dp, 80, 90)}" '
            f'style="width:{dp or 0}%"></i></div>'
            f'<div class="meta">剩余 {_web_human(dk.get("free"))} / '
            f'共 {_web_human(dk.get("total"))}</div></div>')
    if not disks_html:
        disks_html.append('<div class="row">未读到磁盘信息</div>')

    if ports:
        ports_html = "".join(
            f"<tr><td>{esc(p.get('port'))}</td><td>{esc(p.get('proto'))}</td>"
            f"<td>{esc(p.get('process') or '—')}</td></tr>" for p in ports)
    else:
        ports_html = '<tr><td colspan="3">无监听端口（或无权限读取）</td></tr>'

    load = mon.get("load") or {}
    sub = " · ".join(x for x in (
        esc(mon.get("host")), esc(mon.get("os")),
        f"内核 {esc(mon.get('kernel'))}" if mon.get("kernel") else "",
        f"负载 {esc(load.get('load1'))}/{esc(load.get('load5'))}/"
        f"{esc(load.get('load15'))}" if load.get("load1") is not None else "",
    ) if x)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tuxmend 只读面板</title>
<style>{_WEB_CSS}</style>
</head>
<body>
<div class="wrap">
<h1>tuxmend 只读面板</h1>
<div class="sub">{sub} · 体检时间 <span id="updated">{esc(doc.get("time"))}</span></div>
<div class="grid">
<section class="card">
<h2>一键体检</h2>
<div><span id="score" class="score {level}">{esc(doc.get("score", "?"))}</span><small>/100</small><span id="grade">{esc(" " + doc["grade"] + " 级") if doc.get("grade") else ""}</span></div>
<div id="conclusion" class="conclusion">{esc(doc.get("conclusion"))}</div>
<div id="counts" class="counts">绿 {esc(counts.get("green", 0))} · 黄 {esc(counts.get("yellow", 0))} · 红 {esc(counts.get("red", 0))}</div>
<p><button id="refresh" type="button">刷新</button><span id="status"></span></p>
</section>
<section class="card">
<h2>内存</h2>
<div class="row"><div id="mem-text">{esc(mem_text)}</div>
<div class="bar"><i id="mem-bar" class="{mem_level}" style="width:{mem_pct or 0}%"></i></div></div>
<h2 style="margin-top:18px">磁盘</h2>
<div id="disks">{''.join(disks_html)}</div>
</section>
<section class="card">
<h2>监听端口</h2>
<table><thead><tr><th>端口</th><th>协议</th><th>进程</th></tr></thead>
<tbody id="ports-body">{ports_html}</tbody></table>
</section>
<section class="card">
<h2>体检明细</h2>
<ul class="checks" id="checks">{''.join(checks_html)}</ul>
</section>
</div>
<footer>本面板只读：仅展示体检、监控、端口与巡检结果，不执行任何修复、
不修改系统配置，也没有可调用的写接口。明细里的命令只是手动修复参考，
请在终端逐条确认后再自行执行。体检结果缓存 60 秒，刷新不会重复跑重检查。</footer>
</div>
<script>{_WEB_JS}</script>
</body>
</html>
"""


class _TuxmendHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address, handler_class):
        if ":" in str(server_address[0]):  # IPv6 地址（含 ::1 / ::）
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler_class)


class _TuxmendWebHandler(http.server.BaseHTTPRequestHandler):
    server_version = "tuxmend"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format, *args):  # noqa: A002 关日志，防 ?token= 落盘
        pass

    # ---- 响应工具：所有响应都带 CSP / nosniff 等安全头 ----
    def _send(self, status, body, content_type, extra_headers=None, head_only=False):
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(0 if head_only else len(body)))
            self.send_header("Content-Security-Policy", _WEB_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body and not head_only:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # 客户端已断开，不刷屏

    def _send_json(self, status, data, extra_headers=None, head_only=False):
        body = json.dumps(data, ensure_ascii=False, default=str)
        self._send(status, body, "application/json; charset=utf-8",
                   extra_headers, head_only)

    def _authorized(self, query):
        expected = getattr(self.server, "tuxmend_token", None)
        if not expected:
            return False  # 没有 token 一律拒绝，避免误开放
        provided = self.headers.get("X-Tuxmend-Token")
        if provided is None:
            values = urllib.parse.parse_qs(query).get("token") or [None]
            provided = values[0]
        if not provided or not isinstance(provided, str):
            return False
        try:
            return secrets.compare_digest(provided.encode("utf-8"),
                                          expected.encode("utf-8"))
        except (TypeError, ValueError):
            return False

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if not self._authorized(parsed.query):
            self._send_json(401, {
                "error": "unauthorized",
                "detail": "需要 token：请求头 X-Tuxmend-Token 或地址后加 ?token=...",
            })
            return
        try:
            if parsed.path == "/":
                doc = _web_doctor_cached(self.server)
                mon = monitor()  # noqa: F821 主文件函数
                ports = mon.get("listening")
                if ports is None:
                    ports = listening_ports()  # noqa: F821
                self._send(200, _web_render_home(doc, mon, ports),
                           "text/html; charset=utf-8")
            elif parsed.path == "/api/doctor":
                self._send_json(200, _web_doctor_cached(self.server))
            elif parsed.path == "/api/monitor":
                self._send_json(200, monitor())  # noqa: F821
            elif parsed.path == "/api/ports":
                ports = listening_ports()  # noqa: F821
                self._send_json(200, {"ports": ports, "count": len(ports)})
            elif parsed.path == "/api/audit":
                self._send_json(200, audit())  # noqa: F821
            else:
                self._send_json(404, {"error": "not_found",
                                      "routes": list(_WEB_ROUTES)})
        except Exception as e:  # noqa: BLE001 面板不吐堆栈，错误类型+信息够定位
            self._send_json(500, {"error": "internal_error",
                                  "detail": "面板内部错误，请在终端跑 tuxmend doctor 看详情"})

    def _method_not_allowed(self, head_only=False):
        self._send_json(405, {"error": "method_not_allowed",
                              "detail": "本面板只读，仅支持 GET"},
                        extra_headers={"Allow": "GET"}, head_only=head_only)

    # 只读面板：写方法一律 405，不落到默认 501
    def do_POST(self):
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_OPTIONS(self):
        self._method_not_allowed()

    def do_HEAD(self):
        self._method_not_allowed(head_only=True)


def make_web_server(host, port, token=None):
    """创建只读面板 server（未开始 serve，调用方 serve_forever()）。

    host: 绑定地址，如 "127.0.0.1"（本机）/ "0.0.0.0"（局域网/公网）。
    port: 0-65535，0 表示系统随机分配（实际端口看 server.server_address[1]）。
    token: None 或空字符串时自动生成；给了非空字符串则验这个 token。
           默认绑定 127.0.0.1 也要 token，防止同机其他用户/进程随手打开面板。
    返回 server，附加属性：
      server.tuxmend_token            实际生效 token
      server.tuxmend_token_generated  是否为自动生成
    绑定失败抛 OSError（中文友好信息）；参数非法抛 ValueError。
    """
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(f"端口必须是 0-65535 的整数，收到：{port!r}")
    if token is not None and not isinstance(token, str):
        raise ValueError("token 必须是字符串或 None")
    host = "" if host is None else str(host)
    token = token or None  # 空字符串按未给处理，绝不因此裸奔
    generated = False
    if token is None:
        token = secrets.token_urlsafe(32)
        generated = True
    try:
        server = _TuxmendHTTPServer((host, port), _TuxmendWebHandler)
    except OSError as e:
        raise OSError(
            f"无法绑定 {host or '0.0.0.0'}:{port}（{e.strerror or e}）。"
            "常见原因：端口已被占用、绑定地址不存在、或 1024 以下端口需要 root。"
            "换个端口再试，如 --port 8765；只想本机看就绑 127.0.0.1。"
        ) from e
    server.tuxmend_token = token
    server.tuxmend_token_generated = generated
    server.tuxmend_doctor_cache = {"expires": 0.0, "data": None}
    server.tuxmend_doctor_lock = threading.Lock()
    return server


def do_web(host, port, token=None):
    """启动只读面板并阻塞运行，Ctrl-C 停止。返回退出码 0/1。

    未给 token 时自动生成，并把带 ?token= 的完整地址打印出来
    （只打这一次，关掉终端就看不到，记得保存；别把带 token 的链接外发）。
    用户自备 token 时不回显 token 本身。绑定失败打印友好报错并返回 1。
    """
    try:
        server = make_web_server(host, port, token)
    except (OSError, ValueError) as e:
        print(f"启动失败：{e}", file=sys.stderr)
        return 1
    actual_port = server.server_address[1]
    display_host = str(host or "0.0.0.0")
    url_host = f"[{display_host}]" if ":" in display_host else display_host
    url = f"http://{url_host}:{actual_port}/"
    if server.tuxmend_token_generated:
        print(f"已自动生成 token。打开："
              f"{url}?token={urllib.parse.quote(server.tuxmend_token)}")
        print("（token 只显示这一次；带 token 的链接等同密码，不要外发）")
    elif server.tuxmend_token:
        print(f"面板地址：{url}（需 token：请求头 X-Tuxmend-Token 或 ?token=<你的 token>）")
    else:
        print(f"面板地址：{url}")
    print("只读面板，不执行修复。Ctrl-C 停止。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


# ================= optimize / service / uninstall =================
# optimize 只动可逆项，改前把原值记进 state，uninstall 时还原；
# service 是可选的 systemd 托管（默认不装，手动跑完全够用）；
# uninstall 完整卸载：服务、sysctl、二进制、配置、状态、日志，并明说哪些不动。
STATE_DIR = Path("/var/lib/tuxmend")
SYSCTL_FILE = Path("/etc/sysctl.d/99-tuxmend.conf")
UNIT_DIR = Path("/etc/systemd/system")
UNIT_NAMES = ("tuxmend-web.service", "tuxmend-doctor.service",
              "tuxmend-doctor.timer")
MANAGED_MARKER = "# Managed by tuxmend"
# optimize 允许改的 sysctl 白名单（key -> 目标值），不接受用户输入
OPTIMIZE_SYSCTL = {
    "vm.swappiness": "10",
    "net.core.somaxconn": "1024",
    "net.ipv4.tcp_congestion_control": "bbr",
    "net.core.default_qdisc": "fq",
}


def _systemd_running():
    return which("systemctl") and Path("/run/systemd/system").is_dir()


def _read_sysctl(key):
    try:
        return Path("/proc/sys", *key.split(".")).read_text().strip()
    except OSError:
        return None


def _state_load(state_dir=None):
    """状态文件不存在返回 {}；存在但损坏/读不了抛 ValueError（不能当空状态覆盖原记录）。"""
    p = Path(state_dir or STATE_DIR) / "state.json"
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise ValueError(f"状态文件 {p} 损坏或读不了：{e}；拒绝继续，防覆盖恢复记录") from e
    if not isinstance(data, dict):
        raise ValueError(f"状态文件 {p} 内容异常；拒绝继续")
    return data


def _state_save(state, state_dir=None):
    d = Path(state_dir or STATE_DIR)
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    _atomic_write(d / "state.json", json.dumps(state, ensure_ascii=False, indent=2),
                  mode=0o600)


def optimize_report():
    """只读优化体检：每项给现状/建议/风险，apply 只执行标了 action 的可逆项。"""
    items = []

    def add(name, current, recommended, status, detail, action=None):
        items.append({"name": name, "current": current,
                      "recommended": recommended, "status": status,
                      "detail": detail, "action": action})

    swap = _read_sysctl("vm.swappiness")
    if swap is None:
        add("vm.swappiness", None, "10", "info", "读不到，跳过")
    elif swap.isdigit() and int(swap) <= 10:
        add("vm.swappiness", swap, "≤10", "ok", "已较低，内存够时少用 swap")
    else:
        add("vm.swappiness", swap, "10", "suggest",
            "VPS/服务器建议调低，减少 swap 抖动（桌面机可不改）",
            "sysctl:vm.swappiness")

    somax = _read_sysctl("net.core.somaxconn")
    if somax is None:
        add("net.core.somaxconn", None, "1024", "info", "读不到，跳过")
    elif somax.isdigit() and int(somax) >= 1024:
        add("net.core.somaxconn", somax, "1024", "ok", "连接队列够用")
    else:
        add("net.core.somaxconn", somax, "1024", "suggest",
            "突发连接多时小队列会丢连接，调到 1024",
            "sysctl:net.core.somaxconn")

    cc = _read_sysctl("net.ipv4.tcp_congestion_control")
    avail = (_read_sysctl("net.ipv4.tcp_available_congestion_control") or "").split()
    qdisc = _read_sysctl("net.core.default_qdisc")
    if cc == "bbr":
        add("TCP 拥塞控制", cc, "bbr", "ok", f"已是 BBR（qdisc={qdisc}）")
    elif "bbr" in avail:
        add("TCP 拥塞控制", cc, "bbr", "suggest",
            "内核支持 BBR，弱网/跨洋链路吞吐更好；同时 qdisc 设 fq",
            "sysctl:net.ipv4.tcp_congestion_control")
    else:
        add("TCP 拥塞控制", cc, "bbr", "info",
            "内核未加载 tcp_bbr 模块，不自动加载；想用先 modprobe tcp_bbr 再跑 optimize")

    if not _systemd_running():
        add("fstrim.timer（SSD 定期 TRIM）", None, "enabled", "info",
            "非 systemd 环境，跳过")
    else:
        code, out, _ = run(["systemctl", "is-enabled", "fstrim.timer"])
        state = out or "unknown"
        if state == "enabled":
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "ok",
                "已开启，SSD 定期回收")
        elif run(["systemctl", "cat", "fstrim.timer"])[0] == 0:
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "suggest",
                "有 fstrim 但没开定时器，SSD 建议开启（机械盘无害）",
                "fstrim")
        else:
            add("fstrim.timer（SSD 定期 TRIM）", state, "enabled", "info",
                "系统无 fstrim.timer，跳过")

    add("日志/缓存占用", None, None, "info",
        "不在 optimize 里删东西；看占用跑 disk，清缓存跑 clean（dry-run 先看）")
    add("不碰的项", None, None, "info",
        "CPU 调速、透明大页、fstab noatime、内核参数大调：收益因机而异、"
        "改错代价大，tuxmend 不自动动")
    return {"items": items,
            "suggestions": [i for i in items if i["status"] == "suggest"]}


def do_optimize(apply=False, sysctl_file=None, state_dir=None):
    report = optimize_report()
    result = {"report": report, "applied": False, "results": [],
              "error": None, "sysctl_file": str(sysctl_file or SYSCTL_FILE)}
    todo = report["suggestions"]
    if not apply:
        return result
    if os.geteuid() != 0:
        result["error"] = "需要 root：sudo tuxmend optimize --apply"
        return result
    if not todo:
        result["applied"] = True
        result["results"].append({"step": "optimize", "code": 0,
                                  "output": "没有可优化项，什么都没改"})
        return result

    try:
        state = _state_load(state_dir)
    except ValueError as e:
        result["error"] = str(e)
        return result
    originals = state.setdefault("sysctl_originals", {})
    sysctl_todo = {}
    for item in todo:
        action = item["action"] or ""
        if action.startswith("sysctl:"):
            key = action.split(":", 1)[1]
            sysctl_todo[key] = OPTIMIZE_SYSCTL[key]
            if key == "net.ipv4.tcp_congestion_control":
                sysctl_todo["net.core.default_qdisc"] = "fq"
    if sysctl_todo:
        _target = Path(sysctl_file or SYSCTL_FILE)
        if _target.is_symlink():
            result["error"] = f"{_target} 是符号链接，拒绝覆盖；未做任何改动"
            return result
        if _target.exists() and MANAGED_MARKER not in _target.read_text(errors="ignore"):
            result["error"] = (f"{_target} 已存在且不是 tuxmend 管理的，拒绝覆盖；"
                               "未做任何改动，请先人工确认该文件")
            return result
    # 本次快照（失败回滚用）与首次原值（卸载还原用）分开记；
    # 读不到当前值的键不改（没法回滚就不动）
    snapshot = {}
    for key in list(sysctl_todo):
        cur = _read_sysctl(key)
        if cur is None:
            result["results"].append({"step": f"sysctl {key}", "code": 1,
                                      "output": "读不到当前值，跳过不改"})
            del sysctl_todo[key]
            continue
        snapshot[key] = cur
        if key not in originals:
            originals[key] = cur
    # 先持久化恢复记录，再改系统；存不了就不改
    try:
        _state_save(state, state_dir)
    except OSError as e:
        result["error"] = f"恢复记录保存失败，未做任何改动：{e}"
        return result

    if sysctl_todo:
        target = Path(sysctl_file or SYSCTL_FILE)
        backup = backup_file(str(target)) if target.exists() else None
        lines = [MANAGED_MARKER + " optimize；卸载时自动删除并还原原值"]
        # 保留文件里已有的、仍在白名单内的旧键，避免本次覆盖丢掉上次的
        existing = {}
        if target.exists():
            for line in target.read_text(errors="ignore").splitlines():
                m = re.match(r"\s*([\w.]+)\s*=\s*(\S+)", line)
                if m and m.group(1) in OPTIMIZE_SYSCTL:
                    existing[m.group(1)] = m.group(2)
        merged = {**existing, **sysctl_todo}
        lines += [f"{k} = {v}" for k, v in sorted(merged.items())]
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(target, "\n".join(lines) + "\n", mode=0o644)
        except OSError as e:
            result["error"] = f"写 {target} 失败：{e}"
            return result
        failed = []
        for key, value in sorted(sysctl_todo.items()):
            code, out, err = run(["sysctl", "-w", f"{key}={value}"])
            result["results"].append(
                {"step": f"sysctl {key}={value}", "code": code,
                 "output": (out or err)[-300:]})
            if code != 0:
                failed.append(key)
        if failed:
            # 回滚：恢复 sysctl 文件 + 已改的运行时值
            if backup:
                shutil.copy2(backup, target)
            else:
                target.unlink(missing_ok=True)
            rollback_failed = []
            for key in sysctl_todo:
                code, _, _ = run(["sysctl", "-w", f"{key}={snapshot[key]}"])
                if code != 0:
                    rollback_failed.append(key)
            result["error"] = (f"sysctl 设置失败 {failed}，已按本次快照回滚"
                               + (f"；但回滚也失败：{rollback_failed}，请手动恢复"
                                  if rollback_failed else ""))
            return result
        result["results"].append(
            {"step": "持久化", "code": 0,
             "output": f"已写 {target}" + (f"（旧文件备份 {backup}）" if backup else "")})

    for item in todo:
        if item["action"] == "fstrim":
            state["fstrim_enable_pending"] = True
            try:
                _state_save(state, state_dir)
            except OSError as e:
                result["error"] = f"恢复记录保存失败，未启用 fstrim：{e}"
                return result
            code, out, err = run(["systemctl", "enable", "--now", "fstrim.timer"])
            state.pop("fstrim_enable_pending", None)
            result["results"].append(
                {"step": "启用 fstrim.timer", "code": code,
                 "output": (out or err)[-300:] or "已启用"})
            if code == 0:
                state["fstrim_enabled_by_tuxmend"] = True
                try:
                    _state_save(state, state_dir)
                except OSError as e:
                    result["error"] = f"fstrim 已启用但状态保存失败：{e}"
            else:
                try:
                    _state_save(state, state_dir)
                except OSError:
                    pass
                result["error"] = "fstrim.timer 启用失败（sysctl 项已生效，可单独重试）"

    try:
        _state_save(state, state_dir)
    except OSError as e:
        result["error"] = f"状态保存失败：{e}（改动已生效，卸载时可能无法自动还原原值）"
        return result
    result["applied"] = result["error"] is None
    return result


def print_optimize(r):
    mark = {"ok": "✓", "suggest": "→", "info": "i"}
    for i in r["report"]["items"]:
        cur = f" 现={i['current']}" if i["current"] is not None else ""
        rec = f" 建议={i['recommended']}" if i["recommended"] else ""
        print(f"[{mark.get(i['status'], '?')}] {i['name']}{cur}{rec}：{i['detail']}")
    if r.get("error"):
        print(r["error"])
    elif not r["applied"]:
        n = len(r["report"]["suggestions"])
        print(f"dry-run，未执行。{n} 项可优化，确认后：sudo tuxmend optimize --apply"
              "（改前记原值，uninstall 时还原）" if n else "没有可优化项。")
    for res in r["results"]:
        print(f"[{res['step']}] exit={res['code']} {res['output']}")


def _self_command():
    """systemd ExecStart 命令：只认 root 拥有的固定安装路径。

    服务以 root 运行，若引用普通用户可写的源码/PATH 路径，等于给该用户
    留持久化提权后门；所以不回退到当前脚本路径，没装好就拒绝并给安装命令。
    """
    for cand in ("/usr/local/bin/tuxmend", "/usr/bin/tuxmend"):
        p = Path(cand)
        if p.exists():
            _validate_exec_path(p)
            return [cand]
    raise ValueError(
        "未找到已安装的 /usr/local/bin/tuxmend；systemd 服务以 root 运行，"
        "不能引用用户可写的源码路径。请先："
        "sudo install -m 755 linux_guardian.py /usr/local/bin/tuxmend")


def _validate_exec_path(p):
    if any(c in str(p) for c in " \t\n\r\"'%$\\"):
        raise ValueError(f"路径含 systemd 特殊字符 {p}，拒绝写入单元")
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"{p} 不是普通文件（或为符号链接），拒绝用作 root 服务入口")
    chain = [p, *p.parents]
    for item in chain:
        try:
            st = item.stat()
        except OSError as e:
            raise ValueError(f"无法检查 {item}：{e}") from e
        if st.st_uid != 0:
            raise ValueError(f"{item} 不是 root 拥有，拒绝用作 root 服务入口")
        if st.st_mode & 0o022:
            raise ValueError(f"{item} 组/其他用户可写，拒绝用作 root 服务入口")
    if not os.access(p, os.X_OK):
        raise ValueError(f"{p} 不可执行")


def _unit_contents(command=None):
    cmd = " ".join(command or _self_command())
    hardening = ("NoNewPrivileges=true\nPrivateTmp=true\n"
                 "ProtectSystem=full\nProtectHome=read-only\n")
    return {
        "tuxmend-web.service": (
            f"{MANAGED_MARKER}\n[Unit]\n"
            "Description=tuxmend 只读网页面板（仅本机）\n"
            "After=network.target\n\n[Service]\n"
            f"ExecStart={cmd} web --host 127.0.0.1 --port 8765\n"
            "Restart=on-failure\nRestartSec=5\n" + hardening +
            "\n[Install]\nWantedBy=multi-user.target\n"),
        "tuxmend-doctor.service": (
            f"{MANAGED_MARKER}\n[Unit]\n"
            "Description=tuxmend 每日体检（结果看 journalctl -u tuxmend-doctor）\n\n"
            "[Service]\nType=oneshot\n"
            f"ExecStart={cmd} doctor --json\n" + hardening),
        "tuxmend-doctor.timer": (
            f"{MANAGED_MARKER}\n[Unit]\n"
            "Description=tuxmend 每日体检定时器\n\n[Timer]\n"
            "OnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n"
            "[Install]\nWantedBy=timers.target\n"),
    }


def service_status(unit_dir=None):
    unit_dir = Path(unit_dir or UNIT_DIR)
    units = []
    for name in UNIT_NAMES:
        p = unit_dir / name
        managed = False
        if p.exists() and not p.is_symlink():
            try:
                managed = MANAGED_MARKER in p.read_text(errors="ignore")
            except OSError:
                pass
        enabled = active = None
        if _systemd_running():
            enabled = run(["systemctl", "is-enabled", name])[1] or None
            active = run(["systemctl", "is-active", name])[1] or None
        units.append({"unit": name, "installed": p.exists(),
                      "managed": managed, "enabled": enabled, "active": active})
    return {"systemd": _systemd_running(), "units": units,
            "note": "可选功能：不装 systemd 也能手动跑 doctor/web；"
                    "装了就是面板常驻本机 + 每天自动体检一次"}


def do_service(action="status", apply=False, unit_dir=None, command=None):
    unit_dir = Path(unit_dir or UNIT_DIR)
    if action == "status":
        return {"action": action, "applied": False,
                "status": service_status(unit_dir), "results": [], "error": None}
    result = {"action": action, "applied": False, "results": [], "error": None}
    if action == "install":
        try:
            contents = _unit_contents(command)
        except ValueError as e:
            result["error"] = str(e)
            return result
        result["plan"] = [f"写 {unit_dir / name}" for name in contents] + [
            "systemctl daemon-reload",
            "systemctl enable --now tuxmend-web.service tuxmend-doctor.timer"]
        result["units"] = contents
        if not apply:
            return result
        if not _systemd_running():
            result["error"] = "这台机器没跑 systemd（容器/WSL？），装不了服务；手动跑 tuxmend web/doctor 即可"
            return result
        if os.geteuid() != 0:
            result["error"] = "需要 root：sudo tuxmend service install --apply"
            return result
        for name, text in contents.items():
            p = unit_dir / name
            if p.is_symlink():
                result["error"] = f"{p} 是符号链接，拒绝覆盖；请先人工确认"
                return result
            if p.exists() and MANAGED_MARKER not in p.read_text(errors="ignore"):
                result["error"] = f"{p} 已存在且不是 tuxmend 管理的，拒绝覆盖；请先人工确认"
                return result
        written = []
        try:
            for name, text in contents.items():
                p = unit_dir / name
                _atomic_write(p, text, mode=0o644)
                written.append(p)
        except OSError as e:
            result["error"] = f"写单元文件失败：{e}"
            return result
        for cmd in (["systemctl", "daemon-reload"],
                    ["systemctl", "enable", "--now",
                     "tuxmend-web.service", "tuxmend-doctor.timer"]):
            code, out, err = run(cmd, timeout=60)
            result["results"].append({"step": " ".join(cmd), "code": code,
                                      "output": (out or err)[-300:]})
            if code != 0:
                result["error"] = f"{' '.join(cmd)} 失败，单元文件已写入，可 service uninstall --apply 清理"
                return result
        result["applied"] = True
        result["status"] = service_status(unit_dir)
        return result
    if action == "uninstall":
        result["plan"] = ["systemctl disable --now tuxmend-web.service tuxmend-doctor.timer"] + \
            [f"删 {unit_dir / name}（仅限 tuxmend 管理的）" for name in UNIT_NAMES] + \
            ["systemctl daemon-reload"]
        if not apply:
            return result
        if os.geteuid() != 0 and any((unit_dir / n).exists() for n in UNIT_NAMES):
            result["error"] = "需要 root：sudo tuxmend service uninstall --apply"
            return result
        result["results"] = _remove_service_units(unit_dir)
        result["applied"] = all(r["code"] == 0 for r in result["results"])
        if not result["applied"]:
            result["error"] = "部分单元没清干净，看 results"
        return result
    result["error"] = f"未知 action：{action}"
    return result


def _remove_service_units(unit_dir=None):
    unit_dir = Path(unit_dir or UNIT_DIR)
    results = []
    for name in UNIT_NAMES:
        p = unit_dir / name
        if not p.exists() and not p.is_symlink():
            results.append({"step": f"删 {p}", "code": 0, "output": "不存在，跳过"})
            continue
        try:
            managed = (not p.is_symlink()
                       and MANAGED_MARKER in p.read_text(errors="ignore"))
        except OSError:
            managed = False
        if not managed:
            # 非托管单元：不停用、不删除（可能是别人同名的服务）
            results.append({"step": f"删 {p}", "code": 1,
                            "output": "不是 tuxmend 管理的单元，不停用不删除"})
            continue
        if _systemd_running() and name != "tuxmend-doctor.service":
            code, out, err = run(["systemctl", "disable", "--now", name],
                                 timeout=60)
            results.append({"step": f"systemctl disable --now {name}",
                            "code": code,
                            "output": (out or err)[-300:] or "已停用"})
            if code != 0:
                results.append({"step": f"删 {p}", "code": 1, "fatal": True,
                                "output": "停用失败，保留单元文件以便重试"})
                continue
        try:
            p.unlink()
            results.append({"step": f"删 {p}", "code": 0, "output": "已删除"})
        except OSError as e:
            results.append({"step": f"删 {p}", "code": 1, "fatal": True,
                            "output": str(e)})
    if _systemd_running():
        code, out, err = run(["systemctl", "daemon-reload"], timeout=60)
        results.append({"step": "systemctl daemon-reload", "code": code,
                        "output": (out or err)[-300:]})
    return results


def print_service(r):
    if r.get("status"):
        st = r["status"]
        print(f"systemd：{'在跑' if st['systemd'] else '未运行'}；{st['note']}")
        for u in st["units"]:
            print(f"{u['unit']}：{'已装' if u['installed'] else '未装'}"
                  f" enabled={u['enabled']} active={u['active']}")
    for line in r.get("plan", []):
        print(f"计划：{line}")
    if r.get("error"):
        print(r["error"])
    elif r["action"] != "status" and not r["applied"]:
        print("dry-run，未执行。确认后加 --apply（需 sudo）")
    for res in r.get("results", []):
        print(f"[{res['step']}] exit={res['code']} {res['output']}")


def _rmtree_nofollow(path):
    """递归删目录，全程 dir_fd + O_NOFOLLOW：中途被换成符号链接也只删链接本身。"""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in os.listdir(fd):
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat_is_dir(st.st_mode):
                _rmtree_nofollow_fd(fd, name)
            else:
                os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(path)


def stat_is_dir(mode):
    import stat as _stat
    return _stat.S_ISDIR(mode)


def _rmtree_nofollow_fd(parent_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                 dir_fd=parent_fd)
    try:
        for child in os.listdir(fd):
            st = os.stat(child, dir_fd=fd, follow_symlinks=False)
            if stat_is_dir(st.st_mode):
                _rmtree_nofollow_fd(fd, child)
            else:
                os.unlink(child, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent_fd)


def _config_dirs(home=None):
    """要清的配置目录：当前用户 + sudo 原用户（root 跑卸载时别漏掉真用户那份）。"""
    dirs = []
    homes = [Path(home).expanduser()] if home else [Path.home()]
    if not home and os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        user = os.environ["SUDO_USER"]
        if re.fullmatch(r"[a-z_][a-z0-9_-]*", user):
            try:
                import pwd
                homes.append(Path(pwd.getpwnam(user).pw_dir))
            except (KeyError, ImportError):
                pass
    for h in homes:
        d = h / ".config" / "tuxmend"
        if d not in dirs:
            dirs.append(d)
    return dirs


def uninstall_plan(keep_config=False, home=None, binary=None, unit_dir=None,
                   sysctl_file=None, state_dir=None, log_file=None):
    unit_dir = Path(unit_dir or UNIT_DIR)
    state_dir = Path(state_dir or STATE_DIR)
    sysctl_file = Path(sysctl_file or SYSCTL_FILE)
    log_file = Path(log_file or "/var/log/tuxmend.log")
    # 只删固定安装路径，不按 PATH 扩大删除范围（防删掉其他安装/包装脚本）
    binaries = [Path(binary) if binary else Path("/usr/local/bin/tuxmend")]
    entries = []
    for name in UNIT_NAMES:
        p = unit_dir / name
        entries.append({"path": str(p), "label": f"systemd 单元 {name}",
                        "exists": p.exists() or p.is_symlink(),
                        "needs_root": True, "kind": "unit"})
    sysctl_ours = False
    try:
        sysctl_ours = (sysctl_file.exists() and not sysctl_file.is_symlink()
                       and MANAGED_MARKER in sysctl_file.read_text(errors="ignore"))
    except OSError:
        pass
    entries.append({"path": str(sysctl_file), "label": "optimize 的 sysctl 持久化文件"
                    "（并把运行时值还原为改前原值）",
                    "exists": sysctl_file.exists(), "needs_root": True,
                    "kind": "sysctl", "ours": sysctl_ours})
    entries.append({"path": str(state_dir), "label": "状态目录（原值记录等）",
                    "exists": state_dir.exists(), "needs_root": True,
                    "kind": "state"})
    entries.append({"path": str(log_file), "label": "日志文件",
                    "exists": log_file.exists(), "needs_root": True,
                    "kind": "file"})
    for b in binaries:
        ours = False
        try:
            ours = (not b.is_symlink() and b.is_file()
                    and "tuxmend（Linux 安全管家）" in b.read_text(errors="ignore")[:2000])
        except OSError:
            pass
        entries.append({"path": str(b), "label": "tuxmend 二进制",
                        "exists": b.exists() or b.is_symlink(),
                        "needs_root": str(b).startswith(("/usr/", "/etc/", "/var/")),
                        "kind": "binary", "ours": ours})
    if not keep_config:
        for d in _config_dirs(home):
            entries.append({"path": str(d),
                            "label": "用户配置（fleet 机器清单等）",
                            "exists": d.exists(), "needs_root": False,
                            "kind": "config"})
    keep = ["sshd_config/resolv.conf 等 .bak-* 备份（你的数据，不动）",
            "init 装的软件包（curl/vim/htop/fail2ban 等，系统共用，不卸）",
            "防火墙规则、DNS、时区等已生效的系统改动（不回滚，怕把你锁门外）",
            "git clone 的源码目录（自己删）",
            "其他用户的 ~/.config/tuxmend（切到该用户再跑一次 uninstall）"]
    if keep_config:
        keep.append("用户配置 ~/.config/tuxmend（--keep-config）")
    return {"entries": entries, "keep": keep}


def do_uninstall(apply=False, keep_config=False, **paths):
    plan = uninstall_plan(keep_config=keep_config, **paths)
    result = {"plan": plan, "applied": False, "results": [], "error": None}
    if not apply:
        return result
    try:
        state = _state_load(paths.get("state_dir"))
    except ValueError as e:
        result["error"] = str(e) + "；未做任何删除，修好状态文件后重试"
        return result
    is_root = os.geteuid() == 0
    skipped = []

    # 1) systemd 服务先停再删
    if any(e["kind"] == "unit" and e["exists"] for e in plan["entries"]):
        if is_root:
            result["results"] += _remove_service_units(paths.get("unit_dir"))
            if any(r.get("fatal") for r in result["results"]):
                result["error"] = ("服务停用/删除失败，已中止卸载并保留程序与状态记录，"
                                   "修好后重试：sudo tuxmend uninstall --apply")
                return result
        else:
            skipped.append("systemd 单元（需 sudo）")
    # 2) optimize 还原：运行时 sysctl 原值 + fstrim
    originals = state.get("sysctl_originals") or {}
    if originals:
        if is_root:
            for key, value in sorted(originals.items()):
                if key in OPTIMIZE_SYSCTL and value is not None and \
                        re.fullmatch(r"[A-Za-z0-9_.-]+", str(value)):
                    code, out, err = run(["sysctl", "-w", f"{key}={value}"])
                    result["results"].append(
                        {"step": f"还原 sysctl {key}={value}", "code": code,
                         "output": (out or err)[-200:]})
        else:
            skipped.append("sysctl 运行时原值还原（需 sudo）")
    if state.get("fstrim_enabled_by_tuxmend") or state.get("fstrim_enable_pending"):
        if is_root and _systemd_running():
            code, out, err = run(["systemctl", "disable", "--now", "fstrim.timer"])
            result["results"].append(
                {"step": "停用 optimize 开的 fstrim.timer", "code": code,
                 "output": (out or err)[-200:]})
        elif not is_root:
            skipped.append("fstrim.timer 停用（需 sudo）")
        else:
            result["results"].append(
                {"step": "停用 optimize 开的 fstrim.timer", "code": 1,
                 "output": "systemd 未运行，无法确认停用"})
    # 恢复失败就停在这里：保留状态/程序/持久化文件，修好后可幂等重试
    restore_failed = [r for r in result["results"]
                      if r["code"] != 0 and r["step"].startswith(("还原", "停用"))]
    if restore_failed or (skipped and originals):
        result["error"] = ("恢复未完成，已保留状态记录和程序以便重试："
                           + "；".join(r["step"] for r in restore_failed)
                           + ("；".join(skipped)))
        return result
    # 3) 文件/目录（binary 最后删，免得删了自己还没干完活）
    order = {"sysctl": 0, "state": 1, "file": 2, "config": 3, "binary": 4}
    for e in sorted((x for x in plan["entries"] if x["kind"] != "unit"),
                    key=lambda x: order.get(x["kind"], 9)):
        p = Path(e["path"])
        if not e["exists"]:
            continue
        if e["kind"] in ("binary", "sysctl") and not e.get("ours"):
            result["results"].append(
                {"step": f"删 {p}", "code": 1,
                 "output": "不是 tuxmend 管理的文件，拒绝删除"})
            continue
        if e["needs_root"] and not is_root:
            skipped.append(f"{p}（需 sudo）")
            continue
        # 配置目录防误删/防符号链接越界：任一级是链接或解析后偏离预期都拒绝
        if e["kind"] == "config":
            home_dir = p.parent.parent
            if (p.parts[-2:] != (".config", "tuxmend")
                    or p.is_symlink() or p.parent.is_symlink()
                    or p.resolve() != (home_dir.resolve() / ".config" / "tuxmend")):
                result["results"].append(
                    {"step": f"删 {p}", "code": 1,
                     "output": "路径含符号链接或偏离 ~/.config/tuxmend，拒绝递归删除；请人工确认"})
                continue
        try:
            if p.is_dir() and not p.is_symlink():
                _rmtree_nofollow(p)
            else:
                p.unlink()
            result["results"].append({"step": f"删 {p}", "code": 0,
                                      "output": "已删除"})
        except OSError as exc:
            result["results"].append({"step": f"删 {p}", "code": 1,
                                      "output": str(exc)})
            if e["kind"] == "sysctl":
                result["error"] = ("sysctl 持久化文件删除失败，已中止并保留状态记录，"
                                   "修好后重试卸载")
                return result
    failed = [r for r in result["results"] if r["code"] != 0]
    result["applied"] = not skipped and not failed
    if skipped:
        result["error"] = ("部分没删（权限不够）： " + "；".join(skipped) +
                           "。补跑：sudo tuxmend uninstall --apply")
    elif failed:
        result["error"] = "部分删除失败，看 results"
    return result


def print_uninstall(r):
    for e in r["plan"]["entries"]:
        mark = "删" if e["exists"] else "无"
        print(f"[{mark}] {e['path']} — {e['label']}")
    print("不动的：")
    for k in r["plan"]["keep"]:
        print(f"  - {k}")
    if r.get("error"):
        print(r["error"])
    elif not r["applied"]:
        print("dry-run，未执行。确认后：sudo tuxmend uninstall --apply"
              "（保留 fleet 配置加 --keep-config）")
    for res in r["results"]:
        print(f"[{res['step']}] exit={res['code']} {res['output']}")
    if r["applied"]:
        print("卸载完成。源码目录和备份还在，需要自己删。")


# ---------- 输出 ----------
def print_monitor(m):
    print(f"主机 {m['host']}  {m['os']}  内核 {m['kernel']}  {m['time']}")
    ld = m["load"]
    print(f"负载 {ld['load1']}/{ld['load5']}/{ld['load15']}  CPU {ld['cpus']} 核")
    mem = m["memory"]
    if mem:
        print(f"内存 已用 {mem['used_percent']}%  可用 {human(mem['available'])}/{human(mem['total'])}")
    for d in m["disks"]:
        print(f"磁盘 {d['mount']}  已用 {d['used_percent']}%  剩余 {human(d['free'])}")
    ports = ", ".join(f"{p['port']}/{p['proto']}" + (f"({p['process']})" if p["process"] else "")
                      for p in m["listening"])
    if not which("ss"):
        print("监听端口 查不到（缺少 ss，安装 iproute2 后重试）")
    else:
        print(f"监听端口 {ports or '无'}")
    print(f"失败服务 {', '.join(m['failed_services']) or '无'}")
    print(f"SSH 24h 登录失败 {m['ssh_failed_logins_24h'] if m['ssh_failed_logins_24h'] is not None else '未知'}")
    if m["pending_updates"] is not None:
        print(f"待更新软件包 {m['pending_updates']} 个")


def print_audit(a):
    print(f"安全评分 {a['score']}/100")
    mark = {"ok": "✓", "warn": "!", "info": "i"}
    for it in a["items"]:
        print(f"[{mark.get(it['status'], '?')}] {it['item']}：{it['detail']}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tuxmend", allow_abbrev=False,
                                     description="tuxmend Linux 安全管家：扎啤也能安全用 Linux")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, help_text in (("init", "新机初始化（默认只出计划）"),
                            ("clean", "清理缓存/日志（默认只出计划）"),
                            ("monitor", "监控快照"),
                            ("audit", "安全巡检评分"),
                            ("check", "监控 + 巡检"),
                            ("update", "检查/安装安全更新（默认只读）"),
                            ("dns", "检查/修复 DNS（默认只读）"),
                            ("disk", "磁盘体检（只读）"),
                            ("doctor", "一键体检红黄绿"),
                            ("web", "只读网页面板"),
                            ("ports", "端口巡检/扫描（只扫自己机器）"),
                            ("sg", "云安全组开端口引导"),
                            ("fleet", "多机巡检（SSH密钥）"),
                            ("optimize", "系统优化（只动可逆项，默认只出计划）"),
                            ("service", "systemd 服务（可选：面板常驻+每日体检）"),
                            ("uninstall", "完整卸载（默认只出计划）")):
        p = sub.add_parser(name, help=help_text, allow_abbrev=False)
        p.add_argument("--json", action="store_true", help="JSON 输出")
        if name in ("init", "clean", "update", "dns", "optimize", "service", "uninstall"):
            p.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
        if name == "dns":
            p.add_argument("--servers", help="逗号分隔，如 223.5.5.5,119.29.29.29")
        if name == "web":
            p.add_argument("--host", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8765)
            p.add_argument("--token", default=None)
        if name == "ports":
            p.add_argument("--scan", default=None, help="要扫描的主机（仅限自己机器）")
            p.add_argument("--ports", default=None, help="如 22,80,443,8000-8010")
            p.add_argument("--i-own-it", action="store_true", help="确认扫描目标是自己机器")
        if name == "sg":
            p.add_argument("--provider", default="generic", help="aliyun/tencent/huawei/aws/oracle")
            p.add_argument("--port", type=int, default=None,
                           help="要放行的端口；不填则只打印通用安全组原则")
            p.add_argument("--proto", default="tcp")
            p.add_argument("--source", default=None, help="来源IP/CIDR，SSH建议填自己公网IP")
        if name == "fleet":
            p.add_argument("action", nargs="?", default="check", choices=("list","add","remove","check"))
            p.add_argument("--name"); p.add_argument("--host"); p.add_argument("--user")
            p.add_argument("--port", type=int, default=22); p.add_argument("--identity")
            p.add_argument("--config", default=None)
        if name == "service":
            p.add_argument("action", nargs="?", default="status",
                           choices=("install", "status", "uninstall"))
        if name == "uninstall":
            p.add_argument("--keep-config", action="store_true",
                           help="保留 ~/.config/tuxmend（fleet 配置）")
    args = parser.parse_args(argv)

    if args.cmd == "monitor":
        m = monitor()
        print(json.dumps(m, ensure_ascii=False, indent=2) if args.json else "", end="")
        if not args.json:
            print_monitor(m)
    elif args.cmd == "audit":
        a = audit()
        if args.json:
            print(json.dumps(a, ensure_ascii=False, indent=2))
        else:
            print_audit(a)
    elif args.cmd == "check":
        m, a = monitor(), audit()
        if args.json:
            print(json.dumps({"monitor": m, "audit": a}, ensure_ascii=False, indent=2))
        else:
            print_monitor(m)
            print()
            print_audit(a)
    elif args.cmd == "clean":
        r = do_clean(apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for p in r["plan"]:
                print(f"{p['label']} {p['path']}  {human(p['size'])}")
            print(f"预计可回收约 {human(r['reclaimable_estimate'])}")
            print("将执行：" + "；".join(r["actions"]))
            print(r["note"])
            if r.get("error"):
                print(r["error"])
            elif not r["applied"]:
                print("dry-run，未执行。确认后加 --apply（清理系统缓存需 sudo）")
            for res in r["results"]:
                print(f"$ {res['cmd']}  exit={res['code']}")
        if args.apply and (r.get("error") or not r.get("applied")):
            return 1
    elif args.cmd == "update":
        r = do_update(apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_update(r)
        if args.apply and (r.get("refused") or not r.get("applied")):
            return 1
    elif args.cmd == "dns":
        servers = ([s.strip() for s in args.servers.split(",") if s.strip()]
                   if getattr(args, "servers", None) else None)
        r = do_dns(apply=args.apply, servers=servers)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_dns(r)
        if args.apply and (r.get("refused") or not r.get("applied")):
            return 1
    elif args.cmd == "disk":
        r = disk_report()
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_disk(r)
    elif args.cmd == "doctor":
        r = doctor(update=update_check(), dns=dns_check(), disk=disk_report())
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_doctor(r)
    elif args.cmd == "web":
        return do_web(args.host, args.port, args.token)
    elif args.cmd == "ports":
        if args.scan and not args.i_own_it:
            print("扫描前请确认目标是自己机器，加 --i-own-it"); return 2
        try:
            r = ports_report(scan_host=args.scan, port_spec=args.ports)
        except ValueError as e:
            print(e); return 2
        print(json.dumps(r, ensure_ascii=False, indent=2) if args.json else "", end="")
        if not args.json: print_ports(r)
    elif args.cmd == "sg":
        if args.port is None:
            overview = {
                "note": "未指定 --port，只给通用原则。开具体端口：tuxmend sg --provider tencent --port 22",
                "principles": [
                    "SSH/数据库/Redis 等管理口不要对 0.0.0.0/0 全网放行",
                    "一次只开一个端口，来源尽量写成自己的公网 IP/32",
                    "安全组和系统防火墙是两道门，都要放行才通",
                    "tuxmend 不登录云控制台、不代改规则",
                ],
            }
            if args.json:
                print(json.dumps(overview, ensure_ascii=False, indent=2))
            else:
                print(overview["note"])
                for line in overview["principles"]:
                    print(f"- {line}")
            return 0
        try: r = sg_guide(args.provider, args.port, args.proto, args.source)
        except ValueError as e: print(e); return 2
        if args.json: print(json.dumps(r, ensure_ascii=False, indent=2))
        else: print_sg(r)
    elif args.cmd == "fleet":
        try:
            if args.action == "list":
                r = fleet_list(args.config)
                print(json.dumps(r, ensure_ascii=False, indent=2) if args.json else "", end="")
                if not args.json: print_fleet(r)
            elif args.action == "add":
                if not args.name or not args.host: print("add 需要 --name 和 --host"); return 2
                r = fleet_add(args.name, args.host, args.user, args.port, args.identity, args.config)
                print(json.dumps(r, ensure_ascii=False, indent=2) if args.json else f"已登记 {r['name']} {r['host']}")
            elif args.action == "remove":
                if not args.name: print("remove 需要 --name"); return 2
                ok = fleet_remove(args.name, args.config)
                print("已删除" if ok else "没找到"); return 0 if ok else 1
            else:
                r = fleet_check(args.config)
                if args.json: print(json.dumps(r, ensure_ascii=False, indent=2))
                else: print_fleet(r)
                return 0 if r.get("failed",0)==0 else 1
        except ValueError as e: print(e); return 2
    elif args.cmd == "optimize":
        r = do_optimize(apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_optimize(r)
        return 1 if r.get("error") else 0
    elif args.cmd == "service":
        r = do_service(args.action, apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_service(r)
        return 1 if r.get("error") else 0
    elif args.cmd == "uninstall":
        r = do_uninstall(apply=args.apply, keep_config=args.keep_config)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print_uninstall(r)
        return 1 if (args.apply and not r["applied"]) else 0
    elif args.cmd == "init":
        r = do_init(apply=args.apply)
        if args.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            for i, s in enumerate(r["steps"], 1):
                print(f"{i}. {s['name']}：{s['cmd']}")
            if r.get("error"):
                print(r["error"])
            elif not r["applied"]:
                print("dry-run，未执行。确认后：sudo tuxmend init --apply")
            for res in r.get("results", []):
                print(f"[{res['step']}] exit={res['code']} {res['output']}")
        if args.apply and (r.get("error") or not r.get("applied")):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
